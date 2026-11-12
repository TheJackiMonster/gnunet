/*
   This file is part of GNUnet.
   Copyright (C) 2008, 2009, 2026 GNUnet e.V.

   GNUnet is free software: you can redistribute it and/or modify it
   under the terms of the GNU Affero General Public License as published
   by the Free Software Foundation, either version 3 of the License,
   or (at your option) any later version.

   GNUnet is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   Affero General Public License for more details.

   You should have received a copy of the GNU Affero General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.

     SPDX-License-Identifier: AGPL3.0-or-later
 */

/**
 * @file util/container_heap.c
 * @brief Implementation of a heap
 * @author Nathan Evans
 * @author Christian Grothoff
 *
 * The heap is an implicit #ARITY-ary tree stored in an array of slots.
 * Slot 0 holds the root, and the children of slot @e i are the slots
 * #ARITY * @e i + 1 to #ARITY * @e i + #ARITY.  No slot has a smaller
 * key than its parent, so the root has the smallest key.  In a MIN heap
 * the key is the cost; in a MAX heap it is the complemented cost (see
 * key_mask()), so the largest cost ends up at the root.
 *
 * Callers refer to elements through `struct GNUNET_CONTAINER_HeapNode`
 * handles, which stay valid while their element moves through the
 * array: each node records the index of its current slot, and each
 * slot points back to its node.  This lets remove_node() and
 * update_cost() find the element without a search.
 *
 * Insert, remove and update are O(log n) in the worst case; peek, size
 * and cost queries are O(1).
 */


#include "platform.h"
#include "gnunet_util_lib.h"


/**
 * Number of children per node.  With four children the tree is half as
 * deep as a binary one, and the keys of all children of a node, which a
 * sift-down compares, are adjacent in memory.
 */
#define ARITY 4

/**
 * Value of `walk_pos` when no random walk is in progress.  Any value
 * that is not a valid slot index works; this one never is.
 */
#define NO_WALK UINT_MAX

/**
 * Smallest number of slots the array ever has, from the creation of the
 * heap on and also while it is empty.  Eight slots take 128 bytes, and
 * keeping them means that a heap that holds only a handful of elements
 * never reallocates its array.
 */
#define MIN_CAPACITY 8

/**
 * Set to 1 to check all heap invariants after every modification.
 * That makes every operation O(n), so only use it for debugging.
 */
#ifndef EXTRA_CHECKS
#define EXTRA_CHECKS 0
#endif


/**
 * Handle to an element in a heap.
 */
struct GNUNET_CONTAINER_HeapNode
{
  /**
   * Heap this node belongs to.
   */
  struct GNUNET_CONTAINER_Heap *heap;

  /**
   * Our element.
   */
  void *element;

  /**
   * Index of the slot in @e heap that currently holds this node.
   */
  unsigned int index;
};


/**
 * One position of the heap array.  The key is stored here, not in the
 * node, so that comparisons while restoring the heap order do not have
 * to follow a pointer for every key.
 */
struct HeapSlot
{
  /**
   * Cost of the node, transformed by key_mask() for the heap's order.
   */
  GNUNET_CONTAINER_HeapCostType key;

  /**
   * Node stored in this slot.
   */
  struct GNUNET_CONTAINER_HeapNode *node;
};


/**
 * Handle to a heap.
 */
struct GNUNET_CONTAINER_Heap
{
  /**
   * Array of @e capacity slots, of which the first @e size are in use.
   */
  struct HeapSlot *slots;

  /**
   * Number of elements in the heap.
   */
  unsigned int size;

  /**
   * Number of slots allocated in @e slots, at least #MIN_CAPACITY.
   */
  unsigned int capacity;

  /**
   * Index of the slot the random walk visits next, or #NO_WALK.  An
   * index that is no longer below @e size also restarts the walk.
   */
  unsigned int walk_pos;

  /**
   * How is the heap sorted?
   */
  enum GNUNET_CONTAINER_HeapOrder order;
};


/**
 * Return the mask that converts between a cost and its key in @a heap,
 * in either direction, by XOR.  For a MAX heap the key is the bitwise
 * complement of the cost, which reverses the order of unsigned values.
 * The array can then always keep the smallest key at the root, and a
 * single unsigned comparison serves both heap orders.
 *
 * @param heap heap to get the mask for
 * @return mask to XOR costs and keys with
 */
static GNUNET_CONTAINER_HeapCostType
key_mask (const struct GNUNET_CONTAINER_Heap *heap)
{
  if (GNUNET_CONTAINER_HEAP_ORDER_MAX == heap->order)
    return ~((GNUNET_CONTAINER_HeapCostType) 0);
  return 0;
}


#if EXTRA_CHECKS
/**
 * Check the invariants of @a heap: no slot has a smaller key than its
 * parent, and every node in use knows its heap and its slot.
 *
 * @param heap heap to check
 */
static void
check (const struct GNUNET_CONTAINER_Heap *heap)
{
  GNUNET_assert (heap->size <= heap->capacity);
  GNUNET_assert (heap->capacity >= MIN_CAPACITY);
  for (unsigned int i = 0; i < heap->size; i++)
  {
    GNUNET_assert (heap == heap->slots[i].node->heap);
    GNUNET_assert (i == heap->slots[i].node->index);
    if (i > 0)
      GNUNET_assert (heap->slots[(i - 1) / ARITY].key <= heap->slots[i].key);
  }
}


#define CHECK(h) check (h)
#else
#define CHECK(h) do {} while (0)
#endif


/**
 * Store @a slot at @a index of @a heap and tell its node where it is.
 *
 * @param heap heap to modify
 * @param index index of the slot to write
 * @param slot slot to store
 */
static void
place (struct GNUNET_CONTAINER_Heap *heap,
       unsigned int index,
       struct HeapSlot slot)
{
  heap->slots[index] = slot;
  slot.node->index = index;
}


/**
 * Fill the unused slot at @a index with @a slot, moving it up towards
 * the root for as long as its parent has a larger key.  Each parent it
 * passes moves down one level into the free slot.
 *
 * @param heap heap to modify
 * @param index index of the free slot to start from
 * @param slot slot to insert
 */
static void
sift_up (struct GNUNET_CONTAINER_Heap *heap,
         unsigned int index,
         struct HeapSlot slot)
{
  while (index > 0)
  {
    unsigned int parent = (index - 1) / ARITY;

    if (heap->slots[parent].key <= slot.key)
      break;
    place (heap, index, heap->slots[parent]);
    index = parent;
  }
  place (heap, index, slot);
}


/**
 * Fill the unused slot at @a index with @a slot, moving it down away
 * from the root for as long as one of its children has a smaller key.
 * At each level the child with the smallest key moves up into the free
 * slot.
 *
 * @param heap heap to modify
 * @param index index of the free slot to start from
 * @param slot slot to insert
 */
static void
sift_down (struct GNUNET_CONTAINER_Heap *heap,
           unsigned int index,
           struct HeapSlot slot)
{
  while (1)
  {
    /* 64-bit arithmetic: ARITY * index can exceed UINT_MAX */
    uint64_t first = (uint64_t) ARITY * index + 1;
    uint64_t end;
    unsigned int best;

    if (first >= heap->size)
      break;
    end = GNUNET_MIN (first + ARITY,
                      (uint64_t) heap->size);
    best = (unsigned int) first;
    for (unsigned int child = best + 1; child < end; child++)
    {
      if (heap->slots[child].key < heap->slots[best].key)
        best = child;
    }
    if (slot.key <= heap->slots[best].key)
      break;
    place (heap, index, heap->slots[best]);
    index = best;
  }
  place (heap, index, slot);
}


/**
 * Fill the unused slot at @a index with @a slot, moving it up or down
 * as its key requires.
 *
 * @param heap heap to modify
 * @param index index of the free slot
 * @param slot slot to insert
 */
static void
reposition (struct GNUNET_CONTAINER_Heap *heap,
            unsigned int index,
            struct HeapSlot slot)
{
  if ( (index > 0) &&
       (slot.key < heap->slots[(index - 1) / ARITY].key) )
    sift_up (heap, index, slot);
  else
    sift_down (heap, index, slot);
}


/**
 * Change the number of slots allocated for @a heap.
 *
 * Uses GNUNET_realloc() rather than GNUNET_array_grow(): the latter
 * allocates through GNUNET_malloc(), which refuses blocks larger than
 * #GNUNET_MAX_MALLOC_CHECKED (40 MiB, about 2.6 million slots), and
 * always copies, while realloc() can often resize in place.
 *
 * @param heap heap to modify
 * @param capacity new number of slots, at least the size of @a heap
 *        and at least #MIN_CAPACITY
 */
static void
resize (struct GNUNET_CONTAINER_Heap *heap,
        unsigned int capacity)
{
  GNUNET_assert (capacity >= heap->size);
  GNUNET_assert (capacity >= MIN_CAPACITY);
  GNUNET_assert (capacity <= SIZE_MAX / sizeof (struct HeapSlot));
  heap->slots = GNUNET_realloc (heap->slots,
                                capacity * sizeof (struct HeapSlot));
  heap->capacity = capacity;
}


/**
 * Remove the slot at @a index from @a heap: move the last slot into it,
 * restore the heap order, and shrink the array if it became sparse.
 * The node that was stored at @a index is not freed.
 *
 * The array is halved once at most a quarter of it is in use.  It is
 * then half full, so a few inserts and removals around that size do
 * not resize it every time.  Halving stops at #MIN_CAPACITY slots.
 *
 * @param heap heap to modify
 * @param index index of the slot to remove
 */
static void
remove_slot (struct GNUNET_CONTAINER_Heap *heap,
             unsigned int index)
{
  struct HeapSlot last;

  heap->size--;
  last = heap->slots[heap->size];
  if (index != heap->size)
    reposition (heap, index, last);
  /* test against twice the minimum, not the minimum itself: after
     growing to UINT_MAX the capacity is odd, and halving it again and
     again would go from 15 slots to 7 */
  if ( (heap->capacity >= 2 * MIN_CAPACITY) &&
       (heap->size <= heap->capacity / 4) )
    resize (heap, heap->capacity / 2);
  CHECK (heap);
}


struct GNUNET_CONTAINER_Heap *
GNUNET_CONTAINER_heap_create (enum GNUNET_CONTAINER_HeapOrder order)
{
  struct GNUNET_CONTAINER_Heap *heap;

  heap = GNUNET_new (struct GNUNET_CONTAINER_Heap);
  heap->slots = GNUNET_new_array (MIN_CAPACITY,
                                  struct HeapSlot);
  heap->capacity = MIN_CAPACITY;
  heap->order = order;
  heap->walk_pos = NO_WALK;
  return heap;
}


void
GNUNET_CONTAINER_heap_destroy (struct GNUNET_CONTAINER_Heap *heap)
{
  GNUNET_break (0 == heap->size);
  GNUNET_free (heap->slots);
  GNUNET_free (heap);
}


void *
GNUNET_CONTAINER_heap_peek (const struct GNUNET_CONTAINER_Heap *heap)
{
  if (0 == heap->size)
    return NULL;
  return heap->slots[0].node->element;
}


/**
 * Get @a element and @a cost stored at the root of @a heap.
 *
 * @param[in]  heap     Heap to inspect.
 * @param[out] element  Root element is returned here.
 * @param[out] cost     Cost of @a element is returned here.
 * @return #GNUNET_YES if an element is returned,
 *         #GNUNET_NO  if the heap is empty.
 */
enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_heap_peek2 (const struct GNUNET_CONTAINER_Heap *heap,
                             void **element,
                             GNUNET_CONTAINER_HeapCostType *cost)
{
  if (0 == heap->size)
    return GNUNET_NO;
  if (NULL != element)
    *element = heap->slots[0].node->element;
  if (NULL != cost)
    *cost = heap->slots[0].key ^ key_mask (heap);
  return GNUNET_YES;
}


unsigned int
GNUNET_CONTAINER_heap_get_size (const struct GNUNET_CONTAINER_Heap *heap)
{
  return heap->size;
}


GNUNET_CONTAINER_HeapCostType
GNUNET_CONTAINER_heap_node_get_cost (const struct GNUNET_CONTAINER_HeapNode
                                     *node)
{
  const struct GNUNET_CONTAINER_Heap *heap = node->heap;

  return heap->slots[node->index].key ^ key_mask (heap);
}


void
GNUNET_CONTAINER_heap_iterate (const struct GNUNET_CONTAINER_Heap *heap,
                               GNUNET_CONTAINER_HeapIterator iterator,
                               void *iterator_cls)
{
  /* Visit the slots from last to first, so that children come before
     their parents and the root comes last, as with the post-order
     traversal of the earlier tree-based implementation. */
  for (unsigned int i = heap->size; i > 0; i--)
  {
    const struct HeapSlot *slot = &heap->slots[i - 1];

    if (GNUNET_YES !=
        iterator (iterator_cls,
                  slot->node,
                  slot->node->element,
                  slot->key ^ key_mask (heap)))
      return;
  }
}


void *
GNUNET_CONTAINER_heap_walk_get_next (struct GNUNET_CONTAINER_Heap *heap)
{
  unsigned int pos;
  uint64_t next;

  if (0 == heap->size)
    return NULL;
  pos = heap->walk_pos;
  if (pos >= heap->size)
    pos = 0;
  /* Continue at a random child.  If that child does not exist, the walk
     has reached a leaf and the next call starts again at the root. */
  next = (uint64_t) ARITY * pos + 1 + GNUNET_CRYPTO_random_u32 (ARITY);
  if (next < heap->size)
    heap->walk_pos = (unsigned int) next;
  else
    heap->walk_pos = NO_WALK;
  return heap->slots[pos].node->element;
}


struct GNUNET_CONTAINER_HeapNode *
GNUNET_CONTAINER_heap_insert (struct GNUNET_CONTAINER_Heap *heap,
                              void *element,
                              GNUNET_CONTAINER_HeapCostType cost)
{
  struct GNUNET_CONTAINER_HeapNode *node;
  struct HeapSlot slot;

  if (heap->size == heap->capacity)
  {
    /* Double the array.  With the halving in remove_slot(), the array
       stays more than a quarter full unless it has #MIN_CAPACITY
       slots. */
    GNUNET_assert (heap->size < UINT_MAX);
    if (heap->capacity > UINT_MAX / 2)
      resize (heap, UINT_MAX);
    else
      resize (heap, 2 * heap->capacity);
  }
  node = GNUNET_new (struct GNUNET_CONTAINER_HeapNode);
  node->heap = heap;
  node->element = element;
  slot.key = cost ^ key_mask (heap);
  slot.node = node;
  heap->size++;
  sift_up (heap,
           heap->size - 1,
           slot);
  CHECK (heap);
  return node;
}


void *
GNUNET_CONTAINER_heap_remove_root (struct GNUNET_CONTAINER_Heap *heap)
{
  struct GNUNET_CONTAINER_HeapNode *root;
  void *element;

  if (0 == heap->size)
    return NULL;
  root = heap->slots[0].node;
  element = root->element;
  remove_slot (heap, 0);
  GNUNET_free (root);
  return element;
}


void *
GNUNET_CONTAINER_heap_remove_node (struct GNUNET_CONTAINER_HeapNode *node)
{
  struct GNUNET_CONTAINER_Heap *heap = node->heap;
  void *element = node->element;

  GNUNET_assert ( (node->index < heap->size) &&
                  (node == heap->slots[node->index].node) );
  remove_slot (heap, node->index);
  GNUNET_free (node);
  return element;
}


void
GNUNET_CONTAINER_heap_update_cost (struct GNUNET_CONTAINER_HeapNode *node,
                                   GNUNET_CONTAINER_HeapCostType new_cost)
{
  struct GNUNET_CONTAINER_Heap *heap = node->heap;
  struct HeapSlot slot;

  GNUNET_assert ( (node->index < heap->size) &&
                  (node == heap->slots[node->index].node) );
  /* the node's own slot is the free slot to refill */
  slot.key = new_cost ^ key_mask (heap);
  slot.node = node;
  reposition (heap,
              node->index,
              slot);
  CHECK (heap);
}


/* end of container_heap.c */
