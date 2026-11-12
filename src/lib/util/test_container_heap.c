/*
   This file is part of GNUnet.
   Copyright (C) 2008, 2026 GNUnet e.V.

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
 * @author Nathan Evans
 * @file util/test_container_heap.c
 * @brief Test of heap operations
 */


#include "platform.h"
#include "gnunet_util_lib.h"

static int
iterator_callback (void *cls,
                   struct GNUNET_CONTAINER_HeapNode *node,
                   void *element, GNUNET_CONTAINER_HeapCostType cost)
{
  return GNUNET_OK;
}


static int
nstrcmp (const char *a, const char *b)
{
  GNUNET_assert (a != NULL);
  GNUNET_assert (b != NULL);
  return strcmp (a, b);
}


static int
check ()
{
  struct GNUNET_CONTAINER_Heap *myHeap;
  struct GNUNET_CONTAINER_HeapNode *n1;
  struct GNUNET_CONTAINER_HeapNode *n2;
  struct GNUNET_CONTAINER_HeapNode *n3;
  struct GNUNET_CONTAINER_HeapNode *n4;
  struct GNUNET_CONTAINER_HeapNode *n5;
  struct GNUNET_CONTAINER_HeapNode *n6;
  struct GNUNET_CONTAINER_HeapNode *n7;
  struct GNUNET_CONTAINER_HeapNode *n8;
  const char *r;
  char val11[] = "11";
  char val10[] = "10";
  char val20[] = "20";
  char val30[] = "30";
  char val40[] = "40";
  char val50[] = "50";
  char val60[] = "60";
  char val70[] = "70";
  char val80[] = "80";
  char val100[] = "100";
  char val78[] = "78";
  char val15[] = "15";
  char val30div200[] = "30/200";

  myHeap = GNUNET_CONTAINER_heap_create (GNUNET_CONTAINER_HEAP_ORDER_MIN);

  // GNUNET_CONTAINER_heap_remove_root heap empty, taking if-branch
  n1 = GNUNET_CONTAINER_heap_remove_root (myHeap);
  GNUNET_assert (NULL == n1);

  // GNUNET_CONTAINER_heap_peek heap empty, taking if-branch
  n1 = GNUNET_CONTAINER_heap_peek (myHeap);
  GNUNET_assert (NULL == n1);

  // GNUNET_CONTAINER_heap_walk_get_next: heap empty, taking if-branch
  n1 = GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  GNUNET_assert (NULL == n1);

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val11, 11);
  GNUNET_assert (NULL != n1);


  // GNUNET_CONTAINER_heap_peek not empty, taking if-branch
  n2 = NULL;
  n2 = GNUNET_CONTAINER_heap_peek (myHeap);
  GNUNET_assert (NULL != n2);

  // GNUNET_CONTAINER_heap_walk_get_next: 1 element
  n1 = NULL;
  n1 = GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  GNUNET_assert (NULL != n1);

  GNUNET_CONTAINER_heap_iterate (myHeap, &iterator_callback, NULL);
  GNUNET_assert (1 == GNUNET_CONTAINER_heap_get_size (myHeap));
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val78, 78);
  GNUNET_assert (2 == GNUNET_CONTAINER_heap_get_size (myHeap));
  GNUNET_assert (0 == strcmp ("78", GNUNET_CONTAINER_heap_remove_node (n2)));
  GNUNET_assert (1 == GNUNET_CONTAINER_heap_get_size (myHeap));
  GNUNET_CONTAINER_heap_iterate (myHeap, &iterator_callback, NULL);

  n3 = GNUNET_CONTAINER_heap_insert (myHeap, val15, 5);
  GNUNET_CONTAINER_heap_update_cost (n3, 15);
  GNUNET_assert (2 == GNUNET_CONTAINER_heap_get_size (myHeap));
  GNUNET_CONTAINER_heap_iterate (myHeap, &iterator_callback, NULL);

  n4 = GNUNET_CONTAINER_heap_insert (myHeap, val50, 50);
  GNUNET_CONTAINER_heap_update_cost (n4, 50);
  GNUNET_assert (3 == GNUNET_CONTAINER_heap_get_size (myHeap));
  GNUNET_CONTAINER_heap_iterate (myHeap, &iterator_callback, NULL);

  n5 = GNUNET_CONTAINER_heap_insert (myHeap, val100, 100);
  n6 = GNUNET_CONTAINER_heap_insert (myHeap, val30div200, 30);
  GNUNET_assert (5 == GNUNET_CONTAINER_heap_get_size (myHeap));
  GNUNET_CONTAINER_heap_remove_node (n5);
  r = GNUNET_CONTAINER_heap_remove_root (myHeap);        /* n1 */
  GNUNET_assert (NULL != r);
  GNUNET_assert (0 == strcmp ("11", r));
  GNUNET_CONTAINER_heap_update_cost (n6, 200);
  GNUNET_CONTAINER_heap_remove_node (n3);
  r = GNUNET_CONTAINER_heap_remove_root (myHeap);        /* n4 */
  GNUNET_assert (NULL != r);
  GNUNET_assert (0 == strcmp ("50", r));
  r = GNUNET_CONTAINER_heap_remove_root (myHeap);        /* n6 */
  GNUNET_assert (NULL != r);
  GNUNET_assert (0 == strcmp ("30/200", r));
  GNUNET_assert (0 == GNUNET_CONTAINER_heap_get_size (myHeap));

  GNUNET_CONTAINER_heap_destroy (myHeap);

  // My additions to a complete testcase
  // Testing a GNUNET_CONTAINER_HEAP_ORDER_MIN
  // Testing remove_node

  myHeap = GNUNET_CONTAINER_heap_create (GNUNET_CONTAINER_HEAP_ORDER_MIN);

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  GNUNET_CONTAINER_heap_update_cost (n1, 15);

  r = GNUNET_CONTAINER_heap_remove_node (n1);
  GNUNET_assert (NULL != r);
  GNUNET_assert (0 == strcmp ("10", r));

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val20, 10);

  GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  r = GNUNET_CONTAINER_heap_remove_node (n2);
  GNUNET_assert (NULL != r);
  GNUNET_assert (0 == strcmp ("20", r));
  r = GNUNET_CONTAINER_heap_remove_node (n1);
  GNUNET_assert (NULL != r);
  GNUNET_assert (0 == strcmp ("10", r));

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val20, 10);
  n3 = GNUNET_CONTAINER_heap_insert (myHeap, val30, 10);

  GNUNET_CONTAINER_heap_remove_node (n2);
  GNUNET_CONTAINER_heap_remove_node (n1);
  r = GNUNET_CONTAINER_heap_remove_root (myHeap);
  GNUNET_assert (NULL != r);
  GNUNET_assert (0 == strcmp ("30", r));

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val20, 10);
  n3 = GNUNET_CONTAINER_heap_insert (myHeap, val30, 10);

  GNUNET_CONTAINER_heap_remove_node (n2);
  GNUNET_CONTAINER_heap_remove_node (n1);
  r = GNUNET_CONTAINER_heap_remove_node (n3);
  GNUNET_assert (NULL != r);
  GNUNET_assert (0 == strcmp ("30", r));

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val20, 20);
  n3 = GNUNET_CONTAINER_heap_insert (myHeap, val30, 30);

  GNUNET_assert (0 == nstrcmp ("20", GNUNET_CONTAINER_heap_remove_node (n2)));
  GNUNET_assert (0 ==
                 nstrcmp ("10", GNUNET_CONTAINER_heap_remove_root (myHeap)));
  GNUNET_assert (0 ==
                 nstrcmp ("30", GNUNET_CONTAINER_heap_remove_root (myHeap)));

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val20, 20);
  n3 = GNUNET_CONTAINER_heap_insert (myHeap, val30, 30);
  n4 = GNUNET_CONTAINER_heap_insert (myHeap, val40, 40);
  n5 = GNUNET_CONTAINER_heap_insert (myHeap, val50, 50);
  n6 = GNUNET_CONTAINER_heap_insert (myHeap, val60, 60);

  // Inserting nodes deeper in the tree with lower costs
  n7 = GNUNET_CONTAINER_heap_insert (myHeap, val70, 10);
  n8 = GNUNET_CONTAINER_heap_insert (myHeap, val80, 10);

  GNUNET_assert (0 == nstrcmp ("30", GNUNET_CONTAINER_heap_remove_node (n3)));

  // Cleaning up...
  GNUNET_assert (0 == nstrcmp ("60", GNUNET_CONTAINER_heap_remove_node (n6)));
  GNUNET_assert (0 == nstrcmp ("50", GNUNET_CONTAINER_heap_remove_node (n5)));

  // Testing heap_walk_get_next
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);;
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);

  GNUNET_assert (0 == nstrcmp ("10", GNUNET_CONTAINER_heap_remove_node (n1)));
  GNUNET_assert (0 == nstrcmp ("20", GNUNET_CONTAINER_heap_remove_node (n2)));
  GNUNET_assert (0 == nstrcmp ("40", GNUNET_CONTAINER_heap_remove_node (n4)));
  GNUNET_assert (0 == nstrcmp ("70", GNUNET_CONTAINER_heap_remove_node (n7)));
  GNUNET_assert (0 == nstrcmp ("80", GNUNET_CONTAINER_heap_remove_node (n8)));

  // End Testing remove_node

  // Testing a GNUNET_CONTAINER_HEAP_ORDER_MAX
  GNUNET_CONTAINER_heap_destroy (myHeap);

  myHeap = GNUNET_CONTAINER_heap_create (GNUNET_CONTAINER_HEAP_ORDER_MAX);

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  GNUNET_CONTAINER_heap_update_cost (n1, 15);

  GNUNET_assert (0 == nstrcmp ("10", GNUNET_CONTAINER_heap_remove_node (n1)));

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val20, 10);

  GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  GNUNET_assert (0 == nstrcmp ("20", GNUNET_CONTAINER_heap_remove_node (n2)));
  GNUNET_assert (0 == nstrcmp ("10", GNUNET_CONTAINER_heap_remove_node (n1)));

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val20, 10);
  n3 = GNUNET_CONTAINER_heap_insert (myHeap, val30, 10);

  GNUNET_CONTAINER_heap_remove_node (n2);
  GNUNET_CONTAINER_heap_remove_node (n1);
  GNUNET_assert (0 ==
                 nstrcmp ("30", GNUNET_CONTAINER_heap_remove_root (myHeap)));

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val20, 10);
  n3 = GNUNET_CONTAINER_heap_insert (myHeap, val30, 10);

  GNUNET_CONTAINER_heap_remove_node (n2);
  GNUNET_CONTAINER_heap_remove_node (n1);
  GNUNET_assert (0 == nstrcmp ("30", GNUNET_CONTAINER_heap_remove_node (n3)));

  n1 = GNUNET_CONTAINER_heap_insert (myHeap, val10, 10);
  n2 = GNUNET_CONTAINER_heap_insert (myHeap, val20, 20);
  n3 = GNUNET_CONTAINER_heap_insert (myHeap, val30, 30);
  n4 = GNUNET_CONTAINER_heap_insert (myHeap, val40, 40);
  n5 = GNUNET_CONTAINER_heap_insert (myHeap, val50, 50);
  n6 = GNUNET_CONTAINER_heap_insert (myHeap, val60, 60);

  // Inserting nodes deeper in the tree with lower costs
  n7 = GNUNET_CONTAINER_heap_insert (myHeap, val70, 10);
  n8 = GNUNET_CONTAINER_heap_insert (myHeap, val80, 10);

  GNUNET_assert (0 == nstrcmp ("30", GNUNET_CONTAINER_heap_remove_node (n3)));

  // Cleaning up...
  GNUNET_assert (0 == nstrcmp ("60", GNUNET_CONTAINER_heap_remove_node (n6)));
  GNUNET_assert (0 == nstrcmp ("50", GNUNET_CONTAINER_heap_remove_node (n5)));

  // Testing heap_walk_get_next
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);;
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);
  GNUNET_CONTAINER_heap_walk_get_next (myHeap);

  GNUNET_assert (0 == nstrcmp ("10", GNUNET_CONTAINER_heap_remove_node (n1)));
  GNUNET_assert (0 == nstrcmp ("20", GNUNET_CONTAINER_heap_remove_node (n2)));
  GNUNET_assert (0 == nstrcmp ("40", GNUNET_CONTAINER_heap_remove_node (n4)));
  GNUNET_assert (0 == nstrcmp ("70", GNUNET_CONTAINER_heap_remove_node (n7)));
  GNUNET_assert (0 == nstrcmp ("80", GNUNET_CONTAINER_heap_remove_node (n8)));

  // End Testing remove_node

  GNUNET_CONTAINER_heap_destroy (myHeap);

  return 0;
}


/**
 * Element of the randomized test.  The test keeps every element that is
 * in the heap in the array #live as well, and checks the heap against
 * that model after each operation.
 */
struct ModelEntry
{
  /**
   * Handle of this element in the heap.
   */
  struct GNUNET_CONTAINER_HeapNode *node;

  /**
   * Cost the element should have in the heap.
   */
  GNUNET_CONTAINER_HeapCostType cost;

  /**
   * Index of this element in #live.
   */
  unsigned int pos;

  /**
   * Number of times the current iteration visited this element.
   */
  unsigned int visits;
};


/**
 * Largest number of elements the randomized test keeps.
 */
#define MODEL_MAX 1000

/**
 * Elements currently in the heap under test.
 */
static struct ModelEntry *live[MODEL_MAX];

/**
 * Number of valid entries in #live.
 */
static unsigned int live_count;

/**
 * State of the pseudo-random number generator.
 */
static uint64_t prng_state;


/**
 * Return the next pseudo-random number.  The test uses its own
 * xorshift64* generator with a fixed seed instead of
 * GNUNET_CRYPTO_random_u32(), so that a failure is reproducible.
 *
 * @return pseudo-random 64-bit value
 */
static uint64_t
prng (void)
{
  prng_state ^= prng_state >> 12;
  prng_state ^= prng_state << 25;
  prng_state ^= prng_state >> 27;
  return prng_state * 0x2545F4914F6CDD1DULL;
}


/**
 * Return a pseudo-random number below @a max.
 *
 * @param max upper bound, must not be zero
 * @return pseudo-random value in [0, @a max)
 */
static unsigned int
prng_below (unsigned int max)
{
  return (unsigned int) (prng () % max);
}


/**
 * Check whether @a a should be closer to the root than @a b.
 *
 * @param order order of the heap
 * @param a a cost
 * @param b another cost
 * @return true if @a a comes before @a b in @a order
 */
static bool
before (enum GNUNET_CONTAINER_HeapOrder order,
        GNUNET_CONTAINER_HeapCostType a,
        GNUNET_CONTAINER_HeapCostType b)
{
  if (GNUNET_CONTAINER_HEAP_ORDER_MAX == order)
    return a > b;
  return a < b;
}


/**
 * Drop @a e from #live and free it.
 *
 * @param[in] e entry that was removed from the heap
 */
static void
model_drop (struct ModelEntry *e)
{
  GNUNET_assert (live[e->pos] == e);
  live_count--;
  live[e->pos] = live[live_count];
  live[e->pos]->pos = e->pos;
  GNUNET_free (e);
}


/**
 * Iterator that counts the visits of each element and checks the cost
 * reported for it.
 *
 * @param cls NULL
 * @param node node of @a element
 * @param element a `struct ModelEntry`
 * @param cost cost of @a element in the heap
 * @return #GNUNET_YES to continue iterating
 */
static enum GNUNET_GenericReturnValue
count_visit (void *cls,
             struct GNUNET_CONTAINER_HeapNode *node,
             void *element,
             GNUNET_CONTAINER_HeapCostType cost)
{
  struct ModelEntry *e = element;

  (void) cls;
  GNUNET_assert (e->node == node);
  GNUNET_assert (e->cost == cost);
  e->visits++;
  return GNUNET_YES;
}


/**
 * Iterator that stops after the first element.
 *
 * @param cls pointer to an `unsigned int` counting the calls
 * @param node unused
 * @param element unused
 * @param cost unused
 * @return #GNUNET_NO to stop iterating
 */
static enum GNUNET_GenericReturnValue
stop_visit (void *cls,
            struct GNUNET_CONTAINER_HeapNode *node,
            void *element,
            GNUNET_CONTAINER_HeapCostType cost)
{
  unsigned int *calls = cls;

  (void) node;
  (void) element;
  (void) cost;
  (*calls)++;
  return GNUNET_NO;
}


/**
 * Check that @a heap holds exactly the elements in #live.
 *
 * @param heap heap to check
 */
static void
model_check_all (struct GNUNET_CONTAINER_Heap *heap)
{
  unsigned int calls = 0;

  GNUNET_assert (live_count == GNUNET_CONTAINER_heap_get_size (heap));
  for (unsigned int i = 0; i < live_count; i++)
    live[i]->visits = 0;
  GNUNET_CONTAINER_heap_iterate (heap,
                                 &count_visit,
                                 NULL);
  for (unsigned int i = 0; i < live_count; i++)
    GNUNET_assert (1 == live[i]->visits);
  GNUNET_CONTAINER_heap_iterate (heap,
                                 &stop_visit,
                                 &calls);
  GNUNET_assert (calls == ((0 == live_count) ? 0 : 1));
}


/**
 * Pick the cost for the next insert or update.
 *
 * @param range number of distinct random costs, or 0 for any 64-bit value
 * @param monotone 0 for random costs, 1 for ascending, -1 for descending
 * @param[in,out] counter number of costs handed out so far
 * @return the cost
 */
static GNUNET_CONTAINER_HeapCostType
next_cost (unsigned int range,
           int monotone,
           uint64_t *counter)
{
  (*counter)++;
  if (monotone > 0)
    return *counter;
  if (monotone < 0)
    return UINT64_MAX - *counter;
  if (0 == range)
    return prng ();
  return prng_below (range);
}


/**
 * Run random operations on a heap and check each result against the
 * model in #live.  The heap repeatedly grows to @a max_size and shrinks
 * back to empty, so that the storage is resized many times.
 *
 * @param order order of the heap
 * @param range number of distinct costs, 0 for any 64-bit value; a small
 *        range produces many elements with equal cost
 * @param monotone 0 for random costs, 1 for ascending costs, -1 for
 *        descending costs.  Ascending costs in a MAX heap (or descending
 *        ones in a MIN heap) put every new element in front of the root.
 * @param max_size largest number of elements in the heap
 * @param cycles number of grow-and-shrink cycles
 */
static void
check_random (enum GNUNET_CONTAINER_HeapOrder order,
              unsigned int range,
              int monotone,
              unsigned int max_size,
              unsigned int cycles)
{
  struct GNUNET_CONTAINER_Heap *heap;
  uint64_t counter = 0;
  unsigned long long ops = 0;

  GNUNET_assert (max_size <= MODEL_MAX);
  prng_state = 0x9E3779B97F4A7C15ULL;
  live_count = 0;
  heap = GNUNET_CONTAINER_heap_create (order);
  for (unsigned int cycle = 0; cycle < 2 * cycles; cycle++)
  {
    /* even cycles mostly insert, odd cycles mostly remove */
    bool growing = (0 == cycle % 2);

    while (growing
           ? (live_count < max_size)
           : (live_count > 0))
    {
      unsigned int op = prng_below (10);

      ops++;
      if ( (0 == live_count) ||
           ((growing ? (op < 6) : (op < 2)) &&
            (live_count < max_size)) )
      {
        struct ModelEntry *e = GNUNET_new (struct ModelEntry);

        e->cost = next_cost (range, monotone, &counter);
        e->pos = live_count;
        live[live_count++] = e;
        e->node = GNUNET_CONTAINER_heap_insert (heap, e, e->cost);
      }
      else if (op < 7)
      {
        struct ModelEntry *e;
        GNUNET_CONTAINER_HeapCostType best = live[0]->cost;
        GNUNET_CONTAINER_HeapCostType cost;
        void *element;

        for (unsigned int i = 1; i < live_count; i++)
          if (before (order, live[i]->cost, best))
            best = live[i]->cost;
        GNUNET_assert (GNUNET_YES ==
                       GNUNET_CONTAINER_heap_peek2 (heap, &element, &cost));
        GNUNET_assert (best == cost);
        GNUNET_assert (element == GNUNET_CONTAINER_heap_peek (heap));
        e = GNUNET_CONTAINER_heap_remove_root (heap);
        GNUNET_assert (e == element);
        GNUNET_assert (best == e->cost);
        model_drop (e);
      }
      else if (op < 8)
      {
        struct ModelEntry *e = live[prng_below (live_count)];

        GNUNET_assert (e == GNUNET_CONTAINER_heap_remove_node (e->node));
        model_drop (e);
      }
      else
      {
        struct ModelEntry *e = live[prng_below (live_count)];

        e->cost = next_cost (range, monotone, &counter);
        GNUNET_CONTAINER_heap_update_cost (e->node, e->cost);
      }
      GNUNET_assert (live_count == GNUNET_CONTAINER_heap_get_size (heap));
      if (live_count > 0)
      {
        struct ModelEntry *e = live[prng_below (live_count)];

        GNUNET_assert (e->cost ==
                       GNUNET_CONTAINER_heap_node_get_cost (e->node));
        e = GNUNET_CONTAINER_heap_walk_get_next (heap);
        GNUNET_assert ( (e->pos < live_count) &&
                        (live[e->pos] == e) );
      }
      if (0 == ops % 97)
        model_check_all (heap);
    }
    model_check_all (heap);
  }
  GNUNET_assert (NULL == GNUNET_CONTAINER_heap_peek (heap));
  GNUNET_assert (NULL == GNUNET_CONTAINER_heap_remove_root (heap));
  GNUNET_assert (NULL == GNUNET_CONTAINER_heap_walk_get_next (heap));

  /* finally, fill the heap once more and check that it drains in order */
  for (unsigned int i = 0; i < max_size; i++)
  {
    struct ModelEntry *e = GNUNET_new (struct ModelEntry);

    e->cost = next_cost (range, monotone, &counter);
    e->pos = live_count;
    live[live_count++] = e;
    e->node = GNUNET_CONTAINER_heap_insert (heap, e, e->cost);
  }
  {
    struct ModelEntry *prev = NULL;
    struct ModelEntry *e;

    while (NULL != (e = GNUNET_CONTAINER_heap_remove_root (heap)))
    {
      if (NULL != prev)
        GNUNET_assert (! before (order, e->cost, prev->cost));
      GNUNET_free (prev);
      prev = e;
    }
    GNUNET_free (prev);
    live_count = 0;
  }
  GNUNET_CONTAINER_heap_destroy (heap);
}


int
main (int argc, char **argv)
{
  GNUNET_log_setup ("test-container-heap", "WARNING", NULL);
  if (0 != check ())
    return 1;
  check_random (GNUNET_CONTAINER_HEAP_ORDER_MIN, 0, 0, MODEL_MAX, 4);
  check_random (GNUNET_CONTAINER_HEAP_ORDER_MAX, 0, 0, MODEL_MAX, 4);
  /* many elements with equal cost */
  check_random (GNUNET_CONTAINER_HEAP_ORDER_MIN, 8, 0, 300, 4);
  check_random (GNUNET_CONTAINER_HEAP_ORDER_MAX, 8, 0, 300, 4);
  /* every new element goes in front of the root */
  check_random (GNUNET_CONTAINER_HEAP_ORDER_MAX, 0, 1, MODEL_MAX, 2);
  check_random (GNUNET_CONTAINER_HEAP_ORDER_MIN, 0, -1, MODEL_MAX, 2);
  /* every new element goes behind all others */
  check_random (GNUNET_CONTAINER_HEAP_ORDER_MIN, 0, 1, MODEL_MAX, 2);
  return 0;
}


/* end of test_container_heap.c */
