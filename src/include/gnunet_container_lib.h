/*
     This file is part of GNUnet.
     Copyright (C) 2001-2015 GNUnet e.V.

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
 * @addtogroup libgnunetutil
 * Multi-function utilities library for GNUnet programs
 * @{
 *
 * @author Christian Grothoff
 * @author Nils Durner
 *
 * @file
 * Container classes for GNUnet
 *
 * @addtogroup container
 * Common data structures in GNUnet programs
 * @{
 *
 * @defgroup hashmap  MultiHashMap
 * Hash map with multiple values per key.
 *
 * @see [Documentation](https://gnunet.org/util_multihashmap)
 *
 * @defgroup heap  Heap
 * Min- or max-heap with arbitrary element removal.  Insertion, removal
 * and cost updates take O(log n) time, peeking takes O(1).
 *
 * @defgroup bloomfilter  Bloom filter
 * Probabilistic set tests
 *
 * @defgroup dll  Doubly-linked list
 *
 * @see [Documentation](https://gnunet.org/mdll-api)
 *
 *
 * @}
 */

#include "gnunet_common.h"
#if ! defined (__GNUNET_UTIL_LIB_H_INSIDE__)
#error "Only <gnunet_util_lib.h> can be included directly."
#endif

#ifndef GNUNET_CONTAINER_LIB_H
#define GNUNET_CONTAINER_LIB_H

#ifdef __cplusplus
extern "C" {
#if 0 /* keep Emacsens' auto-indent happy */
}
#endif
#endif


/* add error and config prototypes */

#include "gnunet_crypto_lib.h"


/**
 * Try to compress the given block of data using libz.  Only returns
 * the compressed block if compression worked and the new block is
 * actually smaller.  Decompress using #GNUNET_decompress().
 *
 * @param data block to compress; if compression
 *        resulted in a smaller block, the first
 *        bytes of data are updated to the compressed
 *        data
 * @param old_size number of bytes in data
 * @param[out] result set to the compressed data, if compression worked
 * @param[out] new_size set to size of result, if compression worked
 * @return #GNUNET_YES if compression reduce the size,
 *         #GNUNET_NO if compression did not help
 */
int
GNUNET_try_compression (const char *data,
                        size_t old_size,
                        char **result,
                        size_t *new_size);


/**
 * Decompress input, return the decompressed data as output.  Dual to
 * #GNUNET_try_compression(). Caller must set @a output_size to the
 * number of bytes that were originally compressed.
 *
 * @param input compressed data
 * @param input_size number of bytes in input
 * @param output_size expected size of the output
 * @return NULL on error, buffer of @a output_size decompressed bytes otherwise
 */
char *
GNUNET_decompress (const char *input, size_t input_size, size_t output_size);


/* ******************* bloomfilter ***************** */

/**
 * @brief bloomfilter representation (opaque)
 * @ingroup bloomfilter
 */
struct GNUNET_CONTAINER_BloomFilter;


/**
 * @ingroup bloomfilter
 * Iterator over `struct GNUNET_HashCode`.
 *
 * @param cls closure
 * @param next set to the next hash code
 * @return #GNUNET_YES if next was updated
 *         #GNUNET_NO if there are no more entries
 */
typedef int (*GNUNET_CONTAINER_HashCodeIterator) (void *cls,
                                                  struct GNUNET_HashCode *next);


/**
 * @ingroup bloomfilter
 * Load a Bloom filter from a file.
 *
 * @param filename the name of the file (or the prefix)
 * @param size the size of the bloom-filter (number of
 *        bytes of storage space to use); will be rounded up
 *        to next power of 2
 * @param k the number of #GNUNET_CRYPTO_hash-functions to apply per
 *        element (number of bits set per element in the set)
 * @return the bloomfilter
 */
struct GNUNET_CONTAINER_BloomFilter *
GNUNET_CONTAINER_bloomfilter_load (const char *filename,
                                   size_t size,
                                   unsigned int k);


/**
 * @ingroup bloomfilter
 * Create a Bloom filter from raw bits.
 *
 * @param data the raw bits in memory (maybe NULL,
 *        in which case all bits should be considered
 *        to be zero).
 * @param size the size of the bloom-filter (number of
 *        bytes of storage space to use); also size of @a data
 *        -- unless data is NULL.  Must be a power of 2.
 * @param k the number of #GNUNET_CRYPTO_hash-functions to apply per
 *        element (number of bits set per element in the set)
 * @return the bloomfilter
 */
struct GNUNET_CONTAINER_BloomFilter *
GNUNET_CONTAINER_bloomfilter_init (const char *data,
                                   size_t size,
                                   unsigned int k);


/**
 * @ingroup bloomfilter
 * Copy the raw data of this Bloom filter into
 * the given data array.
 *
 * @param data where to write the data
 * @param size the size of the given @a data array
 * @return #GNUNET_SYSERR if the data array of the wrong size
 */
enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_bloomfilter_get_raw_data (
  const struct GNUNET_CONTAINER_BloomFilter *bf,
  char *data,
  size_t size);


/**
 * @ingroup bloomfilter
 * Test if an element is in the filter.
 *
 * @param e the element
 * @param bf the filter
 * @return true if the element is in the filter, false if not
 */
bool
GNUNET_CONTAINER_bloomfilter_test (
  const struct GNUNET_CONTAINER_BloomFilter *bf,
  const struct GNUNET_HashCode *e);


/**
 * @ingroup bloomfilter
 * Add an element to the filter.
 *
 * @param bf the filter
 * @param e the element
 */
void
GNUNET_CONTAINER_bloomfilter_add (struct GNUNET_CONTAINER_BloomFilter *bf,
                                  const struct GNUNET_HashCode *e);


/**
 * @ingroup bloomfilter
 * Remove an element from the filter.
 *
 * @param bf the filter
 * @param e the element to remove
 */
void
GNUNET_CONTAINER_bloomfilter_remove (struct GNUNET_CONTAINER_BloomFilter *bf,
                                     const struct GNUNET_HashCode *e);


/**
 * @ingroup bloomfilter
 * Create a copy of a bloomfilter.
 *
 * @param bf the filter
 * @return copy of bf
 */
struct GNUNET_CONTAINER_BloomFilter *
GNUNET_CONTAINER_bloomfilter_copy (
  const struct GNUNET_CONTAINER_BloomFilter *bf);


/**
 * @ingroup bloomfilter
 * Free the space associated with a filter
 * in memory, flush to drive if needed (do not
 * free the space on the drive).
 *
 * @param bf the filter
 */
void
GNUNET_CONTAINER_bloomfilter_free (struct GNUNET_CONTAINER_BloomFilter *bf);


/**
 * Get the number of the addresses set per element in the bloom filter.
 *
 * @param bf the filter
 * @return addresses set per element in the bf
 */
size_t
GNUNET_CONTAINER_bloomfilter_get_element_addresses (
  const struct GNUNET_CONTAINER_BloomFilter *bf);


/**
 * @ingroup bloomfilter
 * Get size of the bloom filter.
 *
 * @param bf the filter
 * @return number of bytes used for the data of the bloom filter
 */
size_t
GNUNET_CONTAINER_bloomfilter_get_size (
  const struct GNUNET_CONTAINER_BloomFilter *bf);


/**
 * @ingroup bloomfilter
 * Reset a Bloom filter to empty.
 *
 * @param bf the filter
 */
void
GNUNET_CONTAINER_bloomfilter_clear (struct GNUNET_CONTAINER_BloomFilter *bf);


/**
 * @ingroup bloomfilter
 * "or" the entries of the given raw data array with the
 * data of the given Bloom filter.  Assumes that
 * the @a size of the @a data array and the current filter
 * match.
 *
 * @param bf the filter
 * @param data data to OR-in
 * @param size size of @a data
 * @return #GNUNET_OK on success
 */
enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_bloomfilter_or (struct GNUNET_CONTAINER_BloomFilter *bf,
                                 const char *data,
                                 size_t size);


/**
 * @ingroup bloomfilter
 * "or" the entries of the given raw data array with the
 * data of the given Bloom filter.  Assumes that
 * the size of the two filters matches.
 *
 * @param bf the filter
 * @param to_or the bloomfilter to or-in
 * @return #GNUNET_OK on success
 */
enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_bloomfilter_or2 (
  struct GNUNET_CONTAINER_BloomFilter *bf,
  const struct GNUNET_CONTAINER_BloomFilter *to_or);


/**
 * @ingroup bloomfilter
 * Resize a bloom filter.  Note that this operation
 * is pretty costly.  Essentially, the Bloom filter
 * needs to be completely re-build.
 *
 * @param bf the filter
 * @param iterator an iterator over all elements stored in the BF
 * @param iterator_cls closure for @a iterator
 * @param size the new size for the filter
 * @param k the new number of #GNUNET_CRYPTO_hash-function to apply per element
 */
void
GNUNET_CONTAINER_bloomfilter_resize (struct GNUNET_CONTAINER_BloomFilter *bf,
                                     GNUNET_CONTAINER_HashCodeIterator iterator,
                                     void *iterator_cls,
                                     size_t size,
                                     unsigned int k);


/* ******************************* HashMap **************************** */

#include "gnunet_hashmap_lib.h"


/* ******************** doubly-linked list *************** */
/* To avoid mistakes: head->prev == tail->next == NULL     */

/**
 * @ingroup dll
 * Insert an element at the head of a DLL. Assumes that head, tail and
 * element are structs with prev and next fields.
 *
 * @param head pointer to the head of the DLL
 * @param tail pointer to the tail of the DLL
 * @param element element to insert
 */
#define GNUNET_CONTAINER_DLL_insert(head, tail, element)                      \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL == (head)) == (NULL == (tail)));               \
          GNUNET_assert ((NULL == (element)->prev) && ((head) != (element))); \
          GNUNET_assert ((NULL == (element)->next) && ((tail) != (element))); \
          (element)->next = (head);                                           \
          (element)->prev = NULL;                                             \
          if (NULL == (tail))                                                 \
          {                                                                   \
            (tail) = element;                                                 \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (head)->prev = element;                                           \
          }                                                                   \
          (head) = (element);                                                 \
        } while (0)


/**
 * @ingroup dll
 * Insert an element at the tail of a DLL. Assumes that head, tail and
 * element are structs with prev and next fields.
 *
 * @param head pointer to the head of the DLL
 * @param tail pointer to the tail of the DLL
 * @param element element to insert
 */
#define GNUNET_CONTAINER_DLL_insert_tail(head, tail, element)                 \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL == (head)) == (NULL == (tail)));               \
          GNUNET_assert ((NULL == (element)->prev) && ((head) != (element))); \
          GNUNET_assert ((NULL == (element)->next) && ((tail) != (element))); \
          (element)->prev = (tail);                                           \
          (element)->next = NULL;                                             \
          if (NULL == (head))                                                 \
          {                                                                   \
            (head) = element;                                                 \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (tail)->next = element;                                           \
          }                                                                   \
          (tail) = (element);                                                 \
        } while (0)


/**
 * @ingroup dll
 * Insert an element into a DLL after the given other element.  Insert
 * at the head if the other element is NULL.
 *
 * @param head pointer to the head of the DLL
 * @param tail pointer to the tail of the DLL
 * @param other prior element, NULL for insertion at head of DLL
 * @param element element to insert
 */
#define GNUNET_CONTAINER_DLL_insert_after(head, tail, other, element)         \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL == (head)) == (NULL == (tail)));               \
          GNUNET_assert ((NULL == (element)->prev) && ((head) != (element))); \
          GNUNET_assert ((NULL == (element)->next) && ((tail) != (element))); \
          (element)->prev = (other);                                          \
          if (NULL == other)                                                  \
          {                                                                   \
            (element)->next = (head);                                         \
            (head) = (element);                                               \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->next = (other)->next;                                  \
            (other)->next = (element);                                        \
          }                                                                   \
          if (NULL == (element)->next)                                        \
          {                                                                   \
            (tail) = (element);                                               \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->next->prev = (element);                                \
          }                                                                   \
        } while (0)


/**
 * @ingroup dll
 * Insert an element into a DLL before the given other element.  Insert
 * at the tail if the other element is NULL.
 *
 * @param head pointer to the head of the DLL
 * @param tail pointer to the tail of the DLL
 * @param other prior element, NULL for insertion at head of DLL
 * @param element element to insert
 */
#define GNUNET_CONTAINER_DLL_insert_before(head, tail, other, element)        \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL == (head)) == (NULL == (tail)));               \
          GNUNET_assert ((NULL == (element)->prev) && ((head) != (element))); \
          GNUNET_assert ((NULL == (element)->next) && ((tail) != (element))); \
          (element)->next = (other);                                          \
          if (NULL == other)                                                  \
          {                                                                   \
            (element)->prev = (tail);                                         \
            (tail) = (element);                                               \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->prev = (other)->prev;                                  \
            (other)->prev = (element);                                        \
          }                                                                   \
          if (NULL == (element)->prev)                                        \
          {                                                                   \
            (head) = (element);                                               \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->prev->next = (element);                                \
          }                                                                   \
        } while (0)


/**
 * @ingroup dll
 * Remove an element from a DLL. Assumes that head, tail and
 * element point to structs with prev and next fields.
 *
 * Using the head or tail pointer as the element
 * argument does NOT work with this macro.
 * Make sure to store head/tail in another pointer
 * and use it to remove the head or tail of the list.
 *
 * @param head pointer to the head of the DLL
 * @param tail pointer to the tail of the DLL
 * @param element element to remove
 */
#define GNUNET_CONTAINER_DLL_remove(head, tail, element)                      \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL != (element)->prev) || ((head) == (element))); \
          GNUNET_assert ((NULL != (element)->next) || ((tail) == (element))); \
          if (NULL == (element)->prev)                                        \
          {                                                                   \
            (head) = (element)->next;                                         \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->prev->next = (element)->next;                          \
          }                                                                   \
          if (NULL == (element)->next)                                        \
          {                                                                   \
            (tail) = (element)->prev;                                         \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->next->prev = (element)->prev;                          \
          }                                                                   \
          (element)->next = NULL;                                             \
          (element)->prev = NULL;                                             \
        } while (0)


/* ************ Multi-DLL interface, allows DLL elements to be
   in multiple lists at the same time *********************** */

/**
 * @ingroup dll
 * Insert an element at the head of a MDLL. Assumes that head, tail and
 * element are structs with prev and next fields.
 *
 * @param mdll suffix name for the next and prev pointers in the element
 * @param head pointer to the head of the MDLL
 * @param tail pointer to the tail of the MDLL
 * @param element element to insert
 */
#define GNUNET_CONTAINER_MDLL_insert(mdll, head, tail, element)               \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL == (head)) == (NULL == (tail)));               \
          GNUNET_assert ((NULL == (element)->prev_ ## mdll) &&                \
                         ((head) != (element)));                              \
          GNUNET_assert ((NULL == (element)->next_ ## mdll) &&                \
                         ((tail) != (element)));                              \
          (element)->next_ ## mdll = (head);                                  \
          (element)->prev_ ## mdll = NULL;                                    \
          if (NULL == (tail))                                                 \
          {                                                                   \
            (tail) = element;                                                 \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (head)->prev_ ## mdll = element;                                  \
          }                                                                   \
          (head) = (element);                                                 \
        } while (0)


/**
 * @ingroup dll
 * Insert an element at the tail of a MDLL. Assumes that head, tail and
 * element are structs with prev and next fields.
 *
 * @param mdll suffix name for the next and prev pointers in the element
 * @param head pointer to the head of the MDLL
 * @param tail pointer to the tail of the MDLL
 * @param element element to insert
 */
#define GNUNET_CONTAINER_MDLL_insert_tail(mdll, head, tail, element)          \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL == (head)) == (NULL == (tail)));               \
          GNUNET_assert ((NULL == (element)->prev_ ## mdll) &&                \
                         ((head) != (element)));                              \
          GNUNET_assert ((NULL == (element)->next_ ## mdll) &&                \
                         ((tail) != (element)));                              \
          (element)->prev_ ## mdll = (tail);                                  \
          (element)->next_ ## mdll = NULL;                                    \
          if (NULL == (head))                                                 \
          {                                                                   \
            (head) = element;                                                 \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (tail)->next_ ## mdll = element;                                  \
          }                                                                   \
          (tail) = (element);                                                 \
        } while (0)


/**
 * @ingroup dll
 * Insert an element into a MDLL after the given other element.  Insert
 * at the head if the other element is NULL.
 *
 * @param mdll suffix name for the next and prev pointers in the element
 * @param head pointer to the head of the MDLL
 * @param tail pointer to the tail of the MDLL
 * @param other prior element, NULL for insertion at head of MDLL
 * @param element element to insert
 */
#define GNUNET_CONTAINER_MDLL_insert_after(mdll, head, tail, other, element)  \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL == (head)) == (NULL == (tail)));               \
          GNUNET_assert ((NULL == (element)->prev_ ## mdll) &&                \
                         ((head) != (element)));                              \
          GNUNET_assert ((NULL == (element)->next_ ## mdll) &&                \
                         ((tail) != (element)));                              \
          (element)->prev_ ## mdll = (other);                                 \
          if (NULL == other)                                                  \
          {                                                                   \
            (element)->next_ ## mdll = (head);                                \
            (head) = (element);                                               \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->next_ ## mdll = (other)->next_ ## mdll;                \
            (other)->next_ ## mdll = (element);                               \
          }                                                                   \
          if (NULL == (element)->next_ ## mdll)                               \
          {                                                                   \
            (tail) = (element);                                               \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->next_ ## mdll->prev_ ## mdll = (element);              \
          }                                                                   \
        } while (0)


/**
 * @ingroup dll
 * Insert an element into a MDLL before the given other element.  Insert
 * at the tail if the other element is NULL.
 *
 * @param mdll suffix name for the next and prev pointers in the element
 * @param head pointer to the head of the MDLL
 * @param tail pointer to the tail of the MDLL
 * @param other prior element, NULL for insertion at head of MDLL
 * @param element element to insert
 */
#define GNUNET_CONTAINER_MDLL_insert_before(mdll, head, tail, other, element) \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL == (head)) == (NULL == (tail)));               \
          GNUNET_assert (((element)->prev_ ## mdll == NULL) &&                \
                         ((head) != (element)));                              \
          GNUNET_assert (((element)->next_ ## mdll == NULL) &&                \
                         ((tail) != (element)));                              \
          (element)->next_ ## mdll = (other);                                 \
          if (NULL == other)                                                  \
          {                                                                   \
            (element)->prev_ ## mdll = (tail);                                \
            (tail) = (element);                                               \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->prev_ ## mdll = (other)->prev_ ## mdll;                \
            (other)->prev_ ## mdll = (element);                               \
          }                                                                   \
          if (NULL == (element)->prev_ ## mdll)                               \
          {                                                                   \
            (head) = (element);                                               \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->prev_ ## mdll->next_ ## mdll = (element);              \
          }                                                                   \
        } while (0)


/**
 * @ingroup dll
 * Remove an element from a MDLL. Assumes
 * that head, tail and element are structs
 * with prev and next fields.
 *
 * @param mdll suffix name for the next and prev pointers in the element
 * @param head pointer to the head of the MDLL
 * @param tail pointer to the tail of the MDLL
 * @param element element to remove
 */
#define GNUNET_CONTAINER_MDLL_remove(mdll, head, tail, element)               \
        do                                                                    \
        {                                                                     \
          GNUNET_assert ((NULL != (element)->prev_ ## mdll) ||                \
                         ((head) == (element)));                              \
          GNUNET_assert ((NULL != (element)->next_ ## mdll) ||                \
                         ((tail) == (element)));                              \
          if (NULL == (element)->prev_ ## mdll)                               \
          {                                                                   \
            (head) = (element)->next_ ## mdll;                                \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->prev_ ## mdll->next_ ## mdll =                         \
              (element)->next_ ## mdll;                                       \
          }                                                                   \
          if (NULL == (element)->next_ ## mdll)                               \
          {                                                                   \
            (tail) = (element)->prev_ ## mdll;                                \
          }                                                                   \
          else                                                                \
          {                                                                   \
            (element)->next_ ## mdll->prev_ ## mdll =                         \
              (element)->prev_ ## mdll;                                       \
          }                                                                   \
          (element)->next_ ## mdll = NULL;                                    \
          (element)->prev_ ## mdll = NULL;                                    \
        } while (0)


/**
 * Insertion sort of @a element into DLL from @a head to @a tail
 * sorted by @a comparator.
 *
 * @param TYPE element type of the elements, e.g. `struct ListElement`
 * @param comparator function like memcmp() to compare elements; takes
 *                   three arguments, the @a comparator_cls and two elements,
 *                   returns an `int` (-1, 0 or 1)
 * @param comparator_cls closure for @a comparator
 * @param[in,out] head head of DLL
 * @param[in,out] tail tail of DLL
 * @param element element to insert
 */
#define GNUNET_CONTAINER_DLL_insert_sorted(TYPE,                              \
                                           comparator,                        \
                                           comparator_cls,                    \
                                           head,                              \
                                           tail,                              \
                                           element)                           \
        do                                                                    \
        {                                                                     \
          if ((NULL == head) ||                                               \
              (0 < comparator (comparator_cls, element, head)))               \
          {                                                                   \
            /* insert at head, element < head */                              \
            GNUNET_CONTAINER_DLL_insert (head, tail, element);                \
          }                                                                   \
          else                                                                \
          {                                                                   \
            TYPE *pos;                                                        \
                                                                              \
            for (pos = head; NULL != pos; pos = pos->next)                    \
            {                                                                 \
              if (0 < comparator (comparator_cls, element, pos))              \
              {                                                               \
                break; /* element < pos */                                    \
              }                                                               \
            }                                                                 \
            if (NULL == pos) /* => element > tail */                          \
            {                                                                 \
              GNUNET_CONTAINER_DLL_insert_tail (head, tail, element);         \
            }                                                                 \
            else /* prev < element < pos */                                   \
            {                                                                 \
              GNUNET_CONTAINER_DLL_insert_after (head,                        \
                                                 tail,                        \
                                                 pos->prev,                   \
                                                 element);                    \
            }                                                                 \
          }                                                                   \
        } while (0)


/* ******************** Heap *************** */


/**
 * @ingroup heap
 * Cost by which elements in a heap can be ordered.
 */
typedef uint64_t GNUNET_CONTAINER_HeapCostType;


/**
 * @ingroup heap
 * Heap type, either max or min.
 */
enum GNUNET_CONTAINER_HeapOrder
{
  /**
   * @ingroup heap
   * Heap with the maximum cost at the root.
   */
  GNUNET_CONTAINER_HEAP_ORDER_MAX,

  /**
   * @ingroup heap
   * Heap with the minimum cost at the root.
   */
  GNUNET_CONTAINER_HEAP_ORDER_MIN
};


/**
 * @ingroup heap
 * Handle to a Heap.
 */
struct GNUNET_CONTAINER_Heap;


/**
 * @ingroup heap
 * Handle to a node in a heap.
 */
struct GNUNET_CONTAINER_HeapNode;


/**
 * @ingroup heap
 * Create a new heap.
 *
 * @param order how should the heap be sorted?
 * @return handle to the heap
 */
struct GNUNET_CONTAINER_Heap *
GNUNET_CONTAINER_heap_create (enum GNUNET_CONTAINER_HeapOrder order);


/**
 * @ingroup heap
 * Destroys the heap.  Only call on a heap that
 * is already empty.
 *
 * @param heap heap to destroy
 */
void
GNUNET_CONTAINER_heap_destroy (struct GNUNET_CONTAINER_Heap *heap);


/**
 * @ingroup heap
 * Get element stored at the root of @a heap.
 *
 * @param heap  Heap to inspect.
 * @return Element at the root, or NULL if heap is empty.
 */
void *
GNUNET_CONTAINER_heap_peek (const struct GNUNET_CONTAINER_Heap *heap);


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
                             GNUNET_CONTAINER_HeapCostType *cost);


/**
 * @ingroup heap
 * Get the current size of the heap
 *
 * @param heap the heap to get the size of
 * @return number of elements stored
 */
unsigned int
GNUNET_CONTAINER_heap_get_size (const struct GNUNET_CONTAINER_Heap *heap);


/**
 * @ingroup heap
 * Get the current cost of the node
 *
 * @param node the node to get the cost of
 * @return cost of the node
 */
GNUNET_CONTAINER_HeapCostType
GNUNET_CONTAINER_heap_node_get_cost (
  const struct GNUNET_CONTAINER_HeapNode *node);


/**
 * @ingroup heap
 * Iterator for heap
 *
 * @param cls closure
 * @param node internal node of the heap
 * @param element value stored at the node
 * @param cost cost associated with the node
 * @return #GNUNET_YES if we should continue to iterate,
 *         #GNUNET_NO if not.
 */
typedef enum GNUNET_GenericReturnValue
(*GNUNET_CONTAINER_HeapIterator)(
  void *cls,
  struct GNUNET_CONTAINER_HeapNode *node,
  void *element,
  GNUNET_CONTAINER_HeapCostType cost);


/**
 * @ingroup heap
 * Iterate over all entries in the heap, in no particular order.
 * The @a iterator must not modify the heap.
 *
 * @param heap the heap
 * @param iterator function to call on each entry
 * @param iterator_cls closure for @a iterator
 */
void
GNUNET_CONTAINER_heap_iterate (const struct GNUNET_CONTAINER_Heap *heap,
                               GNUNET_CONTAINER_HeapIterator iterator,
                               void *iterator_cls);

/**
 * @ingroup heap
 * Perform a random walk of the tree.  The walk is biased
 * towards elements closer to the root of the tree (since
 * each walk starts at the root and ends at a random leaf).
 * The heap internally tracks the current position of the
 * walk.
 *
 * @param heap heap to walk
 * @return data stored at the next random node in the walk;
 *         NULL if the tree is empty.
 */
void *
GNUNET_CONTAINER_heap_walk_get_next (struct GNUNET_CONTAINER_Heap *heap);


/**
 * @ingroup heap
 * Inserts a new element into the heap.
 *
 * @param heap heap to modify
 * @param element element to insert
 * @param cost cost for the element
 * @return node for the new element
 */
struct GNUNET_CONTAINER_HeapNode *
GNUNET_CONTAINER_heap_insert (struct GNUNET_CONTAINER_Heap *heap,
                              void *element,
                              GNUNET_CONTAINER_HeapCostType cost);


/**
 * @ingroup heap
 * Remove root of the heap.
 *
 * @param heap heap to modify
 * @return element data stored at the root node, NULL if heap is empty
 */
void *
GNUNET_CONTAINER_heap_remove_root (struct GNUNET_CONTAINER_Heap *heap);


/**
 * @ingroup heap
 * Removes a node from the heap.
 *
 * @param node node to remove
 * @return element data stored at the node
 */
void *
GNUNET_CONTAINER_heap_remove_node (struct GNUNET_CONTAINER_HeapNode *node);


/**
 * @ingroup heap
 * Updates the cost of any node in the tree
 *
 * @param node node for which the cost is to be changed
 * @param new_cost new cost for the node
 */
void
GNUNET_CONTAINER_heap_update_cost (struct GNUNET_CONTAINER_HeapNode *node,
                                   GNUNET_CONTAINER_HeapCostType new_cost);


#if 0 /* keep Emacsens' auto-indent happy */
{
#endif
#ifdef __cplusplus
}
#endif


/* ifndef GNUNET_CONTAINER_LIB_H */
#endif

/** @} */ /* end of group addition */

/* end of gnunet_container_lib.h */
