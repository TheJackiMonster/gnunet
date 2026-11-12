/*
     This file is part of GNUnet.
     Copyright (C) 2001-2026 GNUnet e.V.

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
 *
 * @file
 * Hash maps with multiple values per key
 *
 * @addtogroup hashmap
 * @{
 *
 * All hash maps in GNUnet share one implementation: a chained hash
 * table for keys of a fixed size, chosen when the map is created,
 * where the same key may be stored with several values.  How a key
 * is stored depends on its size:
 *
 * - keys of at most 8 bytes are stored in the entry itself;
 * - longer keys are copied into the entry, or
 * - if the map was created with "do_not_copy_keys", the entry only
 *   points to the key, which then must stay valid as long as the
 *   entry is in the map (typically because the key is part of the
 *   value).
 *
 * The map never frees or copies values; they are opaque pointers.
 *
 * Maps are protected against hash flooding: the bucket of a key is
 * chosen by SipHash under a random key of the map, so that whoever
 * chooses keys (another peer, say) cannot make many of them land in
 * the same bucket and turn lookups into linear scans.  Where no one
 * but the local peer chooses the keys and speed matters, a map can be
 * created without that protection, see
 * #GNUNET_CONTAINER_MULTIMAP_FLAG_UNPROTECTED.
 *
 * The implementation (the GNUNET_CONTAINER_multimap_*_() functions
 * declared here) works on untyped keys and values.  Code should not
 * call it directly, but use typed wrappers instead, which
 * #GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY (for keys passed by
 * pointer) and #GNUNET_CONTAINER_MULTIMAP_DEFINE_VALKEY (for keys of
 * up to 8 bytes passed by value, such as integers) generate as
 * static inline functions.  The classic maps
 * #GNUNET_CONTAINER_MultiHashMap, #GNUNET_CONTAINER_MultiPeerMap,
 * #GNUNET_CONTAINER_MultiShortmap, #GNUNET_CONTAINER_MultiUuidmap and
 * #GNUNET_CONTAINER_MultiHashMap32 are defined that way at the end of
 * this file, and an application can define its own maps the same way,
 * for example to get a map whose values have a proper type instead of
 * `void *`.
 *
 * Iteration order is unspecified and changes as the map grows.
 */

#include "gnunet_common.h"
#if ! defined (__GNUNET_UTIL_LIB_H_INSIDE__)
#error "Only <gnunet_util_lib.h> can be included directly."
#endif

#ifndef GNUNET_HASHMAP_LIB_H
#define GNUNET_HASHMAP_LIB_H

#ifdef __cplusplus
extern "C" {
#if 0 /* keep Emacsens' auto-indent happy */
}
#endif
#endif

#include <string.h>
#include "gnunet_crypto_lib.h"


/**
 * @ingroup hashmap
 * Options for storing values in the HashMap.
 */
enum GNUNET_CONTAINER_MultiHashMapOption
{
  /**
   * @ingroup hashmap
   * If a value with the given key exists, replace it.  Note that the
   * old value would NOT be freed by replace (the application has to
   * make sure that this happens if required).
   */
  GNUNET_CONTAINER_MULTIHASHMAPOPTION_REPLACE,

  /**
   * @ingroup hashmap
   * Allow multiple values with the same key.
   */
  GNUNET_CONTAINER_MULTIHASHMAPOPTION_MULTIPLE,

  /**
   * @ingroup hashmap
   * There must only be one value per key; storing a value should fail
   * if a value under the same key already exists.
   */
  GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_ONLY,

  /**
   * @ingroup hashmap There must only be one value per key, but don't
   * bother checking if a value already exists (faster than
   * #GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_ONLY; implemented
   * just like #GNUNET_CONTAINER_MULTIHASHMAPOPTION_MULTIPLE but this
   * option documents better what is intended if
   * #GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_ONLY is what is
   * desired).
   */
  GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_FAST
};


/* ********************* untyped implementation ********************* */

/**
 * @ingroup hashmap
 * Largest key size (in bytes) a map supports.
 */
#define GNUNET_CONTAINER_MULTIMAP_MAX_KEY_SIZE 1024


/**
 * @ingroup hashmap
 * Flags for #GNUNET_CONTAINER_multimap_create_().
 */
enum GNUNET_CONTAINER_MultiMapFlags
{
  /**
   * Copy keys longer than 8 bytes into the map.
   */
  GNUNET_CONTAINER_MULTIMAP_FLAG_NONE = 0,

  /**
   * Do not copy keys longer than 8 bytes into the map, only keep a
   * pointer to them.  The caller must guarantee that the key stays
   * valid (and unchanged) as long as the entry is in the map.  This
   * saves memory, but is also a recipe for heap corruption if that
   * guarantee does not hold.  Ignored for keys of up to 8 bytes,
   * which are always stored in the entry.
   */
  GNUNET_CONTAINER_MULTIMAP_FLAG_DO_NOT_COPY_KEYS = 1,

  /**
   * Do not protect the map against hash flooding.  The bucket of a key
   * is then computed from its first 8 bytes only, without a secret,
   * which makes lookups faster (perf_container_multimap shows by how
   * much), but lets anyone who can choose keys put them all into one
   * bucket.  Only use this if no one but the local peer chooses the
   * keys (keys from other peers or from clients do not qualify), if
   * the first 8 bytes of the keys vary, and if speed matters; and say
   * at the call where the keys come from.
   */
  GNUNET_CONTAINER_MULTIMAP_FLAG_UNPROTECTED = 2
};


/**
 * @ingroup hashmap
 * Handle for a map with untyped keys and values.
 */
struct GNUNET_CONTAINER_MultiMap;


/**
 * @ingroup hashmap
 * Handle for an iterator over a map with untyped keys and values.
 */
struct GNUNET_CONTAINER_MultiMapIterator;


/**
 * @ingroup hashmap
 * Iterator over the entries of a map with untyped keys and values.
 *
 * @param cls closure
 * @param key the key of the entry; only valid during the call, except
 *        that for maps that do not copy their keys this is the
 *        pointer that was given to the map with the entry
 * @param value value of the entry
 * @return #GNUNET_OK to continue iterating, anything else to stop
 */
typedef enum GNUNET_GenericReturnValue
(*GNUNET_CONTAINER_MultiMapIteratorCallback)(
  void *cls,
  const void *key,
  void *value);


/**
 * @ingroup hashmap
 * Create a map.  Use the typed create function of a map instead.
 *
 * @param len initial number of buckets; the map grows as needed
 * @param key_size size of the keys in bytes, from 1 to
 *        #GNUNET_CONTAINER_MULTIMAP_MAX_KEY_SIZE
 * @param flags how to store keys
 * @return NULL on error
 */
struct GNUNET_CONTAINER_MultiMap *
GNUNET_CONTAINER_multimap_create_ (unsigned int len,
                                   size_t key_size,
                                   enum GNUNET_CONTAINER_MultiMapFlags flags);


/**
 * @ingroup hashmap
 * Destroy a map.  Does not free the values.  Must not be called
 * while the map is being iterated over.
 *
 * @param[in] map the map to destroy
 */
void
GNUNET_CONTAINER_multimap_destroy_ (struct GNUNET_CONTAINER_MultiMap *map);


/**
 * @ingroup hashmap
 * Get the number of key-value pairs in a map.
 *
 * @param map the map
 * @return the number of key-value pairs
 */
unsigned int
GNUNET_CONTAINER_multimap_size_ (const struct GNUNET_CONTAINER_MultiMap *map);


/**
 * @ingroup hashmap
 * Get a value stored under a key.  If there are several, which one
 * is returned is unspecified.
 *
 * @param map the map
 * @param key the key to look for
 * @return the value, or NULL if the key is not in the map
 */
void *
GNUNET_CONTAINER_multimap_get_ (const struct GNUNET_CONTAINER_MultiMap *map,
                                const void *key);


/**
 * @ingroup hashmap
 * Check if the map has any value stored under a key.
 *
 * @param map the map
 * @param key the key to look for
 * @return #GNUNET_YES if so, #GNUNET_NO if not
 */
enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_contains_ (
  const struct GNUNET_CONTAINER_MultiMap *map,
  const void *key);


/**
 * @ingroup hashmap
 * Check if the map has a particular key-value pair.
 *
 * @param map the map
 * @param key the key to look for
 * @param value the value to look for
 * @return #GNUNET_YES if so, #GNUNET_NO if not
 */
enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_contains_value_ (
  const struct GNUNET_CONTAINER_MultiMap *map,
  const void *key,
  const void *value);


/**
 * @ingroup hashmap
 * Store a key-value pair in a map.
 *
 * @param map the map
 * @param key the key to use
 * @param value the value to store
 * @param opt what to do if the key is already in the map
 * @return #GNUNET_OK on success,
 *         #GNUNET_NO if a value was replaced (with
 *           #GNUNET_CONTAINER_MULTIHASHMAPOPTION_REPLACE),
 *         #GNUNET_SYSERR if #GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_ONLY
 *           was given and the key is already in the map
 */
enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_put_ (struct GNUNET_CONTAINER_MultiMap *map,
                                const void *key,
                                void *value,
                                enum GNUNET_CONTAINER_MultiHashMapOption opt);


/**
 * @ingroup hashmap
 * Remove a key-value pair from a map.
 *
 * @param map the map
 * @param key the key of the pair
 * @param value the value of the pair
 * @return #GNUNET_YES if the pair was removed,
 *         #GNUNET_NO if it was not in the map
 */
enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_remove_ (struct GNUNET_CONTAINER_MultiMap *map,
                                   const void *key,
                                   const void *value);


/**
 * @ingroup hashmap
 * Remove all values stored under a key from a map.
 *
 * @param map the map
 * @param key the key to remove
 * @return the number of values removed
 */
int
GNUNET_CONTAINER_multimap_remove_all_ (struct GNUNET_CONTAINER_MultiMap *map,
                                       const void *key);


/**
 * @ingroup hashmap
 * Remove all key-value pairs from a map.  Does not free the values.
 *
 * @param map the map
 * @return the number of key-value pairs removed
 */
unsigned int
GNUNET_CONTAINER_multimap_clear_ (struct GNUNET_CONTAINER_MultiMap *map);


/**
 * @ingroup hashmap
 * Call a function on every key-value pair of a map.  @a it may
 * remove entries from the map, including the current one.
 *
 * @param map the map
 * @param it function to call on each entry, can be NULL
 * @param it_cls closure for @a it
 * @return the number of entries visited,
 *         #GNUNET_SYSERR if @a it aborted the iteration
 */
int
GNUNET_CONTAINER_multimap_iterate_ (
  struct GNUNET_CONTAINER_MultiMap *map,
  GNUNET_CONTAINER_MultiMapIteratorCallback it,
  void *it_cls);


/**
 * @ingroup hashmap
 * Call a function on every value stored under a key.  @a it may
 * remove entries from the map, including the current one, and may
 * call this function again (up to a small nesting depth).
 *
 * @param map the map
 * @param key the key to look for; @a it is called with this pointer
 * @param it function to call on each matching entry, can be NULL
 * @param it_cls closure for @a it
 * @return the number of entries visited,
 *         #GNUNET_SYSERR if @a it aborted the iteration
 */
int
GNUNET_CONTAINER_multimap_get_multiple_ (
  struct GNUNET_CONTAINER_MultiMap *map,
  const void *key,
  GNUNET_CONTAINER_MultiMapIteratorCallback it,
  void *it_cls);


/**
 * @ingroup hashmap
 * Create an iterator over a map.  The map must not be modified
 * destructively (by a removal, or by an insertion that makes it
 * grow) while the iterator is in use.
 *
 * @param map the map to iterate over
 * @return a new iterator, to be destroyed with
 *         #GNUNET_CONTAINER_multimap_iterator_destroy_()
 */
struct GNUNET_CONTAINER_MultiMapIterator *
GNUNET_CONTAINER_multimap_iterator_create_ (
  const struct GNUNET_CONTAINER_MultiMap *map);


/**
 * @ingroup hashmap
 * Get the next key-value pair from an iterator.
 *
 * @param iter the iterator
 * @param[out] key set to a copy of the key of the entry, can be NULL
 * @param[out] value set to the value of the entry, can be NULL
 * @return #GNUNET_YES if an entry was returned,
 *         #GNUNET_NO if all entries have been visited
 */
enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_iterator_next_ (
  struct GNUNET_CONTAINER_MultiMapIterator *iter,
  void *key,
  const void **value);


/**
 * @ingroup hashmap
 * Destroy an iterator.
 *
 * @param[in] iter the iterator to destroy
 */
void
GNUNET_CONTAINER_multimap_iterator_destroy_ (
  struct GNUNET_CONTAINER_MultiMapIterator *iter);


/* ************************* typed wrappers ************************* */

/**
 * Fail to compile if @a cond is false.  Unlike #GNUNET_static_assert,
 * this is an expression, valid in C and C++.
 *
 * @param cond integer constant expression that must be true
 */
#define GNUNET_CONTAINER_MULTIMAP_CHECK_(cond) \
        ((void) sizeof (char[(cond) ? 1 : -1]))


/* The function definitions in the following macros are formatted by
   hand: uncrustify cannot tell that they are function definitions. */
/* *INDENT-OFF* */

/**
 * Wrappers that are the same whether the keys are passed by pointer
 * or by value.  Used by #GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY and
 * #GNUNET_CONTAINER_MULTIMAP_DEFINE_VALKEY.
 */
#define GNUNET_CONTAINER_MULTIMAP_DEFINE_COMMON_(prefix, MapType, IterType,   \
                                                 ValueType)                   \
        struct MapType;                                                       \
        struct IterType;                                                      \
                                                                              \
        static inline GNUNET_UNUSED void                                      \
        prefix ## _destroy (struct MapType *map)                              \
        {                                                                     \
          GNUNET_CONTAINER_multimap_destroy_ (                                \
            (struct GNUNET_CONTAINER_MultiMap *) map);                        \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED unsigned int                              \
        prefix ## _size (const struct MapType *map)                           \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_size_ (                            \
            (const struct GNUNET_CONTAINER_MultiMap *) map);                  \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED unsigned int                              \
        prefix ## _clear (struct MapType *map)                                \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_clear_ (                           \
            (struct GNUNET_CONTAINER_MultiMap *) map);                        \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED struct IterType *                         \
        prefix ## _iterator_create (const struct MapType *map)                \
        {                                                                     \
          return (struct IterType *)                                          \
                 GNUNET_CONTAINER_multimap_iterator_create_ (                 \
            (const struct GNUNET_CONTAINER_MultiMap *) map);                  \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED void                                      \
        prefix ## _iterator_destroy (struct IterType *iter)                   \
        {                                                                     \
          GNUNET_CONTAINER_multimap_iterator_destroy_ (                       \
            (struct GNUNET_CONTAINER_MultiMapIterator *) iter);               \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _iterator_next_value_ (struct IterType *iter,               \
                                         void *key,                           \
                                         const ValueType **value)             \
        {                                                                     \
          const void *v;                                                      \
          enum GNUNET_GenericReturnValue ret;                                 \
                                                                              \
          ret = GNUNET_CONTAINER_multimap_iterator_next_ (                    \
            (struct GNUNET_CONTAINER_MultiMapIterator *) iter,                \
            key,                                                              \
            &v);                                                              \
          if ((GNUNET_YES == ret) && (NULL != value))                         \
          {                                                                   \
            *value = (const ValueType *) v;                                   \
          }                                                                   \
          return ret;                                                         \
        }


/**
 * @ingroup hashmap
 * Define a hash map type whose keys are passed by pointer.
 *
 * Declares `struct MapType` (the map), `struct IterType` (an iterator
 * over it) and the callback type
 *
 *     typedef enum GNUNET_GenericReturnValue
 *     (*CbType)(void *cls, const KeyType *key, ValueType *value);
 *
 * and defines the following static inline functions:
 *
 * - `struct MapType *prefix_create (unsigned int len, int do_not_copy_keys)`
 *   creates a map with @a len buckets to start with (it grows as
 *   needed).  If @a do_not_copy_keys is true and keys are longer than
 *   8 bytes, the map only keeps a pointer to each key, which must
 *   then stay valid as long as the entry is in the map; see
 *   #GNUNET_CONTAINER_MULTIMAP_FLAG_DO_NOT_COPY_KEYS.  #GNUNET_NO is
 *   always safe.  Returns NULL on error.
 * - `struct MapType *prefix_create_unprotected (unsigned int len,
 *   int do_not_copy_keys)` creates a map without protection against
 *   hash flooding; see #GNUNET_CONTAINER_MULTIMAP_FLAG_UNPROTECTED
 *   for when that is acceptable.
 * - `void prefix_destroy (struct MapType *map)`; does not free the
 *   values.
 * - `unsigned int prefix_size (const struct MapType *map)`
 * - `ValueType *prefix_get (const struct MapType *map, const KeyType *key)`
 *   returns a value stored under @a key (which one, if there are
 *   several, is unspecified), or NULL.
 * - `enum GNUNET_GenericReturnValue prefix_contains (map, key)` and
 *   `prefix_contains_value (map, key, const ValueType *value)` return
 *   #GNUNET_YES or #GNUNET_NO.
 * - `enum GNUNET_GenericReturnValue prefix_put (map, key, ValueType *value,
 *   enum GNUNET_CONTAINER_MultiHashMapOption opt)`; see
 *   #GNUNET_CONTAINER_multimap_put_() for the return values.
 * - `enum GNUNET_GenericReturnValue prefix_remove (map, key,
 *   const ValueType *value)` removes one key-value pair; returns
 *   #GNUNET_YES if it was found, #GNUNET_NO if not.
 * - `int prefix_remove_all (map, key)` removes all values stored
 *   under @a key and returns how many there were.
 * - `unsigned int prefix_clear (struct MapType *map)` removes all
 *   entries and returns how many there were.
 * - `int prefix_iterate (map, CbType it, void *it_cls)` and
 *   `int prefix_get_multiple (map, key, CbType it, void *it_cls)`
 *   call @a it (which can be NULL) on every entry, or every entry
 *   with the given key, and return the number of entries visited, or
 *   #GNUNET_SYSERR if @a it returned anything but #GNUNET_OK.  @a it
 *   may remove entries, including the current one.  For
 *   prefix_get_multiple(), @a it gets the @a key pointer passed in;
 *   for prefix_iterate(), the key is only valid during the call,
 *   unless the map does not copy its keys.
 * - `struct IterType *prefix_iterator_create (const struct MapType *map)`,
 *   `enum GNUNET_GenericReturnValue prefix_iterator_next (
 *   struct IterType *iter, KeyType *key, const ValueType **value)`
 *   (copies the next key-value pair to @a key and @a value, either of
 *   which can be NULL, and returns #GNUNET_YES, or #GNUNET_NO at the
 *   end) and `void prefix_iterator_destroy (struct IterType *iter)`
 *   iterate without callbacks.  The map must not be modified
 *   destructively while an iterator is in use.
 *
 * where `map` is a `struct MapType *` (const for the lookups) and
 * `key` a `const KeyType *`.  Callbacks go through a trampoline, so
 * no function pointer is ever cast to an incompatible type.
 *
 * @param prefix prefix for the function names, e.g.
 *        GNUNET_CONTAINER_multihashmap
 * @param MapType tag of the map struct (without `struct`)
 * @param IterType tag of the iterator struct (without `struct`)
 * @param CbType name to give the callback type
 * @param KeyType type of the keys (with `struct` if it is one); its
 *        size must not exceed #GNUNET_CONTAINER_MULTIMAP_MAX_KEY_SIZE
 *        and its alignment must not exceed 8
 * @param ValueType type the values point to, `void` for untyped values
 */
#define GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY(prefix, MapType, IterType,    \
                                                CbType, KeyType, ValueType)   \
        GNUNET_CONTAINER_MULTIMAP_DEFINE_COMMON_ (prefix, MapType, IterType,  \
                                                  ValueType)                  \
                                                                              \
        typedef enum GNUNET_GenericReturnValue                                \
        (*CbType)(void *cls,                                                  \
                  const KeyType *key,                                         \
                  ValueType *value);                                          \
                                                                              \
        struct prefix ## _Trampoline_                                         \
        {                                                                     \
          CbType cb;                                                          \
          void *cb_cls;                                                       \
        };                                                                    \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _trampoline_ (void *cls,                                    \
                                const void *key,                              \
                                void *value)                                  \
        {                                                                     \
          const struct prefix ## _Trampoline_ *t =                            \
            (const struct prefix ## _Trampoline_ *) cls;                      \
                                                                              \
          return t->cb (t->cb_cls,                                            \
                        (const KeyType *) key,                                \
                        (ValueType *) value);                                 \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED struct MapType *                          \
        prefix ## _create (unsigned int len,                                  \
                           int do_not_copy_keys)                              \
        {                                                                     \
          GNUNET_CONTAINER_MULTIMAP_CHECK_ (                                  \
            sizeof (KeyType) <= GNUNET_CONTAINER_MULTIMAP_MAX_KEY_SIZE);      \
          GNUNET_CONTAINER_MULTIMAP_CHECK_ (__alignof__ (KeyType) <= 8);      \
          return (struct MapType *) GNUNET_CONTAINER_multimap_create_ (       \
            len,                                                              \
            sizeof (KeyType),                                                 \
            do_not_copy_keys                                                  \
            ? GNUNET_CONTAINER_MULTIMAP_FLAG_DO_NOT_COPY_KEYS                 \
            : GNUNET_CONTAINER_MULTIMAP_FLAG_NONE);                           \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED struct MapType *                          \
        prefix ## _create_unprotected (unsigned int len,                      \
                                       int do_not_copy_keys)                  \
        {                                                                     \
          GNUNET_CONTAINER_MULTIMAP_CHECK_ (                                  \
            sizeof (KeyType) <= GNUNET_CONTAINER_MULTIMAP_MAX_KEY_SIZE);      \
          GNUNET_CONTAINER_MULTIMAP_CHECK_ (__alignof__ (KeyType) <= 8);      \
          return (struct MapType *) GNUNET_CONTAINER_multimap_create_ (       \
            len,                                                              \
            sizeof (KeyType),                                                 \
            (enum GNUNET_CONTAINER_MultiMapFlags)                             \
            (GNUNET_CONTAINER_MULTIMAP_FLAG_UNPROTECTED                       \
             | (do_not_copy_keys                                              \
                ? GNUNET_CONTAINER_MULTIMAP_FLAG_DO_NOT_COPY_KEYS             \
                : GNUNET_CONTAINER_MULTIMAP_FLAG_NONE)));                     \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED ValueType *                               \
        prefix ## _get (const struct MapType *map,                            \
                        const KeyType *key)                                   \
        {                                                                     \
          return (ValueType *) GNUNET_CONTAINER_multimap_get_ (               \
            (const struct GNUNET_CONTAINER_MultiMap *) map,                   \
            key);                                                             \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _contains (const struct MapType *map,                       \
                             const KeyType *key)                              \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_contains_ (                        \
            (const struct GNUNET_CONTAINER_MultiMap *) map,                   \
            key);                                                             \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _contains_value (const struct MapType *map,                 \
                                   const KeyType *key,                        \
                                   const ValueType *value)                    \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_contains_value_ (                  \
            (const struct GNUNET_CONTAINER_MultiMap *) map,                   \
            key,                                                              \
            value);                                                           \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _put (struct MapType *map,                                  \
                        const KeyType *key,                                   \
                        ValueType *value,                                     \
                        enum GNUNET_CONTAINER_MultiHashMapOption opt)         \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_put_ (                             \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            key,                                                              \
            (void *) value,                                                   \
            opt);                                                             \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _remove (struct MapType *map,                               \
                           const KeyType *key,                                \
                           const ValueType *value)                            \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_remove_ (                          \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            key,                                                              \
            value);                                                           \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED int                                       \
        prefix ## _remove_all (struct MapType *map,                           \
                               const KeyType *key)                            \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_remove_all_ (                      \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            key);                                                             \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED int                                       \
        prefix ## _iterate (struct MapType *map,                              \
                            CbType it,                                        \
                            void *it_cls)                                     \
        {                                                                     \
          struct prefix ## _Trampoline_ t;                                    \
                                                                              \
          t.cb = it;                                                          \
          t.cb_cls = it_cls;                                                  \
          return GNUNET_CONTAINER_multimap_iterate_ (                         \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            (NULL == it) ? NULL : &prefix ## _trampoline_,                    \
            &t);                                                              \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED int                                       \
        prefix ## _get_multiple (struct MapType *map,                         \
                                 const KeyType *key,                          \
                                 CbType it,                                   \
                                 void *it_cls)                                \
        {                                                                     \
          struct prefix ## _Trampoline_ t;                                    \
                                                                              \
          t.cb = it;                                                          \
          t.cb_cls = it_cls;                                                  \
          return GNUNET_CONTAINER_multimap_get_multiple_ (                    \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            key,                                                              \
            (NULL == it) ? NULL : &prefix ## _trampoline_,                    \
            &t);                                                              \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _iterator_next (struct IterType *iter,                      \
                                  KeyType *key,                               \
                                  const ValueType **value)                    \
        {                                                                     \
          return prefix ## _iterator_next_value_ (iter,                       \
                                                  key,                        \
                                                  value);                     \
        }


/**
 * @ingroup hashmap
 * Define a hash map type whose keys are passed by value, for keys of
 * up to 8 bytes such as integers.
 *
 * Generates the same declarations and functions as
 * #GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY, except that
 *
 * - keys are passed as `KeyType key` instead of `const KeyType *key`,
 *   also to the callbacks, whose type is
 *
 *       typedef enum GNUNET_GenericReturnValue
 *       (*CbType)(void *cls, KeyType key, ValueType *value);
 *
 * - `prefix_iterator_next()` still takes a `KeyType *` to store the
 *   key in, and
 * - `prefix_create (unsigned int len)` and
 *   `prefix_create_unprotected (unsigned int len)` have no
 *   "do_not_copy_keys" argument, as keys of up to 8 bytes are always
 *   stored in the entry.
 *
 * @param prefix prefix for the function names, e.g.
 *        GNUNET_CONTAINER_multihashmap32
 * @param MapType tag of the map struct (without `struct`)
 * @param IterType tag of the iterator struct (without `struct`)
 * @param CbType name to give the callback type
 * @param KeyType type of the keys, at most 8 bytes, such as `uint32_t`
 * @param ValueType type the values point to, `void` for untyped values
 */
#define GNUNET_CONTAINER_MULTIMAP_DEFINE_VALKEY(prefix, MapType, IterType,    \
                                                CbType, KeyType, ValueType)   \
        GNUNET_CONTAINER_MULTIMAP_DEFINE_COMMON_ (prefix, MapType, IterType,  \
                                                  ValueType)                  \
                                                                              \
        typedef enum GNUNET_GenericReturnValue                                \
        (*CbType)(void *cls,                                                  \
                  KeyType key,                                                \
                  ValueType *value);                                          \
                                                                              \
        struct prefix ## _Trampoline_                                         \
        {                                                                     \
          CbType cb;                                                          \
          void *cb_cls;                                                       \
        };                                                                    \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _trampoline_ (void *cls,                                    \
                                const void *key,                              \
                                void *value)                                  \
        {                                                                     \
          const struct prefix ## _Trampoline_ *t =                            \
            (const struct prefix ## _Trampoline_ *) cls;                      \
          KeyType k;                                                          \
                                                                              \
          memcpy (&k, key, sizeof (k));                                       \
          return t->cb (t->cb_cls,                                            \
                        k,                                                    \
                        (ValueType *) value);                                 \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED struct MapType *                          \
        prefix ## _create (unsigned int len)                                  \
        {                                                                     \
          GNUNET_CONTAINER_MULTIMAP_CHECK_ (sizeof (KeyType) <= 8);           \
          return (struct MapType *) GNUNET_CONTAINER_multimap_create_ (       \
            len,                                                              \
            sizeof (KeyType),                                                 \
            GNUNET_CONTAINER_MULTIMAP_FLAG_NONE);                             \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED struct MapType *                          \
        prefix ## _create_unprotected (unsigned int len)                      \
        {                                                                     \
          GNUNET_CONTAINER_MULTIMAP_CHECK_ (sizeof (KeyType) <= 8);           \
          return (struct MapType *) GNUNET_CONTAINER_multimap_create_ (       \
            len,                                                              \
            sizeof (KeyType),                                                 \
            GNUNET_CONTAINER_MULTIMAP_FLAG_UNPROTECTED);                      \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED ValueType *                               \
        prefix ## _get (const struct MapType *map,                            \
                        KeyType key)                                          \
        {                                                                     \
          return (ValueType *) GNUNET_CONTAINER_multimap_get_ (               \
            (const struct GNUNET_CONTAINER_MultiMap *) map,                   \
            &key);                                                            \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _contains (const struct MapType *map,                       \
                             KeyType key)                                     \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_contains_ (                        \
            (const struct GNUNET_CONTAINER_MultiMap *) map,                   \
            &key);                                                            \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _contains_value (const struct MapType *map,                 \
                                   KeyType key,                               \
                                   const ValueType *value)                    \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_contains_value_ (                  \
            (const struct GNUNET_CONTAINER_MultiMap *) map,                   \
            &key,                                                             \
            value);                                                           \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _put (struct MapType *map,                                  \
                        KeyType key,                                          \
                        ValueType *value,                                     \
                        enum GNUNET_CONTAINER_MultiHashMapOption opt)         \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_put_ (                             \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            &key,                                                             \
            (void *) value,                                                   \
            opt);                                                             \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _remove (struct MapType *map,                               \
                           KeyType key,                                       \
                           const ValueType *value)                            \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_remove_ (                          \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            &key,                                                             \
            value);                                                           \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED int                                       \
        prefix ## _remove_all (struct MapType *map,                           \
                               KeyType key)                                   \
        {                                                                     \
          return GNUNET_CONTAINER_multimap_remove_all_ (                      \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            &key);                                                            \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED int                                       \
        prefix ## _iterate (struct MapType *map,                              \
                            CbType it,                                        \
                            void *it_cls)                                     \
        {                                                                     \
          struct prefix ## _Trampoline_ t;                                    \
                                                                              \
          t.cb = it;                                                          \
          t.cb_cls = it_cls;                                                  \
          return GNUNET_CONTAINER_multimap_iterate_ (                         \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            (NULL == it) ? NULL : &prefix ## _trampoline_,                    \
            &t);                                                              \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED int                                       \
        prefix ## _get_multiple (struct MapType *map,                         \
                                 KeyType key,                                 \
                                 CbType it,                                   \
                                 void *it_cls)                                \
        {                                                                     \
          struct prefix ## _Trampoline_ t;                                    \
                                                                              \
          t.cb = it;                                                          \
          t.cb_cls = it_cls;                                                  \
          return GNUNET_CONTAINER_multimap_get_multiple_ (                    \
            (struct GNUNET_CONTAINER_MultiMap *) map,                         \
            &key,                                                             \
            (NULL == it) ? NULL : &prefix ## _trampoline_,                    \
            &t);                                                              \
        }                                                                     \
                                                                              \
        static inline GNUNET_UNUSED enum GNUNET_GenericReturnValue            \
        prefix ## _iterator_next (struct IterType *iter,                      \
                                  KeyType *key,                               \
                                  const ValueType **value)                    \
        {                                                                     \
          return prefix ## _iterator_next_value_ (iter,                       \
                                                  key,                        \
                                                  value);                     \
        }


/* *INDENT-ON* */


/* *************************** the classics ************************* */

/**
 * @ingroup hashmap
 * Map from `struct GNUNET_HashCode` to `void *`, with the iterator
 * `struct GNUNET_CONTAINER_MultiHashMapIterator` and the callback type
 * #GNUNET_CONTAINER_MultiHashMapIteratorCallback.  Defines
 * GNUNET_CONTAINER_multihashmap_create() and the other functions
 * listed for #GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY.
 */
GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY (
  GNUNET_CONTAINER_multihashmap,
  GNUNET_CONTAINER_MultiHashMap,
  GNUNET_CONTAINER_MultiHashMapIterator,
  GNUNET_CONTAINER_MultiHashMapIteratorCallback,
  struct GNUNET_HashCode,
  void)

/**
 * @ingroup hashmap
 * Map from `struct GNUNET_PeerIdentity` to `void *`, with the iterator
 * `struct GNUNET_CONTAINER_MultiPeerMapIterator` and the callback type
 * #GNUNET_CONTAINER_PeerMapIterator.  Defines
 * GNUNET_CONTAINER_multipeermap_create() and the other functions
 * listed for #GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY.
 */
GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY (
  GNUNET_CONTAINER_multipeermap,
  GNUNET_CONTAINER_MultiPeerMap,
  GNUNET_CONTAINER_MultiPeerMapIterator,
  GNUNET_CONTAINER_PeerMapIterator,
  struct GNUNET_PeerIdentity,
  void)

/**
 * @ingroup hashmap
 * Map from `struct GNUNET_ShortHashCode` to `void *`, with the
 * iterator `struct GNUNET_CONTAINER_MultiShortmapIterator` and the
 * callback type #GNUNET_CONTAINER_ShortmapIterator.  Defines
 * GNUNET_CONTAINER_multishortmap_create() and the other functions
 * listed for #GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY.
 */
GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY (
  GNUNET_CONTAINER_multishortmap,
  GNUNET_CONTAINER_MultiShortmap,
  GNUNET_CONTAINER_MultiShortmapIterator,
  GNUNET_CONTAINER_ShortmapIterator,
  struct GNUNET_ShortHashCode,
  void)

/**
 * @ingroup hashmap
 * Map from `struct GNUNET_Uuid` to `void *`, with the iterator
 * `struct GNUNET_CONTAINER_MultiUuidmapIterator` and the callback type
 * #GNUNET_CONTAINER_MultiUuidmapIteratorCallback.  Defines
 * GNUNET_CONTAINER_multiuuidmap_create() and the other functions
 * listed for #GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY.
 */
GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY (
  GNUNET_CONTAINER_multiuuidmap,
  GNUNET_CONTAINER_MultiUuidmap,
  GNUNET_CONTAINER_MultiUuidmapIterator,
  GNUNET_CONTAINER_MultiUuidmapIteratorCallback,
  struct GNUNET_Uuid,
  void)

/**
 * @ingroup hashmap
 * Map from `uint32_t` to `void *`, with the iterator
 * `struct GNUNET_CONTAINER_MultiHashMap32Iterator` and the callback
 * type #GNUNET_CONTAINER_MultiHashMapIterator32Callback.  Defines
 * GNUNET_CONTAINER_multihashmap32_create() and the other functions
 * listed for #GNUNET_CONTAINER_MULTIMAP_DEFINE_VALKEY.
 */
GNUNET_CONTAINER_MULTIMAP_DEFINE_VALKEY (
  GNUNET_CONTAINER_multihashmap32,
  GNUNET_CONTAINER_MultiHashMap32,
  GNUNET_CONTAINER_MultiHashMap32Iterator,
  GNUNET_CONTAINER_MultiHashMapIterator32Callback,
  uint32_t,
  void)


#if 0 /* keep Emacsens' auto-indent happy */
{
#endif
#ifdef __cplusplus
}
#endif


/* ifndef GNUNET_HASHMAP_LIB_H */
#endif

/** @} */ /* end of group hashmap */

/** @} */ /* end of group addition to libgnunetutil */

/* end of gnunet_hashmap_lib.h */
