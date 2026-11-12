/*
     This file is part of GNUnet.
     Copyright (C) 2008, 2012, 2026 GNUnet e.V.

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
 * @file util/container_multimap.c
 * @brief hash map for fixed-size keys where the same key may be
 *        present multiple times; the implementation behind all the
 *        maps in gnunet_hashmap_lib.h
 * @author Christian Grothoff
 */

#include "platform.h"
#include "gnunet_util_lib.h"

#define LOG(kind, ...) \
        GNUNET_log_from (kind, "util-container-multimap", __VA_ARGS__)

/**
 * Maximum recursion depth for callbacks of
 * #GNUNET_CONTAINER_multimap_get_multiple_() themselves
 * again calling #GNUNET_CONTAINER_multimap_get_multiple_().
 * Should be totally excessive, but if violated we die.
 */
#define NEXT_CACHE_SIZE 16

/**
 * Smallest number of buckets of a map.  Must be a power of two, and
 * at least two so that the shift for Fibonacci hashing stays below 64.
 */
#define MIN_MAP_LENGTH 2

/**
 * Largest number of buckets of a map (a power of two).
 */
#define MAX_MAP_LENGTH (1U << 31)

/**
 * 2^64 divided by the golden ratio, rounded to an odd number; the
 * multiplier for Fibonacci hashing, which unprotected maps use.
 */
#define FIBONACCI_MULTIPLIER UINT64_C (0x9E3779B97F4A7C15)

/**
 * How far to shift a key of @a n bytes, loaded as an integer, to put
 * it into the first @a n bytes (in memory) of a 64-bit word.
 */
#if __BYTE_ORDER == __BIG_ENDIAN
#define KEY_SHIFT(n) (64 - 8 * (n))
#else
#define KEY_SHIFT(n) 0
#endif

/**
 * Number of 64-bit words needed to hold a key of @a n bytes.
 */
#define KEY_WORDS(n) (((n) + sizeof (uint64_t) - 1) / sizeof (uint64_t))


/**
 * How the keys of a map are stored.  Fixed when the map is created.
 */
enum KeyStorage
{
  /**
   * The key has at most 8 bytes.  It is copied into the first
   * @e key_size bytes of `k.bytes` and the rest is zero, so that keys
   * compare as one `k.u64`.
   */
  KS_INLINE_VALUE,

  /**
   * The key is longer than 8 bytes and was copied: the entry was
   * allocated with @e key_size extra bytes for `key_copy`, and
   * `k.ptr` points there.
   */
  KS_INLINE_COPY,

  /**
   * The key is longer than 8 bytes and was not copied: `k.ptr` points
   * to memory that the application keeps valid while the entry is in
   * the map.
   */
  KS_BORROWED
};


/**
 * An entry in a map.  All maps use this one type.
 */
struct MapEntry
{
  /**
   * Next entry in the same bucket.
   */
  struct MapEntry *next;

  /**
   * The application's value.
   */
  void *value;

  /**
   * The key itself (#KS_INLINE_VALUE), or where to find it (the other
   * kinds of storage).
   */
  union
  {
    /**
     * #KS_INLINE_VALUE: the key, zero-extended, for comparing.
     */
    uint64_t u64;

    /**
     * #KS_INLINE_VALUE: the key, as the first @e key_size bytes.
     */
    unsigned char bytes[sizeof (uint64_t)];

    /**
     * #KS_INLINE_COPY and #KS_BORROWED: the @e key_size bytes of the key.
     */
    const void *ptr;
  } k;

  /**
   * #KS_INLINE_COPY only: the key; allocated with the entry.
   */
  unsigned char key_copy[];
};


/**
 * Copied keys must be aligned at least as well as the keys that
 * applications use (see #GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY).
 */
GNUNET_static_assert (0 == offsetof (struct MapEntry, key_copy) % 8);


/**
 * Internal representation of a map.
 */
struct GNUNET_CONTAINER_MultiMap
{
  /**
   * All of our buckets, @e map_length many.
   */
  struct MapEntry **buckets;

  /**
   * Number of entries in the map.
   */
  unsigned int size;

  /**
   * Length of the @e buckets array, always a power of two.
   */
  unsigned int map_length;

  /**
   * 64 minus the binary logarithm of @e map_length, for Fibonacci
   * hashing.
   */
  unsigned int shift;

  /**
   * True if the map was created with
   * #GNUNET_CONTAINER_MULTIMAP_FLAG_UNPROTECTED: buckets are then
   * chosen by Fibonacci hashing of the first 8 bytes of the key
   * instead of by SipHash with @e sip_key.
   */
  bool unprotected;

  /**
   * Counts the destructive modifications (grow, remove)
   * to the map, so that iterators can check if they are still valid.
   */
  unsigned int modification_counter;

  /**
   * Offset of @e next_cache entries in use, must be smaller
   * than #NEXT_CACHE_SIZE.
   */
  unsigned int next_cache_off;

  /**
   * Size of the keys in bytes.
   */
  size_t key_size;

  /**
   * How keys are stored.
   */
  enum KeyStorage storage;

  /**
   * Random SipHash key of this map, unless it is @e unprotected.
   */
  uint64_t sip_key[2];

  /**
   * Map entries indicating iteration positions currently in use by
   * #GNUNET_CONTAINER_multimap_iterate_() and
   * #GNUNET_CONTAINER_multimap_get_multiple_().
   * Only used up to @e next_cache_off.
   */
  struct MapEntry *next_cache[NEXT_CACHE_SIZE];
};


/**
 * Cursor into a map.
 * Allows to enumerate elements asynchronously.
 */
struct GNUNET_CONTAINER_MultiMapIterator
{
  /**
   * Position in the bucket @e idx
   */
  struct MapEntry *me;

  /**
   * Current bucket index.
   */
  unsigned int idx;

  /**
   * Modification counter as observed on the map when the iterator
   * was created.
   */
  unsigned int modification_counter;

  /**
   * Map that we are iterating over.
   */
  const struct GNUNET_CONTAINER_MultiMap *map;
};


/**
 * Rotate a 64-bit word left.
 *
 * @param x the word
 * @param b number of bits to rotate by, 1 to 63
 * @return @a x rotated left by @a b bits
 */
static inline uint64_t
rotl64 (uint64_t x,
        unsigned int b)
{
  return (x << b) | (x >> (64 - b));
}


/**
 * One SipRound.
 *
 * @param[in,out] v the SipHash state
 */
static inline void
sip_round (uint64_t v[4])
{
  v[0] += v[1];
  v[1] = rotl64 (v[1], 13);
  v[1] ^= v[0];
  v[0] = rotl64 (v[0], 32);
  v[2] += v[3];
  v[3] = rotl64 (v[3], 16);
  v[3] ^= v[2];
  v[0] += v[3];
  v[3] = rotl64 (v[3], 21);
  v[3] ^= v[0];
  v[2] += v[1];
  v[1] = rotl64 (v[1], 17);
  v[1] ^= v[2];
  v[2] = rotl64 (v[2], 32);
}


/**
 * SipHash-1-3 (one compression and three finalization rounds), the
 * variant hash tables such as Rust's use, as it is still a strong
 * pseudo-random function for that purpose.
 *
 * @param key the 128-bit key
 * @param data what to hash
 * @param len number of bytes in @a data
 * @return the 64-bit hash
 */
static inline uint64_t
siphash13 (const uint64_t key[2],
           const void *data,
           size_t len)
{
  const unsigned char *in = data;
  const unsigned char *end = in + (len - len % 8);
  uint64_t v[4] = {
    key[0] ^ UINT64_C (0x736f6d6570736575),
    key[1] ^ UINT64_C (0x646f72616e646f6d),
    key[0] ^ UINT64_C (0x6c7967656e657261),
    key[1] ^ UINT64_C (0x7465646279746573)
  };
  uint64_t b = ((uint64_t) len) << 56;

  for (; in != end; in += 8)
  {
    uint64_t m;

    memcpy (&m,
            in,
            sizeof (m));
    m = GNUNET_le64toh (m);
    v[3] ^= m;
    sip_round (v);
    v[0] ^= m;
  }
  for (size_t i = 0; i < len % 8; i++)
    b |= ((uint64_t) in[i]) << (8 * i);
  v[3] ^= b;
  sip_round (v);
  v[0] ^= b;
  v[2] ^= 0xff;
  sip_round (v);
  sip_round (v);
  sip_round (v);
  return v[0] ^ v[1] ^ v[2] ^ v[3];
}


/**
 * Convert a key of at most 8 bytes to the form it is stored in.
 *
 * @param map the map, which must use #KS_INLINE_VALUE
 * @param key the key
 * @return the key, zero-extended to 64 bits
 */
static inline uint64_t
key_to_word (const struct GNUNET_CONTAINER_MultiMap *map,
             const void *key)
{
  union
  {
    uint64_t u64;
    unsigned char bytes[sizeof (uint64_t)];
  } w;

  /* Common sizes are loaded as integers: copying a short key into a
     zeroed word in memory and reading the word back stalls the CPU,
     as the load cannot be forwarded from the stores. */
  switch (map->key_size)
  {
  case 2:
    {
      uint16_t v;

      memcpy (&v, key, sizeof (v));
      return ((uint64_t) v) << KEY_SHIFT (2);
    }
  case 4:
    {
      uint32_t v;

      memcpy (&v, key, sizeof (v));
      return ((uint64_t) v) << KEY_SHIFT (4);
    }
  case 8:
    memcpy (&w.u64, key, sizeof (w.u64));
    return w.u64;
  default:
    w.u64 = 0;
    memcpy (w.bytes, key, map->key_size);
    return w.u64;
  }
}


/**
 * Prepare a key for looking it up in a map.
 *
 * @param map the map
 * @param key the key
 * @return what keys_equal() and bucket_of() need besides @a key
 */
static inline uint64_t
lookup_word (const struct GNUNET_CONTAINER_MultiMap *map,
             const void *key)
{
  if (KS_INLINE_VALUE == map->storage)
    return key_to_word (map,
                        key);
  return 0;
}


/**
 * Compute the bucket for a key.
 *
 * @param map the map
 * @param key the key
 * @param kw the result of lookup_word() for @a key
 * @return offset into the @e buckets array of @a map
 */
static inline unsigned int
bucket_of (const struct GNUNET_CONTAINER_MultiMap *map,
           const void *key,
           uint64_t kw)
{
  if (map->unprotected)
  {
    if (KS_INLINE_VALUE != map->storage)
      memcpy (&kw,
              key,
              sizeof (kw));
    return (unsigned int) ((kw * FIBONACCI_MULTIPLIER) >> map->shift);
  }
  /* SipHash over the whole key: anyone who can choose keys could
     otherwise vary only the bytes that are not hashed */
  if (KS_INLINE_VALUE == map->storage)
    return (unsigned int) siphash13 (map->sip_key,
                                     &kw,
                                     sizeof (kw)) & (map->map_length - 1);
  return (unsigned int) siphash13 (map->sip_key,
                                   key,
                                   map->key_size) & (map->map_length - 1);
}


/**
 * Check if an entry has a key.
 *
 * @param map the map
 * @param e the entry
 * @param key the key to compare to
 * @param kw the result of lookup_word() for @a key
 * @return true if the key of @a e is @a key
 */
static inline bool
keys_equal (const struct GNUNET_CONTAINER_MultiMap *map,
            const struct MapEntry *e,
            const void *key,
            uint64_t kw)
{
  if (KS_INLINE_VALUE == map->storage)
    return kw == e->k.u64;
  /* Common sizes get a memcmp() of constant size, which the compiler
     inlines. */
  switch (map->key_size)
  {
  case 16:
    return 0 == memcmp (key, e->k.ptr, 16);
  case 32:
    return 0 == memcmp (key, e->k.ptr, 32);
  case 64:
    return 0 == memcmp (key, e->k.ptr, 64);
  default:
    return 0 == memcmp (key, e->k.ptr, map->key_size);
  }
}


/**
 * Get where the key of an entry is.
 *
 * @param map the map
 * @param e the entry
 * @return the key of @a e
 */
static inline const void *
entry_key (const struct GNUNET_CONTAINER_MultiMap *map,
           const struct MapEntry *e)
{
  if (KS_INLINE_VALUE == map->storage)
    return e->k.bytes;
  return e->k.ptr;
}


/**
 * Get the key of an entry to give to a callback.  Copied and inline
 * keys are copied to @a buf, so that the callback may free the entry
 * (and then still use the key, for example to remove more entries).
 *
 * @param map the map
 * @param e the entry
 * @param[out] buf at least #KEY_WORDS (@e key_size) words
 * @return the key to give to the callback
 */
static inline const void *
callback_key (const struct GNUNET_CONTAINER_MultiMap *map,
              const struct MapEntry *e,
              uint64_t *buf)
{
  if (KS_BORROWED == map->storage)
    return e->k.ptr;
  memcpy (buf,
          entry_key (map, e),
          map->key_size);
  return buf;
}


/**
 * Allocate a bucket array.
 *
 * @param len number of buckets
 * @return NULL if out of memory
 */
static struct MapEntry **
allocate_buckets (unsigned int len)
{
  size_t s;

  s = (size_t) len * sizeof (struct MapEntry *);
  if (s / sizeof (struct MapEntry *) != len)
    return NULL; /* integer overflow on multiplication */
  if (s <= GNUNET_MAX_MALLOC_CHECKED)
    return GNUNET_new_array (len,
                             struct MapEntry *);
  /* application *explicitly* requested a very large map (or the map
     grew that much), hopefully it checks the return value... */
  return GNUNET_malloc_large (s);
}


struct GNUNET_CONTAINER_MultiMap *
GNUNET_CONTAINER_multimap_create_ (unsigned int len,
                                   size_t key_size,
                                   enum GNUNET_CONTAINER_MultiMapFlags flags)
{
  struct GNUNET_CONTAINER_MultiMap *map;
  unsigned int map_length;
  unsigned int bits;

  GNUNET_assert ( (key_size > 0) &&
                  (key_size <= GNUNET_CONTAINER_MULTIMAP_MAX_KEY_SIZE) );
  map_length = MIN_MAP_LENGTH;
  bits = 1;
  while ( (map_length < len) &&
          (map_length < MAX_MAP_LENGTH) )
  {
    map_length *= 2;
    bits++;
  }
  map = GNUNET_new (struct GNUNET_CONTAINER_MultiMap);
  map->buckets = allocate_buckets (map_length);
  if (NULL == map->buckets)
  {
    LOG (GNUNET_ERROR_TYPE_WARNING,
         "Out of memory allocating large hash map (%u entries)\n",
         len);
    GNUNET_free (map);
    return NULL;
  }
  map->map_length = map_length;
  map->shift = 64 - bits;
  map->key_size = key_size;
  if (0 != (flags & GNUNET_CONTAINER_MULTIMAP_FLAG_UNPROTECTED))
    map->unprotected = true;
  else
    GNUNET_CRYPTO_random_block (map->sip_key,
                                sizeof (map->sip_key));
  if (key_size <= sizeof (uint64_t))
    map->storage = KS_INLINE_VALUE;
  else if (0 != (flags & GNUNET_CONTAINER_MULTIMAP_FLAG_DO_NOT_COPY_KEYS))
    map->storage = KS_BORROWED;
  else
    map->storage = KS_INLINE_COPY;
  return map;
}


/**
 * Free all entries of a map, leaving its buckets empty.
 *
 * @param map the map
 */
static void
free_entries (struct GNUNET_CONTAINER_MultiMap *map)
{
  for (unsigned int i = 0; i < map->map_length; i++)
  {
    struct MapEntry *e;

    while (NULL != (e = map->buckets[i]))
    {
      map->buckets[i] = e->next;
      GNUNET_free (e);
    }
  }
  map->size = 0;
}


void
GNUNET_CONTAINER_multimap_destroy_ (struct GNUNET_CONTAINER_MultiMap *map)
{
  GNUNET_assert (0 == map->next_cache_off);
  free_entries (map);
  GNUNET_free (map->buckets);
  GNUNET_free (map);
}


unsigned int
GNUNET_CONTAINER_multimap_size_ (const struct GNUNET_CONTAINER_MultiMap *map)
{
  return map->size;
}


void *
GNUNET_CONTAINER_multimap_get_ (const struct GNUNET_CONTAINER_MultiMap *map,
                                const void *key)
{
  uint64_t kw = lookup_word (map, key);

  for (const struct MapEntry *e = map->buckets[bucket_of (map, key, kw)];
       NULL != e;
       e = e->next)
    if (keys_equal (map, e, key, kw))
      return e->value;
  return NULL;
}


enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_contains_ (
  const struct GNUNET_CONTAINER_MultiMap *map,
  const void *key)
{
  uint64_t kw = lookup_word (map, key);

  for (const struct MapEntry *e = map->buckets[bucket_of (map, key, kw)];
       NULL != e;
       e = e->next)
    if (keys_equal (map, e, key, kw))
      return GNUNET_YES;
  return GNUNET_NO;
}


enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_contains_value_ (
  const struct GNUNET_CONTAINER_MultiMap *map,
  const void *key,
  const void *value)
{
  uint64_t kw = lookup_word (map, key);

  for (const struct MapEntry *e = map->buckets[bucket_of (map, key, kw)];
       NULL != e;
       e = e->next)
    if ( (value == e->value) &&
         keys_equal (map, e, key, kw) )
      return GNUNET_YES;
  return GNUNET_NO;
}


int
GNUNET_CONTAINER_multimap_iterate_ (
  struct GNUNET_CONTAINER_MultiMap *map,
  GNUNET_CONTAINER_MultiMapIteratorCallback it,
  void *it_cls)
{
  uint64_t kc[KEY_WORDS (map->key_size)];
  struct MapEntry **ce;
  int count;

  ce = &map->next_cache[map->next_cache_off];
  GNUNET_assert (++map->next_cache_off < NEXT_CACHE_SIZE);
  count = 0;
  for (unsigned int i = 0; i < map->map_length; i++)
  {
    struct MapEntry *e;

    *ce = map->buckets[i];
    while (NULL != (e = *ce))
    {
      /* advance first: if 'it' removes the next entry,
         update_next_cache() moves *ce past it */
      *ce = e->next;
      if ( (NULL != it) &&
           (GNUNET_OK != it (it_cls,
                             callback_key (map, e, kc),
                             e->value)) )
      {
        GNUNET_assert (--map->next_cache_off < NEXT_CACHE_SIZE);
        return GNUNET_SYSERR;
      }
      count++;
    }
  }
  GNUNET_assert (--map->next_cache_off < NEXT_CACHE_SIZE);
  return count;
}


/**
 * We are about to free() @a e, make sure it is not in the list of
 * next values for any iteration in the @a map's next_cache.
 *
 * @param map the map to check
 * @param e the entry that is about to be free'd
 */
static void
update_next_cache (struct GNUNET_CONTAINER_MultiMap *map,
                   const struct MapEntry *e)
{
  for (unsigned int i = 0; i < map->next_cache_off; i++)
    if (map->next_cache[i] == e)
      map->next_cache[i] = e->next;
}


enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_remove_ (struct GNUNET_CONTAINER_MultiMap *map,
                                   const void *key,
                                   const void *value)
{
  uint64_t kw = lookup_word (map, key);
  struct MapEntry **pp;

  map->modification_counter++;
  for (pp = &map->buckets[bucket_of (map, key, kw)];
       NULL != *pp;
       pp = &(*pp)->next)
  {
    struct MapEntry *e = *pp;

    if ( (value == e->value) &&
         keys_equal (map, e, key, kw) )
    {
      *pp = e->next;
      update_next_cache (map, e);
      GNUNET_free (e);
      map->size--;
      return GNUNET_YES;
    }
  }
  return GNUNET_NO;
}


int
GNUNET_CONTAINER_multimap_remove_all_ (struct GNUNET_CONTAINER_MultiMap *map,
                                       const void *key)
{
  uint64_t kw = lookup_word (map, key);
  struct MapEntry **pp;
  struct MapEntry *e;
  int ret;

  map->modification_counter++;
  ret = 0;
  pp = &map->buckets[bucket_of (map, key, kw)];
  while (NULL != (e = *pp))
  {
    if (! keys_equal (map, e, key, kw))
    {
      pp = &e->next;
      continue;
    }
    *pp = e->next;
    update_next_cache (map, e);
    GNUNET_free (e);
    map->size--;
    ret++;
  }
  return ret;
}


unsigned int
GNUNET_CONTAINER_multimap_clear_ (struct GNUNET_CONTAINER_MultiMap *map)
{
  unsigned int ret;

  ret = map->size;
  map->modification_counter++;
  free_entries (map);
  /* running iterations simply end: there is nothing left to visit */
  for (unsigned int i = 0; i < map->next_cache_off; i++)
    map->next_cache[i] = NULL;
  return ret;
}


/**
 * Grow the given map to a more appropriate size.
 *
 * @param map the hash map to grow
 */
static void
grow (struct GNUNET_CONTAINER_MultiMap *map)
{
  struct MapEntry **old_buckets;
  struct MapEntry **new_buckets;
  unsigned int old_len;

  old_buckets = map->buckets;
  old_len = map->map_length;
  if (old_len >= MAX_MAP_LENGTH)
    return; /* cannot grow any further */
  new_buckets = allocate_buckets (old_len * 2);
  if (NULL == new_buckets)
    return; /* grow not possible */
  map->modification_counter++;
  map->map_length = old_len * 2;
  map->shift--;
  map->buckets = new_buckets;
  for (unsigned int i = 0; i < old_len; i++)
  {
    struct MapEntry *e;

    while (NULL != (e = old_buckets[i]))
    {
      unsigned int idx;

      old_buckets[i] = e->next;
      idx = bucket_of (map,
                       entry_key (map, e),
                       (KS_INLINE_VALUE == map->storage) ? e->k.u64 : 0);
      e->next = new_buckets[idx];
      new_buckets[idx] = e;
    }
  }
  GNUNET_free (old_buckets);
}


enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_put_ (struct GNUNET_CONTAINER_MultiMap *map,
                                const void *key,
                                void *value,
                                enum GNUNET_CONTAINER_MultiHashMapOption opt)
{
  uint64_t kw = lookup_word (map, key);
  unsigned int i;
  struct MapEntry *e;

  i = bucket_of (map, key, kw);
  if ( (GNUNET_CONTAINER_MULTIHASHMAPOPTION_MULTIPLE != opt) &&
       (GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_FAST != opt) )
  {
    for (e = map->buckets[i]; NULL != e; e = e->next)
    {
      if (! keys_equal (map, e, key, kw))
        continue;
      if (GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_ONLY == opt)
        return GNUNET_SYSERR;
      e->value = value;
      return GNUNET_NO;
    }
  }
  if (map->size / 3 >= map->map_length / 4)
  {
    grow (map);
    i = bucket_of (map, key, kw);
  }
  switch (map->storage)
  {
  case KS_INLINE_VALUE:
    e = GNUNET_new (struct MapEntry);
    e->k.u64 = kw;
    break;
  case KS_INLINE_COPY:
    e = GNUNET_malloc (sizeof (struct MapEntry) + map->key_size);
    memcpy (e->key_copy,
            key,
            map->key_size);
    e->k.ptr = e->key_copy;
    break;
  case KS_BORROWED:
    e = GNUNET_new (struct MapEntry);
    e->k.ptr = key;
    break;
  default:
    GNUNET_assert (0);
  }
  e->value = value;
  e->next = map->buckets[i];
  map->buckets[i] = e;
  map->size++;
  return GNUNET_OK;
}


int
GNUNET_CONTAINER_multimap_get_multiple_ (
  struct GNUNET_CONTAINER_MultiMap *map,
  const void *key,
  GNUNET_CONTAINER_MultiMapIteratorCallback it,
  void *it_cls)
{
  uint64_t kw = lookup_word (map, key);
  struct MapEntry **ce;
  struct MapEntry *e;
  int count;

  ce = &map->next_cache[map->next_cache_off];
  GNUNET_assert (++map->next_cache_off < NEXT_CACHE_SIZE);
  count = 0;
  *ce = map->buckets[bucket_of (map, key, kw)];
  while (NULL != (e = *ce))
  {
    *ce = e->next;
    if (! keys_equal (map, e, key, kw))
      continue;
    if ( (NULL != it) &&
         (GNUNET_OK != it (it_cls,
                           key,
                           e->value)) )
    {
      GNUNET_assert (--map->next_cache_off < NEXT_CACHE_SIZE);
      return GNUNET_SYSERR;
    }
    count++;
  }
  GNUNET_assert (--map->next_cache_off < NEXT_CACHE_SIZE);
  return count;
}


struct GNUNET_CONTAINER_MultiMapIterator *
GNUNET_CONTAINER_multimap_iterator_create_ (
  const struct GNUNET_CONTAINER_MultiMap *map)
{
  struct GNUNET_CONTAINER_MultiMapIterator *iter;

  iter = GNUNET_new (struct GNUNET_CONTAINER_MultiMapIterator);
  iter->map = map;
  iter->modification_counter = map->modification_counter;
  iter->me = map->buckets[0];
  return iter;
}


enum GNUNET_GenericReturnValue
GNUNET_CONTAINER_multimap_iterator_next_ (
  struct GNUNET_CONTAINER_MultiMapIterator *iter,
  void *key,
  const void **value)
{
  const struct GNUNET_CONTAINER_MultiMap *map = iter->map;

  /* make sure the map has not been modified */
  GNUNET_assert (iter->modification_counter == map->modification_counter);

  /* look for the next entry, skipping empty buckets */
  while (1)
  {
    if (iter->idx >= map->map_length)
      return GNUNET_NO;
    if (NULL != iter->me)
    {
      if (NULL != key)
        memcpy (key,
                entry_key (map, iter->me),
                map->key_size);
      if (NULL != value)
        *value = iter->me->value;
      iter->me = iter->me->next;
      return GNUNET_YES;
    }
    iter->idx += 1;
    if (iter->idx < map->map_length)
      iter->me = map->buckets[iter->idx];
  }
}


void
GNUNET_CONTAINER_multimap_iterator_destroy_ (
  struct GNUNET_CONTAINER_MultiMapIterator *iter)
{
  GNUNET_free (iter);
}


/* end of container_multimap.c */
