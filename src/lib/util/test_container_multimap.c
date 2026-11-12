/*
     This file is part of GNUnet.
     Copyright (C) 2026 GNUnet e.V.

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
 * @file util/test_container_multimap.c
 * @brief run the same checks on every kind of map: the classic ones
 *        and maps defined here, with typed values and unusual keys
 * @author Christian Grothoff
 */
#include "platform.h"
#include "gnunet_util_lib.h"


/**
 * Number of distinct keys put into each map.
 */
#define N 1000


/**
 * Number of failed checks.
 */
static unsigned int failures;


/**
 * Check a condition, and count and report it if it does not hold.
 *
 * @param cond the condition
 */
#define CHECK(cond)                                                     \
        do {                                                            \
          if (! (cond))                                                 \
          {                                                             \
            fprintf (stderr,                                            \
                     "%s:%d: check `%s' failed\n",                      \
                     __FILE__,                                          \
                     __LINE__,                                          \
                     #cond);                                            \
            failures++;                                                 \
          }                                                             \
        } while (0)


/**
 * What the values in the maps point to.
 */
struct TestValue
{
  /**
   * Index of the key the value was stored under first.
   */
  unsigned int idx;
};


/**
 * The values; value i is first stored under key i.  Three extra
 * values for storing several values under one key.
 */
static struct TestValue values[N + 3];


/**
 * A key that is longer than 8 bytes, but not a multiple of 8.
 */
struct OddKey
{
  /**
   * The key.
   */
  unsigned char b[13];
};


/**
 * A key of a struct type that is short enough to be stored in the
 * entry.
 */
struct SmallKey
{
  /**
   * First half.
   */
  uint16_t a;

  /**
   * Second half.
   */
  uint16_t b;
};


GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY (test_oddmap,
                                         TestOddMap,
                                         TestOddMapIterator,
                                         TestOddMapCallback,
                                         struct OddKey,
                                         struct TestValue)
GNUNET_CONTAINER_MULTIMAP_DEFINE_PTRKEY (test_smallmap,
                                         TestSmallMap,
                                         TestSmallMapIterator,
                                         TestSmallMapCallback,
                                         struct SmallKey,
                                         struct TestValue)
GNUNET_CONTAINER_MULTIMAP_DEFINE_VALKEY (test_u16map,
                                         TestU16Map,
                                         TestU16MapIterator,
                                         TestU16MapCallback,
                                         uint16_t,
                                         struct TestValue)
GNUNET_CONTAINER_MULTIMAP_DEFINE_VALKEY (test_u64map,
                                         TestU64Map,
                                         TestU64MapIterator,
                                         TestU64MapCallback,
                                         uint64_t,
                                         struct TestValue)


/**
 * Make the key with index @a i.
 *
 * @param[out] buf where to write the key
 * @param size size of the key
 * @param i index of the key, below 2^16
 * @param common_prefix if true and the key is long enough, keys only
 *        differ in their last 4 bytes
 */
static void
make_key (void *buf,
          size_t size,
          unsigned int i,
          bool common_prefix)
{
  unsigned char *b = buf;

  memset (b,
          0x5a,
          size);
  for (size_t j = 0; (j < sizeof (uint32_t)) && (j < size); j++)
  {
    if (common_prefix && (size >= 12))
      b[size - 1 - j] = (unsigned char) (i >> (8 * j)); /* low byte last */
    else
      b[j] = (unsigned char) (i >> (8 * j));
  }
}


/**
 * Get the index of a value.
 *
 * @param value one of #values
 * @return its index
 */
static unsigned int
value_index (const void *value)
{
  return ((const struct TestValue *) value)->idx;
}


/* How the checks differ between maps with keys passed by pointer
   (PTR) and by value (VAL); passed to DEFINE_MAP_TEST. */

/**
 * Create a map.
 */
#define CREATE_PTR(prefix, len, do_not_copy_keys, unprotected)  \
        ((unprotected)                                          \
         ? prefix ## _create_unprotected (len, do_not_copy_keys) \
         : prefix ## _create (len, do_not_copy_keys))
#define CREATE_VAL(prefix, len, do_not_copy_keys, unprotected)  \
        ((void) (do_not_copy_keys),                             \
         (unprotected)                                          \
         ? prefix ## _create_unprotected (len)                  \
         : prefix ## _create (len))

/**
 * Pass key @a k (an lvalue) to the map.
 */
#define KEY_PTR(k) (&(k))
#define KEY_VAL(k) (k)

/**
 * Declare the key parameter @a n of type @a T of a callback.
 */
#define CBKEY_PTR(T, n) const T *n
#define CBKEY_VAL(T, n) T n

/**
 * Get a pointer to the key parameter @a n of a callback.
 */
#define CBKEYP_PTR(n) ((const void *) (n))
#define CBKEYP_VAL(n) ((const void *) &(n))


/**
 * Define name_check(), which runs all checks on one kind of map,
 * together with the callbacks it needs.
 *
 * @param name prefix for the test functions
 * @param prefix function prefix of the map
 * @param MapType struct tag of the map
 * @param IterType struct tag of its iterator
 * @param KeyType type of its keys
 * @param ValueType type its values point to
 * @param CREATE CREATE_PTR or CREATE_VAL
 * @param KEYARG KEY_PTR or KEY_VAL
 * @param CBKEY CBKEY_PTR or CBKEY_VAL
 * @param CBKEYP CBKEYP_PTR or CBKEYP_VAL
 */
#define DEFINE_MAP_TEST(name, prefix, MapType, IterType, KeyType, ValueType,  \
                        CREATE, KEYARG, CBKEY, CBKEYP)                        \
                                                                              \
        static KeyType *name ## _keys;                                        \
                                                                              \
        static bool name ## _borrowed;                                        \
                                                                              \
        static struct MapType *name ## _map;                                  \
                                                                              \
        static ValueType *                                                    \
        name ## _v (unsigned int i)                                           \
        {                                                                     \
          return (ValueType *) &values[i];                                    \
        }                                                                     \
                                                                              \
        static void                                                           \
        name ## _check_key (const void *key,                                  \
                            const void *value)                                \
        {                                                                     \
          unsigned int idx = value_index (value);                             \
                                                                              \
          if (idx >= N)                                                       \
          {                                                                   \
            idx = 0;                                                          \
          }                                                                   \
          CHECK (0 == memcmp (key,                                            \
                              &name ## _keys[idx],                            \
                              sizeof (KeyType)));                             \
          if (name ## _borrowed)                                              \
          {                                                                   \
            CHECK (key == (const void *) &name ## _keys[idx]);                \
          }                                                                   \
        }                                                                     \
                                                                              \
        static enum GNUNET_GenericReturnValue                                 \
        name ## _seen_cb (void *cls,                                          \
                          CBKEY (KeyType, key),                               \
                          ValueType * value)                                   \
        {                                                                     \
          unsigned int *seen = cls;                                           \
                                                                              \
          name ## _check_key (CBKEYP (key), value);                           \
          seen[value_index (value)]++;                                        \
          return GNUNET_OK;                                                   \
        }                                                                     \
                                                                              \
        static enum GNUNET_GenericReturnValue                                 \
        name ## _abort_cb (void *cls,                                         \
                           CBKEY (KeyType, key),                              \
                           ValueType * value)                                  \
        {                                                                     \
          unsigned int *left = cls;                                           \
                                                                              \
          (void) key;                                                         \
          (void) value;                                                       \
          if (0 == *left)                                                     \
          {                                                                   \
            return GNUNET_NO;                                                 \
          }                                                                   \
          *left -= 1;                                                         \
          return GNUNET_OK;                                                   \
        }                                                                     \
                                                                              \
        static enum GNUNET_GenericReturnValue                                 \
        name ## _multiple_cb (void *cls,                                      \
                              CBKEY (KeyType, key),                           \
                              ValueType * value)                               \
        {                                                                     \
          unsigned int *count = cls;                                          \
                                                                              \
          /* get_multiple() passes on the caller's key */                     \
          CHECK (0 == memcmp (CBKEYP (key),                                   \
                              &name ## _keys[0],                              \
                              sizeof (KeyType)));                             \
          CHECK ( (0 == value_index (value)) ||                               \
                  (value_index (value) >= N) );                               \
          (*count)++;                                                         \
          return GNUNET_OK;                                                   \
        }                                                                     \
                                                                              \
        static enum GNUNET_GenericReturnValue                                 \
        name ## _remove_cb (void *cls,                                        \
                            CBKEY (KeyType, key),                             \
                            ValueType * value)                                 \
        {                                                                     \
          unsigned int idx = value_index (value);                             \
          unsigned int partner = idx ^ 1;                                     \
                                                                              \
          (void) cls;                                                         \
          /* frees the current entry; 'key' must stay usable */              \
          CHECK (1 == prefix ## _remove_all (name ## _map, key));             \
          CHECK (GNUNET_NO == prefix ## _contains (name ## _map, key));       \
          /* the partner may be the next entry to visit */                    \
          if (partner < N)                                                    \
          {                                                                   \
            (void) prefix ## _remove (name ## _map,                           \
                                      KEYARG (name ## _keys[partner]),        \
                                      name ## _v (partner));                  \
          }                                                                   \
          return GNUNET_OK;                                                   \
        }                                                                     \
                                                                              \
        static enum GNUNET_GenericReturnValue                                 \
        name ## _inner_cb (void *cls,                                         \
                           CBKEY (KeyType, key),                              \
                           ValueType * value)                                  \
        {                                                                     \
          (void) cls;                                                         \
          CHECK (GNUNET_YES ==                                                \
                 prefix ## _remove (name ## _map, key, value));               \
          return GNUNET_OK;                                                   \
        }                                                                     \
                                                                              \
        static enum GNUNET_GenericReturnValue                                 \
        name ## _nested_cb (void *cls,                                        \
                            CBKEY (KeyType, key),                             \
                            ValueType * value)                                 \
        {                                                                     \
          (void) cls;                                                         \
          (void) value;                                                       \
          CHECK (1 == prefix ## _get_multiple (name ## _map,                  \
                                               key,                           \
                                               &name ## _inner_cb,            \
                                               NULL));                        \
          return GNUNET_OK;                                                   \
        }                                                                     \
                                                                              \
        static enum GNUNET_GenericReturnValue                                 \
        name ## _clear_cb (void *cls,                                         \
                           CBKEY (KeyType, key),                              \
                           ValueType * value)                                  \
        {                                                                     \
          (void) cls;                                                         \
          (void) key;                                                         \
          (void) value;                                                       \
          CHECK (N == prefix ## _clear (name ## _map));                       \
          return GNUNET_OK;                                                   \
        }                                                                     \
                                                                              \
        static void                                                           \
        name ## _fill (void)                                                  \
        {                                                                     \
          for (unsigned int i = 0; i < N; i++)                                \
          {                                                                   \
            CHECK (GNUNET_OK ==                                               \
                   prefix ## _put (                                           \
                     name ## _map,                                            \
                     KEYARG (name ## _keys[i]),                               \
                     name ## _v (i),                                          \
                     GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_ONLY));       \
          }                                                                   \
          CHECK (N == prefix ## _size (name ## _map));                        \
        }                                                                     \
                                                                              \
        static void                                                           \
        name ## _check (int do_not_copy_keys,                                 \
                        bool common_prefix,                                   \
                        bool unprotected)                                     \
        {                                                                     \
          struct MapType *m;                                                  \
          struct IterType *iter;                                              \
          unsigned int *seen;                                                 \
          unsigned int count;                                                 \
          KeyType k;                                                          \
          const ValueType *v;                                                 \
                                                                              \
          name ## _keys = GNUNET_new_array (N, KeyType);                      \
          seen = GNUNET_new_array (N + 3, unsigned int);                      \
          for (unsigned int i = 0; i < N; i++)                                \
          {                                                                   \
            make_key (&name ## _keys[i], sizeof (KeyType), i, common_prefix); \
          }                                                                   \
          name ## _borrowed = do_not_copy_keys && (sizeof (KeyType) > 8);     \
          m = CREATE (prefix, 1, do_not_copy_keys, unprotected);              \
          name ## _map = m;                                                   \
          CHECK (NULL != m);                                                  \
                                                                              \
          /* empty map */                                                     \
          CHECK (0 == prefix ## _size (m));                                   \
          CHECK (NULL == prefix ## _get (m, KEYARG (name ## _keys[0])));      \
          CHECK (GNUNET_NO ==                                                 \
                 prefix ## _contains (m, KEYARG (name ## _keys[0])));         \
          CHECK (GNUNET_NO ==                                                 \
                 prefix ## _remove (m,                                        \
                                    KEYARG (name ## _keys[0]),                \
                                    name ## _v (0)));                         \
          CHECK (0 == prefix ## _remove_all (m, KEYARG (name ## _keys[0])));  \
          CHECK (0 == prefix ## _iterate (m, NULL, NULL));                    \
          CHECK (0 == prefix ## _get_multiple (m,                             \
                                               KEYARG (name ## _keys[0]),     \
                                               NULL,                          \
                                               NULL));                        \
          CHECK (0 == prefix ## _clear (m));                                  \
                                                                              \
          /* insertion (growing from 2 buckets) and lookup */                 \
          name ## _fill ();                                                   \
          for (unsigned int i = 0; i < N; i++)                                \
          {                                                                   \
            CHECK (name ## _v (i) ==                                          \
                   prefix ## _get (m, KEYARG (name ## _keys[i])));            \
            CHECK (GNUNET_YES ==                                              \
                   prefix ## _contains (m, KEYARG (name ## _keys[i])));       \
            CHECK (GNUNET_YES ==                                              \
                   prefix ## _contains_value (m,                              \
                                              KEYARG (name ## _keys[i]),      \
                                              name ## _v (i)));               \
            CHECK (GNUNET_NO ==                                               \
                   prefix ## _contains_value (m,                              \
                                              KEYARG (name ## _keys[i]),      \
                                              name ## _v (N)));               \
          }                                                                   \
                                                                              \
          /* options for an existing key */                                   \
          CHECK (GNUNET_SYSERR ==                                             \
                 prefix ## _put (                                             \
                   m,                                                         \
                   KEYARG (name ## _keys[0]),                                 \
                   name ## _v (N),                                            \
                   GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_ONLY));         \
          CHECK (GNUNET_NO ==                                                 \
                 prefix ## _put (m,                                           \
                                 KEYARG (name ## _keys[0]),                   \
                                 name ## _v (N),                              \
                                 GNUNET_CONTAINER_MULTIHASHMAPOPTION_REPLACE)); \
          CHECK (name ## _v (N) ==                                            \
                 prefix ## _get (m, KEYARG (name ## _keys[0])));              \
          CHECK (N == prefix ## _size (m));                                   \
          CHECK (GNUNET_OK ==                                                 \
                 prefix ## _put (                                             \
                   m,                                                         \
                   KEYARG (name ## _keys[0]),                                 \
                   name ## _v (N + 1),                                        \
                   GNUNET_CONTAINER_MULTIHASHMAPOPTION_MULTIPLE));            \
          CHECK (GNUNET_OK ==                                                 \
                 prefix ## _put (                                             \
                   m,                                                         \
                   KEYARG (name ## _keys[0]),                                 \
                   name ## _v (N + 2),                                        \
                   GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_FAST));         \
          CHECK (N + 2 == prefix ## _size (m));                               \
          count = 0;                                                          \
          CHECK (3 == prefix ## _get_multiple (m,                             \
                                               KEYARG (name ## _keys[0]),     \
                                               &name ## _multiple_cb,         \
                                               &count));                      \
          CHECK (3 == count);                                                 \
          count = 1;                                                          \
          CHECK (GNUNET_SYSERR ==                                             \
                 prefix ## _get_multiple (m,                                  \
                                          KEYARG (name ## _keys[0]),          \
                                          &name ## _abort_cb,                 \
                                          &count));                           \
          CHECK (GNUNET_YES ==                                                \
                 prefix ## _remove (m,                                        \
                                    KEYARG (name ## _keys[0]),                \
                                    name ## _v (N + 1)));                     \
          CHECK (GNUNET_NO ==                                                 \
                 prefix ## _remove (m,                                        \
                                    KEYARG (name ## _keys[0]),                \
                                    name ## _v (N + 1)));                     \
          CHECK (2 == prefix ## _remove_all (m, KEYARG (name ## _keys[0])));  \
          CHECK (GNUNET_NO ==                                                 \
                 prefix ## _contains (m, KEYARG (name ## _keys[0])));         \
          CHECK (GNUNET_OK ==                                                 \
                 prefix ## _put (                                             \
                   m,                                                         \
                   KEYARG (name ## _keys[0]),                                 \
                   name ## _v (0),                                            \
                   GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_ONLY));         \
          CHECK (N == prefix ## _size (m));                                   \
                                                                              \
          /* iteration visits every entry once, with the right key */         \
          memset (seen, 0, (N + 3) * sizeof (unsigned int));                  \
          CHECK (N == prefix ## _iterate (m, &name ## _seen_cb, seen));       \
          for (unsigned int i = 0; i < N; i++)                                \
          {                                                                   \
            CHECK (1 == seen[i]);                                             \
          }                                                                   \
          count = 10;                                                         \
          CHECK (GNUNET_SYSERR ==                                             \
                 prefix ## _iterate (m, &name ## _abort_cb, &count));         \
          CHECK (0 == count);                                                 \
                                                                              \
          /* the same with an iterator */                                     \
          memset (seen, 0, (N + 3) * sizeof (unsigned int));                  \
          iter = prefix ## _iterator_create (m);                              \
          count = 0;                                                          \
          while (GNUNET_YES == prefix ## _iterator_next (iter, &k, &v))       \
          {                                                                   \
            CHECK (0 == memcmp (&k,                                           \
                                &name ## _keys[value_index (v)],              \
                                sizeof (KeyType)));                           \
            seen[value_index (v)]++;                                          \
            count++;                                                          \
          }                                                                   \
          CHECK (GNUNET_NO == prefix ## _iterator_next (iter, NULL, NULL));   \
          prefix ## _iterator_destroy (iter);                                 \
          CHECK (N == count);                                                 \
          for (unsigned int i = 0; i < N; i++)                                \
          {                                                                   \
            CHECK (1 == seen[i]);                                             \
          }                                                                   \
                                                                              \
          /* removing the current and the next entries while iterating */     \
          CHECK (0 < prefix ## _iterate (m, &name ## _remove_cb, NULL));      \
          CHECK (0 == prefix ## _size (m));                                   \
                                                                              \
          /* removing from a nested get_multiple() */                         \
          name ## _fill ();                                                   \
          CHECK (N == prefix ## _iterate (m, &name ## _nested_cb, NULL));     \
          CHECK (0 == prefix ## _size (m));                                   \
                                                                              \
          /* clearing, also while iterating */                                \
          name ## _fill ();                                                   \
          CHECK (N == prefix ## _clear (m));                                  \
          CHECK (0 == prefix ## _size (m));                                   \
          CHECK (NULL == prefix ## _get (m, KEYARG (name ## _keys[1])));      \
          name ## _fill ();                                                   \
          CHECK (1 == prefix ## _iterate (m, &name ## _clear_cb, NULL));      \
          CHECK (0 == prefix ## _size (m));                                   \
          name ## _fill ();                                                   \
                                                                              \
          prefix ## _destroy (m);                                             \
          name ## _map = NULL;                                                \
          GNUNET_free (name ## _keys);                                        \
          GNUNET_free (seen);                                                 \
        }


DEFINE_MAP_TEST (hashmap,
                 GNUNET_CONTAINER_multihashmap,
                 GNUNET_CONTAINER_MultiHashMap,
                 GNUNET_CONTAINER_MultiHashMapIterator,
                 struct GNUNET_HashCode,
                 void,
                 CREATE_PTR, KEY_PTR, CBKEY_PTR, CBKEYP_PTR)
DEFINE_MAP_TEST (peermap,
                 GNUNET_CONTAINER_multipeermap,
                 GNUNET_CONTAINER_MultiPeerMap,
                 GNUNET_CONTAINER_MultiPeerMapIterator,
                 struct GNUNET_PeerIdentity,
                 void,
                 CREATE_PTR, KEY_PTR, CBKEY_PTR, CBKEYP_PTR)
DEFINE_MAP_TEST (shortmap,
                 GNUNET_CONTAINER_multishortmap,
                 GNUNET_CONTAINER_MultiShortmap,
                 GNUNET_CONTAINER_MultiShortmapIterator,
                 struct GNUNET_ShortHashCode,
                 void,
                 CREATE_PTR, KEY_PTR, CBKEY_PTR, CBKEYP_PTR)
DEFINE_MAP_TEST (uuidmap,
                 GNUNET_CONTAINER_multiuuidmap,
                 GNUNET_CONTAINER_MultiUuidmap,
                 GNUNET_CONTAINER_MultiUuidmapIterator,
                 struct GNUNET_Uuid,
                 void,
                 CREATE_PTR, KEY_PTR, CBKEY_PTR, CBKEYP_PTR)
DEFINE_MAP_TEST (hashmap32,
                 GNUNET_CONTAINER_multihashmap32,
                 GNUNET_CONTAINER_MultiHashMap32,
                 GNUNET_CONTAINER_MultiHashMap32Iterator,
                 uint32_t,
                 void,
                 CREATE_VAL, KEY_VAL, CBKEY_VAL, CBKEYP_VAL)
DEFINE_MAP_TEST (oddmap,
                 test_oddmap,
                 TestOddMap,
                 TestOddMapIterator,
                 struct OddKey,
                 struct TestValue,
                 CREATE_PTR, KEY_PTR, CBKEY_PTR, CBKEYP_PTR)
DEFINE_MAP_TEST (smallmap,
                 test_smallmap,
                 TestSmallMap,
                 TestSmallMapIterator,
                 struct SmallKey,
                 struct TestValue,
                 CREATE_PTR, KEY_PTR, CBKEY_PTR, CBKEYP_PTR)
DEFINE_MAP_TEST (u16map,
                 test_u16map,
                 TestU16Map,
                 TestU16MapIterator,
                 uint16_t,
                 struct TestValue,
                 CREATE_VAL, KEY_VAL, CBKEY_VAL, CBKEYP_VAL)
DEFINE_MAP_TEST (u64map,
                 test_u64map,
                 TestU64Map,
                 TestU64MapIterator,
                 uint64_t,
                 struct TestValue,
                 CREATE_VAL, KEY_VAL, CBKEY_VAL, CBKEYP_VAL)


int
main (int argc,
      char *argv[])
{
  (void) argc;
  (void) argv;
  GNUNET_log_setup ("test-container-multimap",
                    "WARNING",
                    NULL);
  for (unsigned int i = 0; i < N + 3; i++)
    values[i].idx = i;
  for (int do_not_copy_keys = GNUNET_NO;
       do_not_copy_keys <= GNUNET_YES;
       do_not_copy_keys++)
  {
    for (int common_prefix = 0; common_prefix <= 1; common_prefix++)
    {
      for (int unprotected = 0; unprotected <= 1; unprotected++)
      {
        hashmap_check (do_not_copy_keys, common_prefix, unprotected);
        peermap_check (do_not_copy_keys, common_prefix, unprotected);
        shortmap_check (do_not_copy_keys, common_prefix, unprotected);
        uuidmap_check (do_not_copy_keys, common_prefix, unprotected);
        hashmap32_check (do_not_copy_keys, common_prefix, unprotected);
        oddmap_check (do_not_copy_keys, common_prefix, unprotected);
        smallmap_check (do_not_copy_keys, common_prefix, unprotected);
        u16map_check (do_not_copy_keys, common_prefix, unprotected);
        u64map_check (do_not_copy_keys, common_prefix, unprotected);
      }
    }
  }
  if (0 != failures)
  {
    fprintf (stderr,
             "%u checks failed\n",
             failures);
    return 1;
  }
  return 0;
}


/* end of test_container_multimap.c */
