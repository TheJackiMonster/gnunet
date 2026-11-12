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
 * @file util/perf_container_multimap.c
 * @brief measure put, get, iterate and remove for all multi hash maps
 * @author Christian Grothoff
 */
#include "platform.h"
#include "gnunet_util_lib.h"


/**
 * Number of lookups (or iterated entries) per measurement, so that
 * small and large maps are timed over a similar amount of work.
 */
#define OPS (4 * 1024 * 1024)

/**
 * Number of insertions (and removals) per measurement.
 */
#define MOD_OPS (256 * 1024)


/**
 * Sink for lookup results, so that the compiler cannot drop the lookups.
 */
static volatile uintptr_t sink;

/**
 * Value stored in the maps with uint32_t keys.
 */
static int dummy;


/**
 * Current time of the monotonic clock.
 *
 * @return nanoseconds since some fixed point in the past
 */
static uint64_t
now_ns (void)
{
  struct timespec ts;

  GNUNET_assert (0 == clock_gettime (CLOCK_MONOTONIC,
                                     &ts));
  return (uint64_t) ts.tv_sec * 1000000000LLU + (uint64_t) ts.tv_nsec;
}


/**
 * Results of one benchmark, in nanoseconds per operation.
 */
struct Result
{
  /**
   * Insertion of a new key, including the growth of the map from
   * 16 buckets.
   */
  double put;

  /**
   * Lookup of a key that is in the map.
   */
  double get;

  /**
   * Lookup of a key that is not in the map.
   */
  double miss;

  /**
   * Visiting one entry with an iterator.
   */
  double iterate;

  /**
   * Removal of a key-value pair.
   */
  double remove;
};


/**
 * Print one line of results.
 *
 * @param label what was measured
 * @param n number of entries in the map
 * @param r the results
 */
static void
report (const char *label,
        unsigned int n,
        const struct Result *r)
{
  printf ("%-34s n=%7u  put %6.1f  get %5.1f  miss %5.1f"
          "  iterate %5.1f  remove %5.1f  ns/op\n",
          label,
          n,
          r->put,
          r->get,
          r->miss,
          r->iterate,
          r->remove);
}


/**
 * Define a benchmark function bench_PREFIX() for a map with keys
 * passed by pointer, together with the iterator callback it uses.
 *
 * The map is filled and drained repeatedly to time insertion and
 * removal, and timed for hits, misses and iteration when full.  The
 * keys are random, or, to show the effect of hash flooding, only
 * differ after their first 8 bytes.
 *
 * @param prefix function prefix of the map, e.g. GNUNET_CONTAINER_multihashmap
 * @param MapType struct name of the map
 * @param KeyType type of the keys
 */
#define DEFINE_PTRKEY_BENCH(prefix, MapType, KeyType)                         \
        static enum GNUNET_GenericReturnValue                                 \
        count_ ## prefix (void *cls,                                          \
                          const KeyType * key,                                 \
                          void *value)                                        \
        {                                                                     \
          (void) cls;                                                         \
          (void) key;                                                         \
          sink += (uintptr_t) value;                                          \
          return GNUNET_OK;                                                   \
        }                                                                     \
                                                                              \
        static void                                                           \
        bench_ ## prefix (const char *label,                                  \
                          unsigned int n,                                     \
                          struct MapType *(*create)(unsigned int len,         \
                                                    int do_not_copy_keys),    \
                          int do_not_copy_keys,                               \
                          bool same_prefix)                                   \
        {                                                                     \
          struct MapType *m = NULL;                                           \
          KeyType *keys = GNUNET_new_array (n, KeyType);                      \
          KeyType *misses = GNUNET_new_array (n, KeyType);                    \
          unsigned int rounds = GNUNET_MAX (1, OPS / n);                      \
          unsigned int cycles = GNUNET_MAX (1, MOD_OPS / n);                  \
          uint64_t put_ns = 0;                                                \
          uint64_t remove_ns = 0;                                             \
          uint64_t start;                                                     \
          struct Result r;                                                    \
                                                                              \
          GNUNET_CRYPTO_random_block (keys, n * sizeof (KeyType));            \
          GNUNET_CRYPTO_random_block (misses, n * sizeof (KeyType));          \
          if (same_prefix)                                                    \
          {                                                                   \
            for (unsigned int i = 0; i < n; i++)                              \
            {                                                                 \
              memset (&keys[i], 0, sizeof (uint64_t));                        \
              memset (&misses[i], 0, sizeof (uint64_t));                      \
            }                                                                 \
          }                                                                   \
          for (unsigned int c = 0; c < cycles; c++)                           \
          {                                                                   \
            if (NULL != m)                                                    \
            {                                                                 \
              start = now_ns ();                                              \
              for (unsigned int i = 0; i < n; i++)                            \
              {                                                               \
                GNUNET_assert (GNUNET_YES ==                                  \
                               prefix ## _remove (m, &keys[i], &keys[i]));    \
              }                                                               \
              remove_ns += now_ns () - start;                                 \
              GNUNET_assert (0 == prefix ## _size (m));                       \
              prefix ## _destroy (m);                                         \
            }                                                                 \
            start = now_ns ();                                                \
            m = create (16, do_not_copy_keys);                                \
            for (unsigned int i = 0; i < n; i++)                              \
            {                                                                 \
              (void) prefix ## _put (                                         \
                m,                                                            \
                &keys[i],                                                     \
                &keys[i],                                                     \
                GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_FAST);             \
            }                                                                 \
            put_ns += now_ns () - start;                                      \
          }                                                                   \
          r.put = (double) put_ns / ((double) cycles * n);                    \
          r.remove = (cycles > 1)                                             \
                     ? (double) remove_ns / ((double) (cycles - 1) * n)       \
                     : 0.0;                                                   \
          start = now_ns ();                                                  \
          for (unsigned int k = 0; k < rounds; k++)                           \
          {                                                                   \
            for (unsigned int i = 0; i < n; i++)                              \
            {                                                                 \
              sink += (uintptr_t) prefix ## _get (m, &keys[i]);               \
            }                                                                 \
          }                                                                   \
          r.get = (double) (now_ns () - start) / ((double) rounds * n);       \
          start = now_ns ();                                                  \
          for (unsigned int k = 0; k < rounds; k++)                           \
          {                                                                   \
            for (unsigned int i = 0; i < n; i++)                              \
            {                                                                 \
              sink += (uintptr_t) prefix ## _get (m, &misses[i]);             \
            }                                                                 \
          }                                                                   \
          r.miss = (double) (now_ns () - start) / ((double) rounds * n);      \
          start = now_ns ();                                                  \
          for (unsigned int k = 0; k < rounds; k++)                           \
          {                                                                   \
            (void) prefix ## _iterate (m, &count_ ## prefix, NULL);           \
          }                                                                   \
          r.iterate = (double) (now_ns () - start) / ((double) rounds * n);   \
          if (1 == cycles)                                                    \
          {                                                                   \
            start = now_ns ();                                                \
            for (unsigned int i = 0; i < n; i++)                              \
            {                                                                 \
              GNUNET_assert (GNUNET_YES ==                                    \
                             prefix ## _remove (m, &keys[i], &keys[i]));      \
            }                                                                 \
            r.remove = (double) (now_ns () - start) / n;                      \
          }                                                                   \
          prefix ## _destroy (m);                                             \
          report (label, n, &r);                                              \
          GNUNET_free (keys);                                                 \
          GNUNET_free (misses);                                               \
        }


DEFINE_PTRKEY_BENCH (GNUNET_CONTAINER_multihashmap,
                     GNUNET_CONTAINER_MultiHashMap,
                     struct GNUNET_HashCode)
DEFINE_PTRKEY_BENCH (GNUNET_CONTAINER_multipeermap,
                     GNUNET_CONTAINER_MultiPeerMap,
                     struct GNUNET_PeerIdentity)
DEFINE_PTRKEY_BENCH (GNUNET_CONTAINER_multishortmap,
                     GNUNET_CONTAINER_MultiShortmap,
                     struct GNUNET_ShortHashCode)
DEFINE_PTRKEY_BENCH (GNUNET_CONTAINER_multiuuidmap,
                     GNUNET_CONTAINER_MultiUuidmap,
                     struct GNUNET_Uuid)


/**
 * Iterator for the map with uint32_t keys that does nothing but continue.
 *
 * @param cls unused
 * @param key unused
 * @param value added to #sink
 * @return #GNUNET_OK
 */
static enum GNUNET_GenericReturnValue
count32_cb (void *cls,
            uint32_t key,
            void *value)
{
  (void) cls;
  (void) key;
  sink += (uintptr_t) value;
  return GNUNET_OK;
}


/**
 * Benchmark the map with uint32_t keys.  The keys are sequential,
 * like the locally assigned identifiers such maps are mostly used for.
 *
 * @param label name to print
 * @param n number of entries
 * @param create function to create the map with
 */
static void
bench_hashmap32 (const char *label,
                 unsigned int n,
                 struct GNUNET_CONTAINER_MultiHashMap32 *(*create)(
                   unsigned int len))
{
  struct GNUNET_CONTAINER_MultiHashMap32 *m = NULL;
  unsigned int rounds = GNUNET_MAX (1, OPS / n);
  unsigned int cycles = GNUNET_MAX (1, MOD_OPS / n);
  uint64_t put_ns = 0;
  uint64_t remove_ns = 0;
  uint64_t start;
  struct Result r;

  for (unsigned int c = 0; c < cycles; c++)
  {
    if (NULL != m)
    {
      start = now_ns ();
      for (unsigned int i = 0; i < n; i++)
        GNUNET_assert (GNUNET_YES ==
                       GNUNET_CONTAINER_multihashmap32_remove (m,
                                                               i,
                                                               &dummy));
      remove_ns += now_ns () - start;
      GNUNET_CONTAINER_multihashmap32_destroy (m);
    }
    start = now_ns ();
    m = create (16);
    for (unsigned int i = 0; i < n; i++)
      (void) GNUNET_CONTAINER_multihashmap32_put (
        m,
        i,
        &dummy,
        GNUNET_CONTAINER_MULTIHASHMAPOPTION_UNIQUE_FAST);
    put_ns += now_ns () - start;
  }
  r.put = (double) put_ns / ((double) cycles * n);
  r.remove = (cycles > 1)
             ? (double) remove_ns / ((double) (cycles - 1) * n)
             : 0.0;
  start = now_ns ();
  for (unsigned int k = 0; k < rounds; k++)
    for (unsigned int i = 0; i < n; i++)
      sink += (uintptr_t) GNUNET_CONTAINER_multihashmap32_get (m, i);
  r.get = (double) (now_ns () - start) / ((double) rounds * n);
  start = now_ns ();
  for (unsigned int k = 0; k < rounds; k++)
    for (unsigned int i = 0; i < n; i++)
      sink += (uintptr_t) GNUNET_CONTAINER_multihashmap32_get (m, n + i);
  r.miss = (double) (now_ns () - start) / ((double) rounds * n);
  start = now_ns ();
  for (unsigned int k = 0; k < rounds; k++)
    (void) GNUNET_CONTAINER_multihashmap32_iterate (m,
                                                    &count32_cb,
                                                    NULL);
  r.iterate = (double) (now_ns () - start) / ((double) rounds * n);
  if (1 == cycles)
  {
    start = now_ns ();
    for (unsigned int i = 0; i < n; i++)
      GNUNET_assert (GNUNET_YES ==
                     GNUNET_CONTAINER_multihashmap32_remove (m,
                                                             i,
                                                             &dummy));
    r.remove = (double) (now_ns () - start) / n;
  }
  GNUNET_CONTAINER_multihashmap32_destroy (m);
  report (label, n, &r);
}


int
main (int argc,
      char *argv[])
{
  static const unsigned int sizes[] = { 64, 4096, 256 * 1024 };

  (void) argc;
  (void) argv;
  GNUNET_log_setup ("perf-container-multimap",
                    "WARNING",
                    NULL);
  for (unsigned int s = 0; s < sizeof (sizes) / sizeof (sizes[0]); s++)
  {
    unsigned int n = sizes[s];

    bench_GNUNET_CONTAINER_multihashmap (
      "hashmap (64 B, copied)",
      n,
      &GNUNET_CONTAINER_multihashmap_create,
      GNUNET_NO,
      false);
    bench_GNUNET_CONTAINER_multihashmap (
      "hashmap (64 B, not copied)",
      n,
      &GNUNET_CONTAINER_multihashmap_create,
      GNUNET_YES,
      false);
    bench_GNUNET_CONTAINER_multihashmap (
      "hashmap (64 B, copied, unprot.)",
      n,
      &GNUNET_CONTAINER_multihashmap_create_unprotected,
      GNUNET_NO,
      false);
    bench_GNUNET_CONTAINER_multipeermap (
      "peermap (32 B, copied)",
      n,
      &GNUNET_CONTAINER_multipeermap_create,
      GNUNET_NO,
      false);
    bench_GNUNET_CONTAINER_multipeermap (
      "peermap (32 B, copied, unprot.)",
      n,
      &GNUNET_CONTAINER_multipeermap_create_unprotected,
      GNUNET_NO,
      false);
    bench_GNUNET_CONTAINER_multishortmap (
      "shortmap (32 B, copied)",
      n,
      &GNUNET_CONTAINER_multishortmap_create,
      GNUNET_NO,
      false);
    bench_GNUNET_CONTAINER_multiuuidmap (
      "uuidmap (16 B, copied)",
      n,
      &GNUNET_CONTAINER_multiuuidmap_create,
      GNUNET_NO,
      false);
    bench_hashmap32 (
      "hashmap32 (sequential keys)",
      n,
      &GNUNET_CONTAINER_multihashmap32_create);
    bench_hashmap32 (
      "hashmap32 (sequential, unprot.)",
      n,
      &GNUNET_CONTAINER_multihashmap32_create_unprotected);
  }
  /* What hash flooding does: keys that only differ after their first
     8 bytes all go into one bucket of an unprotected map. */
  bench_GNUNET_CONTAINER_multihashmap (
    "hashmap, flooded",
    256,
    &GNUNET_CONTAINER_multihashmap_create,
    GNUNET_NO,
    true);
  bench_GNUNET_CONTAINER_multihashmap (
    "hashmap, flooded, unprot.",
    256,
    &GNUNET_CONTAINER_multihashmap_create_unprotected,
    GNUNET_NO,
    true);
  return 0;
}


/* end of perf_container_multimap.c */
