/*
     This file is part of GNUnet.
     Copyright (C) 2001-2013, 2018 GNUnet e.V.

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
 * @file util/time.c
 * @author Christian Grothoff
 * @brief functions for handling time and time arithmetic
 */

#include "platform.h"
#include "gnunet_util_lib.h"
#if __STDC_NO_ATOMICS__
#define ATOMIC
#else
#ifdef HAVE_STDATOMIC_H
#include <stdatomic.h>
#define ATOMIC _Atomic
#else
#define __STDC_NO_ATOMICS__ 1
#define ATOMIC
#endif
#endif

#define LOG(kind, ...) GNUNET_log_from (kind, "util-time", __VA_ARGS__)

/**
 * Variable used to simulate clock skew.  Used for testing, never in production.
 */
static long long timestamp_offset;

void
GNUNET_TIME_set_offset (long long offset)
{
  timestamp_offset = offset;
}


long long
GNUNET_TIME_get_offset ()
{
  return timestamp_offset;
}


bool
GNUNET_TIME_absolute_approx_eq (struct GNUNET_TIME_Absolute a1,
                                struct GNUNET_TIME_Absolute a2,
                                struct GNUNET_TIME_Relative t)
{
  struct GNUNET_TIME_Relative delta;

  delta = GNUNET_TIME_relative_min (
    GNUNET_TIME_absolute_get_difference (a1, a2),
    GNUNET_TIME_absolute_get_difference (a2, a1));
  return GNUNET_TIME_relative_cmp (delta,
                                   <=,
                                   t);
}


struct GNUNET_TIME_Timestamp
GNUNET_TIME_absolute_to_timestamp (struct GNUNET_TIME_Absolute at)
{
  struct GNUNET_TIME_Timestamp ts;

  if (GNUNET_TIME_absolute_is_never (at))
    return GNUNET_TIME_UNIT_FOREVER_TS;
  ts.abs_time.abs_value_us = at.abs_value_us - at.abs_value_us % 1000000;
  return ts;
}


struct GNUNET_TIME_TimestampNBO
GNUNET_TIME_timestamp_hton (struct GNUNET_TIME_Timestamp t)
{
  struct GNUNET_TIME_TimestampNBO tn;

  tn.abs_time_nbo = GNUNET_TIME_absolute_hton (t.abs_time);
  return tn;
}


struct GNUNET_TIME_Timestamp
GNUNET_TIME_timestamp_ntoh (struct GNUNET_TIME_TimestampNBO tn)
{
  struct GNUNET_TIME_Timestamp t;

  t.abs_time = GNUNET_TIME_absolute_ntoh (tn.abs_time_nbo);
  return t;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_get ()
{
  struct GNUNET_TIME_Absolute ret;
  struct timeval tv;

  gettimeofday (&tv, NULL);
  ret.abs_value_us = (uint64_t) (((uint64_t) tv.tv_sec * 1000LL * 1000LL)
                                 + ((uint64_t) tv.tv_usec))
                     + timestamp_offset;
  return ret;
}


struct GNUNET_TIME_Timestamp
GNUNET_TIME_timestamp_get ()
{
  return GNUNET_TIME_absolute_to_timestamp (
    GNUNET_TIME_absolute_get ());
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_get_zero_ ()
{
  static struct GNUNET_TIME_Relative zero;

  return zero;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_get_zero_ ()
{
  static struct GNUNET_TIME_Absolute zero;

  return zero;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_get_unit_ ()
{
  static struct GNUNET_TIME_Relative one = { 1 };

  return one;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_get_millisecond_ ()
{
  static struct GNUNET_TIME_Relative one = { 1000 };

  return one;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_get_second_ ()
{
  static struct GNUNET_TIME_Relative one = { 1000 * 1000LL };

  return one;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_get_minute_ ()
{
  static struct GNUNET_TIME_Relative one = { 60 * 1000 * 1000LL };

  return one;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_get_hour_ ()
{
  static struct GNUNET_TIME_Relative one = { 60 * 60 * 1000 * 1000LL };

  return one;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_get_forever_ ()
{
  static struct GNUNET_TIME_Relative forever = { UINT64_MAX };

  return forever;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_get_forever_ ()
{
  static struct GNUNET_TIME_Absolute forever = { UINT64_MAX };

  return forever;
}


const char *
GNUNET_TIME_timestamp2s (struct GNUNET_TIME_Timestamp ts)
{
  static GNUNET_THREAD_LOCAL char buf[255];
  time_t tt;
  struct tm *tp;

  if (GNUNET_TIME_absolute_is_never (ts.abs_time))
    return "never";
  tt = ts.abs_time.abs_value_us / 1000LL / 1000LL;
  tp = localtime (&tt);
  /* This is hacky, but i don't know a way to detect libc character encoding.
   * Just expect utf8 from glibc these days.
   * As for msvcrt, use the wide variant, which always returns utf16
   * (otherwise we'd have to detect current codepage or use W32API character
   * set conversion routines to convert to UTF8).
   */
  strftime (buf,
            sizeof(buf),
            "%a %b %d %H:%M:%S %Y",
            tp);
  return buf;
}


const char *
GNUNET_TIME_absolute2s (struct GNUNET_TIME_Absolute t)
{
  static GNUNET_THREAD_LOCAL char buf[255];
  time_t tt;
  struct tm *tp;

  if (GNUNET_TIME_absolute_is_never (t))
    return "never";
  tt = t.abs_value_us / 1000LL / 1000LL;
  tp = localtime (&tt);
  /* This is hacky, but i don't know a way to detect libc character encoding.
   * Just expect utf8 from glibc these days.
   * As for msvcrt, use the wide variant, which always returns utf16
   * (otherwise we'd have to detect current codepage or use W32API character
   * set conversion routines to convert to UTF8).
   */
  strftime (buf,
            sizeof(buf),
            "%a %b %d %H:%M:%S %Y",
            tp);
  return buf;
}


const char *
GNUNET_TIME_relative2s (struct GNUNET_TIME_Relative delta,
                        bool do_round)
{
  static GNUNET_THREAD_LOCAL char buf[128];
  const char *unit = /* time unit */ "µs";
  uint64_t dval = delta.rel_value_us;

  if (GNUNET_TIME_relative_is_forever (delta))
    return "forever";
  if (0 == delta.rel_value_us)
    return "0 ms";
  if ( ((GNUNET_YES == do_round) &&
        (dval > 5 * 1000)) ||
       (0 == (dval % 1000)))
  {
    dval = dval / 1000;
    unit = /* time unit */ "ms";
    if (((GNUNET_YES == do_round) && (dval > 5 * 1000)) || (0 == (dval % 1000)))
    {
      dval = dval / 1000;
      unit = /* time unit */ "s";
      if (((GNUNET_YES == do_round) && (dval > 5 * 60)) || (0 == (dval % 60)))
      {
        dval = dval / 60;
        unit = /* time unit */ "m";
        if (((GNUNET_YES == do_round) && (dval > 5 * 60)) || (0 == (dval % 60)))
        {
          dval = dval / 60;
          unit = /* time unit */ "h";
          if (((GNUNET_YES == do_round) && (dval > 5 * 24)) ||
              (0 == (dval % 24)))
          {
            dval = dval / 24;
            if (1 == dval)
              unit = /* time unit */ "day";
            else
              unit = /* time unit */ "days";
          }
        }
      }
    }
  }
  GNUNET_snprintf (buf,
                   sizeof(buf),
                   "%llu %s",
                   (unsigned long long) dval,
                   unit);
  return buf;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_relative_to_absolute (struct GNUNET_TIME_Relative rel)
{
  struct GNUNET_TIME_Absolute ret;
  struct GNUNET_TIME_Absolute now;

  if (GNUNET_TIME_relative_is_forever (rel))
    return GNUNET_TIME_UNIT_FOREVER_ABS;
  now = GNUNET_TIME_absolute_get ();

  if (rel.rel_value_us + now.abs_value_us < rel.rel_value_us)
  {
    GNUNET_break (0);  /* overflow... */
    return GNUNET_TIME_UNIT_FOREVER_ABS;
  }
  ret.abs_value_us = rel.rel_value_us + now.abs_value_us;
  return ret;
}


struct GNUNET_TIME_Timestamp
GNUNET_TIME_relative_to_timestamp (struct GNUNET_TIME_Relative rel)
{
  return GNUNET_TIME_absolute_to_timestamp (
    GNUNET_TIME_relative_to_absolute (rel));
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_min (struct GNUNET_TIME_Relative t1,
                          struct GNUNET_TIME_Relative t2)
{
  return (t1.rel_value_us < t2.rel_value_us) ? t1 : t2;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_max (struct GNUNET_TIME_Relative t1,
                          struct GNUNET_TIME_Relative t2)
{
  return (t1.rel_value_us > t2.rel_value_us) ? t1 : t2;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_min (struct GNUNET_TIME_Absolute t1,
                          struct GNUNET_TIME_Absolute t2)
{
  return (t1.abs_value_us < t2.abs_value_us) ? t1 : t2;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_max (struct GNUNET_TIME_Absolute t1,
                          struct GNUNET_TIME_Absolute t2)
{
  return (t1.abs_value_us > t2.abs_value_us) ? t1 : t2;
}


struct GNUNET_TIME_Timestamp
GNUNET_TIME_timestamp_max (struct GNUNET_TIME_Timestamp t1,
                           struct GNUNET_TIME_Timestamp t2)
{
  return (t1.abs_time.abs_value_us > t2.abs_time.abs_value_us) ? t1 : t2;
}


struct GNUNET_TIME_Timestamp
GNUNET_TIME_timestamp_min (struct GNUNET_TIME_Timestamp t1,
                           struct GNUNET_TIME_Timestamp t2)
{
  return (t1.abs_time.abs_value_us < t2.abs_time.abs_value_us) ? t1 : t2;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_round_down (struct GNUNET_TIME_Absolute at,
                                 struct GNUNET_TIME_Relative rt)
{
  struct GNUNET_TIME_Absolute ret;

  GNUNET_assert (! GNUNET_TIME_relative_is_zero (rt));
  ret.abs_value_us
    = at.abs_value_us
      - at.abs_value_us % rt.rel_value_us;
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_absolute_get_remaining (struct GNUNET_TIME_Absolute future)
{
  struct GNUNET_TIME_Relative ret;
  struct GNUNET_TIME_Absolute now;

  if (GNUNET_TIME_absolute_is_never (future))
    return GNUNET_TIME_UNIT_FOREVER_REL;
  now = GNUNET_TIME_absolute_get ();

  if (now.abs_value_us > future.abs_value_us)
    return GNUNET_TIME_UNIT_ZERO;
  ret.rel_value_us = future.abs_value_us - now.abs_value_us;
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_absolute_get_difference (struct GNUNET_TIME_Absolute start,
                                     struct GNUNET_TIME_Absolute end)
{
  struct GNUNET_TIME_Relative ret;

  if (GNUNET_TIME_absolute_is_never (end))
    return GNUNET_TIME_UNIT_FOREVER_REL;
  if (end.abs_value_us < start.abs_value_us)
    return GNUNET_TIME_UNIT_ZERO;
  ret.rel_value_us = end.abs_value_us - start.abs_value_us;
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_absolute_get_duration (struct GNUNET_TIME_Absolute whence)
{
  struct GNUNET_TIME_Absolute now;
  struct GNUNET_TIME_Relative ret;

  now = GNUNET_TIME_absolute_get ();
  if (whence.abs_value_us > now.abs_value_us)
    return GNUNET_TIME_UNIT_ZERO;
  ret.rel_value_us = now.abs_value_us - whence.abs_value_us;
  return ret;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_add (struct GNUNET_TIME_Absolute start,
                          struct GNUNET_TIME_Relative duration)
{
  struct GNUNET_TIME_Absolute ret;

  if (GNUNET_TIME_absolute_is_never (start) ||
      GNUNET_TIME_relative_is_forever (duration))
    return GNUNET_TIME_UNIT_FOREVER_ABS;
  if (start.abs_value_us + duration.rel_value_us < start.abs_value_us)
  {
    GNUNET_break (0);
    return GNUNET_TIME_UNIT_FOREVER_ABS;
  }
  ret.abs_value_us = start.abs_value_us + duration.rel_value_us;
  return ret;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_subtract (struct GNUNET_TIME_Absolute start,
                               struct GNUNET_TIME_Relative duration)
{
  struct GNUNET_TIME_Absolute ret;

  if (start.abs_value_us <= duration.rel_value_us)
    return GNUNET_TIME_UNIT_ZERO_ABS;
  if (GNUNET_TIME_absolute_is_never (start))
    return GNUNET_TIME_UNIT_FOREVER_ABS;
  ret.abs_value_us = start.abs_value_us - duration.rel_value_us;
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_multiply (struct GNUNET_TIME_Relative rel,
                               unsigned long long factor)
{
  struct GNUNET_TIME_Relative ret;

  if (0 == factor)
    return GNUNET_TIME_UNIT_ZERO;
  if (GNUNET_TIME_relative_is_forever (rel))
    return GNUNET_TIME_UNIT_FOREVER_REL;
  ret.rel_value_us = rel.rel_value_us * factor;
  if (ret.rel_value_us / factor != rel.rel_value_us)
  {
    GNUNET_break (0);
    return GNUNET_TIME_UNIT_FOREVER_REL;
  }
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_multiply_double (struct GNUNET_TIME_Relative rel,
                                      double factor)
{
  struct GNUNET_TIME_Relative out;
  double m;

  GNUNET_assert (0.0 <= factor);
  if (0.0 >= factor)
    return GNUNET_TIME_UNIT_ZERO;
  if (GNUNET_TIME_relative_is_forever (rel))
    return GNUNET_TIME_UNIT_FOREVER_REL;
  m = ((double) rel.rel_value_us) * factor;
  if (m >= (double) (GNUNET_TIME_UNIT_FOREVER_REL).rel_value_us)
  {
    GNUNET_break (0);
    return GNUNET_TIME_UNIT_FOREVER_REL;
  }
  out.rel_value_us = (uint64_t) m;
  return out;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_saturating_multiply (struct GNUNET_TIME_Relative rel,
                                          unsigned long long factor)
{
  struct GNUNET_TIME_Relative ret;

  if (0 == factor)
    return GNUNET_TIME_UNIT_ZERO;
  if (GNUNET_TIME_relative_is_forever (rel))
    return GNUNET_TIME_UNIT_FOREVER_REL;
  ret.rel_value_us = rel.rel_value_us * factor;
  if (ret.rel_value_us / factor != rel.rel_value_us)
  {
    return GNUNET_TIME_UNIT_FOREVER_REL;
  }
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_divide (struct GNUNET_TIME_Relative rel,
                             unsigned long long factor)
{
  struct GNUNET_TIME_Relative ret;

  if ((0 == factor) ||
      (GNUNET_TIME_relative_is_forever (rel)))
    return GNUNET_TIME_UNIT_FOREVER_REL;
  ret.rel_value_us = rel.rel_value_us / factor;
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_calculate_eta (struct GNUNET_TIME_Absolute start,
                           uint64_t finished,
                           uint64_t total)
{
  struct GNUNET_TIME_Relative due;
  double exp;
  struct GNUNET_TIME_Relative ret;

  GNUNET_break (finished <= total);
  if (finished >= total)
    return GNUNET_TIME_UNIT_ZERO;
  if (0 == finished)
    return GNUNET_TIME_UNIT_FOREVER_REL;
  due = GNUNET_TIME_absolute_get_duration (start);
  exp = ((double) due.rel_value_us) * ((double) total) / ((double) finished);
  ret.rel_value_us = ((uint64_t) exp) - due.rel_value_us;
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_add (struct GNUNET_TIME_Relative a1,
                          struct GNUNET_TIME_Relative a2)
{
  struct GNUNET_TIME_Relative ret;

  if ((a1.rel_value_us == UINT64_MAX) || (a2.rel_value_us == UINT64_MAX))
    return GNUNET_TIME_UNIT_FOREVER_REL;
  if (a1.rel_value_us + a2.rel_value_us < a1.rel_value_us)
  {
    GNUNET_break (0);
    return GNUNET_TIME_UNIT_FOREVER_REL;
  }
  ret.rel_value_us = a1.rel_value_us + a2.rel_value_us;
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_subtract (struct GNUNET_TIME_Relative a1,
                               struct GNUNET_TIME_Relative a2)
{
  struct GNUNET_TIME_Relative ret;

  if (a2.rel_value_us >= a1.rel_value_us)
    return GNUNET_TIME_UNIT_ZERO;
  if (a1.rel_value_us == UINT64_MAX)
    return GNUNET_TIME_UNIT_FOREVER_REL;
  ret.rel_value_us = a1.rel_value_us - a2.rel_value_us;
  return ret;
}


struct GNUNET_TIME_RelativeNBO
GNUNET_TIME_relative_hton (struct GNUNET_TIME_Relative a)
{
  struct GNUNET_TIME_RelativeNBO ret;

  ret.rel_value_us__ = GNUNET_htonll (a.rel_value_us);
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_relative_ntoh (struct GNUNET_TIME_RelativeNBO a)
{
  struct GNUNET_TIME_Relative ret;

  ret.rel_value_us = GNUNET_ntohll (a.rel_value_us__);
  return ret;
}


struct GNUNET_TIME_AbsoluteNBO
GNUNET_TIME_absolute_hton (struct GNUNET_TIME_Absolute a)
{
  struct GNUNET_TIME_AbsoluteNBO ret;

  ret.abs_value_us__ = GNUNET_htonll (a.abs_value_us);
  return ret;
}


bool
GNUNET_TIME_absolute_is_never (struct GNUNET_TIME_Absolute abs)
{
  return GNUNET_TIME_UNIT_FOREVER_ABS.abs_value_us == abs.abs_value_us;
}


bool
GNUNET_TIME_relative_is_forever (struct GNUNET_TIME_Relative rel)
{
  return GNUNET_TIME_UNIT_FOREVER_REL.rel_value_us == rel.rel_value_us;
}


bool
GNUNET_TIME_relative_is_zero (struct GNUNET_TIME_Relative rel)
{
  return 0 == rel.rel_value_us;
}


bool
GNUNET_TIME_absolute_is_past (struct GNUNET_TIME_Absolute abs)
{
  struct GNUNET_TIME_Absolute now;

  now = GNUNET_TIME_absolute_get ();
  return abs.abs_value_us < now.abs_value_us;
}


bool
GNUNET_TIME_absolute_is_future (struct GNUNET_TIME_Absolute abs)
{
  struct GNUNET_TIME_Absolute now;

  now = GNUNET_TIME_absolute_get ();
  return abs.abs_value_us > now.abs_value_us;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_from_ms (uint64_t ms_after_epoch)
{
  struct GNUNET_TIME_Absolute ret;

  ret.abs_value_us = GNUNET_TIME_UNIT_MILLISECONDS.rel_value_us
                     * ms_after_epoch;
  if (ret.abs_value_us / GNUNET_TIME_UNIT_MILLISECONDS.rel_value_us !=
      ms_after_epoch)
    ret = GNUNET_TIME_UNIT_FOREVER_ABS;
  return ret;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_from_s (uint64_t s_after_epoch)
{
  struct GNUNET_TIME_Absolute ret;

  ret.abs_value_us = GNUNET_TIME_UNIT_SECONDS.rel_value_us * s_after_epoch;
  if (ret.abs_value_us / GNUNET_TIME_UNIT_SECONDS.rel_value_us !=
      s_after_epoch)
    ret = GNUNET_TIME_UNIT_FOREVER_ABS;
  return ret;
}


struct GNUNET_TIME_Timestamp
GNUNET_TIME_timestamp_from_s (uint64_t s_after_epoch)
{
  struct GNUNET_TIME_Timestamp ret;

  ret.abs_time.abs_value_us
    = GNUNET_TIME_UNIT_SECONDS.rel_value_us * s_after_epoch;
  if (ret.abs_time.abs_value_us / GNUNET_TIME_UNIT_SECONDS.rel_value_us
      != s_after_epoch)
    ret = GNUNET_TIME_UNIT_FOREVER_TS;
  return ret;
}


uint64_t
GNUNET_TIME_timestamp_to_s (struct GNUNET_TIME_Timestamp ts)
{
  if (GNUNET_TIME_absolute_is_never (ts.abs_time))
    return UINT64_MAX;
  return ts.abs_time.abs_value_us / GNUNET_TIME_UNIT_SECONDS.rel_value_us;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_ntoh (struct GNUNET_TIME_AbsoluteNBO a)
{
  struct GNUNET_TIME_Absolute ret;

  ret.abs_value_us = GNUNET_ntohll (a.abs_value_us__);
  return ret;
}


unsigned int
GNUNET_TIME_get_current_year ()
{
  time_t tp;
  struct tm *t;

  tp = time (NULL);
  t = gmtime (&tp);
  if (t == NULL)
    return 0;
  return t->tm_year + 1900;
}


unsigned int
GNUNET_TIME_time_to_year (struct GNUNET_TIME_Absolute at)
{
  struct tm *t;
  time_t tp;

  tp = at.abs_value_us / 1000LL / 1000LL; /* microseconds to seconds */
  t = gmtime (&tp);
  if (t == NULL)
    return 0;
  return t->tm_year + 1900;
}


#ifndef HAVE_TIMEGM
/**
 * As suggested in the timegm() man page.
 */
static time_t
my_timegm (struct tm *tm)
{
  time_t ret;
  char *tz;

  tz = getenv ("TZ");
  setenv ("TZ", "", 1);
  tzset ();
  ret = mktime (tm);
  if (tz)
    setenv ("TZ", tz, 1);
  else
    unsetenv ("TZ");
  tzset ();
  return ret;
}


#endif


struct GNUNET_TIME_Absolute
GNUNET_TIME_year_to_time (unsigned int year)
{
  struct GNUNET_TIME_Absolute ret;
  time_t tp;
  struct tm t;

  memset (&t, 0, sizeof(t));
  if (year < 1900)
  {
    GNUNET_break (0);
    return GNUNET_TIME_absolute_get ();  /* now */
  }
  t.tm_year = year - 1900;
  t.tm_mday = 1;
  t.tm_mon = 0;
  t.tm_wday = 1;
  t.tm_yday = 1;
#ifndef HAVE_TIMEGM
  tp = my_timegm (&t);
#else
  tp = timegm (&t);
#endif
  GNUNET_break (tp != (time_t) -1);
  ret.abs_value_us = tp * 1000LL * 1000LL; /* seconds to microseconds */
  return ret;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_randomized_backoff (struct GNUNET_TIME_Relative rt,
                                struct GNUNET_TIME_Relative threshold)
{
  double r = (rand () % 500) / 1000.0;
  struct GNUNET_TIME_Relative t;

  t = GNUNET_TIME_relative_multiply_double (
    GNUNET_TIME_relative_max (GNUNET_TIME_UNIT_MILLISECONDS, rt),
    2 + r);
  return GNUNET_TIME_relative_min (threshold, t);
}


bool
GNUNET_TIME_absolute_is_zero (struct GNUNET_TIME_Absolute abs)
{
  return 0 == abs.abs_value_us;
}


struct GNUNET_TIME_Relative
GNUNET_TIME_randomize (struct GNUNET_TIME_Relative r)
{
  double d = ((rand () % 1001) + 500) / 1000.0;

  return GNUNET_TIME_relative_multiply_double (r, d);
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_absolute_get_monotonic (
  const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  static const struct GNUNET_CONFIGURATION_Handle *last_cfg;
  static struct GNUNET_TIME_Absolute last_time;
  static struct GNUNET_DISK_MapHandle *map_handle;
  static ATOMIC volatile uint64_t *map;
  struct GNUNET_TIME_Absolute now;

  now = GNUNET_TIME_absolute_get ();
  if (last_cfg != cfg)
  {
    char *filename;

    if (NULL != map_handle)
    {
      GNUNET_DISK_file_unmap (map_handle);
      map_handle = NULL;
    }
    map = NULL;

    last_cfg = cfg;
    if ((NULL != cfg) &&
        (GNUNET_OK ==
         GNUNET_CONFIGURATION_get_value_filename (cfg,
                                                  "util",
                                                  "MONOTONIC_TIME_FILENAME",
                                                  &filename)))
    {
      struct GNUNET_DISK_FileHandle *fh;

      fh = GNUNET_DISK_file_open (filename,
                                  GNUNET_DISK_OPEN_READWRITE
                                  | GNUNET_DISK_OPEN_CREATE,
                                  GNUNET_DISK_PERM_USER_WRITE
                                  | GNUNET_DISK_PERM_GROUP_WRITE
                                  | GNUNET_DISK_PERM_USER_READ
                                  | GNUNET_DISK_PERM_GROUP_READ);
      if (NULL == fh)
      {
        GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                    _ ("Failed to map `%s', cannot assure monotonic time!\n"),
                    filename);
      }
      else
      {
        off_t size;

        size = 0;
        GNUNET_break (GNUNET_OK == GNUNET_DISK_file_handle_size (fh, &size));
        if (size < (off_t) sizeof(*map))
        {
          struct GNUNET_TIME_AbsoluteNBO o;

          o = GNUNET_TIME_absolute_hton (now);
          if (sizeof(o) != GNUNET_DISK_file_write (fh, &o, sizeof(o)))
            size = 0;
          else
            size = sizeof(o);
        }
        if (size == sizeof(*map))
        {
          map = GNUNET_DISK_file_map (fh,
                                      &map_handle,
                                      GNUNET_DISK_MAP_TYPE_READWRITE,
                                      sizeof(*map));
          if (NULL == map)
            GNUNET_log (GNUNET_ERROR_TYPE_WARNING,
                        _ (
                          "Failed to map `%s', cannot assure monotonic time!\n")
                        ,
                        filename);
        }
        else
        {
          GNUNET_log (
            GNUNET_ERROR_TYPE_WARNING,
            _ (
              "Failed to setup monotonic time file `%s', cannot assure monotonic time!\n"),
            filename);
        }
      }
      GNUNET_DISK_file_close (fh);
      GNUNET_free (filename);
    }
  }
  if (NULL != map)
  {
    struct GNUNET_TIME_AbsoluteNBO mt;

#if __STDC_NO_ATOMICS__
#if __GNUC__
    mt.abs_value_us__ = __sync_fetch_and_or (map, 0);
#else
    mt.abs_value_us__ = *map;   /* godspeed, pray this is atomic */
#endif
#else
    mt.abs_value_us__ = atomic_load (map);
#endif
    last_time =
      GNUNET_TIME_absolute_max (GNUNET_TIME_absolute_ntoh (mt), last_time);
  }
  if (now.abs_value_us <= last_time.abs_value_us)
    now.abs_value_us = last_time.abs_value_us + 1;
  last_time = now;
  if (NULL != map)
  {
    uint64_t val = GNUNET_TIME_absolute_hton (now).abs_value_us__;
#if __STDC_NO_ATOMICS__
#if __GNUC__
    (void) __sync_lock_test_and_set (map, val);
#else
    *map = val;   /* godspeed, pray this is atomic */
#endif
#else
    atomic_store (map, val);
#endif
  }
  return now;
}


/**
 * Convert @a seconds since the Epoch to broken-down time.
 *
 * @param seconds time to convert
 * @param[out] tm set to the broken-down time
 * @param utc true to break @a seconds down in UTC,
 *        false to use the local time zone
 * @return @a tm on success, NULL on error
 */
static struct tm *
time_to_tm (const time_t *seconds,
            struct tm *tm,
            bool utc)
{
  return utc
         ? gmtime_r (seconds,
                     tm)
         : localtime_r (seconds,
                        tm);
}


/**
 * Convert broken-down time to seconds since the Epoch.
 *
 * @param[in,out] tm broken-down time to convert, will be normalized
 * @param utc true if @a tm is UTC, false if it is local time
 * @return seconds since the Epoch
 */
static time_t
tm_to_time (struct tm *tm,
            bool utc)
{
  if (! utc)
    return mktime (tm);
#ifdef HAVE_TIMEGM
  return timegm (tm);
#else
  return my_timegm (tm);
#endif
}


/**
 * Round up the given @a at to the interval @a ri.
 *
 * @param at some absolute time to round
 * @param ri how much to round up
 * @param utc true to align to UTC calendar boundaries,
 *        false to align to local time zone boundaries
 * @return rounded up value of @a at
 */
static struct GNUNET_TIME_Absolute
round_up (struct GNUNET_TIME_Absolute at,
          enum GNUNET_TIME_RounderInterval ri,
          bool utc)
{
  struct GNUNET_TIME_Absolute result;
  time_t seconds;
  struct tm timeinfo;

  if (GNUNET_TIME_absolute_is_never (at))
    return at;
  if (GNUNET_TIME_RI_NONE == ri)
    return at;
  seconds = at.abs_value_us / 1000000;
  if (NULL == time_to_tm (&seconds,
                          &timeinfo,
                          utc))
  {
    GNUNET_break (0);
    return at;
  }
  switch (ri)
  {
  case GNUNET_TIME_RI_NONE:
    /* eh, we did this above!? */
    GNUNET_break (0);
    return at;
  case GNUNET_TIME_RI_SECOND:
    if (0 != at.abs_value_us % 1000000)
      result.abs_value_us = (seconds + 1) * 1000000ULL;
    else
      result = at;
    return result;
  case GNUNET_TIME_RI_MINUTE:
    if ( (timeinfo.tm_sec > 0) ||
         (0 != at.abs_value_us % 1000000) )
    {
      timeinfo.tm_sec = 0;
      timeinfo.tm_min += 1;
    }
    break;
  case GNUNET_TIME_RI_HOUR:
    /* Round up to next hour */
    if ( (timeinfo.tm_min > 0) ||
         (timeinfo.tm_sec > 0) ||
         (0 != (at.abs_value_us % 1000000)) )
    {
      timeinfo.tm_sec = 0;
      timeinfo.tm_min = 0;
      timeinfo.tm_hour += 1;
    }
    break;
  case GNUNET_TIME_RI_DAY:
    if ( (timeinfo.tm_hour > 0) ||
         (timeinfo.tm_min > 0) ||
         (timeinfo.tm_sec > 0) ||
         (0 != at.abs_value_us % 1000000) )
    {
      timeinfo.tm_sec = 0;
      timeinfo.tm_min = 0;
      timeinfo.tm_hour = 0;
      timeinfo.tm_mday += 1;
    }
    break;
  case GNUNET_TIME_RI_WEEK:
    /* Round up to next Monday (ISO 8601 week starts on Monday) */
    {
      /* tm_way == 0 => Sunday */
      int days_until_monday = (8 - timeinfo.tm_wday) % 7;

      if ( (0 == days_until_monday) &&
           ( (timeinfo.tm_hour > 0) ||
             (timeinfo.tm_min > 0) ||
             (timeinfo.tm_sec > 0) ||
             (0 != at.abs_value_us % 1000000) ) )
        days_until_monday = 7;
      if (days_until_monday > 0)
      {
        timeinfo.tm_sec = 0;
        timeinfo.tm_min = 0;
        timeinfo.tm_hour = 0;
        timeinfo.tm_mday += days_until_monday;
      }
    }
    break;
  case GNUNET_TIME_RI_MONTH:
    if ( (timeinfo.tm_mday > 1) ||
         (timeinfo.tm_hour > 0) ||
         (timeinfo.tm_min > 0) ||
         (timeinfo.tm_sec > 0) ||
         (0 != (at.abs_value_us % 1000000)) )
    {
      timeinfo.tm_sec = 0;
      timeinfo.tm_min = 0;
      timeinfo.tm_hour = 0;
      timeinfo.tm_mday = 1;
      timeinfo.tm_mon += 1;
    }
    break;
  case GNUNET_TIME_RI_QUARTER:
    {
      int next_quarter_month = ((timeinfo.tm_mon / 3) + 1) * 3;

      if ( (next_quarter_month > timeinfo.tm_mon) ||
           (timeinfo.tm_mday > 1) ||
           (timeinfo.tm_hour > 0) ||
           (timeinfo.tm_min > 0) ||
           (timeinfo.tm_sec > 0) ||
           (0 != (at.abs_value_us % 1000000)) )
      {
        timeinfo.tm_sec = 0;
        timeinfo.tm_min = 0;
        timeinfo.tm_hour = 0;
        timeinfo.tm_mday = 1;
        timeinfo.tm_mon = next_quarter_month;
      }
    }
    break;
  case GNUNET_TIME_RI_YEAR:
    if ( (timeinfo.tm_mon > 0) ||
         (timeinfo.tm_mday > 1) ||
         (timeinfo.tm_hour > 0) ||
         (timeinfo.tm_min > 0) ||
         (timeinfo.tm_sec > 0) ||
         (0 != (at.abs_value_us % 1000000)) )
    {
      timeinfo.tm_sec = 0;
      timeinfo.tm_min = 0;
      timeinfo.tm_hour = 0;
      timeinfo.tm_mday = 1;
      timeinfo.tm_mon = 0;
      timeinfo.tm_year += 1;
    }
    break;
  }
  result.abs_value_us = ((uint64_t) tm_to_time (&timeinfo,
                                                utc)) * 1000000ULL;
  return result;
}


/**
 * Round @a at down to the start of the interval @a ri.
 *
 * @param at some absolute time to round
 * @param ri how much to round down
 * @param utc true to align to UTC calendar boundaries,
 *        false to align to local time zone boundaries
 * @return rounded down value of @a at
 */
static struct GNUNET_TIME_Absolute
round_down (struct GNUNET_TIME_Absolute at,
            enum GNUNET_TIME_RounderInterval ri,
            bool utc)
{
  struct GNUNET_TIME_Absolute result;
  time_t seconds;
  struct tm timeinfo;

  if (GNUNET_TIME_absolute_is_never (at))
    return at;
  if (GNUNET_TIME_RI_NONE == ri)
    return at;
  seconds = at.abs_value_us / 1000000;
  if (NULL == time_to_tm (&seconds,
                          &timeinfo,
                          utc))
  {
    GNUNET_break (0);
    return at;
  }
  switch (ri)
  {
  case GNUNET_TIME_RI_NONE:
    /* eh, we did this above!? */
    GNUNET_break (0);
    return at;
  case GNUNET_TIME_RI_SECOND:
    result.abs_value_us = seconds * 1000000ULL;
    return result;
  case GNUNET_TIME_RI_MINUTE:
    timeinfo.tm_sec = 0;
    break;
  case GNUNET_TIME_RI_HOUR:
    timeinfo.tm_sec = 0;
    timeinfo.tm_min = 0;
    break;
  case GNUNET_TIME_RI_DAY:
    timeinfo.tm_sec = 0;
    timeinfo.tm_min = 0;
    timeinfo.tm_hour = 0;
    break;
  case GNUNET_TIME_RI_WEEK:
    /* Round down to Monday of current week (ISO 8601 week starts Monday) */
    {
      /* tm_way == 0 => Sunday */
      int days_since_monday = (0 == timeinfo.tm_wday)
        ? 6
        : (timeinfo.tm_wday - 1);

      timeinfo.tm_sec = 0;
      timeinfo.tm_min = 0;
      timeinfo.tm_hour = 0;
      timeinfo.tm_mday -= days_since_monday;
    }
    break;
  case GNUNET_TIME_RI_MONTH:
    timeinfo.tm_sec = 0;
    timeinfo.tm_min = 0;
    timeinfo.tm_hour = 0;
    timeinfo.tm_mday = 1;
    break;
  case GNUNET_TIME_RI_QUARTER:
    {
      int quarter_start_month = (timeinfo.tm_mon / 3) * 3;

      timeinfo.tm_sec = 0;
      timeinfo.tm_min = 0;
      timeinfo.tm_hour = 0;
      timeinfo.tm_mday = 1;
      timeinfo.tm_mon = quarter_start_month;
    }
    break;
  case GNUNET_TIME_RI_YEAR:
    timeinfo.tm_sec = 0;
    timeinfo.tm_min = 0;
    timeinfo.tm_hour = 0;
    timeinfo.tm_mday = 1;
    timeinfo.tm_mon = 0;
    break;
  }
  result.abs_value_us = (uint64_t) tm_to_time (&timeinfo,
                                               utc) * 1000000ULL;
  return result;
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_round_up (struct GNUNET_TIME_Absolute at,
                      enum GNUNET_TIME_RounderInterval ri)
{
  return round_up (at,
                   ri,
                   false);
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_round_up_utc (struct GNUNET_TIME_Absolute at,
                          enum GNUNET_TIME_RounderInterval ri)
{
  return round_up (at,
                   ri,
                   true);
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_round_down (struct GNUNET_TIME_Absolute at,
                        enum GNUNET_TIME_RounderInterval ri)
{
  return round_down (at,
                     ri,
                     false);
}


struct GNUNET_TIME_Absolute
GNUNET_TIME_round_down_utc (struct GNUNET_TIME_Absolute at,
                            enum GNUNET_TIME_RounderInterval ri)
{
  return round_down (at,
                     ri,
                     true);
}


enum GNUNET_TIME_RounderInterval
GNUNET_TIME_relative_to_round_interval (struct GNUNET_TIME_Relative rel)
{
  if (GNUNET_TIME_relative_cmp (GNUNET_TIME_UNIT_YEARS,
                                ==,
                                rel))
    return GNUNET_TIME_RI_YEAR;
  if (GNUNET_TIME_relative_cmp (GNUNET_TIME_relative_multiply (
                                  GNUNET_TIME_UNIT_MONTHS,
                                  3),
                                ==,
                                rel))
    return GNUNET_TIME_RI_QUARTER;
  if (GNUNET_TIME_relative_cmp (GNUNET_TIME_UNIT_MONTHS,
                                ==,
                                rel))
    return GNUNET_TIME_RI_MONTH;
  if (GNUNET_TIME_relative_cmp (GNUNET_TIME_UNIT_WEEKS,
                                ==,
                                rel))
    return GNUNET_TIME_RI_WEEK;
  if (GNUNET_TIME_relative_cmp (GNUNET_TIME_UNIT_DAYS,
                                ==,
                                rel))
    return GNUNET_TIME_RI_DAY;
  if (GNUNET_TIME_relative_cmp (GNUNET_TIME_UNIT_HOURS,
                                ==,
                                rel))
    return GNUNET_TIME_RI_HOUR;
  if (GNUNET_TIME_relative_cmp (GNUNET_TIME_UNIT_MINUTES,
                                ==,
                                rel))
    return GNUNET_TIME_RI_MINUTE;
  if (GNUNET_TIME_relative_cmp (GNUNET_TIME_UNIT_SECONDS,
                                ==,
                                rel))
    return GNUNET_TIME_RI_SECOND;
  GNUNET_break (GNUNET_TIME_relative_is_zero (rel));
  return GNUNET_TIME_RI_NONE;
}


/**
 * Lookup table mapping rounding interval enum values to their string representations.
 */
static const struct
{
  enum GNUNET_TIME_RounderInterval ri;
  const char *str;
} ri_lookup_table[] = {
  { GNUNET_TIME_RI_NONE, "NONE" },
  { GNUNET_TIME_RI_SECOND, "SECOND" },
  { GNUNET_TIME_RI_MINUTE, "MINUTE" },
  { GNUNET_TIME_RI_HOUR, "HOUR" },
  { GNUNET_TIME_RI_DAY, "DAY" },
  { GNUNET_TIME_RI_WEEK, "WEEK" },
  { GNUNET_TIME_RI_MONTH, "MONTH" },
  { GNUNET_TIME_RI_QUARTER, "QUARTER" },
  { GNUNET_TIME_RI_YEAR, "YEAR" },
  { 0, NULL }
};


enum GNUNET_GenericReturnValue
GNUNET_TIME_string_to_round_interval (
  const char *ri_str,
  enum GNUNET_TIME_RounderInterval *ri)
{
  if (NULL == ri_str)
  {
    GNUNET_break (0);
    return GNUNET_SYSERR;
  }
  for (unsigned int i = 0;
       NULL != ri_lookup_table[i].str;
       i++)
  {
    if (0 == strcasecmp (ri_str,
                         ri_lookup_table[i].str))
    {
      *ri = ri_lookup_table[i].ri;
      return GNUNET_OK;
    }
  }
  return GNUNET_SYSERR;
}


const char *
GNUNET_TIME_round_interval2s (enum GNUNET_TIME_RounderInterval ri)
{
  for (unsigned int i = 0;
       NULL != ri_lookup_table[i].str;
       i++)
  {
    if (ri == ri_lookup_table[i].ri)
      return ri_lookup_table[i].str;
  }
  GNUNET_break (0);
  return NULL;
}


void
GNUNET_util_time_fini (void);

/**
 * Destructor
 */
void __attribute__ ((destructor))
GNUNET_util_time_fini (void)
{
  (void) GNUNET_TIME_absolute_get_monotonic (NULL);
}


/* end of time.c */
