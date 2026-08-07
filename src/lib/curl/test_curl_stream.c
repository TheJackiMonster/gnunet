/*
   This file is part of GNUnet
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
 * @file curl/test_curl_stream.c
 * @brief test for GNUNET_CURL_job_add_stream() and GNUNET_CURL_job_set_paused()
 * @author Christian Grothoff
 *
 * Downloads a body larger than any single libcurl write from a local
 * MHD daemon, pausing and resuming the transfer several times along
 * the way, and checks that:
 *
 * - every byte arrives, once, in order;
 * - a pause actually stops delivery -- nothing is handed over between
 *   the callback returning #GNUNET_CURL_STREAM_PAUSE and the matching
 *   #GNUNET_CURL_job_set_paused().  Without this the test would also pass
 *   against an implementation that ignored the pause entirely;
 * - the header callback sees the status line and the blank line that
 *   ends the header section;
 * - the completion callback reports the HTTP status and an empty body,
 *   the body having been delivered incrementally.
 */
#include "platform.h"
#include <microhttpd.h>
#include "gnunet_util_lib.h"
#include "gnunet_curl_lib.h"

/**
 * Size of the body the daemon serves.  Comfortably more than
 * CURL_MAX_WRITE_SIZE, so the stream callback is entered many times.
 */
#define BODY_SIZE (4 * 1024 * 1024)

/**
 * Deliver this much, then pause.
 */
#define PAUSE_EVERY (512 * 1024)

/**
 * How long to stay paused.  Long enough that libcurl would have
 * drained the rest of the body several times over if the pause were
 * not honoured.
 */
#define PAUSE_DURATION GNUNET_TIME_relative_multiply ( \
          GNUNET_TIME_UNIT_MILLISECONDS, 100)

/**
 * Give up after this long.
 */
#define TEST_TIMEOUT GNUNET_TIME_relative_multiply ( \
          GNUNET_TIME_UNIT_SECONDS, 60)


/**
 * Return value of the test, 0 for success.
 */
static int global_ret = 1;

static struct MHD_Daemon *mhd;

static struct GNUNET_CURL_Context *ctx;

static struct GNUNET_CURL_RescheduleContext *rc;

static struct GNUNET_CURL_Job *job;

static struct GNUNET_SCHEDULER_Task *unpause_task;

static struct GNUNET_SCHEDULER_Task *timeout_task;

/**
 * Number of body bytes handed to us so far.
 */
static uint64_t received;

/**
 * Value of @e received when we last asked for a pause; used to check
 * that nothing arrived while we were paused.
 */
static uint64_t received_at_pause;

/**
 * Are we currently paused?
 */
static bool paused;

/**
 * How many times did we pause?
 */
static unsigned int pause_count;

/**
 * Did the header callback see a status line, and the blank line
 * ending the header section?
 */
static bool saw_status_line;

static bool saw_blank_line;

/**
 * Did the body fail to match the expected pattern?
 */
static bool body_corrupt;

/**
 * Has a callback already diagnosed a failure and set @e global_ret?
 * Cannot be inferred from @e global_ret, which starts non-zero so
 * that an unfinished run counts as a failure.
 */
static bool failed;


/**
 * The byte the body carries at offset @a off.
 *
 * @param off offset into the body
 * @return the expected byte
 */
static uint8_t
pattern_at (uint64_t off)
{
  return (uint8_t) ((off * 7) + (off >> 13));
}


static void
do_shutdown (void *cls)
{
  (void) cls;
  if (NULL != unpause_task)
  {
    GNUNET_SCHEDULER_cancel (unpause_task);
    unpause_task = NULL;
  }
  if (NULL != timeout_task)
  {
    GNUNET_SCHEDULER_cancel (timeout_task);
    timeout_task = NULL;
  }
  if (NULL != job)
  {
    GNUNET_CURL_job_cancel (job);
    job = NULL;
  }
  if (NULL != rc)
  {
    GNUNET_CURL_gnunet_rc_destroy (rc);
    rc = NULL;
  }
  if (NULL != ctx)
  {
    GNUNET_CURL_fini (ctx);
    ctx = NULL;
  }
  if (NULL != mhd)
  {
    MHD_stop_daemon (mhd);
    mhd = NULL;
  }
}


static void
do_timeout (void *cls)
{
  (void) cls;
  timeout_task = NULL;
  GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
              "Timeout after %llu of %llu bytes\n",
              (unsigned long long) received,
              (unsigned long long) BODY_SIZE);
  global_ret = 2;
  GNUNET_SCHEDULER_shutdown ();
}


/**
 * Resume the transfer, having first checked that it really was
 * stopped: if anything arrived while we were paused, the pause was
 * not honoured and the test has found its bug.
 *
 * @param cls NULL
 */
static void
do_unpause (void *cls)
{
  (void) cls;
  unpause_task = NULL;
  if (received != received_at_pause)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "%llu bytes were delivered while the transfer was paused\n",
                (unsigned long long) (received - received_at_pause));
    failed = true;
    global_ret = 3;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  paused = false;
  GNUNET_CURL_job_set_paused (job,
                              false,
                              false);
}


static enum GNUNET_GenericReturnValue
header_cb (void *cls,
           const char *line,
           size_t line_size)
{
  (void) cls;
  if ( (line_size >= strlen ("HTTP/")) &&
       (0 == strncasecmp (line,
                          "HTTP/",
                          strlen ("HTTP/"))) )
    saw_status_line = true;
  /* The blank line still carries its CRLF, which is the point of
     documenting that the line is passed on raw. */
  if ( (2 == line_size) &&
       (0 == memcmp (line,
                     "\r\n",
                     2)) )
    saw_blank_line = true;
  return GNUNET_OK;
}


static size_t
stream_cb (void *cls,
           const void *data,
           size_t data_size)
{
  const uint8_t *d = data;

  (void) cls;
  if (paused)
  {
    /* The pause was not honoured: we are being handed body bytes
       between returning #GNUNET_CURL_STREAM_PAUSE and the matching
       #GNUNET_CURL_job_set_paused(). */
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "%llu bytes delivered while the transfer was paused\n",
                (unsigned long long) data_size);
    failed = true;
    global_ret = 3;
    return 0; /* fail the transfer */
  }
  /* Decide to pause *before* consuming anything: libcurl offers the
     same bytes again after the resume, so a chunk counted here would
     be counted twice and then fail the pattern check at the seam. */
  if ( (0 != received) &&
       (received < BODY_SIZE) &&
       ((received / PAUSE_EVERY) > pause_count) )
  {
    pause_count++;
    paused = true;
    received_at_pause = received;
    GNUNET_assert (NULL == unpause_task);
    unpause_task = GNUNET_SCHEDULER_add_delayed (PAUSE_DURATION,
                                                 &do_unpause,
                                                 NULL);
    return GNUNET_CURL_STREAM_PAUSE;
  }
  for (size_t i = 0; i < data_size; i++)
  {
    if (d[i] != pattern_at (received + i))
    {
      GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                  "Body differs at offset %llu\n",
                  (unsigned long long) (received + i));
      body_corrupt = true;
      return 0; /* fail the transfer */
    }
  }
  received += data_size;
  return data_size;
}


static void
completion_cb (void *cls,
               long response_code,
               const void *body,
               size_t body_size)
{
  (void) cls;
  job = NULL;
  if (failed)
  {
    /* Already diagnosed in a callback; keep that verdict. */
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  if (MHD_HTTP_OK != response_code)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Unexpected HTTP status %ld\n",
                response_code);
    global_ret = 4;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  if ( (NULL != body) ||
       (0 != body_size) )
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Streaming job buffered %llu bytes it should not have\n",
                (unsigned long long) body_size);
    global_ret = 5;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  if (body_corrupt)
  {
    global_ret = 6;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  if (BODY_SIZE != received)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Received %llu bytes, expected %llu\n",
                (unsigned long long) received,
                (unsigned long long) BODY_SIZE);
    global_ret = 7;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  if (0 == pause_count)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Transfer never paused; the pause path went untested\n");
    global_ret = 8;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  if ( (! saw_status_line) ||
       (! saw_blank_line) )
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Header callback missed the status line (%d) or the"
                " blank line (%d)\n",
                saw_status_line,
                saw_blank_line);
    global_ret = 9;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  GNUNET_log (GNUNET_ERROR_TYPE_INFO,
              "Streamed %llu bytes across %u pauses\n",
              (unsigned long long) received,
              pause_count);
  global_ret = 0;
  GNUNET_SCHEDULER_shutdown ();
}


static ssize_t
body_reader (void *cls,
             uint64_t pos,
             char *buf,
             size_t max)
{
  size_t len;

  (void) cls;
  if (pos >= BODY_SIZE)
    return MHD_CONTENT_READER_END_OF_STREAM;
  len = (size_t) GNUNET_MIN ((uint64_t) max,
                             BODY_SIZE - pos);
  for (size_t i = 0; i < len; i++)
    buf[i] = (char) pattern_at (pos + i);
  return (ssize_t) len;
}


static enum MHD_Result
access_cb (void *cls,
           struct MHD_Connection *con,
           const char *url,
           const char *method,
           const char *version,
           const char *upload_data,
           size_t *upload_data_size,
           void **req_cls)
{
  static int dummy;
  struct MHD_Response *resp;
  enum MHD_Result ret;

  (void) cls;
  (void) url;
  (void) method;
  (void) version;
  (void) upload_data;
  (void) upload_data_size;
  if (&dummy != *req_cls)
  {
    *req_cls = &dummy;
    return MHD_YES;
  }
  resp = MHD_create_response_from_callback (BODY_SIZE,
                                            32 * 1024,
                                            &body_reader,
                                            NULL,
                                            NULL);
  ret = MHD_queue_response (con,
                            MHD_HTTP_OK,
                            resp);
  MHD_destroy_response (resp);
  return ret;
}


static void
run (void *cls)
{
  const union MHD_DaemonInfo *info;
  struct GNUNET_CURL_StreamHandlers sh = {
    .hcb = &header_cb,
    .scb = &stream_cb,
    .jcc = &completion_cb
  };
  CURL *eh;
  char *url;

  (void) cls;
  GNUNET_SCHEDULER_add_shutdown (&do_shutdown,
                                 NULL);
  mhd = MHD_start_daemon (MHD_USE_INTERNAL_POLLING_THREAD,
                          0 /* ephemeral port */,
                          NULL, NULL,
                          &access_cb, NULL,
                          MHD_OPTION_END);
  if (NULL == mhd)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Could not start test daemon\n");
    global_ret = 77; /* SKIP: not this library's fault */
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  info = MHD_get_daemon_info (mhd,
                              MHD_DAEMON_INFO_BIND_PORT);
  GNUNET_assert (NULL != info);
  GNUNET_asprintf (&url,
                   "http://127.0.0.1:%u/big",
                   (unsigned int) info->port);
  ctx = GNUNET_CURL_init (&GNUNET_CURL_gnunet_scheduler_reschedule,
                          &rc);
  GNUNET_assert (NULL != ctx);
  rc = GNUNET_CURL_gnunet_rc_create (ctx);
  eh = curl_easy_init ();
  GNUNET_assert (NULL != eh);
  GNUNET_assert (CURLE_OK ==
                 curl_easy_setopt (eh,
                                   CURLOPT_URL,
                                   url));
  job = GNUNET_CURL_job_add_stream (ctx,
                                    eh,
                                    NULL,
                                    &sh);
  GNUNET_free (url);
  if (NULL == job)
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Could not add streaming job\n");
    global_ret = 10;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  timeout_task = GNUNET_SCHEDULER_add_delayed (TEST_TIMEOUT,
                                               &do_timeout,
                                               NULL);
}


int
main (int argc,
      char *const *argv)
{
  (void) argc;
  (void) argv;
  GNUNET_log_setup ("test-curl-stream",
                    "WARNING",
                    NULL);
  GNUNET_SCHEDULER_run (&run,
                        NULL);
  return global_ret;
}
