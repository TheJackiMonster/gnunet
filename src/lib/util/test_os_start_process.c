/*
     This file is part of GNUnet.
     Copyright (C) 2009, 2026 GNUnet e.V.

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
 * @file util/test_os_start_process.c
 * @brief testcase for os start process code
 * @author Christian Grothoff
 *
 * This testcase simply calls the os start process code
 * giving a file descriptor to write stdout to.  If the
 * correct data "HELLO" is read then all is well.
 */

#include "platform.h"
#include "gnunet_util_lib.h"
#include "disk.h"


static const char *test_phrase = "HELLO WORLD";

static int ok;

static struct GNUNET_Process *proc;

/**
 * Pipe to write to started processes stdin (on write end)
 */
static struct GNUNET_DISK_PipeHandle *hello_pipe_stdin;

/**
 * Pipe to read from started processes stdout (on read end)
 */
static struct GNUNET_DISK_PipeHandle *hello_pipe_stdout;

static struct GNUNET_SCHEDULER_Task *die_task;

struct read_context
{
  char buf[16];
  int buf_offset;
  const struct GNUNET_DISK_FileHandle *stdout_read_handle;
};


static struct read_context rc;


static void
end_task (void *cls)
{
  if (GNUNET_OK !=
      GNUNET_process_kill (proc,
                           GNUNET_TERM_SIG))
  {
    GNUNET_log_strerror (GNUNET_ERROR_TYPE_WARNING,
                         "kill");
  }
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_process_wait (proc,
                                      true,
                                      NULL,
                                      NULL));
  GNUNET_process_destroy (proc);
  proc = NULL;
  GNUNET_DISK_pipe_close (hello_pipe_stdout);
  GNUNET_DISK_pipe_close (hello_pipe_stdin);
}


static void
read_call (void *cls)
{
  int bytes;

  bytes = GNUNET_DISK_file_read (rc.stdout_read_handle,
                                 &rc.buf[rc.buf_offset],
                                 sizeof(rc.buf) - rc.buf_offset);
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "bytes is %d\n",
              bytes);

  if (bytes < 1)
  {
    GNUNET_break (0);
    ok = 1;
    GNUNET_SCHEDULER_cancel (die_task);
    (void) GNUNET_SCHEDULER_add_now (&end_task,
                                     NULL);
    return;
  }

  ok = strncmp (rc.buf,
                test_phrase,
                strlen (test_phrase));
  GNUNET_log (GNUNET_ERROR_TYPE_DEBUG,
              "read %s\n",
              &rc.buf[rc.buf_offset]);
  rc.buf_offset += bytes;

  if (0 == ok)
  {
    GNUNET_SCHEDULER_cancel (die_task);
    (void) GNUNET_SCHEDULER_add_now (&end_task,
                                     NULL);
    return;
  }

  GNUNET_SCHEDULER_add_read_file (GNUNET_TIME_UNIT_FOREVER_REL,
                                  rc.stdout_read_handle,
                                  &read_call,
                                  NULL);
}


static void
run_task (void *cls)
{
  const struct GNUNET_DISK_FileHandle *stdout_read_handle;
  const struct GNUNET_DISK_FileHandle *wh;

  hello_pipe_stdin = GNUNET_DISK_pipe (GNUNET_DISK_PF_BLOCKING_RW);
  hello_pipe_stdout = GNUNET_DISK_pipe (GNUNET_DISK_PF_BLOCKING_RW);
  if ( (hello_pipe_stdout == NULL) ||
       (hello_pipe_stdin == NULL) )
  {
    GNUNET_break (0);
    ok = 1;
    return;
  }

  proc = GNUNET_process_create (GNUNET_OS_INHERIT_STD_ERR);
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_process_set_options (
                   proc,
                   GNUNET_process_option_inherit_rpipe (hello_pipe_stdin,
                                                        STDIN_FILENO),
                   GNUNET_process_option_inherit_wpipe (hello_pipe_stdout,
                                                        STDOUT_FILENO)));
  if (GNUNET_OK !=
      GNUNET_process_run_command_va (proc,
                                     "cat",
                                     "cat",
                                     "-",
                                     NULL))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Failed to launch cat!?\n");
    GNUNET_process_destroy (proc);
    proc = NULL;
    ok = 1;
    return;
  }
  /* Close the write end of the read pipe */
  GNUNET_DISK_pipe_close_end (hello_pipe_stdout,
                              GNUNET_DISK_PIPE_END_WRITE);
  /* Close the read end of the write pipe */
  GNUNET_DISK_pipe_close_end (hello_pipe_stdin,
                              GNUNET_DISK_PIPE_END_READ);

  wh = GNUNET_DISK_pipe_handle (hello_pipe_stdin,
                                GNUNET_DISK_PIPE_END_WRITE);

  /* Write the test_phrase to the cat process */
  if (GNUNET_DISK_file_write (wh,
                              test_phrase,
                              strlen (test_phrase) + 1) !=
      strlen (test_phrase) + 1)
  {
    GNUNET_break (0);
    ok = 1;
    return;
  }

  /* Close the write end to end the cycle! */
  GNUNET_DISK_pipe_close_end (hello_pipe_stdin,
                              GNUNET_DISK_PIPE_END_WRITE);

  stdout_read_handle =
    GNUNET_DISK_pipe_handle (hello_pipe_stdout,
                             GNUNET_DISK_PIPE_END_READ);

  die_task =
    GNUNET_SCHEDULER_add_delayed (GNUNET_TIME_UNIT_MINUTES,
                                  &end_task,
                                  NULL);

  memset (&rc,
          0,
          sizeof(rc));
  rc.stdout_read_handle = stdout_read_handle;
  GNUNET_SCHEDULER_add_read_file (GNUNET_TIME_UNIT_FOREVER_REL,
                                  stdout_read_handle,
                                  &read_call,
                                  NULL);
}


/**
 * Main method, starts scheduler with task1,
 * checks that "ok" is correct at the end.
 */
static int
check_run (void)
{
  ok = 1;
  GNUNET_SCHEDULER_run (&run_task,
                        &ok);
  return ok;
}


/**
 * Test killing via pipe.
 */
static int
check_kill (void)
{
  char *fn;

  hello_pipe_stdin = GNUNET_DISK_pipe (GNUNET_DISK_PF_BLOCKING_RW);
  hello_pipe_stdout = GNUNET_DISK_pipe (GNUNET_DISK_PF_BLOCKING_RW);
  if ( (hello_pipe_stdout == NULL) ||
       (hello_pipe_stdin == NULL) )
  {
    return 1;
  }
  fn = GNUNET_OS_get_libexec_binary_path (GNUNET_OS_project_data_gnunet (),
                                          "gnunet-service-resolver");
  proc = GNUNET_process_create (GNUNET_OS_INHERIT_STD_ERR
                                | GNUNET_OS_USE_PIPE_CONTROL);
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_process_set_options (
                   proc,
                   GNUNET_process_option_inherit_rpipe (hello_pipe_stdin,
                                                        STDIN_FILENO),
                   GNUNET_process_option_inherit_wpipe (hello_pipe_stdout,
                                                        STDOUT_FILENO)));
  if (GNUNET_OK !=
      GNUNET_process_run_command_va (proc,
                                     fn,
                                     "gnunet-service-resolver",
                                     "-",
                                     NULL))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Failed to launch gnunet-service-resolver. Is your system setup correct?\n");
    GNUNET_process_destroy (proc);
    proc = NULL;
    GNUNET_free (fn);
    return 77;
  }
  sleep (1);  /* give process time to start, so we actually use the pipe-kill mechanism! */
  GNUNET_free (fn);
  if (GNUNET_OK !=
      GNUNET_process_kill (proc,
                           GNUNET_TERM_SIG))
    GNUNET_log_strerror (GNUNET_ERROR_TYPE_WARNING,
                         "kill");
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_process_wait (proc,
                                      true,
                                      NULL,
                                      NULL));
  GNUNET_process_destroy (proc);
  proc = NULL;
  GNUNET_DISK_pipe_close (hello_pipe_stdout);
  GNUNET_DISK_pipe_close (hello_pipe_stdin);
  return 0;
}


/**
 * Test killing via pipe.
 */
static int
check_instant_kill (void)
{
  char *fn;

  hello_pipe_stdin = GNUNET_DISK_pipe (GNUNET_DISK_PF_BLOCKING_RW);
  hello_pipe_stdout = GNUNET_DISK_pipe (GNUNET_DISK_PF_BLOCKING_RW);
  if ( (hello_pipe_stdout == NULL) ||
       (hello_pipe_stdin == NULL) )
  {
    return 1;
  }
  fn = GNUNET_OS_get_libexec_binary_path (GNUNET_OS_project_data_gnunet (),
                                          "gnunet-service-resolver");
  proc = GNUNET_process_create (GNUNET_OS_INHERIT_STD_ERR
                                | GNUNET_OS_USE_PIPE_CONTROL);
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_process_set_options (
                   proc,
                   GNUNET_process_option_inherit_rpipe (hello_pipe_stdin,
                                                        STDIN_FILENO),
                   GNUNET_process_option_inherit_wpipe (hello_pipe_stdout,
                                                        STDOUT_FILENO)));
  if (GNUNET_OK !=
      GNUNET_process_run_command_va (proc,
                                     fn,
                                     "gnunet-service-resolver",
                                     "-",
                                     NULL))
  {
    GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                "Failed to launch gnunet-service-resolver. Is your system setup correct?\n");
    GNUNET_process_destroy (proc);
    proc = NULL;
    GNUNET_free (fn);
    return 77;
  }
  if (GNUNET_OK !=
      GNUNET_process_kill (proc,
                           GNUNET_TERM_SIG))
  {
    GNUNET_log_strerror (GNUNET_ERROR_TYPE_WARNING,
                         "kill");
  }
  GNUNET_free (fn);
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_process_wait (proc,
                                      true,
                                      NULL,
                                      NULL));
  GNUNET_process_destroy (proc);
  proc = NULL;
  GNUNET_DISK_pipe_close (hello_pipe_stdout);
  GNUNET_DISK_pipe_close (hello_pipe_stdin);
  return 0;
}


/**
 * Map a standard stream from a descriptor already at its target number.
 * This must preserve the descriptor and clear its close-on-exec flag.
 *
 * @param fd standard stream to map
 * @return 0 on success
 */
static int
check_same_fd (int fd)
{
  const char *commands[] = {
    "read line && test \"$line\" = 'HELLO WORLD'",
    "printf 'HELLO WORLD'",
    "printf 'HELLO WORLD' >&2"
  };
  FILE *file = tmpfile ();
  int saved = dup (fd);
  struct GNUNET_Process *child;
  enum GNUNET_GenericReturnValue launched;
  enum GNUNET_GenericReturnValue waited = GNUNET_SYSERR;
  enum GNUNET_OS_ProcessStatusType type = GNUNET_OS_PROCESS_UNKNOWN;
  unsigned long code = 0;
  int ret = 0;

  GNUNET_assert (NULL != file);
  GNUNET_assert (-1 != saved);
  if (STDIN_FILENO == fd)
  {
    fprintf (file, "%s\n", test_phrase);
    fflush (file);
    rewind (file);
  }
  fflush (stdout);
  fflush (stderr);
  GNUNET_assert (-1 != dup2 (fileno (file), fd));
  GNUNET_assert (-1 != fcntl (fd, F_SETFD, FD_CLOEXEC));
  child = GNUNET_process_create (GNUNET_OS_INHERIT_STD_NONE);
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_process_set_options (
                   child,
                   GNUNET_process_option_inherit_fd (fd, fd)));
  launched = GNUNET_process_run_command_va (child,
                                            "sh", "sh", "-c", commands[fd],
                                            NULL);
  if (GNUNET_OK == launched)
    waited = GNUNET_process_wait (child, true, &type, &code);
  GNUNET_process_destroy (child);
  /* Restore after destroying the process, which owns the mapped fd even
     when starting the command failed. */
  GNUNET_assert (-1 != dup2 (saved, fd));
  close (saved);
  if ( (GNUNET_OK != launched) || (GNUNET_OK != waited) ||
       (GNUNET_OS_PROCESS_EXITED != type) || (0 != code) )
    ret = 1;
  if (STDIN_FILENO != fd)
  {
    char buf[64];
    size_t size;

    rewind (file);
    size = fread (buf, 1, sizeof (buf), file);
    if ( (strlen (test_phrase) != size) ||
         (0 != memcmp (buf, test_phrase, size)) )
      ret = 1;
  }
  fclose (file);
  if (ret)
    fprintf (stderr, "Mapping standard descriptor %d onto itself failed\n", fd);
  return ret;
}


/**
 * Signal handler called for SIGPIPE.
 */
static void
sighandler_pipe (void)
{
  return;
}


int
main (int argc,
      char *argv[])
{
  int ret;
  struct GNUNET_SIGNAL_Context *shc_pipe;

  GNUNET_log_setup ("test-os-start-process",
                    "WARNING",
                    NULL);

  shc_pipe = GNUNET_SIGNAL_handler_install (SIGPIPE,
                                            &sighandler_pipe);
  ret = 0;
  ret |= check_run ();
  ret |= check_kill ();
  ret |= check_instant_kill ();
  for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; fd++)
    ret |= check_same_fd (fd);
  GNUNET_SIGNAL_handler_uninstall (shc_pipe);
  return ret;
}


/* end of test_os_start_process.c */
