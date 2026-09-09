/*
   This file is part of GNUnet
   (C) 2026 GNUnet e.V.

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
 * @file pq/test_pq_patch.c
 * @brief Tests for the SQL patch (database migration) logic
 * @author Christian Grothoff <christian@grothoff.org>
 */
#include "platform.h"
#include "gnunet_common.h"
#include "gnunet_pq_lib.h"
#include "pq.h"

/**
 * Database handle.
 */
static struct GNUNET_PQ_Context *db;

/**
 * Directory in which we create our SQL patch files,
 * without trailing directory separator.
 */
static char *sql_home;

/**
 * Directory in which we create our SQL patch files,
 * with trailing directory separator (this is what
 * the "SQL_DIR" option must be set to).
 */
static char *sql_dir;


/**
 * Write @a content to the SQL file @a name (without ".sql"
 * suffix) in our #sql_dir.
 *
 * @param name basename (without suffix) of the file to create
 * @param content SQL statements to write
 * @return #GNUNET_OK on success
 */
static enum GNUNET_GenericReturnValue
write_sql (const char *name,
           const char *content)
{
  char *fn;
  enum GNUNET_GenericReturnValue ret;

  GNUNET_asprintf (&fn,
                   "%s%s.sql",
                   sql_dir,
                   name);
  (void) unlink (fn); /* may exist from an earlier test */
  ret = GNUNET_DISK_fn_write (fn,
                              content,
                              strlen (content),
                              GNUNET_DISK_PERM_USER_READ
                              | GNUNET_DISK_PERM_USER_WRITE);
  GNUNET_free (fn);
  return ret;
}


/**
 * Create the SQL file for the migration with the
 * given @a patch_number of the "test-" series.
 *
 * @param patch_number number of the patch to create
 * @return #GNUNET_OK on success
 */
static enum GNUNET_GenericReturnValue
write_patch (unsigned int patch_number)
{
  char name[32];
  char *content;
  enum GNUNET_GenericReturnValue ret;

  GNUNET_snprintf (name,
                   sizeof (name),
                   "test-%04u",
                   patch_number);
  GNUNET_asprintf (&content,
                   "BEGIN;\n"
                   "SELECT _v.register_patch('%s', NULL, NULL);\n"
                   "CREATE TABLE IF NOT EXISTS test_pq_patch_%04u"
                   " (n INT4);\n"
                   "COMMIT;\n",
                   name,
                   patch_number);
  ret = write_sql (name,
                   content);
  GNUNET_free (content);
  return ret;
}


/**
 * Remove everything our patches may have created in the
 * database, so that the test can be run again.
 *
 * @return #GNUNET_OK on success
 */
static enum GNUNET_GenericReturnValue
cleanup_db (void)
{
  struct GNUNET_PQ_ExecuteStatement es[] = {
    GNUNET_PQ_make_execute ("DROP TABLE IF EXISTS test_pq_patch_0001"),
    GNUNET_PQ_make_execute ("DROP TABLE IF EXISTS test_pq_patch_0002"),
    GNUNET_PQ_make_execute ("DROP TABLE IF EXISTS test_pq_patch_0003"),
    GNUNET_PQ_make_execute ("DROP TABLE IF EXISTS test_pq_patch_0004"),
    GNUNET_PQ_make_execute ("DROP TABLE IF EXISTS test_pq_patch_after_error"),
    GNUNET_PQ_make_execute ("DELETE FROM _v.patches"
                            " WHERE patch_name LIKE 'test-%'"),
    GNUNET_PQ_EXECUTE_STATEMENT_END
  };

  return GNUNET_PQ_exec_statements (db,
                                    es);
}


/**
 * Test that #GNUNET_PQ_check_current() detects pending migrations.
 *
 * Regression test: the existence check for the patch file used to be
 * built without the ".sql" suffix that #GNUNET_PQ_exec_sql() appends,
 * so it never matched an actual migration file and the function always
 * claimed that the database was up-to-date.
 *
 * @return 0 on success
 */
static int
test_check_current (void)
{
  /* No patch on disk at all: trivially up-to-date. */
  if (GNUNET_OK !=
      GNUNET_PQ_check_current (db,
                               "test-"))
  {
    fprintf (stderr,
             "check_current failed without any patches on disk\n");
    return 1;
  }
  /* Patch 1 exists on disk, but was not applied: NOT up-to-date. */
  GNUNET_assert (GNUNET_OK ==
                 write_patch (1));
  if (GNUNET_NO !=
      GNUNET_PQ_check_current (db,
                               "test-"))
  {
    fprintf (stderr,
             "check_current did not detect the pending migration test-0001\n");
    return 1;
  }
  /* Apply it: up-to-date again. */
  if (GNUNET_OK !=
      GNUNET_PQ_run_sql (db,
                         "test-"))
  {
    fprintf (stderr,
             "failed to apply migration test-0001\n");
    return 1;
  }
  if (GNUNET_OK !=
      GNUNET_PQ_check_current (db,
                               "test-"))
  {
    fprintf (stderr,
             "check_current failed after applying test-0001\n");
    return 1;
  }
  /* A new migration shows up: NOT up-to-date. */
  GNUNET_assert (GNUNET_OK ==
                 write_patch (2));
  if (GNUNET_NO !=
      GNUNET_PQ_check_current (db,
                               "test-"))
  {
    fprintf (stderr,
             "check_current did not detect the pending migration test-0002\n");
    return 1;
  }
  if (GNUNET_OK !=
      GNUNET_PQ_run_sql (db,
                         "test-"))
  {
    fprintf (stderr,
             "failed to apply migration test-0002\n");
    return 1;
  }
  if (GNUNET_OK !=
      GNUNET_PQ_check_current (db,
                               "test-"))
  {
    fprintf (stderr,
             "check_current failed after applying test-0002\n");
    return 1;
  }
  return 0;
}


/**
 * Test that a gap in the patch numbering is detected.
 *
 * Regression test: #GNUNET_PQ_run_sql() used to stop at the first
 * missing patch number and return #GNUNET_OK, so all patches beyond a
 * hole in the numbering were silently skipped while the caller was
 * told that the schema had been loaded fine.
 *
 * @return 0 on success
 */
static int
test_patch_gap (void)
{
  /* Patches 1, 2 and 4 exist, 3 is missing. */
  GNUNET_assert (GNUNET_OK ==
                 write_patch (1));
  GNUNET_assert (GNUNET_OK ==
                 write_patch (2));
  GNUNET_assert (GNUNET_OK ==
                 write_patch (4));
  if (GNUNET_SYSERR !=
      GNUNET_PQ_run_sql (db,
                         "test-"))
  {
    fprintf (stderr,
             "run_sql did not report the gap at test-0003\n");
    return 1;
  }
  /* The version check must not claim we are up-to-date either. */
  if (GNUNET_NO !=
      GNUNET_PQ_check_current (db,
                               "test-"))
  {
    fprintf (stderr,
             "check_current did not detect the gap at test-0003\n");
    return 1;
  }
  /* Fill the hole: now the remaining patches apply. */
  GNUNET_assert (GNUNET_OK ==
                 write_patch (3));
  if (GNUNET_OK !=
      GNUNET_PQ_run_sql (db,
                         "test-"))
  {
    fprintf (stderr,
             "failed to apply migrations after filling the gap\n");
    return 1;
  }
  if (GNUNET_OK !=
      GNUNET_PQ_check_current (db,
                               "test-"))
  {
    fprintf (stderr,
             "check_current failed after filling the gap\n");
    return 1;
  }
  return 0;
}


/** Captured component log messages from one SQL invocation. */
struct SQLLog
{
  char messages[128 * 1024];
  size_t used;
  unsigned int lines;
};


/**
 * Collect logger output, independently of raw stderr, to verify routing.
 */
static void
capture_sql_log (void *cls,
                 enum GNUNET_ErrorType kind,
                 const char *component,
                 const char *date,
                 const char *message)
{
  struct SQLLog *log = cls;
  size_t size = strlen (message);

  (void) component;
  (void) date;
  GNUNET_assert (GNUNET_ERROR_TYPE_ERROR == kind);
  GNUNET_assert (log->used + size < sizeof (log->messages));
  memcpy (log->messages + log->used, message, size + 1);
  log->used += size;
  if (0 == strncmp (message, "psql: ", 6))
    log->lines++;
}


/**
 * Check that SQL failures expose PostgreSQL diagnostics, stop execution,
 * and leave SQL result output suppressed.
 *
 * @return 0 on success
 */
static int
test_sql_diagnostics (void)
{
  FILE *errors;
  FILE *output;
  int saved_stderr;
  int saved_stdout;
  enum GNUNET_GenericReturnValue failed;
  enum GNUNET_GenericReturnValue succeeded;
  char diagnostics[8192];
  size_t size;
  PGresult *result;
  int ret = 0;
  struct SQLLog *log = GNUNET_new (struct SQLLog);

  GNUNET_assert (GNUNET_OK ==
                 write_sql (
                   "diagnostic-failure",
                   "DO $$ BEGIN RAISE EXCEPTION 'migration diagnostic test' "
                   "USING DETAIL = 'migration diagnostic detail', "
                   "HINT = 'migration diagnostic hint'; END $$;\n"
                   "CREATE TABLE test_pq_patch_after_error (n INT);\n"));
  GNUNET_assert (GNUNET_OK ==
                 write_sql ("diagnostic-success",
                            "DO $$ BEGIN RAISE WARNING 'successful script noise'; END $$;\n"
                            "SELECT 'SQL result must remain suppressed';\n"));

  /* Files avoid pipe-buffer deadlocks while waiting for psql to finish. */
  errors = tmpfile ();
  output = tmpfile ();
  GNUNET_assert (NULL != errors);
  GNUNET_assert (NULL != output);
  fflush (stderr);
  fflush (stdout);
  saved_stderr = dup (STDERR_FILENO);
  saved_stdout = dup (STDOUT_FILENO);
  GNUNET_assert (-1 != saved_stderr);
  GNUNET_assert (-1 != saved_stdout);
  GNUNET_assert (-1 != dup2 (fileno (errors), STDERR_FILENO));
  GNUNET_assert (-1 != dup2 (fileno (output), STDOUT_FILENO));
  GNUNET_logger_add (&capture_sql_log,
                     log);
  succeeded = GNUNET_PQ_exec_sql (db,
                                  "diagnostic-success");
  GNUNET_assert (0 == log->used);
  failed = GNUNET_PQ_exec_sql (db,
                               "diagnostic-failure");
  GNUNET_logger_remove (&capture_sql_log,
                        log);
  fflush (stderr);
  fflush (stdout);
  GNUNET_assert (-1 != dup2 (saved_stderr, STDERR_FILENO));
  GNUNET_assert (-1 != dup2 (saved_stdout, STDOUT_FILENO));
  close (saved_stderr);
  close (saved_stdout);

  rewind (errors);
  size = fread (diagnostics, 1, sizeof (diagnostics) - 1, errors);
  diagnostics[size] = '\0';
  fclose (errors);
  rewind (output);
  if ( (GNUNET_SYSERR != failed) ||
       (GNUNET_OK != succeeded) ||
       (EOF != fgetc (output)) ||
       (0 != size) ||
       (NULL == strstr (log->messages, "diagnostic-failure.sql:1:")) ||
       (NULL == strstr (log->messages, "migration diagnostic test")) ||
       (NULL == strstr (log->messages, "migration diagnostic detail")) ||
       (NULL == strstr (log->messages, "migration diagnostic hint")) ||
       (NULL == strstr (log->messages, "PL/pgSQL")) )
  {
    fprintf (stderr,
             "SQL diagnostics or output handling failed:\n%s\nRaw stderr:\n%s",
             log->messages,
             diagnostics);
    ret = 1;
  }
  fclose (output);
  GNUNET_free (log);

  result = PQexec (db->conn,
                   "SELECT to_regclass('test_pq_patch_after_error') IS NULL");
  if ( (NULL == result) ||
       (PGRES_TUPLES_OK != PQresultStatus (result)) ||
       (1 != PQntuples (result)) ||
       (0 != strcmp ("t", PQgetvalue (result, 0, 0))) )
  {
    fprintf (stderr,
             "SQL execution did not stop at the first error\n");
    ret = 1;
  }
  PQclear (result);
  return ret;
}


/**
 * Exercise exact output boundaries with a temporary psql stand-in. The real
 * PostgreSQL error format and ON_ERROR_STOP are covered above.
 *
 * @return 0 on success
 */
static int
test_sql_output_tail (void)
{
  const char script[] =
    "#!/bin/sh\n"
    "case \"$3\" in\n"
    "  *tail-background-*.sql) sleep 10 & echo \"$!\" > \"$3.pid\";;\n"
    "esac\n"
    "cat \"$3\" >&2\n"
    "printf 'suppressed query result\\n'\n"
    "case \"$3\" in\n"
    "  *success.sql) exit 0;;\n"
    "  *tail-signal.sql) kill -TERM \"$$\";;\n"
    "esac\n"
    "exit 3\n";
  char *psql_path;
  char *test_path;
  char *saved_path = GNUNET_strdup (getenv ("PATH"));
  struct SQLLog *log = GNUNET_new (struct SQLLog);
  char *content = GNUNET_malloc (128 * 1024);
  FILE *errors = tmpfile ();
  FILE *output = tmpfile ();
  int saved_stderr;
  int saved_stdout;

  GNUNET_asprintf (&psql_path, "%s/psql", sql_home);
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_DISK_fn_write (psql_path,
                                       script,
                                       sizeof (script) - 1,
                                       GNUNET_DISK_PERM_USER_READ
                                       | GNUNET_DISK_PERM_USER_WRITE
                                       | GNUNET_DISK_PERM_USER_EXEC));
  GNUNET_asprintf (&test_path, "%s:%s", sql_home, saved_path);
  GNUNET_assert (0 == setenv ("PATH", test_path, 1));
  GNUNET_assert (NULL != errors);
  GNUNET_assert (NULL != output);
  fflush (stderr);
  fflush (stdout);
  saved_stderr = dup (STDERR_FILENO);
  saved_stdout = dup (STDOUT_FILENO);
  GNUNET_assert (-1 != saved_stderr);
  GNUNET_assert (-1 != saved_stdout);
  GNUNET_assert (-1 != dup2 (fileno (errors), STDERR_FILENO));
  GNUNET_assert (-1 != dup2 (fileno (output), STDOUT_FILENO));
  GNUNET_logger_add (&capture_sql_log, log);

  /* Exact line boundary, followed by one extra line. */
  for (unsigned int n = 250; n <= 251; n++)
  {
    size_t used = 0;

    memset (log, 0, sizeof (*log));
    for (unsigned int i = 1; i <= n; i++)
      used += sprintf (content + used, "line-%03u\n", i);
    GNUNET_assert (GNUNET_OK == write_sql ("tail-lines", content));
    GNUNET_assert (GNUNET_SYSERR == GNUNET_PQ_exec_sql (db, "tail-lines"));
    GNUNET_assert (250 == log->lines);
    GNUNET_assert (NULL != strstr (log->messages, "psql: line-250\n"));
    GNUNET_assert ((250 == n) ==
                   (NULL != strstr (log->messages, "psql: line-001\n")));
    GNUNET_assert ((251 == n) ==
                   (NULL != strstr (log->messages, "stderr truncated")));
  }

  /* More than both the pipe capacity and byte limit, with a final partial
     line. This must drain to EOF on success as well as on failure. */
  memset (content, 'x', 100000);
  strcpy (content + 100000, "final-fragment");
  memset (log, 0, sizeof (*log));
  GNUNET_assert (GNUNET_OK == write_sql ("tail-success", content));
  GNUNET_assert (GNUNET_OK == GNUNET_PQ_exec_sql (db, "tail-success"));
  GNUNET_assert (0 == log->used);
  memset (log, 0, sizeof (*log));
  GNUNET_assert (GNUNET_OK == write_sql ("tail-long", content));
  GNUNET_assert (GNUNET_SYSERR == GNUNET_PQ_exec_sql (db, "tail-long"));
  GNUNET_assert (1 == log->lines);
  GNUNET_assert (NULL != strstr (log->messages, "stderr truncated"));
  {
    const char *line = strstr (log->messages, "psql: ");

    GNUNET_assert (NULL != line);
    GNUNET_assert (64 * 1024 + 7 == strlen (line));
    GNUNET_assert (NULL != strstr (line, "final-fragment\n"));
  }

  /* Many lines must be bounded by both limits, retaining the latest ones. */
  {
    size_t used = 0;

    for (unsigned int i = 1; i <= 10000; i++)
      used += sprintf (content + used, "line-%05u\n", i);
    memset (log, 0, sizeof (*log));
    GNUNET_assert (GNUNET_OK == write_sql ("tail-many", content));
    GNUNET_assert (GNUNET_SYSERR == GNUNET_PQ_exec_sql (db, "tail-many"));
    GNUNET_assert (250 == log->lines);
    GNUNET_assert (NULL == strstr (log->messages, "line-09750"));
    GNUNET_assert (NULL != strstr (log->messages, "psql: line-09751\n"));
    GNUNET_assert (NULL != strstr (log->messages, "psql: line-10000\n"));
  }

  memset (log, 0, sizeof (*log));
  GNUNET_assert (GNUNET_OK == write_sql ("tail-empty", ""));
  GNUNET_assert (GNUNET_SYSERR == GNUNET_PQ_exec_sql (db, "tail-empty"));
  GNUNET_assert (0 == log->lines);
  GNUNET_assert (NULL != strstr (log->messages, "psql exit code was 3"));
  GNUNET_assert (NULL == strstr (log->messages, "stderr truncated"));

  memset (log, 0, sizeof (*log));
  GNUNET_assert (GNUNET_OK == write_sql ("tail-signal", "before signal"));
  GNUNET_assert (GNUNET_SYSERR == GNUNET_PQ_exec_sql (db, "tail-signal"));
  GNUNET_assert (1 == log->lines);
  GNUNET_assert (NULL != strstr (log->messages, "terminated by signal"));
  GNUNET_assert (NULL != strstr (log->messages, "psql: before signal\n"));

  /* Daemon callers may use only a custom logger and have both standard
     output descriptors closed. The pipe writer then occupies fd 2. */
  {
    enum GNUNET_GenericReturnValue result;

    memset (log, 0, sizeof (*log));
    GNUNET_assert (GNUNET_OK == write_sql ("tail-closed", "closed-fd error\n"));
    close (STDOUT_FILENO);
    close (STDERR_FILENO);
    result = GNUNET_PQ_exec_sql (db, "tail-closed");
    GNUNET_assert (-1 != dup2 (fileno (errors), STDERR_FILENO));
    GNUNET_assert (-1 != dup2 (fileno (output), STDOUT_FILENO));
    GNUNET_assert (GNUNET_SYSERR == result);
    GNUNET_assert (NULL != strstr (log->messages, "psql: closed-fd error\n"));
  }

  /* An inherited writer must not keep capture waiting after psql exits.
     Kill the background sleep ourselves so successful tests leave no
     long-lived child behind. Allow ample scheduling slack in CI. */
  for (unsigned int success = 0; success < 2; success++)
  {
    const char *name = success ? "tail-background-success"
                              : "tail-background-failure";
    struct GNUNET_TIME_Absolute start;
    struct GNUNET_TIME_Relative elapsed;
    enum GNUNET_GenericReturnValue result;
    char *pid_path;
    FILE *pid_file;
    long child;

    memset (log, 0, sizeof (*log));
    GNUNET_assert (GNUNET_OK == write_sql (name, "background-fd error\n"));
    start = GNUNET_TIME_absolute_get ();
    result = GNUNET_PQ_exec_sql (db, name);
    elapsed = GNUNET_TIME_absolute_get_duration (start);
    GNUNET_asprintf (&pid_path, "%s%s.sql.pid", sql_dir, name);
    pid_file = fopen (pid_path, "r");
    GNUNET_assert (NULL != pid_file);
    GNUNET_assert (1 == fscanf (pid_file, "%ld", &child));
    fclose (pid_file);
    GNUNET_assert (child > 0);
    (void) kill ((pid_t) child, SIGTERM);
    GNUNET_free (pid_path);
    GNUNET_assert (elapsed.rel_value_us < 5000000);
    GNUNET_assert ((success ? GNUNET_OK : GNUNET_SYSERR) == result);
    if (success)
      GNUNET_assert (0 == log->used);
    else
      GNUNET_assert (NULL != strstr (log->messages, "psql: background-fd error\n"));
  }

  GNUNET_logger_remove (&capture_sql_log, log);
  fflush (stderr);
  fflush (stdout);
  GNUNET_assert (-1 != dup2 (saved_stderr, STDERR_FILENO));
  GNUNET_assert (-1 != dup2 (saved_stdout, STDOUT_FILENO));
  close (saved_stderr);
  close (saved_stdout);
  rewind (output);
  GNUNET_assert (EOF == fgetc (output));
  rewind (errors);
  GNUNET_assert (EOF == fgetc (errors));
  fclose (output);
  fclose (errors);
  GNUNET_assert (0 == setenv ("PATH", saved_path, 1));
  GNUNET_free (saved_path);
  GNUNET_free (test_path);
  GNUNET_free (psql_path);
  GNUNET_free (content);
  GNUNET_free (log);
  return 0;
}


int
main (int argc,
      const char *const argv[])
{
  struct GNUNET_CONFIGURATION_Handle *cfg;
  int global_ret;

  (void) argc;
  (void) argv;
  GNUNET_log_setup ("test-pq-patch",
                    "WARNING",
                    NULL);
  sql_home = GNUNET_DISK_mkdtemp ("test_pq_patch");
  if (NULL == sql_home)
  {
    fprintf (stderr,
             "Cannot run test, failed to create temporary directory\n");
    return 77;
  }
  GNUNET_asprintf (&sql_dir,
                   "%s%s",
                   sql_home,
                   DIR_SEPARATOR_STR);
  /* The versioning schema is generated into our build directory,
     which is also the working directory of this test. */
  {
    char *fn;
    enum GNUNET_GenericReturnValue ret;

    GNUNET_asprintf (&fn,
                     "%sversioning.sql",
                     sql_dir);
    ret = GNUNET_DISK_file_copy ("versioning.sql",
                                 fn);
    GNUNET_free (fn);
    if (GNUNET_OK != ret)
    {
      fprintf (stderr,
               "Cannot run test, failed to copy versioning.sql\n");
      GNUNET_DISK_directory_remove (sql_home);
      GNUNET_free (sql_dir);
      GNUNET_free (sql_home);
      return 77;
    }
  }
  cfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_CONFIGURATION_set_value_string (cfg,
                                         "test-pq-patch",
                                         "CONFIG",
                                         "postgres:///gnunetcheck");
  GNUNET_CONFIGURATION_set_value_string (cfg,
                                         "test-pq-patch",
                                         "SQL_DIR",
                                         sql_dir);
  db = GNUNET_PQ_init (cfg,
                       "test-pq-patch",
                       NULL,
                       NULL);
  GNUNET_CONFIGURATION_destroy (cfg);
  if (NULL == db)
  {
    fprintf (stderr,
             "Cannot run test, database connection failed\n");
    GNUNET_DISK_directory_remove (sql_home);
    GNUNET_free (sql_dir);
    GNUNET_free (sql_home);
    return 77;
  }
  if (GNUNET_SYSERR ==
      GNUNET_PQ_load_versioning (db))
  {
    fprintf (stderr,
             "Cannot run test, failed to setup database versioning\n");
    GNUNET_PQ_disconnect (db);
    GNUNET_DISK_directory_remove (sql_home);
    GNUNET_free (sql_dir);
    GNUNET_free (sql_home);
    return 77;
  }
  /* Remove leftovers from a previous (failed) run. */
  GNUNET_break (GNUNET_OK ==
                cleanup_db ());
  global_ret = test_check_current ();
  GNUNET_break (GNUNET_OK ==
                cleanup_db ());
  if (0 == global_ret)
  {
    global_ret = test_patch_gap ();
    GNUNET_break (GNUNET_OK ==
                  cleanup_db ());
  }
  if (0 == global_ret)
  {
    global_ret = test_sql_diagnostics ();
    GNUNET_break (GNUNET_OK ==
                  cleanup_db ());
  }
  if (0 == global_ret)
    global_ret = test_sql_output_tail ();
  GNUNET_PQ_disconnect (db);
  GNUNET_DISK_directory_remove (sql_home);
  GNUNET_free (sql_dir);
  GNUNET_free (sql_home);
  return global_ret;
}


/* end of test_pq_patch.c */
