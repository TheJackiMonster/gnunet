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
  GNUNET_PQ_disconnect (db);
  GNUNET_DISK_directory_remove (sql_home);
  GNUNET_free (sql_dir);
  GNUNET_free (sql_home);
  return global_ret;
}


/* end of test_pq_patch.c */
