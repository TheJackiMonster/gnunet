/*
     This file is part of GNUnet.
     Copyright (C) 2003, 2004, 2005, 2006, 2007 GNUnet e.V.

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
 * @file util/test_configuration.c
 * @brief Test that the configuration module works.
 * @author Christian Grothoff
 */


#include "platform.h"
#include "gnunet_util_lib.h"


/* Test Configuration Diffs Options */
enum
{
  EDIT_NOTHING,
  EDIT_SECTION,
  EDIT_ALL,
  ADD_NEW_SECTION,
  ADD_NEW_ENTRY,
  REMOVE_SECTION,
  REMOVE_ENTRY,
  COMPARE,
  PRINT
};

static struct GNUNET_CONFIGURATION_Handle *cfg;
static struct GNUNET_CONFIGURATION_Handle *cfg_default;

struct DiffsCBData
{
  struct GNUNET_CONFIGURATION_Handle *cfg;
  struct GNUNET_CONFIGURATION_Handle *cfgDiffs;
  const char *section;
  int callBackOption;
  int status;
};


/**
 * Test basic and verbose diagnostics rendering.
 */
static int
testDiagnostics (void)
{
  static const char low[] =
    "[DIAGNOSTICS]\n"
    "VALUE = old\n"
    "SINGLE = only\n";
  static const char middle[] =
    "[diagnostics]\n"
    "value = final\n";
  static const char high[] =
    "[DIAGNOSTICS]\n"
    "VALUE = final\n";
  struct GNUNET_CONFIGURATION_Handle *diag_cfg;
  char *basic;
  char *verbose;
  const char *high_pos;
  const char *middle_pos;
  const char *low_pos;
  int ret = 0;

  diag_cfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_CONFIGURATION_enable_diagnostics (diag_cfg);
  if ( (GNUNET_OK !=
        GNUNET_CONFIGURATION_deserialize (diag_cfg,
                                          low,
                                          strlen (low),
                                          "low.conf")) ||
       (GNUNET_OK !=
        GNUNET_CONFIGURATION_deserialize (diag_cfg,
                                          middle,
                                          strlen (middle),
                                          "middle.conf")) ||
       (GNUNET_OK !=
        GNUNET_CONFIGURATION_deserialize (diag_cfg,
                                          high,
                                          strlen (high),
                                          "high.conf")) )
  {
    GNUNET_break (0);
    GNUNET_CONFIGURATION_destroy (diag_cfg);
    return 1;
  }
  basic = GNUNET_CONFIGURATION_serialize_diagnostics (diag_cfg);
  if ( (NULL == strstr (basic,
                        "# high.conf:2\nVALUE = final\n")) ||
       (NULL != strstr (basic,
                        "duplicate definitions")) ||
       (NULL != strstr (basic,
                        "middle.conf:2")) ||
       (NULL != strstr (basic,
                        "low.conf:2")) )
  {
    GNUNET_break (0);
    ret = 2;
  }
  GNUNET_free (basic);

  verbose = GNUNET_CONFIGURATION_serialize_diagnostics_verbose (diag_cfg);
  high_pos = strstr (verbose,
                     "#   high.conf:2 (effective)\n");
  middle_pos = strstr (verbose,
                       "#   middle.conf:2 (same value)\n");
  low_pos = strstr (verbose,
                    "#   low.conf:2 (different value)\n");
  if ( (NULL == strstr (verbose,
                        "# duplicate definitions (highest precedence first):\n")) ||
       (NULL == high_pos) ||
       (NULL == middle_pos) ||
       (NULL == low_pos) ||
       (! (high_pos < middle_pos)) ||
       (! (middle_pos < low_pos)) ||
       (NULL == strstr (verbose,
                        "# low.conf:3\nSINGLE = only\n")) )
  {
    GNUNET_break (0);
    ret = 3;
  }
  GNUNET_free (verbose);
  GNUNET_CONFIGURATION_destroy (diag_cfg);
  return ret;
}


/**
 * Overwrite a temporary test file.
 */
static enum GNUNET_GenericReturnValue
write_test_file (const char *filename,
                 const char *contents)
{
  struct GNUNET_DISK_FileHandle *fh;
  size_t size = strlen (contents);

  fh = GNUNET_DISK_file_open (filename,
                              GNUNET_DISK_OPEN_WRITE
                              | GNUNET_DISK_OPEN_TRUNCATE,
                              GNUNET_DISK_PERM_USER_READ
                              | GNUNET_DISK_PERM_USER_WRITE);
  if (NULL == fh)
    return GNUNET_SYSERR;
  if ( ((ssize_t) size) !=
       GNUNET_DISK_file_write (fh,
                               contents,
                               size) )
  {
    GNUNET_DISK_file_close (fh);
    return GNUNET_SYSERR;
  }
  return GNUNET_DISK_file_close (fh);
}


/**
 * Test that \@inline-secret\@ preserves all source definitions.
 */
static int
testDiagnosticsInlineSecret (void)
{
  static const char secret[] =
    "[SECRET]\n"
    "VALUE = secret-old\n"
    "VALUE = final\n";
  struct GNUNET_CONFIGURATION_Handle *diag_cfg = NULL;
  char *secret_filename;
  char *main_filename;
  char *main_contents = NULL;
  char *verbose = NULL;
  char *secret_old_location = NULL;
  char *secret_final_location = NULL;
  char *main_before_location = NULL;
  char *main_final_location = NULL;
  int ret = 0;

  secret_filename = GNUNET_DISK_mktemp (
    "gnunet-test-configuration-secret.conf");
  main_filename = GNUNET_DISK_mktemp (
    "gnunet-test-configuration-main.conf");
  if ( (NULL == secret_filename) ||
       (NULL == main_filename) )
  {
    ret = 1;
    goto cleanup;
  }
  GNUNET_asprintf (&main_contents,
                   "[SECRET]\n"
                   "VALUE = before\n"
                   "@INLINE-SECRET@ SECRET %s\n"
                   "VALUE = final\n",
                   secret_filename);
  if ( (GNUNET_OK !=
        write_test_file (secret_filename,
                         secret)) ||
       (GNUNET_OK !=
        write_test_file (main_filename,
                         main_contents)) )
  {
    ret = 2;
    goto cleanup;
  }

  diag_cfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_CONFIGURATION_enable_diagnostics (diag_cfg);
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_parse (diag_cfg,
                                  main_filename))
  {
    ret = 3;
    goto cleanup;
  }
  verbose = GNUNET_CONFIGURATION_serialize_diagnostics_verbose (diag_cfg);
  GNUNET_asprintf (&main_final_location,
                   "#   %s:4 (effective)\n",
                   main_filename);
  GNUNET_asprintf (&secret_final_location,
                   "#   %s:3 (same value)\n",
                   secret_filename);
  GNUNET_asprintf (&secret_old_location,
                   "#   %s:2 (different value)\n",
                   secret_filename);
  GNUNET_asprintf (&main_before_location,
                   "#   %s:2 (different value)\n",
                   main_filename);
  if ( (NULL == strstr (verbose,
                        main_final_location)) ||
       (NULL == strstr (verbose,
                        secret_final_location)) ||
       (NULL == strstr (verbose,
                        secret_old_location)) ||
       (NULL == strstr (verbose,
                        main_before_location)) )
  {
    GNUNET_break (0);
    ret = 4;
  }

cleanup:
  GNUNET_free (main_final_location);
  GNUNET_free (secret_final_location);
  GNUNET_free (secret_old_location);
  GNUNET_free (main_before_location);
  GNUNET_free (verbose);
  if (NULL != diag_cfg)
    GNUNET_CONFIGURATION_destroy (diag_cfg);
  GNUNET_free (main_contents);
  if (NULL != secret_filename)
  {
    (void) unlink (secret_filename);
    GNUNET_free (secret_filename);
  }
  if (NULL != main_filename)
  {
    (void) unlink (main_filename);
    GNUNET_free (main_filename);
  }
  return ret;
}


struct CleanResult
{
  unsigned int count;
  unsigned int lines[2];
};


/**
 * Record cleanup callbacks.
 */
static void
recordCleanedDefinition (void *cls,
                         const char *section,
                         const char *option,
                         unsigned int line)
{
  struct CleanResult *result = cls;

  GNUNET_assert (0 == strcmp (section,
                              "CLEAN"));
  GNUNET_assert (result->count < 2);
  if (4 == line)
    GNUNET_assert (0 == strcmp (option,
                                "VALUE"));
  else if (6 == line)
    GNUNET_assert (0 == strcmp (option,
                                "REDUNDANT"));
  else
    GNUNET_assert (0);
  result->lines[result->count++] = line;
}


/**
 * Check that cleanup removes the maximum safe set, preserves untouched bytes,
 * does not rewrite a no-op, and rejects a target changed after parsing.
 */
static int
testClean (void)
{
  static const char included[] =
    "[CLEAN]\n"
    "VALUE = A\n"
    "VALUE = B\n"
    "REDUNDANT = same\n"
    "DIFFERENT = included\n";
  static const char changed[] =
    "[CLEAN]\n"
    "VALUE = changed\n";
  struct GNUNET_CONFIGURATION_Handle *clean_cfg = NULL;
  struct CleanResult result = { 0 };
  struct stat before;
  struct stat after;
  char *included_filename = NULL;
  char *main_filename = NULL;
  char *main_contents = NULL;
  char *expected = NULL;
  char *actual = NULL;
  uint64_t actual_size;
  unsigned int removed;
  int ret = 0;

  included_filename = GNUNET_DISK_mktemp (
    "gnunet-test-configuration-clean-included.conf");
  main_filename = GNUNET_DISK_mktemp (
    "gnunet-test-configuration-clean-main.conf");
  if ( (NULL == included_filename) ||
       (NULL == main_filename) )
  {
    ret = 1;
    goto cleanup;
  }
  GNUNET_asprintf (&main_contents,
                   "# heading\n"
                   "@INLINE@ %s\n"
                   "[CLEAN]\n"
                   "VALUE = A\n"
                   "VALUE=A\n"
                   "REDUNDANT = same\n"
                   "DIFFERENT = main\n"
                   "# tail\n",
                   included_filename);
  GNUNET_asprintf (&expected,
                   "# heading\n"
                   "@INLINE@ %s\n"
                   "[CLEAN]\n"
                   "VALUE=A\n"
                   "DIFFERENT = main\n"
                   "# tail\n",
                   included_filename);
  if ( (GNUNET_OK != write_test_file (included_filename,
                                      included)) ||
       (GNUNET_OK != write_test_file (main_filename,
                                      main_contents)) )
  {
    ret = 2;
    goto cleanup;
  }
  clean_cfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_CONFIGURATION_enable_diagnostics (clean_cfg);
  if ( (GNUNET_OK !=
        GNUNET_CONFIGURATION_parse (clean_cfg,
                                    main_filename)) ||
       (GNUNET_OK !=
        GNUNET_CONFIGURATION_clean_file (clean_cfg,
                                         main_filename,
                                         &recordCleanedDefinition,
                                         &result,
                                         &removed)) ||
       (2 != removed) ||
       (2 != result.count) ||
       (4 != result.lines[0]) ||
       (6 != result.lines[1]) )
  {
    ret = 3;
    goto cleanup;
  }
  if ( (GNUNET_OK !=
        GNUNET_DISK_file_size (main_filename,
                               &actual_size,
                               GNUNET_NO,
                               GNUNET_YES)) ||
       (actual_size != strlen (expected)) )
  {
    ret = 4;
    goto cleanup;
  }
  actual = GNUNET_malloc ((size_t) actual_size);
  if ( ((ssize_t) actual_size !=
        GNUNET_DISK_fn_read (main_filename,
                             actual,
                             (size_t) actual_size)) ||
       (0 != memcmp (actual,
                     expected,
                     (size_t) actual_size)) )
  {
    ret = 5;
    goto cleanup;
  }
  GNUNET_free (actual);
  actual = GNUNET_malloc (strlen (included));
  if ( ((ssize_t) strlen (included) !=
        GNUNET_DISK_fn_read (included_filename,
                             actual,
                             strlen (included))) ||
       (0 != memcmp (actual,
                     included,
                     strlen (included))) )
  {
    ret = 5;
    goto cleanup;
  }
  GNUNET_free (actual);
  actual = NULL;
  GNUNET_CONFIGURATION_destroy (clean_cfg);
  clean_cfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_CONFIGURATION_enable_diagnostics (clean_cfg);
  if ( (GNUNET_OK !=
        GNUNET_CONFIGURATION_parse (clean_cfg,
                                    main_filename)) ||
       (0 != stat (main_filename,
                   &before)) ||
       (GNUNET_OK !=
        GNUNET_CONFIGURATION_clean_file (clean_cfg,
                                         main_filename,
                                         NULL,
                                         NULL,
                                         &removed)) ||
       (0 != removed) ||
       (0 != stat (main_filename,
                   &after)) ||
       (before.st_ino != after.st_ino) )
  {
    ret = 6;
    goto cleanup;
  }
  if ( (GNUNET_OK != write_test_file (main_filename,
                                      changed)) ||
       (GNUNET_SYSERR !=
        GNUNET_CONFIGURATION_clean_file (clean_cfg,
                                         main_filename,
                                         NULL,
                                         NULL,
                                         &removed)) )
  {
    ret = 7;
    goto cleanup;
  }
  actual = GNUNET_malloc (strlen (changed));
  if ( ((ssize_t) strlen (changed) !=
        GNUNET_DISK_fn_read (main_filename,
                             actual,
                             strlen (changed))) ||
       (0 != memcmp (actual,
                     changed,
                     strlen (changed))) )
    ret = 8;

cleanup:
  GNUNET_free (actual);
  if (NULL != clean_cfg)
    GNUNET_CONFIGURATION_destroy (clean_cfg);
  GNUNET_free (expected);
  GNUNET_free (main_contents);
  if (NULL != included_filename)
  {
    (void) unlink (included_filename);
    GNUNET_free (included_filename);
  }
  if (NULL != main_filename)
  {
    (void) unlink (main_filename);
    GNUNET_free (main_filename);
  }
  return ret;
}


static void
initDiffsCBData (struct DiffsCBData *cbData)
{
  cbData->section = NULL;
  cbData->cfg = NULL;
  cbData->cfgDiffs = NULL;
  cbData->callBackOption = -1;
  cbData->status = 0;
}


/**
 * callback function for modifying
 * and comparing configuration
 */
static void
diffsCallBack (void *cls,
               const char *section,
               const char *option,
               const char *value)
{
  struct DiffsCBData *cbData = cls;
  int cbOption = cbData->callBackOption;

  if (0 == strcasecmp ("PATHS",
                       section))
    return;
  switch (cbOption)
  {
  case EDIT_SECTION:
    if (NULL == cbData->section)
      cbData->section = section;
    if (strcmp (cbData->section, section) == 0)
    {
      GNUNET_CONFIGURATION_set_value_string (cbData->cfg, section, option,
                                             "new-value");
      GNUNET_CONFIGURATION_set_value_string (cbData->cfgDiffs, section, option,
                                             "new-value");
    }
    break;
  case EDIT_ALL:
    GNUNET_CONFIGURATION_set_value_string (cbData->cfg, section, option,
                                           "new-value");
    GNUNET_CONFIGURATION_set_value_string (cbData->cfgDiffs, section, option,
                                           "new-value");
    break;
  case ADD_NEW_ENTRY:
    {
      static int hit = 0;

      if (hit == 0)
      {
        hit = 1;
        GNUNET_CONFIGURATION_set_value_string (cbData->cfg, section, "new-key",
                                               "new-value");
        GNUNET_CONFIGURATION_set_value_string (cbData->cfgDiffs, section,
                                               "new-key", "new-value");
      }
      break;
    }
  case COMPARE:
    {
      int ret;
      char *diffValue;

      diffValue = NULL;
      ret =
        GNUNET_CONFIGURATION_get_value_string (cbData->cfgDiffs,
                                               section,
                                               option,
                                               &diffValue);
      if (NULL != diffValue)
      {
        if ( (ret == GNUNET_SYSERR) ||
             (strcmp (diffValue, value) != 0) )
        {
          GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                      "Unexpected value %s in %s/%s\n",
                      diffValue,
                      section,
                      option);
          cbData->status = 1;
        }
      }
      else
      {
        GNUNET_log (GNUNET_ERROR_TYPE_ERROR,
                    "Unexpected value %s in %s/%s\n",
                    diffValue,
                    section,
                    option);
        cbData->status = 1;
      }
      GNUNET_free (diffValue);
      break;
    }

#if 0
  case PRINT:
    if (NULL == cbData->section)
    {
      cbData->section = section;
      printf ("\nSection: %s\n", section);
    }
    else if (strcmp (cbData->section, section) != 0)
    {
      cbData->section = section;
      printf ("\nSection: %s\n", section);
    }
    printf ("%s = %s\n", option, value);
#endif
  default:
    break;
  }
}


static struct GNUNET_CONFIGURATION_Handle *
editConfiguration (struct GNUNET_CONFIGURATION_Handle *cfg_,
                   int option)
{
  struct DiffsCBData diffsCB;

  initDiffsCBData (&diffsCB);
  diffsCB.cfgDiffs = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet
                                                    ());

  switch (option)
  {
  case EDIT_SECTION:
  case EDIT_ALL:
  case ADD_NEW_ENTRY:
    diffsCB.callBackOption = option;
    diffsCB.cfg = cfg_;
    GNUNET_CONFIGURATION_iterate (cfg_, diffsCallBack, &diffsCB);
    break;

  case EDIT_NOTHING:
    /* Do nothing */
    break;

  case ADD_NEW_SECTION:
    {
      int i;
      char *key;

      for (i = 0; i < 5; i++)
      {
        GNUNET_asprintf (&key, "key%d", i);
        GNUNET_CONFIGURATION_set_value_string (cfg_, "new-section", key,
                                               "new-value");
        GNUNET_CONFIGURATION_set_value_string (diffsCB.cfgDiffs, "new-section",
                                               key, "new-value");
        GNUNET_free (key);
      }
      break;
    }

  case REMOVE_SECTION:
    break;

  case REMOVE_ENTRY:
    break;

  default:
    break;
  }

  return diffsCB.cfgDiffs;
}


/**
 * Checking configuration diffs
 */
static int
checkDiffs (struct GNUNET_CONFIGURATION_Handle *cfg_, int option)
{
  struct GNUNET_CONFIGURATION_Handle *cfg_new;
  struct GNUNET_CONFIGURATION_Handle *cfgDiffs;
  struct DiffsCBData cbData;
  int ret;
  char *diffsFileName;

  initDiffsCBData (&cbData);

  cfg_new = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  /* load defaults */
  GNUNET_assert (GNUNET_OK == GNUNET_CONFIGURATION_load (cfg_new, NULL));

  /* Modify configuration and save it */
  cfgDiffs = editConfiguration (cfg_new, option);
  diffsFileName = GNUNET_DISK_mktemp ("gnunet-test-configurations-diffs.conf");
  if (diffsFileName == NULL)
  {
    GNUNET_break (0);
    GNUNET_CONFIGURATION_destroy (cfg_new);
    GNUNET_CONFIGURATION_destroy (cfgDiffs);
    return 1;
  }
  GNUNET_CONFIGURATION_write_diffs (cfg_, cfg_new, diffsFileName);
  GNUNET_CONFIGURATION_destroy (cfg_new);

  /* Compare the dumped configuration with modifications done */
  cfg_new = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_assert (GNUNET_OK ==
                 GNUNET_CONFIGURATION_parse (cfg_new,
                                             diffsFileName));
  if (0 != remove (diffsFileName))
    GNUNET_log_strerror_file (GNUNET_ERROR_TYPE_WARNING, "remove",
                              diffsFileName);
  cbData.callBackOption = COMPARE;
  cbData.cfgDiffs = cfgDiffs;
  GNUNET_CONFIGURATION_iterate (cfg_new,
                                &diffsCallBack,
                                &cbData);
  if (1 == (ret = cbData.status))
  {
    fprintf (stderr, "%s",
             "Incorrect Configuration Diffs: Diffs may contain data not actually edited\n");
    goto housekeeping;
  }
  cbData.cfgDiffs = cfg_new;
  GNUNET_CONFIGURATION_iterate (cfgDiffs, diffsCallBack, &cbData);
  if ((ret = cbData.status) == 1)
    fprintf (stderr, "%s",
             "Incorrect Configuration Diffs: Data may be missing in diffs\n");

housekeeping:
#if 0
  cbData.section = NULL;
  cbData.callBackOption = PRINT;
  printf ("\nExpected Diffs:\n");
  GNUNET_CONFIGURATION_iterate (cfgDiffs, diffsCallBack, &cbData);
  cbData.section = NULL;
  printf ("\nActual Diffs:\n");
  GNUNET_CONFIGURATION_iterate (cfg, diffsCallBack, &cbData);
#endif
  GNUNET_CONFIGURATION_destroy (cfg_new);
  GNUNET_CONFIGURATION_destroy (cfgDiffs);
  GNUNET_free (diffsFileName);
  return ret;
}


static int
testConfig ()
{
  char *c;
  unsigned long long l;
  float f;

  if (GNUNET_OK != GNUNET_CONFIGURATION_get_value_string (cfg, "test", "b", &c))
    return 1;
  if (0 != strcmp ("b", c))
  {
    fprintf (stderr, "Got `%s'\n", c);
    GNUNET_free (c);
    return 2;
  }
  GNUNET_free (c);
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_get_value_number (cfg, "test", "five", &l))
  {
    GNUNET_break (0);
    return 3;
  }
  if (5 != l)
  {
    GNUNET_break (0);
    return 4;
  }
  GNUNET_CONFIGURATION_set_value_string (cfg, "more", "c", "YES");
  if (GNUNET_NO == GNUNET_CONFIGURATION_get_value_yesno (cfg, "more", "c"))
  {
    GNUNET_break (0);
    return 5;
  }
  GNUNET_CONFIGURATION_set_value_number (cfg, "NUMBERS", "TEN", 10);
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_get_value_string (cfg, "NUMBERS", "TEN", &c))
  {
    GNUNET_break (0);
    return 6;
  }
  if (0 != strcmp (c, "10"))
  {
    GNUNET_free (c);
    GNUNET_break (0);
    return 7;
  }
  GNUNET_free (c);

  // This only works if we have this locale.
  if (NULL != setlocale (LC_NUMERIC, "de_DE"))
  {
    GNUNET_CONFIGURATION_set_value_string (cfg, "NUMBERS", "FLOAT_TEST_INVALID",
                                           "1,23");
    if (GNUNET_SYSERR !=
        GNUNET_CONFIGURATION_get_value_float (cfg, "NUMBERS",
                                              "FLOAT_TEST_INVALID", &f))
    {
      printf ("Parsed: %f\n", (double) f);
      GNUNET_break (0);
      return 6;
    }
    GNUNET_CONFIGURATION_set_value_float (cfg, "NUMBERS", "FLOAT_TEST", 1.23);
    if (GNUNET_OK !=
        GNUNET_CONFIGURATION_get_value_string (cfg, "NUMBERS", "FLOAT_TEST", &c)
        )
    {
      GNUNET_break (0);
      return 6;
    }
    if (0 != strncmp (c, "1.23", 4))
    {
      printf ("%s\n", c);
      GNUNET_free (c);
      GNUNET_break (0);
      return 7;
    }
    GNUNET_free (c);
  }
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_get_value_filename (cfg, "last", "test", &c))
  {
    GNUNET_break (0);
    return 8;
  }

  if (0 != strcmp (c, "/hello/world"))
  {
    GNUNET_break (0);
    GNUNET_free (c);
    return 9;
  }
  GNUNET_free (c);

  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_get_value_size (cfg, "last", "size", &l))
  {
    GNUNET_break (0);
    return 10;
  }
  if (l != 512 * 1024)
  {
    GNUNET_break (0);
    return 11;
  }
  return 0;
}


static const char *want[] = {
  "/Hello",
  "/File Name",
  "/World",
  NULL,
  NULL,
};

static int
check (void *data, const char *fn)
{
  int *idx = data;

  if (0 == strcmp (want[*idx], fn))
  {
    (*idx)++;
    return GNUNET_OK;
  }
  GNUNET_break (0);
  return GNUNET_SYSERR;
}


static int
testConfigFilenames ()
{
  int idx;

  idx = 0;
  if (3 !=
      GNUNET_CONFIGURATION_iterate_value_filenames (cfg, "FILENAMES", "test",
                                                    &check, &idx))
  {
    GNUNET_break (0);
    return 8;
  }
  if (idx != 3)
    return 16;
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_remove_value_filename (cfg, "FILENAMES", "test",
                                                  "/File Name"))
  {
    GNUNET_break (0);
    return 24;
  }

  if (GNUNET_NO !=
      GNUNET_CONFIGURATION_remove_value_filename (cfg, "FILENAMES", "test",
                                                  "/File Name"))
  {
    GNUNET_break (0);
    return 32;
  }
  if (GNUNET_NO !=
      GNUNET_CONFIGURATION_remove_value_filename (cfg, "FILENAMES", "test",
                                                  "Stuff"))
  {
    GNUNET_break (0);
    return 40;
  }

  if (GNUNET_NO !=
      GNUNET_CONFIGURATION_append_value_filename (cfg, "FILENAMES", "test",
                                                  "/Hello"))
  {
    GNUNET_break (0);
    return 48;
  }
  if (GNUNET_NO !=
      GNUNET_CONFIGURATION_append_value_filename (cfg, "FILENAMES", "test",
                                                  "/World"))
  {
    GNUNET_break (0);
    return 56;
  }

  if (GNUNET_YES !=
      GNUNET_CONFIGURATION_append_value_filename (cfg, "FILENAMES", "test",
                                                  "/File 1"))
  {
    GNUNET_break (0);
    return 64;
  }

  if (GNUNET_YES !=
      GNUNET_CONFIGURATION_append_value_filename (cfg, "FILENAMES", "test",
                                                  "/File 2"))
  {
    GNUNET_break (0);
    return 72;
  }

  idx = 0;
  want[1] = "/World";
  want[2] = "/File 1";
  want[3] = "/File 2";
  if (4 !=
      GNUNET_CONFIGURATION_iterate_value_filenames (cfg, "FILENAMES", "test",
                                                    &check, &idx))
  {
    GNUNET_break (0);
    return 80;
  }
  if (idx != 4)
  {
    GNUNET_break (0);
    return 88;
  }
  return 0;
}


/**
 * Check one $-expansion.
 */
static int
check_expansion (const struct GNUNET_CONFIGURATION_Handle *ecfg,
                 const char *in,
                 const char *want)
{
  char *out = GNUNET_CONFIGURATION_expand_dollar (ecfg,
                                                  GNUNET_strdup (in));
  int ret = 0;

  if (0 != strcmp (out,
                   want))
  {
    fprintf (stderr,
             "Expanding `%s' gave `%s', wanted `%s'\n",
             in,
             out,
             want);
    ret = 1;
  }
  GNUNET_free (out);
  return ret;
}


/**
 * Test $-expansion of terms that expand to the empty string.
 */
static int
testExpandEmpty (void)
{
  struct GNUNET_CONFIGURATION_Handle *ecfg;
  int ret = 0;

  ecfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_CONFIGURATION_set_value_string (ecfg,
                                         "PATHS",
                                         "EMPTY",
                                         "");
  GNUNET_CONFIGURATION_set_value_string (ecfg,
                                         "PATHS",
                                         "B",
                                         "/b");
  ret += check_expansion (ecfg, "abc${EMPTY}", "abc");
  ret += check_expansion (ecfg, "$EMPTY", "");
  ret += check_expansion (ecfg, "${EMPTY}$B", "/b");
  ret += check_expansion (ecfg, "x${EMPTY}${EMPTY}y$B/z", "xy/b/z");
  ret += check_expansion (ecfg, "$NOT_SET_ANYWHERE/$B", "$NOT_SET_ANYWHERE//b");
  GNUNET_CONFIGURATION_destroy (ecfg);
  return ret;
}


/**
 * Test $-expansion of definitions that refer to themselves.
 */
static int
testExpandRecursive (void)
{
  struct GNUNET_CONFIGURATION_Handle *ecfg;
  int ret = 0;

  ecfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_CONFIGURATION_set_value_string (ecfg,
                                         "PATHS",
                                         "SELF",
                                         "$SELF/x");
  GNUNET_CONFIGURATION_set_value_string (ecfg,
                                         "PATHS",
                                         "A",
                                         "$B/a");
  GNUNET_CONFIGURATION_set_value_string (ecfg,
                                         "PATHS",
                                         "B",
                                         "$A/b");
  GNUNET_CONFIGURATION_set_value_string (ecfg,
                                         "PATHS",
                                         "D",
                                         "${D:-dflt}/d");
  GNUNET_CONFIGURATION_set_value_string (ecfg,
                                         "PATHS",
                                         "TWICE",
                                         "${TWICE}:${TWICE}");
  GNUNET_assert (0 == setenv ("GNUNET_TEST_SELF_ENV",
                              "$GNUNET_TEST_SELF_ENV/e",
                              1));
  ret += check_expansion (ecfg, "$SELF", "$SELF/x");
  ret += check_expansion (ecfg, "$A", "$A/b/a");
  ret += check_expansion (ecfg, "$D", "dflt/d");
  ret += check_expansion (ecfg, "$TWICE", "${TWICE}:${TWICE}");
  ret += check_expansion (ecfg,
                          "$GNUNET_TEST_SELF_ENV",
                          "$GNUNET_TEST_SELF_ENV/e");
  GNUNET_assert (0 == unsetenv ("GNUNET_TEST_SELF_ENV"));
  GNUNET_CONFIGURATION_destroy (ecfg);
  return ret;
}


/**
 * Test serializing a configuration with a section whose
 * \@inline-secret\@ file cannot be read.
 */
static int
testSerializeInaccessible (void)
{
  static const char data[] =
    "[a]\n"
    "X = 1\n"
    "@inline-secret@ secret /nonexistent/gnunet-test-secret.conf\n";
  struct GNUNET_CONFIGURATION_Handle *scfg;
  char *mem;
  size_t size;
  int ret = 0;

  scfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_deserialize (scfg,
                                        data,
                                        strlen (data),
                                        "test_configuration_data.conf"))
  {
    GNUNET_break (0);
    GNUNET_CONFIGURATION_destroy (scfg);
    return 1;
  }
  mem = GNUNET_CONFIGURATION_serialize (scfg,
                                        &size);
  if ( (NULL != memmem (mem,
                        size,
                        "[secret]",
                        strlen ("[secret]"))) ||
       (NULL == memmem (mem,
                        size,
                        "X = 1",
                        strlen ("X = 1"))) )
  {
    GNUNET_break (0);
    ret = 1;
  }
  GNUNET_free (mem);
  GNUNET_CONFIGURATION_destroy (scfg);
  return ret;
}


/**
 * Check that a section header line in @a data is accepted.
 */
static int
check_section_header (const char *data,
                      size_t size)
{
  struct GNUNET_CONFIGURATION_Handle *pcfg;
  char *v = NULL;
  int ret = 0;

  pcfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  if ( (GNUNET_OK !=
        GNUNET_CONFIGURATION_deserialize (pcfg,
                                          data,
                                          size,
                                          NULL)) ||
       (GNUNET_OK !=
        GNUNET_CONFIGURATION_get_value_string (pcfg,
                                               "b",
                                               "Y",
                                               &v)) ||
       (0 != strcmp (v,
                     "2")) )
  {
    fprintf (stderr,
             "Failed to parse section header in `%s'\n",
             data);
    ret = 1;
  }
  GNUNET_free (v);
  GNUNET_CONFIGURATION_destroy (pcfg);
  return ret;
}


/**
 * Test parsing lines with whitespace around section headers and with
 * NUL bytes.
 */
static int
testParseLines (void)
{
  static const char nul[] = "[a]\nX = 1\0\t\t\t\t\n";
  struct GNUNET_CONFIGURATION_Handle *pcfg;
  int ret = 0;

  ret += check_section_header ("[a]\nX = 1\n  [b]\nY = 2\n",
                               strlen ("[a]\nX = 1\n  [b]\nY = 2\n"));
  ret += check_section_header ("[b] \nY = 2\n",
                               strlen ("[b] \nY = 2\n"));
  ret += check_section_header ("[b]\r\nY = 2\r\n",
                               strlen ("[b]\r\nY = 2\r\n"));
  pcfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  if (GNUNET_SYSERR !=
      GNUNET_CONFIGURATION_deserialize (pcfg,
                                        nul,
                                        sizeof (nul) - 1,
                                        NULL))
  {
    fprintf (stderr,
             "Accepted a NUL byte in a line\n");
    ret++;
  }
  GNUNET_CONFIGURATION_destroy (pcfg);
  return ret;
}


/**
 * Test that parsing a float option leaves the thread's locale alone.
 */
static int
testFloatLocale (void)
{
  struct GNUNET_CONFIGURATION_Handle *fcfg;
  locale_t before = uselocale ((locale_t) 0);
  float f;
  int ret = 0;

  fcfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_CONFIGURATION_set_value_float (fcfg,
                                        "f",
                                        "set",
                                        1.5f);
  GNUNET_CONFIGURATION_set_value_string (fcfg,
                                         "f",
                                         "bad",
                                         "1.5x");
  if ( (GNUNET_OK !=
        GNUNET_CONFIGURATION_get_value_float (fcfg,
                                              "f",
                                              "set",
                                              &f)) ||
       (1.5f != f) ||
       (GNUNET_SYSERR !=
        GNUNET_CONFIGURATION_get_value_float (fcfg,
                                              "f",
                                              "bad",
                                              &f)) )
  {
    GNUNET_break (0);
    ret = 1;
  }
  if (before != uselocale ((locale_t) 0))
  {
    fprintf (stderr,
             "Parsing a float option changed the thread's locale\n");
    ret = 1;
  }
  GNUNET_CONFIGURATION_destroy (fcfg);
  return ret;
}


int
main (int argc, char *argv[])
{
  int failureCount = 0;
  char *c;

  GNUNET_log_setup ("test_configuration", "WARNING", NULL);
  failureCount += testDiagnostics ();
  failureCount += testDiagnosticsInlineSecret ();
  failureCount += testClean ();
  failureCount += testExpandEmpty ();
  failureCount += testExpandRecursive ();
  failureCount += testSerializeInaccessible ();
  failureCount += testParseLines ();
  failureCount += testFloatLocale ();
  if (failureCount > 0)
    goto error;

  cfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  GNUNET_assert (cfg != NULL);
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_parse (cfg, "test_configuration_data.conf"))
  {
    fprintf (stderr, "%s", "Failed to parse configuration file\n");
    GNUNET_CONFIGURATION_destroy (cfg);
    return 1;
  }
  failureCount += testConfig ();
  if (failureCount > 0)
    goto error;

  failureCount = testConfigFilenames ();
  if (failureCount > 0)
    goto error;

  if (GNUNET_OK != GNUNET_CONFIGURATION_write (cfg, "/tmp/gnunet-test.conf"))
  {
    fprintf (stderr, "%s", "Failed to write configuration file\n");
    GNUNET_CONFIGURATION_destroy (cfg);
    return 1;
  }
  GNUNET_CONFIGURATION_destroy (cfg);
  GNUNET_assert (0 == unlink ("/tmp/gnunet-test.conf"));

  cfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_load (cfg,
                                 "test_configuration_data.conf"))
  {
    GNUNET_break (0);
    GNUNET_CONFIGURATION_destroy (cfg);
    return 1;
  }
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_get_value_string (cfg, "TESTING", "WEAKRANDOM", &c))
  {
    GNUNET_break (0);
    GNUNET_CONFIGURATION_destroy (cfg);
    return 1;
  }
  if (0 != strcmp (c, "YES"))
  {
    GNUNET_break (0);
    GNUNET_free (c);
    GNUNET_CONFIGURATION_destroy (cfg);
    return 1;
  }

  GNUNET_free (c);
  GNUNET_CONFIGURATION_destroy (cfg);

  /* Testing configuration diffs */
  cfg_default = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  if (GNUNET_OK !=
      GNUNET_CONFIGURATION_load (cfg_default,
                                 NULL))
  {
    GNUNET_break (0);
    GNUNET_CONFIGURATION_destroy (cfg_default);
    return 1;
  }

  /* Nothing changed in the new configuration */
  failureCount += checkDiffs (cfg_default, EDIT_NOTHING);

  /* Modify all entries of the last section */
  failureCount += checkDiffs (cfg_default, EDIT_SECTION);

  /* Add a new section */
  failureCount += checkDiffs (cfg_default, ADD_NEW_SECTION);

  /* Add a new entry to the last section */
  failureCount += checkDiffs (cfg_default, ADD_NEW_ENTRY);

  /* Modify all entries in the configuration */
  failureCount += checkDiffs (cfg_default, EDIT_ALL);

  GNUNET_CONFIGURATION_destroy (cfg_default);

error:
  if (failureCount != 0)
  {
    fprintf (stderr, "Test failed: %u\n", failureCount);
    return 1;
  }
  return 0;
}
