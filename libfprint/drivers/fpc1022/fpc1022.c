/*
 * FPC1022/FPC1540 match-on-chip driver using the stock Microtrust trustlet.
 *
 * Copyright (C) 2026
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * The matcher, sensor and wrapped template database all live in the FPC
 * trustlet.  This driver only drives the trustlet through /dev/teei_fp (using
 * the same command ABI as fpc-hal), plus Gatekeeper through /dev/isee_tee0 for
 * the Android enrolment-token handshake.  Prints are therefore device-stored
 * raw handles whose fpi-data is the trustlet finger id.
 */

#define FP_COMPONENT "fpc1022"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include "drivers_api.h"
#include "fpc1022_hal.h"

#define FPC1022_NR_ENROLL_STAGES	25
#define FPC1022_MAX_TEMPLATES		25
#define FPC1022_DEFAULT_DB_PATH		"/var/lib/fprint/fpc1022.db"
#define FPC1022_SYSFS_DEVICE		"/sys/bus/platform/devices/fingerprint"
#define FPC1022_DEVICE_NODE		"/dev/teei_fp"

/* Same dedicated non-user uid/PIN as fpc-hal; see gk.c in fpc-hal. */
#define FPC1022_GK_UID			0x40000010u
#define FPC1022_GK_PIN			"fpc-hal-local"

typedef struct _FpiDeviceFpc1022 FpiDeviceFpc1022;
typedef struct _FpiDeviceFpc1022Class FpiDeviceFpc1022Class;

struct _FpiDeviceFpc1022
{
  FpDevice parent;

  gchar   *db_path;
  guint32  db_gid;

  /* Accessed from both the main loop (cancel vfunc) and the action worker. */
  gint     cancel_requested;

  /* Action worker state; only touched while an action is running. */
  gboolean sensor_needs_init;
  guint64  auth_nonce;

  /* Result already reported by an event callback, for identify. */
  gboolean identify_reported;
};

struct _FpiDeviceFpc1022Class
{
  FpDeviceClass parent_class;
};

GType fpi_device_fpc1022_get_type (void);

#define FPI_TYPE_DEVICE_FPC1022 (fpi_device_fpc1022_get_type ())
#define FPI_DEVICE_FPC1022(obj) \
  (G_TYPE_CHECK_INSTANCE_CAST ((obj), FPI_TYPE_DEVICE_FPC1022, FpiDeviceFpc1022))
#define FPI_IS_DEVICE_FPC1022(obj) \
  (G_TYPE_CHECK_INSTANCE_TYPE ((obj), FPI_TYPE_DEVICE_FPC1022))

G_DEFINE_TYPE (FpiDeviceFpc1022, fpi_device_fpc1022, FP_TYPE_DEVICE)

typedef struct
{
  guint32  finger_id;
  guint32 *ids;
  guint    n_ids;
} Fpc1022Result;

static void
fpc1022_result_free (Fpc1022Result *result)
{
  if (!result)
    return;
  g_free (result->ids);
  g_free (result);
}

typedef struct
{
  guint32 finger_id;
} Fpc1022DeleteData;

typedef enum
{
  FPC1022_EVENT_ENROLL_PROGRESS,
  FPC1022_EVENT_IDENTIFY_REPORT,
} Fpc1022EventType;

typedef struct
{
  FpDevice          *device;
  Fpc1022EventType   type;
  gint               stage;
  guint32            finger_id;
  gboolean           has_finger;
  GError            *retry;
} Fpc1022Event;

static gboolean fpc1022_event_cb (gpointer user_data);

static FpDevice *
fpc1022_device (FpiDeviceFpc1022 *self)
{
  return FP_DEVICE (self);
}

static GError *
fpc1022_cancelled_error (void)
{
  return g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                              "Operation was cancelled");
}

static GError *
fpc1022_error_from_ret (const gchar *what, gint ret)
{
  if (ret == -ECANCELED)
    return fpc1022_cancelled_error ();

  return fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                   "%s failed (%d)", what, ret);
}

static void
fpc1022_print_set_fid (FpPrint *print, guint32 finger_id)
{
  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, TRUE);
  g_object_set (print, "fpi-data",
                g_variant_new_uint32 (finger_id), NULL);
}

static FpPrint *
fpc1022_print_from_fid (FpDevice *device, guint32 finger_id)
{
  FpPrint *print = fp_print_new (device);

  fpc1022_print_set_fid (print, finger_id);

  return print;
}

static gboolean
fpc1022_parse_fid (FpPrint *print, guint32 *finger_id)
{
  g_autoptr(GVariant) data = NULL;

  g_object_get (print, "fpi-data", &data, NULL);
  if (!data || !g_variant_is_of_type (data, G_VARIANT_TYPE_UINT32))
    return FALSE;

  *finger_id = g_variant_get_uint32 (data);
  return TRUE;
}

static gboolean
fpc1022_is_cancelled (FpiDeviceFpc1022 *self)
{
  return g_atomic_int_get (&self->cancel_requested) != 0;
}

/*
 * Wait for the sysfs IRQ line to assert.  The sysfs attribute is a latch, so
 * checking its level first is essential; poll() only tells us about new
 * notifications and may not fire for an already asserted line.
 */
static gint
fpc1022_wait_irq_high (FpiDeviceFpc1022 *self)
{
  for (;;)
    {
      gint ret;

      if (fpc1022_is_cancelled (self))
        return -ECANCELED;

      ret = fp_irq_level ();
      if (ret < 0)
        return ret;
      if (ret > 0)
        return 0;

      ret = fp_irq_wait (20);
      if (ret < 0)
        return ret;
    }
}

static gint
fpc1022_ensure_sensor (FpiDeviceFpc1022 *self)
{
  gint ret;

  if (!self->sensor_needs_init)
    return 0;

  ret = sensor_init ();
  if (ret)
    {
      self->sensor_needs_init = TRUE;
      return ret < 0 ? ret : -EIO;
    }

  self->sensor_needs_init = FALSE;
  return 0;
}

static gint
fpc1022_arm_and_wait_finger (FpiDeviceFpc1022 *self)
{
  gint ret;

  ret = sensor_arm ();
  if (ret)
    {
      fp_info ("sensor arming failed (%d), reinitialising the sensor", ret);
      ret = sensor_init ();
      if (ret)
        return ret < 0 ? ret : -EIO;
      self->sensor_needs_init = FALSE;
      ret = sensor_arm ();
    }
  if (ret)
    return ret < 0 ? ret : -EIO;

  ret = fpc1022_wait_irq_high (self);
  if (ret)
    return ret;

  /* Service the latch, as the vendor HAL does before capturing. */
  ret = sensor_service ();
  if (ret < 0)
    fp_dbg ("finger-state service returned %d", ret);

  return 0;
}

/*
 * Park the sensor and wait until the finger is lifted, then leave it ready for
 * the next wakeup_setup.  Matches the proven fpc-hal sequence:
 *   deep_sleep -> finger_lost_wakeup_setup -> wait irq -> check_finger_lost_wet
 */
static gint
fpc1022_wait_finger_up (FpiDeviceFpc1022 *self)
{
  gint ret;

  ret = sensor_deep_sleep ();
  if (ret)
    fp_dbg ("sensor deep sleep before finger-up wait returned %d", ret);

  ret = ta_route (TA_MOD_SENSOR, SENSOR_FINGER_LOST_WAKEUP_SETUP, NULL, 0);
  if (ret)
    return ret < 0 ? ret : -EIO;

  ret = fpc1022_wait_irq_high (self);
  if (ret)
    return ret;

  /*
   * The fpc-hal client ignores the result of this cleanup command; the
   * trustlet can return a harmless error here after the finger is already up.
   * The next sensor_arm() (or the init fallback above) establishes the state
   * for the next touch.
   */
  ret = ta_route (TA_MOD_SENSOR, SENSOR_CHECK_FINGER_LOST_WET, NULL, 0);
  if (ret)
    fp_dbg ("check_finger_lost_wet returned %d", ret);

  return 0;
}

static gint
fpc1022_authorize_enrol (void)
{
  g_autofree gchar *pin = NULL;
  uint8_t handle[512];
  uint8_t token[69];
  size_t handle_len = sizeof (handle);
  size_t token_len = sizeof (token);
  uint64_t challenge = 0;
  gint ret;

  pin = g_strdup (FPC1022_GK_PIN);

  ret = hw_auth_init ();
  if (ret)
    return ret;

  ret = hw_auth_get_challenge (&challenge);
  if (ret)
    return ret;

  ret = gk_enroll (FPC1022_GK_UID, (const uint8_t *) pin, strlen (pin),
                   handle, &handle_len);
  if (ret)
    {
      fp_err ("Gatekeeper enroll failed (%d)", ret);
      return ret;
    }

  ret = gk_verify (FPC1022_GK_UID, challenge, handle, handle_len,
                   (const uint8_t *) pin, strlen (pin),
                   token, &token_len);
  if (ret)
    {
      fp_err ("Gatekeeper verify failed (%d)", ret);
      return ret;
    }

  if (token_len != sizeof (token))
    {
      fp_err ("Gatekeeper returned a %zu-byte token, expected %zu",
              token_len, sizeof (token));
      return -EPROTO;
    }

  return hw_auth_authorize_enrol (token, sizeof (token));
}

static void
fpc1022_post_event (FpiDeviceFpc1022 *self,
                    GMainContext     *context,
                    Fpc1022EventType  type,
                    gint              stage,
                    guint32           finger_id,
                    gboolean          has_finger,
                    GError           *retry)
{
  Fpc1022Event *event = g_new0 (Fpc1022Event, 1);

  event->device = g_object_ref (fpc1022_device (self));
  event->type = type;
  event->stage = stage;
  event->finger_id = finger_id;
  event->has_finger = has_finger;
  event->retry = retry;

  g_main_context_invoke_full (context, G_PRIORITY_DEFAULT,
                              fpc1022_event_cb, event, NULL);
}

static gboolean
fpc1022_event_cb (gpointer user_data)
{
  Fpc1022Event *event = user_data;
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (event->device);

  switch (event->type)
    {
    case FPC1022_EVENT_ENROLL_PROGRESS:
      fpi_device_enroll_progress (event->device, event->stage, NULL,
                                  g_steal_pointer (&event->retry));
      break;

    case FPC1022_EVENT_IDENTIFY_REPORT:
      {
        GError *retry = g_steal_pointer (&event->retry);

        self->identify_reported = TRUE;

        if (retry)
          {
            fpi_device_identify_report (event->device, NULL, NULL, retry);
          }
        else if (event->has_finger && event->finger_id)
          {
            FpPrint *scanned;
            FpPrint *match = NULL;
            GPtrArray *gallery = NULL;
            guint index;

            scanned = fpc1022_print_from_fid (event->device,
                                              event->finger_id);
            fpi_device_get_identify_data (event->device, &gallery);

            if (gallery &&
                g_ptr_array_find_with_equal_func (gallery, scanned,
                                                  (GEqualFunc) fp_print_equal,
                                                  &index))
              match = g_ptr_array_index (gallery, index);

            fpi_device_identify_report (event->device, match, scanned, NULL);
          }
        else
          {
            fpi_device_identify_report (event->device, NULL, NULL, NULL);
          }
      }
      break;

    default:
      g_assert_not_reached ();
    }

  g_object_unref (event->device);
  g_free (event);

  return G_SOURCE_REMOVE;
}

/* ---- open/close ---- */

static void
fpc1022_open_thread (GTask        *task,
                     gpointer      source_object,
                     gpointer      task_data,
                     GCancellable *cancellable)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (source_object);
  gint ret;

  ret = ta_open ();
  if (ret)
    goto fail;

  ret = fp_irq_open ();
  if (ret)
    goto fail;

  ret = sensor_init ();
  if (ret)
    {
      ret = ret < 0 ? ret : -EIO;
      goto fail;
    }
  self->sensor_needs_init = FALSE;

  ret = bio_ensure_init ();
  if (ret)
    goto fail;

  ret = bio_open_db (self->db_gid, self->db_path);
  if (ret < 0)
    goto fail;

  g_task_return_boolean (task, TRUE);
  return;

fail:
  if (self->sensor_needs_init == FALSE)
    sensor_deep_sleep ();
  ta_close ();
  fp_irq_close ();
  self->sensor_needs_init = TRUE;
  g_task_return_error (task,
                       fpc1022_error_from_ret ("opening the fingerprint device",
                                               ret));
}

static void
fpc1022_open_done_cb (GObject      *source_object,
                      GAsyncResult *result,
                      gpointer      user_data)
{
  g_autoptr(GError) error = NULL;

  g_task_propagate_boolean (G_TASK (result), &error);
  fpi_device_open_complete (FP_DEVICE (source_object),
                            g_steal_pointer (&error));
}

static void
fpc1022_dev_open (FpDevice *device)
{
  g_autoptr(GTask) task = NULL;

  task = g_task_new (device, NULL, fpc1022_open_done_cb, NULL);
  g_task_run_in_thread (task, fpc1022_open_thread);
}

static void
fpc1022_dev_close (FpDevice *device)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (device);

  if (!self->sensor_needs_init)
    sensor_deep_sleep ();

  ta_close ();
  fp_irq_close ();
  self->sensor_needs_init = TRUE;
  self->cancel_requested = 0;

  fpi_device_close_complete (device, NULL);
}

/* ---- identify ---- */

static void
fpc1022_identify_done_cb (GObject      *source_object,
                          GAsyncResult *result,
                          gpointer      user_data)
{
  g_autoptr(GError) error = NULL;
  Fpc1022Result *res;

  res = g_task_propagate_pointer (G_TASK (result), &error);
  fpc1022_result_free (res);

  fpi_device_identify_complete (FP_DEVICE (source_object),
                                g_steal_pointer (&error));
}

static void
fpc1022_identify_thread (GTask        *task,
                         gpointer      source_object,
                         gpointer      task_data,
                         GCancellable *cancellable)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (source_object);
  GMainContext *context = g_task_get_context (task);
  Fpc1022Result *result = g_new0 (Fpc1022Result, 1);
  GError *error = NULL;
  gint ret;
  gint finger_id = 0;
  uint32_t stored_ids[FPC1022_MAX_TEMPLATES] = { 0 };

  /*
   * The trustlet's identify command returns an error when the template set
   * is empty; libfprint/fprintd expect a clean "not found" in that case
   * (fprintd uses it while checking for an existing finger before enrolling).
   */
  ret = bio_get_finger_ids (stored_ids, FPC1022_MAX_TEMPLATES);
  if (ret < 0)
    {
      fpc1022_result_free (result);
      g_task_return_error (task,
                           fpc1022_error_from_ret ("reading template ids", ret));
      return;
    }
  if (ret == 0)
    {
      fpc1022_result_free (result);
      g_task_return_error (task,
                           fpi_device_error_new (FP_DEVICE_ERROR_DATA_NOT_FOUND));
      return;
    }

  ret = fpc1022_ensure_sensor (self);
  if (ret)
    {
      error = fpc1022_error_from_ret ("initialising the sensor", ret);
      goto out;
    }

  ret = fpc1022_arm_and_wait_finger (self);
  if (ret)
    {
      error = fpc1022_error_from_ret ("waiting for a finger", ret);
      goto out;
    }

  ret = sensor_capture ();
  if (ret)
    {
      fp_info ("capture rejected by qualifier (%d)", ret);
      fpc1022_post_event (self, context, FPC1022_EVENT_IDENTIFY_REPORT,
                          0, 0, FALSE,
                          fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));

      ret = fpc1022_wait_finger_up (self);
      if (ret == -ECANCELED)
        {
          error = fpc1022_cancelled_error ();
          goto out;
        }
      if (ret)
        {
          fp_warn ("waiting for finger-up failed (%d)", ret);
          self->sensor_needs_init = TRUE;
        }

      g_task_return_pointer (task, result, (GDestroyNotify) fpc1022_result_free);
      return;
    }

  self->auth_nonce++;
  hw_auth_set_challenge (((guint64) g_get_monotonic_time () << 8) |
                         (self->auth_nonce & 0xff));

  ret = bio_identify (&finger_id);
  if (ret < 0)
    {
      error = fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                        "trustlet identify failed (%d)", ret);
      goto out;
    }

  if (ret > 0)
    fp_dbg ("trustlet identify returned status %d", ret);

  if (finger_id)
    {
      uint8_t token[69];
      guint32 update = 0;

      /* Clear the match state so the next identify is not short-circuited. */
      if (hw_auth_get_result (token, sizeof (token)))
        fp_dbg ("could not read the auth token after match");

      if (bio_update_template (&update))
        fp_warn ("template update failed");

      /* Report the match before persisting the updated database. */
      fpc1022_post_event (self, context, FPC1022_EVENT_IDENTIFY_REPORT,
                          0, finger_id, TRUE, NULL);

      ret = db_save (self->db_path);
      if (ret)
        fp_warn ("could not persist the updated template database (%d)", ret);
    }
  else
    {
      fpc1022_post_event (self, context, FPC1022_EVENT_IDENTIFY_REPORT,
                          0, 0, FALSE, NULL);
    }

  ret = fpc1022_wait_finger_up (self);
  if (ret == -ECANCELED)
    {
      error = fpc1022_cancelled_error ();
      goto out;
    }
  if (ret)
    {
      fp_warn ("waiting for finger-up failed (%d)", ret);
      self->sensor_needs_init = TRUE;
    }

  g_task_return_pointer (task, result, (GDestroyNotify) fpc1022_result_free);
  return;

out:
  sensor_deep_sleep ();
  self->sensor_needs_init = TRUE;
  fpc1022_result_free (result);
  if (error)
    g_task_return_error (task, error);
  else
    g_task_return_error (task, fpc1022_cancelled_error ());
}

static void
fpc1022_dev_identify (FpDevice *device)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (device);
  g_autoptr(GTask) task = NULL;

  g_atomic_int_set (&self->cancel_requested, FALSE);
  self->identify_reported = FALSE;

  task = g_task_new (device, NULL, fpc1022_identify_done_cb, NULL);
  g_task_run_in_thread (task, fpc1022_identify_thread);
}

/* ---- enroll ---- */

static void
fpc1022_enroll_done_cb (GObject      *source_object,
                        GAsyncResult *result,
                        gpointer      user_data)
{
  g_autoptr(GError) error = NULL;
  Fpc1022Result *res;
  FpDevice *device = FP_DEVICE (source_object);

  res = g_task_propagate_pointer (G_TASK (result), &error);

  if (error)
    {
      fpi_device_enroll_complete (device, NULL, g_steal_pointer (&error));
    }
  else
    {
      FpPrint *print = NULL;

      fpi_device_get_enroll_data (device, &print);
      fpc1022_print_set_fid (print, res->finger_id);
      fpi_device_enroll_complete (device, g_object_ref (print), NULL);
    }

  fpc1022_result_free (res);
}

static gint
fpc1022_begin_enrol (FpiDeviceFpc1022 *self)
{
  gint ret;

  ret = bio_begin_enrol ();
  if ((guint32) ret != 0xf11fc064u)
    return ret;

  fp_info ("matcher state is stale, reinitialising it");
  ret = bio_init ();
  if (ret)
    return ret;

  ret = bio_open_db (self->db_gid, self->db_path);
  if (ret < 0)
    return ret;

  return bio_begin_enrol ();
}

static void
fpc1022_enroll_thread (GTask        *task,
                       gpointer      source_object,
                       gpointer      task_data,
                       GCancellable *cancellable)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (source_object);
  GMainContext *context = g_task_get_context (task);
  Fpc1022Result *result = g_new0 (Fpc1022Result, 1);
  GError *error = NULL;
  gint ret;
  gint stage = 0;
  gint last_remaining = -1;
  gboolean enrolling = FALSE;

  ret = fpc1022_ensure_sensor (self);
  if (ret)
    {
      error = fpc1022_error_from_ret ("initialising the sensor", ret);
      goto out;
    }

  ret = fpc1022_authorize_enrol ();
  if (ret)
    {
      error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                        "enrolment authorisation failed (%d)",
                                        ret);
      goto out;
    }

  ret = fpc1022_begin_enrol (self);
  if (ret)
    {
      error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                        "could not begin enrolment (%d)", ret);
      goto out;
    }
  enrolling = TRUE;

  for (;;)
    {
      gint remaining = 0;
      gint status;
      gint wait_ret;

      if (fpc1022_is_cancelled (self))
        {
          error = fpc1022_cancelled_error ();
          goto out;
        }

      ret = fpc1022_arm_and_wait_finger (self);
      if (ret)
        {
          error = fpc1022_error_from_ret ("waiting for a finger", ret);
          goto out;
        }

      ret = sensor_capture ();
      if (ret)
        {
          fp_info ("enrol capture rejected by qualifier (%d)", ret);
          fpc1022_post_event (self, context,
                              FPC1022_EVENT_ENROLL_PROGRESS, stage,
                              0, FALSE,
                              fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));
          wait_ret = fpc1022_wait_finger_up (self);
          if (wait_ret == -ECANCELED)
            {
              error = fpc1022_cancelled_error ();
              goto out;
            }
          if (wait_ret)
            {
              error = fpc1022_error_from_ret ("waiting for finger-up",
                                              wait_ret);
              goto out;
            }
          continue;
        }

      /* The trustlet enrols the last captured image. */
      sensor_deep_sleep ();

      status = bio_enrol (&remaining);
      if (status < 0)
        {
          error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                            "trustlet enrol failed (%d)",
                                            status);
          goto out;
        }

      if (status == 0)
        {
          gint finger_id = 0;

          ret = bio_end_enrol (&finger_id);
          if (ret || finger_id == 0)
            {
              error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                "trustlet end_enrol failed (%d, id %#x)",
                                                ret, finger_id);
              goto out;
            }

          ret = db_save (self->db_path);
          if (ret)
            {
              error = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                "saving the template database failed (%d)",
                                                ret);
              goto out;
            }

          result->finger_id = finger_id;
          sensor_deep_sleep ();
          self->sensor_needs_init = TRUE;
          g_task_return_pointer (task, result,
                                 (GDestroyNotify) fpc1022_result_free);
          return;
        }

      if (status == 6)
        {
          if (last_remaining >= 0 && remaining >= last_remaining)
            {
              /* The sample was not accepted (too similar to the last). */
              fpc1022_post_event (self, context,
                                  FPC1022_EVENT_ENROLL_PROGRESS, stage,
                                  0, FALSE,
                                  fpi_device_retry_new (FP_DEVICE_RETRY_REMOVE_FINGER));
            }
          else
            {
              last_remaining = remaining;
              stage++;
              fpc1022_post_event (self, context,
                                  FPC1022_EVENT_ENROLL_PROGRESS, stage,
                                  0, FALSE, NULL);
            }
        }
      else if (status == 5)
        {
          error = fpi_device_error_new (FP_DEVICE_ERROR_DATA_DUPLICATE);
          goto out;
        }
      else if (status == 7)
        {
          fpc1022_post_event (self, context,
                              FPC1022_EVENT_ENROLL_PROGRESS, stage,
                              0, FALSE,
                              fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER));
        }
      else if (status == 8)
        {
          fpc1022_post_event (self, context,
                              FPC1022_EVENT_ENROLL_PROGRESS, stage,
                              0, FALSE,
                              fpi_device_retry_new (FP_DEVICE_RETRY_REMOVE_FINGER));
        }
      else if (status == 9)
        {
          fpc1022_post_event (self, context,
                              FPC1022_EVENT_ENROLL_PROGRESS, stage,
                              0, FALSE,
                              fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));
        }
      else
        {
          fp_dbg ("unknown enrol status %d (remaining %d)",
                  status, remaining);
          fpc1022_post_event (self, context,
                              FPC1022_EVENT_ENROLL_PROGRESS, stage,
                              0, FALSE,
                              fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));
        }

      wait_ret = fpc1022_wait_finger_up (self);
      if (wait_ret == -ECANCELED)
        {
          error = fpc1022_cancelled_error ();
          goto out;
        }
      if (wait_ret)
        {
          error = fpc1022_error_from_ret ("waiting for finger-up", wait_ret);
          goto out;
        }
    }

out:
  sensor_deep_sleep ();
  self->sensor_needs_init = TRUE;

  if (enrolling)
    {
      /* Abort the partial enrolment and restore the last saved database. */
      if (bio_init ())
        fp_warn ("could not reset the matcher after a cancelled enrolment");
      else if (bio_open_db (self->db_gid, self->db_path) < 0)
        fp_warn ("could not restore the template database");
    }

  fpc1022_result_free (result);
  if (error)
    g_task_return_error (task, error);
  else
    g_task_return_error (task, fpc1022_cancelled_error ());
}

static void
fpc1022_dev_enroll (FpDevice *device)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (device);
  g_autoptr(GTask) task = NULL;

  g_atomic_int_set (&self->cancel_requested, FALSE);

  task = g_task_new (device, NULL, fpc1022_enroll_done_cb, NULL);
  g_task_run_in_thread (task, fpc1022_enroll_thread);
}

/* ---- storage list/delete/clear ---- */

static void
fpc1022_list_done_cb (GObject      *source_object,
                      GAsyncResult *result,
                      gpointer      user_data)
{
  g_autoptr(GError) error = NULL;
  FpDevice *device = FP_DEVICE (source_object);
  Fpc1022Result *res;

  res = g_task_propagate_pointer (G_TASK (result), &error);
  if (error)
    {
      fpi_device_list_complete (device, NULL, g_steal_pointer (&error));
    }
  else
    {
      g_autoptr(GPtrArray) prints =
        g_ptr_array_new_with_free_func (g_object_unref);

      for (guint i = 0; i < res->n_ids; i++)
        {
          FpPrint *print = fpc1022_print_from_fid (device, res->ids[i]);

          g_ptr_array_add (prints, g_object_ref_sink (print));
        }

      fpi_device_list_complete (device, g_steal_pointer (&prints), NULL);
    }

  fpc1022_result_free (res);
}

static void
fpc1022_list_thread (GTask        *task,
                     gpointer      source_object,
                     gpointer      task_data,
                     GCancellable *cancellable)
{
  uint32_t ids[FPC1022_MAX_TEMPLATES] = { 0 };
  Fpc1022Result *result = g_new0 (Fpc1022Result, 1);
  gint n;

  n = bio_get_finger_ids (ids, FPC1022_MAX_TEMPLATES);
  if (n < 0)
    {
      fpc1022_result_free (result);
      g_task_return_error (task,
                           fpc1022_error_from_ret ("listing templates", n));
      return;
    }

  result->n_ids = n;
  result->ids = g_new (guint32, n);
  for (gint i = 0; i < n; i++)
    result->ids[i] = ids[i];

  g_task_return_pointer (task, result, (GDestroyNotify) fpc1022_result_free);
}

static void
fpc1022_dev_list (FpDevice *device)
{
  g_autoptr(GTask) task = NULL;

  task = g_task_new (device, NULL, fpc1022_list_done_cb, NULL);
  g_task_run_in_thread (task, fpc1022_list_thread);
}

static void
fpc1022_delete_done_cb (GObject      *source_object,
                        GAsyncResult *result,
                        gpointer      user_data)
{
  g_autoptr(GError) error = NULL;
  Fpc1022Result *res;

  res = g_task_propagate_pointer (G_TASK (result), &error);
  fpc1022_result_free (res);

  fpi_device_delete_complete (FP_DEVICE (source_object),
                              g_steal_pointer (&error));
}

static void
fpc1022_delete_thread (GTask        *task,
                       gpointer      source_object,
                       gpointer      task_data,
                       GCancellable *cancellable)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (source_object);
  Fpc1022DeleteData *data = task_data;
  uint32_t ids[FPC1022_MAX_TEMPLATES] = { 0 };
  Fpc1022Result *result = g_new0 (Fpc1022Result, 1);
  gint n, ret;
  gboolean found = FALSE;

  n = bio_get_finger_ids (ids, FPC1022_MAX_TEMPLATES);
  if (n < 0)
    {
      fpc1022_result_free (result);
      g_task_return_error (task,
                           fpc1022_error_from_ret ("listing templates", n));
      return;
    }

  for (gint i = 0; i < n; i++)
    {
      if (ids[i] == data->finger_id)
        {
          found = TRUE;
          break;
        }
    }

  if (!found)
    {
      fpc1022_result_free (result);
      g_task_return_error (task,
                           fpi_device_error_new (FP_DEVICE_ERROR_DATA_NOT_FOUND));
      return;
    }

  ret = bio_delete ((gint) data->finger_id);
  if (ret)
    {
      fpc1022_result_free (result);
      g_task_return_error (task,
                           fpc1022_error_from_ret ("deleting template", ret));
      return;
    }

  ret = bio_activate (self->db_gid);
  if (ret)
    {
      fpc1022_result_free (result);
      g_task_return_error (task,
                           fpc1022_error_from_ret ("reloading templates", ret));
      return;
    }

  ret = db_save (self->db_path);
  if (ret)
    {
      fpc1022_result_free (result);
      g_task_return_error (task,
                           fpc1022_error_from_ret ("saving template database", ret));
      return;
    }

  g_task_return_pointer (task, result, (GDestroyNotify) fpc1022_result_free);
}

static void
fpc1022_delete_data_free (gpointer data)
{
  g_free (data);
}

static void
fpc1022_dev_delete (FpDevice *device)
{
  FpPrint *print = NULL;
  Fpc1022DeleteData *data;
  guint32 finger_id;
  g_autoptr(GTask) task = NULL;

  fpi_device_get_delete_data (device, &print);
  if (!print || !fpc1022_parse_fid (print, &finger_id))
    {
      fpi_device_delete_complete (device,
                                  fpi_device_error_new (FP_DEVICE_ERROR_DATA_INVALID));
      return;
    }

  data = g_new0 (Fpc1022DeleteData, 1);
  data->finger_id = finger_id;

  task = g_task_new (device, NULL, fpc1022_delete_done_cb, NULL);
  g_task_set_task_data (task, data, fpc1022_delete_data_free);
  g_task_run_in_thread (task, fpc1022_delete_thread);
}

static void
fpc1022_clear_done_cb (GObject      *source_object,
                       GAsyncResult *result,
                       gpointer      user_data)
{
  g_autoptr(GError) error = NULL;
  Fpc1022Result *res;

  res = g_task_propagate_pointer (G_TASK (result), &error);
  fpc1022_result_free (res);

  fpi_device_clear_storage_complete (FP_DEVICE (source_object),
                                     g_steal_pointer (&error));
}

static void
fpc1022_clear_thread (GTask        *task,
                      gpointer      source_object,
                      gpointer      task_data,
                      GCancellable *cancellable)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (source_object);
  Fpc1022Result *result = g_new0 (Fpc1022Result, 1);
  gint ret;

  ret = bio_open_db (self->db_gid, NULL);
  if (ret < 0)
    goto fail;

  ret = db_save (self->db_path);
  if (ret == -ENODATA)
    {
      unlink (self->db_path);
      ret = 0;
    }
  if (ret)
    goto fail;

  g_task_return_pointer (task, result, (GDestroyNotify) fpc1022_result_free);
  return;

fail:
  fpc1022_result_free (result);
  g_task_return_error (task,
                       fpc1022_error_from_ret ("clearing storage", ret));
}

static void
fpc1022_dev_clear_storage (FpDevice *device)
{
  g_autoptr(GTask) task = NULL;

  task = g_task_new (device, NULL, fpc1022_clear_done_cb, NULL);
  g_task_run_in_thread (task, fpc1022_clear_thread);
}

/* ---- class boilerplate ---- */

static void
fpc1022_dev_cancel (FpDevice *device)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (device);

  g_atomic_int_set (&self->cancel_requested, TRUE);
}

static void
fpc1022_dev_probe (FpDevice *device)
{
  g_autofree gchar *hwid = NULL;
  g_autofree gchar *device_id = NULL;
  g_autofree gchar *hwid_path = NULL;

  if (!g_file_test (FPC1022_DEVICE_NODE, G_FILE_TEST_EXISTS))
    {
      fpi_device_probe_complete (device, NULL, NULL,
                                 fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                           "%s is not available",
                                                           FPC1022_DEVICE_NODE));
      return;
    }

  hwid_path = g_build_filename (FPC1022_SYSFS_DEVICE, "hwid", NULL);
  if (g_file_get_contents (hwid_path, &hwid, NULL, NULL))
    g_strchomp (hwid);
  if (!hwid || !hwid[0])
    {
      g_free (hwid);
      hwid = g_strdup ("unknown");
    }

  device_id = g_strdup_printf ("fpc1022-%s", hwid);
  fpi_device_probe_complete (device, device_id,
                             "FPC1022 TEE Fingerprint Sensor", NULL);
}

static const FpIdEntry fpc1022_id_table[] = {
  { .platform_path = FPC1022_SYSFS_DEVICE },
  { .platform_path = NULL },
};

static void
fpi_device_fpc1022_init (FpiDeviceFpc1022 *self)
{
  const gchar *env_path = g_getenv ("FPC1022_DB_PATH");

  self->db_path = g_strdup (env_path && env_path[0] ?
                            env_path : FPC1022_DEFAULT_DB_PATH);
  self->db_gid = 0;
  self->cancel_requested = 0;
  self->sensor_needs_init = TRUE;
  self->identify_reported = FALSE;
  self->auth_nonce = 0;
}

static void
fpi_device_fpc1022_finalize (GObject *object)
{
  FpiDeviceFpc1022 *self = FPI_DEVICE_FPC1022 (object);

  g_clear_pointer (&self->db_path, g_free);

  G_OBJECT_CLASS (fpi_device_fpc1022_parent_class)->finalize (object);
}

static void
fpi_device_fpc1022_class_init (FpiDeviceFpc1022Class *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);
  GObjectClass *object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = fpi_device_fpc1022_finalize;

  dev_class->id = "fpc1022";
  dev_class->full_name = "FPC1022 TEE Fingerprint Sensor";
  dev_class->type = FP_DEVICE_TYPE_PLATFORM;
  dev_class->id_table = fpc1022_id_table;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->nr_enroll_stages = FPC1022_NR_ENROLL_STAGES;
  dev_class->temp_hot_seconds = -1;

  dev_class->probe = fpc1022_dev_probe;
  dev_class->open = fpc1022_dev_open;
  dev_class->close = fpc1022_dev_close;
  dev_class->enroll = fpc1022_dev_enroll;
  dev_class->identify = fpc1022_dev_identify;
  dev_class->list = fpc1022_dev_list;
  dev_class->delete = fpc1022_dev_delete;
  dev_class->clear_storage = fpc1022_dev_clear_storage;
  dev_class->cancel = fpc1022_dev_cancel;

  fpi_device_class_auto_initialize_features (dev_class);
}
