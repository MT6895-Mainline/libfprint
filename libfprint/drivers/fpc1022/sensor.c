// SPDX-License-Identifier: GPL-2.0
/*
 * Sensor operations, one wrapper per trustlet subcommand.
 *
 * Lifecycle on this part:
 *
 *   device_init   power up, reset and configure the sensor over the secure SPI
 *                 link (takes ~1.4 s, only after power-on or a deep sleep)
 *   wakeup_setup  arm finger detection; the sensor then owns the IRQ line
 *   ...           a finger asserts IRQ, which reaches us through sysfs
 *   service       read and clear the interrupt latch (check_fngr_dwn_up_int)
 *   capture       grab and qualify an image
 *   deep_sleep    drop the sensor into its lowest power state
 */
#include "fpc1022_hal.h"

int sensor_init(void)
{
	int ret = ta_route(TA_MOD_SENSOR, SENSOR_DEVICE_INIT, NULL, 0);

	if (ret)
		log_err("sensor: device init failed (%d)", ret);
	else
		log_info("sensor: initialised");

	return ret;
}

int sensor_arm(void)
{
	int ret = ta_route(TA_MOD_SENSOR, SENSOR_WAKEUP_SETUP, NULL, 0);

	if (ret)
		log_err("sensor: arming finger detect failed (%d)", ret);
	else
		log_info("sensor: armed, waiting for a finger");

	return ret;
}

/*
 * Service the interrupt latch and report the finger state: the trustlet returns
 * 1 while a finger is down and 0 once it has been lifted.  This is the only
 * reliable finger-state source - the IRQ line level cannot tell us, because
 * servicing the latch drops it even with the finger still resting.
 */
int sensor_service(void)
{
	return ta_route(TA_MOD_SENSOR, SENSOR_CHECK_FNGR_DWN_UP_INT, NULL, 0);
}

int sensor_capture(void)
{
	int ret = ta_route(TA_MOD_SENSOR, SENSOR_CAPTURE, NULL, 0);

	/*
	 * The trustlet runs qualify_capture, so the return value is the image
	 * quality verdict rather than a plain error: 0 means a usable image,
	 * anything else is why it was rejected (too little coverage, no
	 * finger, ...).
	 */
	if (ret)
		log_info("sensor: capture rejected by the qualifier (%d)", ret);
	else
		log_info("sensor: captured a usable image");

	return ret;
}

int sensor_deep_sleep(void)
{
	int ret = ta_route(TA_MOD_SENSOR, SENSOR_DEEP_SLEEP, NULL, 0);

	if (ret)
		log_err("sensor: deep sleep failed (%d)", ret);
	else
		log_info("sensor: deep sleep");

	return ret;
}
