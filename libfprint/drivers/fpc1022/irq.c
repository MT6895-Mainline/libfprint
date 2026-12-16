// SPDX-License-Identifier: GPL-2.0
/*
 * Finger-detect interrupt, taken from the kernel driver's sysfs contract.
 *
 * The driver's threaded IRQ handler calls sysfs_notify() on its "irq"
 * attribute, so userspace waits with poll(POLLPRI) and then reads the file to
 * re-arm the notification.  The same file's contents are the IRQ line level.
 *
 * The device is found the way the vendor HAL finds it: walk
 * /sys/bus/platform/devices and pick the entry carrying the driver's
 * attributes, rather than relying on a fixed name.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "fpc1022_hal.h"

#define SYSFS_PLATFORM_DEVICES	"/sys/bus/platform/devices"
#define IRQ_ATTR		"irq"
#define MARKER_ATTR		"hw_reset"

static int irq_fd = -1;
static char irq_path[512];

/*
 * Existence check, not readability: the driver's marker attribute is
 * write-only (0200), so opening it here would fail on a device that is
 * perfectly fine.
 */
static int file_exists(const char *dir, const char *name)
{
	char path[512];

	snprintf(path, sizeof(path), "%s/%s/%s", SYSFS_PLATFORM_DEVICES, dir,
		 name);

	return access(path, F_OK) == 0;
}

int fp_irq_open(void)
{
	struct dirent *ent;
	DIR *dir;

	dir = opendir(SYSFS_PLATFORM_DEVICES);
	if (!dir) {
		log_err("sysfs: cannot open %s: %s", SYSFS_PLATFORM_DEVICES,
			strerror(errno));
		return -errno;
	}

	while ((ent = readdir(dir))) {
		if (ent->d_name[0] == '.')
			continue;
		if (!file_exists(ent->d_name, MARKER_ATTR))
			continue;
		if (!file_exists(ent->d_name, IRQ_ATTR))
			continue;

		snprintf(irq_path, sizeof(irq_path), "%s/%s/%s",
			 SYSFS_PLATFORM_DEVICES, ent->d_name, IRQ_ATTR);
		log_info("irq: using %s", irq_path);
		break;
	}

	closedir(dir);

	if (!irq_path[0]) {
		log_err("irq: no fingerprint platform device found");
		return -ENODEV;
	}

	irq_fd = open(irq_path, O_RDONLY | O_CLOEXEC);
	if (irq_fd < 0) {
		log_err("irq: open %s: %s", irq_path, strerror(errno));
		return -errno;
	}

	return 0;
}

void fp_irq_close(void)
{
	if (irq_fd >= 0) {
		close(irq_fd);
		irq_fd = -1;
	}
	irq_path[0] = '\0';
}

int fp_irq_level(void)
{
	char buf[16];
	ssize_t n;

	if (irq_fd < 0)
		return -EBADF;

	if (lseek(irq_fd, 0, SEEK_SET) < 0)
		return -errno;

	n = read(irq_fd, buf, sizeof(buf) - 1);
	if (n <= 0)
		return -errno;

	buf[n] = '\0';

	return atoi(buf);
}

int fp_irq_wait(int timeout_ms)
{
	struct pollfd pfd = {
		.fd = irq_fd,
		.events = POLLPRI,
	};
	char buf[16];
	int ret;

	if (irq_fd < 0)
		return -EBADF;

	ret = poll(&pfd, 1, timeout_ms);
	if (ret < 0)
		return (errno == EINTR) ? 0 : -errno;
	if (ret == 0)
		return 0;

	/*
	 * Reading the attribute clears the notification, otherwise poll() would
	 * keep reporting the same event.
	 */
	if (lseek(irq_fd, 0, SEEK_SET) >= 0)
		(void)read(irq_fd, buf, sizeof(buf) - 1);

	if (!(pfd.revents & POLLPRI))
		return 0;

	return 1;
}
