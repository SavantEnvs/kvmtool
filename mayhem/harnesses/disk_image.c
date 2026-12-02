/*
 * Disk image parsing: `lkvm run -d <image>` opens the image through
 * disk_image__init() -> disk_image__open(), which probes QCOW1/QCOW2 (qcow_probe: header, L1 table,
 * refcount table) and falls back to raw.  The guest then reads sectors
 * through disk_image__read(), which walks the QCOW L1/L2 tables, the cluster
 * cache and (with zlib) compressed clusters.
 *
 * File-input target: the input file is the disk image.  After the open, the
 * harness reads a fixed set of sectors spread over the virtual disk, the way
 * a booting guest reads its partition table and filesystem.
 */
#include "kvm/kvm.h"
#include "kvm/disk-image.h"
#include <linux/err.h>
#include "kvm/util.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>

int main(int argc, char **argv)
{
	static char buf[4][4096];
	struct iovec iov[4];
	struct disk_image *disk;
	struct kvm *kvm;
	u64 nsect, picks[8];
	unsigned int i;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <image>\n", argv[0]);
		return 1;
	}

	kvm = kvm__new();
	if (IS_ERR_OR_NULL(kvm))
		return 0;
	kvm->cfg.disk_image[0].filename = argv[1];
	kvm->cfg.disk_image[0].readonly = true;
	kvm->nr_disks = 1;
	if (disk_image__init(kvm) < 0)
		return 0;
	disk = kvm->disks[0];

	for (i = 0; i < 4; i++) {
		iov[i].iov_base = buf[i];
		iov[i].iov_len = (i == 3) ? 512 : sizeof(buf[i]);
	}

	nsect = disk->size / SECTOR_SIZE;
	picks[0] = 0;
	picks[1] = 1;
	picks[2] = 63;
	picks[3] = 2048;
	picks[4] = nsect / 3;
	picks[5] = nsect / 2;
	picks[6] = nsect > 32 ? nsect - 32 : 0;
	picks[7] = nsect > 1 ? nsect - 1 : 0;

	for (i = 0; i < 8; i++) {
		if (picks[i] >= nsect)
			continue;
		/* Stay inside the virtual disk, as the virtio-blk front end does. */
		if (picks[i] + 25 <= nsect)
			disk_image__read(disk, picks[i], iov, 4, NULL);
		else
			disk_image__read(disk, picks[i], &iov[3], 1, NULL);
	}

	disk_image__exit(kvm);
	return 0;
}
