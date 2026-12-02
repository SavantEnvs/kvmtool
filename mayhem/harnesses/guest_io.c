/*
 * Guest-driven device emulation: everything a guest can reach through port
 * I/O and MMIO exits, which is kvmtool's main attack surface.
 *
 * Built twice:
 *   GUEST_TRANSPORT=VIRTIO_PCI  -> kvm_guest_pci : PCI config space (0xcf8/0xcfc
 *        and the ECAM window), virtio-pci BARs (modern + MSI-X).
 *   GUEST_TRANSPORT=VIRTIO_MMIO -> kvm_guest_mmio: the virtio-mmio transport.
 * Both also have the x86 legacy ports: 8250 UART, CMOS RTC and the i8042
 * keyboard controller (kbd__init is static, so hw/i8042.c is compiled into
 * this file, see below).
 * Behind each transport sit virtio-blk (raw image in a memfd), virtio-9p
 * (export = a per-process scratch dir), virtio-rng and virtio-balloon, so a
 * guest that writes vrings into RAM and kicks a queue reaches their request
 * parsers.
 *
 * File-input target (one process per input): the device registries, the
 * MMIO/PIO trees and the device state are process globals with no reset
 * path, so each input gets a fresh VM.  Input format: fake_kvm.h.  Thread
 * pool work is waited for after every write (fake_kvm.c); virtio-blk runs
 * requests on its own I/O thread, which nothing waits for, so a blk request
 * kicked by the last ops may still be in flight when the process exits.
 */
#include "fake_kvm.h"

#include "kvm/kvm.h"
#include "kvm/pci.h"
#include "kvm/irq.h"
#include "kvm/disk-image.h"
#include "kvm/ioeventfd.h"
#include "kvm/threadpool.h"
#include "kvm/virtio.h"
#include "kvm/virtio-9p.h"
#include "kvm/virtio-blk.h"
#include "kvm/virtio-rng.h"
#include "kvm/virtio-balloon.h"
#include "kvm/8250-serial.h"
#include "kvm/rtc.h"

#include <linux/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef GUEST_TRANSPORT
#error "define GUEST_TRANSPORT"
#endif

/*
 * The i8042 controller's kbd__init() is static and runs only from kvmtool's
 * full init list (which needs a real /dev/kvm), so hw/i8042.c is compiled
 * into this TU as is.  Its two global functions are renamed so they do not
 * clash with the copy in the lkvm objects (they feed keyboard/mouse bytes
 * from the vnc/sdl UIs, which no target runs).
 */
#define kbd_queue harness_kbd_queue
#define mouse_queue harness_mouse_queue
#include "../../hw/i8042.c"
#undef kbd_queue
#undef mouse_queue

#define CHECK(x) do { if ((x) < 0) { fprintf(stderr, "init failed: %s\n", #x); abort(); } } while (0)

static struct disk_image *make_disk(void)
{
	struct disk_image *disk;
	struct stat st;
	int fd = memfd_create("kvmtool-fuzz-disk", 0);

	if (fd < 0 || ftruncate(fd, 1 << 20) < 0 || fstat(fd, &st) < 0)
		abort();
	disk = raw_image__probe(fd, &st, false);
	if (IS_ERR_OR_NULL(disk))
		abort();
	return disk;
}

int main(int argc, char **argv)
{
	static struct disk_image *disks[1];
	struct kvm *kvm;
	uint8_t *data;
	size_t size;
	const uint64_t windows[] = {
		KVM_PCI_CFG_AREA, KVM_PCI_MMIO_AREA, KVM_VIRTIO_MMIO_AREA,
	};

	if (argc < 2) {
		fprintf(stderr, "usage: %s <input>\n", argv[0]);
		return 1;
	}
	data = fake_read_file(argv[1], &size);

	kvm = fake_kvm_new(GUEST_TRANSPORT);
	kvm->cfg.virtio_rng = true;
	kvm->cfg.balloon = true;
	disks[0] = make_disk();
	kvm->disks = disks;
	kvm->nr_disks = 1;

	CHECK(irq__init(kvm));
	CHECK(pci__init(kvm));
	CHECK(ioeventfd__init(kvm));
	CHECK(serial8250__init(kvm));
	CHECK(rtc__init(kvm));
	CHECK(kbd__init(kvm));
	CHECK(virtio_blk__init(kvm));
	CHECK(virtio_9p__register(kvm, fake_scratch_dir(), "fuzz"));
	CHECK(virtio_9p__init(kvm));
	CHECK(virtio_rng__init(kvm));
	CHECK(virtio_bln__init(kvm));
	fake_start_workers(kvm);

	fake_run_ops(kvm, data, size, windows, sizeof(windows) / sizeof(windows[0]));
	fake_drain(kvm);
	free(data);
	return 0;
}
