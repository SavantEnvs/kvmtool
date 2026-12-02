/*
 * Known-answer checks of kvmtool's device emulation and disk layer, built
 * with the project's normal flags for mayhem/test.sh.  Each check prints
 * "PASS <name>" or "FAIL <name> ..." with the observed value; test.sh counts
 * them.  Modes (one VM per process, since device state is process-global):
 *   selftest pci            PCI config space, virtio-pci device IDs, RTC, 8250
 *   selftest mmio           virtio-mmio header registers
 *   selftest disk <image>   raw image read-back through disk_image__open/read
 */
#include "fake_kvm.h"

#include "kvm/kvm.h"
#include "kvm/kvm-cpu.h"
#include "kvm/pci.h"
#include "kvm/irq.h"
#include "kvm/disk-image.h"
#include "kvm/ioeventfd.h"
#include "kvm/virtio.h"
#include "kvm/virtio-rng.h"
#include "kvm/virtio-balloon.h"
#include "kvm/8250-serial.h"
#include "kvm/rtc.h"

#include <linux/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>

static int failures;

static void check(const char *name, unsigned long long got, unsigned long long want)
{
	if (got == want) {
		printf("PASS %s\n", name);
	} else {
		printf("FAIL %s got=0x%llx want=0x%llx\n", name, got, want);
		failures++;
	}
}

static u32 pio_rd(struct kvm_cpu *v, u16 port, int size)
{
	u32 val = 0;

	kvm__emulate_io(v, port, &val, KVM_EXIT_IO_IN, size, 1);
	return val;
}

static void pio_wr(struct kvm_cpu *v, u16 port, u32 val, int size)
{
	kvm__emulate_io(v, port, &val, KVM_EXIT_IO_OUT, size, 1);
}

static u32 cfg_rd(struct kvm_cpu *v, int dev, int reg)
{
	pio_wr(v, 0xcf8, 0x80000000u | (dev << 11) | reg, 4);
	return pio_rd(v, 0xcfc, 4);
}

static u32 mmio_rd(struct kvm_cpu *v, u64 addr)
{
	u32 val = 0;

	kvm__emulate_mmio(v, addr, (u8 *)&val, 4, 0);
	return val;
}

static int mode_pci(void)
{
	struct kvm *kvm = fake_kvm_new(VIRTIO_PCI);
	struct kvm_cpu *v;

	kvm->cfg.virtio_rng = true;
	kvm->cfg.balloon = true;
	if (irq__init(kvm) < 0 || pci__init(kvm) < 0 || ioeventfd__init(kvm) < 0 ||
	    serial8250__init(kvm) < 0 || rtc__init(kvm) < 0 ||
	    virtio_rng__init(kvm) < 0 || virtio_bln__init(kvm) < 0) {
		printf("FAIL init\n");
		return 1;
	}
	v = fake_vcpu(kvm);

	/* Device 0 = virtio-rng, device 1 = virtio-balloon (modern virtio-pci IDs). */
	check("pci_dev0_vendor_device", cfg_rd(v, 0, 0), 0x1044u << 16 | 0x1af4);
	check("pci_dev1_vendor_device", cfg_rd(v, 1, 0), 0x1045u << 16 | 0x1af4);
	check("pci_dev0_subsys", cfg_rd(v, 0, 0x2c), 0x0044u << 16 | 0x1af4);
	check("pci_absent_device", cfg_rd(v, 7, 0), 0xffffffffu);
	check("pci_config_address_readback", pio_rd(v, 0xcf8, 4), 0x80000000u | (7 << 11));
	/* ECAM window: same register through MMIO. */
	check("pci_ecam_vendor", mmio_rd(v, KVM_PCI_CFG_AREA), 0x1044u << 16 | 0x1af4);
	/* BAR0 sizing: write all-ones, read back the size mask (I/O BAR). */
	pio_wr(v, 0xcf8, 0x80000000u | 0x10, 4);
	pio_wr(v, 0xcfc, 0xffffffffu, 4);
	check("pci_bar0_size_mask", pio_rd(v, 0xcfc, 4) & 0xfffffffcu, 0xffffff00u);

	/* CMOS register D reports valid RAM/time (VRT). */
	pio_wr(v, 0x70, 0x0d, 1);
	check("rtc_reg_d_vrt", pio_rd(v, 0x71, 1), 0x80);
	/* 8250 scratch register round-trips; LSR reports an empty transmitter. */
	pio_wr(v, 0x3f8 + 7, 0x5a, 1);
	check("uart_scratch", pio_rd(v, 0x3f8 + 7, 1), 0x5a);
	check("uart_lsr_thre_temt", pio_rd(v, 0x3f8 + 5, 1) & 0x60, 0x60);
	return failures != 0;
}

static int mode_mmio(void)
{
	struct kvm *kvm = fake_kvm_new(VIRTIO_MMIO);
	struct kvm_cpu *v;

	kvm->cfg.virtio_rng = true;
	if (irq__init(kvm) < 0 || ioeventfd__init(kvm) < 0 || virtio_rng__init(kvm) < 0) {
		printf("FAIL init\n");
		return 1;
	}
	v = fake_vcpu(kvm);
	check("mmio_magic", mmio_rd(v, KVM_VIRTIO_MMIO_AREA + 0x000), 0x74726976u);
	check("mmio_version", mmio_rd(v, KVM_VIRTIO_MMIO_AREA + 0x004), 2);
	check("mmio_device_id", mmio_rd(v, KVM_VIRTIO_MMIO_AREA + 0x008), 4);
	check("mmio_vendor_id", mmio_rd(v, KVM_VIRTIO_MMIO_AREA + 0x00c), 0x4d564b4cu);
	return failures != 0;
}

static int mode_disk(const char *path)
{
	struct kvm *kvm = kvm__new();
	struct disk_image *disk = NULL;
	char buf[512];
	struct iovec iov = { buf, sizeof(buf) };
	unsigned long long sum = 0;
	unsigned int i;

	kvm->cfg.disk_image[0].filename = path;
	kvm->cfg.disk_image[0].readonly = true;
	kvm->nr_disks = 1;
	if (disk_image__init(kvm) == 0)
		disk = kvm->disks[0];
	if (IS_ERR_OR_NULL(disk)) {
		printf("FAIL disk_open\n");
		return 1;
	}
	check("disk_size", disk->size, 8 * 512);
	check("disk_read_len", disk_image__read(disk, 3, &iov, 1, NULL), 512);
	for (i = 0; i < sizeof(buf); i++)
		sum += (unsigned char)buf[i];
	check("disk_sector3_sum", sum, 512ull * 3);
	return failures != 0;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp(argv[1], "pci"))
		return mode_pci();
	if (argc >= 2 && !strcmp(argv[1], "mmio"))
		return mode_mmio();
	if (argc >= 3 && !strcmp(argv[1], "disk"))
		return mode_disk(argv[2]);
	fprintf(stderr, "usage: %s pci|mmio|disk <image>\n", argv[0]);
	return 2;
}
