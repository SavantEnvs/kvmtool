/*
 * Kernel image loading: `lkvm run -k <kernel> -i <initrd> -p <cmdline>` hands
 * the files to kvm__load_kernel(), which on x86 parses the bzImage boot
 * header (setup sectors, protocol version, cmdline size, initrd_addr_max),
 * copies setup + kernel into guest RAM, places the initrd below
 * initrd_addr_max, and falls back to a flat binary.
 *
 * File-input target.  The input carries the three things lkvm run passes as
 * independent parts, so the cmdline-size and initrd-placement branches get
 * values of their own:
 *   u8  flags        bit 0: pass an initrd (-i), bit 1: pass a cmdline (-p),
 *                    bit 2: a display is configured (--vnc), which selects
 *                    the vidmode branch
 *   u16 vidmode      kvm->cfg.arch.vidmode (--vidmode)
 *   u16 cmdline_len  length of the cmdline bytes that follow
 *   u16 initrd_len   length of the initrd bytes that follow
 *   u32 initrd_size  the initrd file's size: the file is extended (sparse)
 *                    to max(initrd_len, initrd_size), capped at 2x guest RAM
 *   cmdline bytes, initrd bytes, then the kernel image (rest of the input)
 * The kernel and initrd are written to files in the per-process scratch dir,
 * as lkvm opens them by name.  Invalid images make kvmtool die() with exit
 * status 1, as lkvm does.
 */
#include "fake_kvm.h"

#include "kvm/kvm.h"
#include "kvm/virtio.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HDR_LEN 11

static uint16_t le16(const uint8_t *p) { return p[0] | p[1] << 8; }
static uint32_t le32(const uint8_t *p) { return le16(p) | (uint32_t)le16(p + 2) << 16; }

static void write_file(const char *path, const uint8_t *p, size_t n, size_t size)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

	if (fd < 0)
		abort();
	while (n) {
		ssize_t w = write(fd, p, n);

		if (w <= 0)
			abort();
		p += w;
		n -= w;
	}
	if (size && ftruncate(fd, size) < 0)
		abort();
	close(fd);
}

int main(int argc, char **argv)
{
	char kernel[PATH_MAX], initrd[PATH_MAX];
	char *cmdline = NULL;
	struct kvm *kvm;
	uint8_t *data, *p, flags;
	size_t size, left, cl, il;
	uint32_t isize;
	uint16_t vidmode;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <input>\n", argv[0]);
		return 1;
	}
	data = fake_read_file(argv[1], &size);
	if (size < HDR_LEN)
		return 0;
	flags = data[0];
	vidmode = le16(data + 1);
	cl = le16(data + 3);
	il = le16(data + 5);
	isize = le32(data + 7);
	p = data + HDR_LEN;
	left = size - HDR_LEN;
	if (cl > left)
		cl = left;
	if (flags & 2) {
		cmdline = malloc(cl + 1);
		if (!cmdline)
			abort();
		memcpy(cmdline, p, cl);
		cmdline[cl] = 0;	/* lkvm's -p is a C string */
	}
	p += cl;
	left -= cl;
	if (il > left)
		il = left;
	if (isize > 2 * FAKE_RAM_SIZE)
		isize = 2 * FAKE_RAM_SIZE;

	snprintf(kernel, sizeof(kernel), "%s/kernel", fake_scratch_dir());
	snprintf(initrd, sizeof(initrd), "%s/initrd", fake_scratch_dir());
	write_file(initrd, p, il, isize > il ? isize : 0);
	write_file(kernel, p + il, left - il, 0);
	free(data);

	kvm = fake_kvm_new(VIRTIO_PCI);
	kvm->cfg.vnc = flags & 4;
	kvm->cfg.arch.vidmode = vidmode;
	kvm__load_kernel(kvm, kernel, (flags & 1) ? initrd : NULL, cmdline);
	free(cmdline);
	return 0;
}
