/*
 * Shared scaffolding for the kvmtool harnesses: a VM without /dev/kvm.
 *
 * The fuzz environment has no /dev/kvm, so the harnesses build a `struct kvm`
 * by hand (guest RAM is an anonymous mapping registered through kvmtool's own
 * kvm__register_ram()) and link with -Wl,--wrap=ioctl so the KVM ioctls the
 * device code issues (memory slots, irq lines, MSI routing, ioeventfds) are
 * mocked: they succeed on the fake VM fd and do nothing.  That only mocks the
 * kernel; every byte of device emulation is kvmtool's own code.
 */
#ifndef MAYHEM_FAKE_KVM_H
#define MAYHEM_FAKE_KVM_H

#include <stddef.h>
#include <stdint.h>

struct kvm;
struct kvm_cpu;

#define FAKE_RAM_SIZE (16UL << 20)

/* Reads the whole file named by path; exits 0 when it cannot be read. */
uint8_t *fake_read_file(const char *path, size_t *size);

/* Build a VM with `trans` (enum virtio_trans) as the virtio transport. */
struct kvm *fake_kvm_new(int trans);
struct kvm_cpu *fake_vcpu(struct kvm *kvm);

/* A per-process scratch directory under $TMPDIR, removed at exit, on a
 * sanitizer report and on SIGTERM/SIGINT/SIGHUP. */
const char *fake_scratch_dir(void);

/*
 * Interpret `data` as a stream of guest operations:
 *   op byte: bits 0-1 kind (0 = port I/O, 1 = MMIO, 2 = write guest RAM,
 *            3 = fill guest RAM), bit 2 = write, bits 3-4 log2(access size)
 *   port I/O: u16 port, u8 count-1 (low 2 bits), [data if write]
 *   MMIO:     u8 window, u32 offset, [data if write]  (window picks a base)
 *   RAM write: u32 guest address, u8 length, bytes
 *   RAM fill:  u32 guest address, u8 length, u8 value
 */
void fake_run_ops(struct kvm *kvm, const uint8_t *data, size_t size,
		  const uint64_t *windows, size_t nr_windows);

/* Start kvmtool's thread pool (virtqueue workers) with a rendezvous hook. */
void fake_start_workers(struct kvm *kvm);

/* Let the virtqueue worker threads finish the work the ops queued. */
void fake_drain(struct kvm *kvm);

#endif
