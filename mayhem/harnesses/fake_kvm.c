/* See fake_kvm.h. */
#include "fake_kvm.h"

#include "kvm/kvm.h"
#include "kvm/kvm-cpu.h"
#include "kvm/threadpool.h"
#include "kvm/ioeventfd.h"
#include "kvm/util.h"

#include <linux/err.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <pthread.h>
#include <signal.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/kvm.h>

int fake_vm_fd = -1;
int fake_sys_fd = -1;

uint8_t *fake_read_file(const char *path, size_t *size)
{
	FILE *f = fopen(path, "rb");
	uint8_t *buf = NULL;
	size_t cap = 0, len = 0, n;

	if (!f)
		exit(0);
	for (;;) {
		if (len == cap) {
			cap = cap ? cap * 2 : 4096;
			buf = realloc(buf, cap);
			if (!buf)
				exit(0);
		}
		n = fread(buf + len, 1, cap - len, f);
		if (n == 0)
			break;
		len += n;
	}
	fclose(f);
	*size = len;
	return buf;
}

static char scratch[PATH_MAX];

static int rm_one(const char *p, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st; (void)flag; (void)ftw;
	chmod(p, 0700);
	return remove(p);
}

static void scratch_cleanup(void)
{
	if (scratch[0])
		nftw(scratch, rm_one, 16, FTW_DEPTH | FTW_PHYS);
}

/*
 * A sanitizer report or a timeout ends the process without running atexit
 * handlers, so the scratch dir is also removed from the sanitizers' death
 * callback (weak: the self-test is built without sanitizers) and from the
 * handlers of the termination signals a fuzzer or timeout(1) sends; the signal is then
 * re-raised with its default action, so the exit status is unchanged.
 */
extern void __sanitizer_set_death_callback(void (*cb)(void)) __attribute__((weak));

static void scratch_signal(int sig)
{
	scratch_cleanup();
	signal(sig, SIG_DFL);
	raise(sig);
}

const char *fake_scratch_dir(void)
{
	const char *tmp;

	if (scratch[0])
		return scratch;
	tmp = getenv("TMPDIR");
	if (!tmp || !*tmp)
		tmp = "/tmp";
	snprintf(scratch, sizeof(scratch), "%s/kvmtool-fuzz-XXXXXX", tmp);
	if (!mkdtemp(scratch)) {
		perror("mkdtemp");
		abort();
	}
	atexit(scratch_cleanup);
	if (__sanitizer_set_death_callback)
		__sanitizer_set_death_callback(scratch_cleanup);
	signal(SIGTERM, scratch_signal);
	signal(SIGINT, scratch_signal);
	signal(SIGHUP, scratch_signal);
	return scratch;
}

struct kvm *fake_kvm_new(int trans)
{
	struct kvm *kvm = kvm__new();
	void *ram;

	if (IS_ERR_OR_NULL(kvm))
		abort();
	/* Real fds (so nothing else in the process gets them), mocked by __wrap_ioctl. */
	fake_sys_fd = open("/dev/null", O_RDWR);
	fake_vm_fd = open("/dev/null", O_RDWR);
	kvm->sys_fd = fake_sys_fd;
	kvm->vm_fd = fake_vm_fd;
	INIT_LIST_HEAD(&kvm->mem_banks);	/* kvm__init() does this on a real VM */
	kvm->nrcpus = 1;
	/*
	 * No vCPU thread runs: kvm__reboot() (i8042 reset command 0xfe) and
	 * kvm__pause() read kvm->cpus[0], which kvm_cpu__init() would allocate.
	 */
	kvm->cpus = calloc(2, sizeof(*kvm->cpus));
	if (!kvm->cpus)
		abort();
	kvm->cfg.nrcpus = 1;
	kvm->cfg.virtio_transport = trans;
	kvm->cfg.ram_size = FAKE_RAM_SIZE;

	ram = mmap(NULL, FAKE_RAM_SIZE, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (ram == MAP_FAILED)
		abort();
	kvm->ram_start = ram;
	kvm->ram_size = FAKE_RAM_SIZE;
	kvm->ram_pagesize = getpagesize();
	if (kvm__register_ram(kvm, 0, FAKE_RAM_SIZE, ram) < 0)
		abort();
	return kvm;
}

struct kvm_cpu *fake_vcpu(struct kvm *kvm)
{
	struct kvm_cpu *vcpu = calloc(1, sizeof(*vcpu));

	if (!vcpu)
		abort();
	vcpu->kvm = kvm;
	vcpu->vcpu_fd = -1;
	return vcpu;
}

static void wait_workers(void);

struct cursor {
	const uint8_t *p;
	size_t left;
};

static int take(struct cursor *c, void *dst, size_t n)
{
	if (c->left < n)
		return -1;
	memcpy(dst, c->p, n);
	c->p += n;
	c->left -= n;
	return 0;
}

void fake_run_ops(struct kvm *kvm, const uint8_t *data, size_t size,
		  const uint64_t *windows, size_t nr_windows)
{
	struct kvm_cpu *vcpu = fake_vcpu(kvm);
	struct cursor c = { data, size };
	uint8_t op;

	while (take(&c, &op, 1) == 0) {
		int kind = op & 3;
		bool is_write = op & 4;
		unsigned int len = 1u << ((op >> 3) & 3);
		uint8_t buf[8 * 4] = { 0 };

		switch (kind) {
		case 0: {	/* port I/O */
			uint16_t port;
			uint8_t cnt;

			if (take(&c, &port, 2) || take(&c, &cnt, 1))
				return;
			cnt = (cnt & 3) + 1;
			if (len > 4)
				len = 4;
			if (is_write && take(&c, buf, len * cnt))
				return;
			kvm__emulate_io(vcpu, port, buf,
					is_write ? KVM_EXIT_IO_OUT : KVM_EXIT_IO_IN,
					len, cnt);
			if (is_write)
				wait_workers();
			break;
		}
		case 1: {	/* MMIO */
			uint8_t win;
			uint32_t off;

			if (take(&c, &win, 1) || take(&c, &off, 4))
				return;
			if (is_write && take(&c, buf, len))
				return;
			kvm__emulate_mmio(vcpu, windows[win % nr_windows] + off,
					  buf, len, is_write);
			if (is_write)
				wait_workers();
			break;
		}
		case 2: {	/* guest writes its own RAM (vrings, buffers) */
			uint32_t addr;
			uint8_t n;

			if (take(&c, &addr, 4) || take(&c, &n, 1))
				return;
			addr %= FAKE_RAM_SIZE - 256;
			if (c.left < n)
				n = c.left;
			memcpy((uint8_t *)kvm->ram_start + addr, c.p, n);
			c.p += n;
			c.left -= n;
			break;
		}
		default: {	/* guest fills RAM with a repeated byte */
			uint32_t addr;
			uint8_t n, v;

			if (take(&c, &addr, 4) || take(&c, &n, 1) || take(&c, &v, 1))
				return;
			addr %= FAKE_RAM_SIZE - 256;
			memset((uint8_t *)kvm->ram_start + addr, v, n);
			break;
		}
		}
	}
}

/*
 * Virtqueue requests (9p, rng, balloon) run on kvmtool's thread pool.  To keep
 * each input's result independent of thread timing, every port/MMIO write is
 * followed by a rendezvous: one sentinel job per worker thread, each blocking
 * on a barrier with the main thread.  The queue is FIFO, so once every worker
 * is inside a sentinel, every job queued before them has finished.
 */
static struct thread_pool__job *sentinels;
static long nr_workers;
static pthread_barrier_t rendezvous;

static void sentinel_fn(struct kvm *kvm, void *data)
{
	(void)kvm; (void)data;
	pthread_barrier_wait(&rendezvous);
}

void fake_start_workers(struct kvm *kvm)
{
	long i;

	nr_workers = thread_pool__init(kvm);
	if (nr_workers <= 0)
		abort();
	sentinels = calloc(nr_workers, sizeof(*sentinels));
	if (!sentinels)
		abort();
	pthread_barrier_init(&rendezvous, NULL, nr_workers + 1);
	for (i = 0; i < nr_workers; i++)
		thread_pool__init_job(&sentinels[i], kvm, sentinel_fn, NULL);
}

static void wait_workers(void)
{
	long i;

	if (!nr_workers)
		return;
	for (i = 0; i < nr_workers; i++)
		thread_pool__do_job(&sentinels[i]);
	pthread_barrier_wait(&rendezvous);
}

void fake_drain(struct kvm *kvm)
{
	wait_workers();
	thread_pool__exit(kvm);
}
