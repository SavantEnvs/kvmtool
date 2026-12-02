/* KVM ioctl mock for the guest harnesses (linked with -Wl,--wrap=ioctl); see fake_kvm.h. */
#include <stdarg.h>
#include <linux/kvm.h>

extern int fake_vm_fd;
extern int fake_sys_fd;

int __real_ioctl(int fd, unsigned long request, ...);
int __wrap_ioctl(int fd, unsigned long request, ...);

/*
 * Mock the KVM kernel interface: requests on the fake VM/system fds succeed
 * and do nothing.  Of the extensions only KVM_CAP_IOEVENTFD is reported, as
 * every KVM kvmtool supports has it and the virtio transports refuse to set up
 * a queue without it.  Everything else goes to the real ioctl.
 */
int __wrap_ioctl(int fd, unsigned long request, ...)
{
	va_list ap;
	void *arg;

	va_start(ap, request);
	arg = va_arg(ap, void *);
	va_end(ap);

	if (fd >= 0 && (fd == fake_vm_fd || fd == fake_sys_fd)) {
		if (request == KVM_CHECK_EXTENSION)
			return (long)arg == KVM_CAP_IOEVENTFD;
		return 0;
	}
	return __real_ioctl(fd, request, arg);
}

