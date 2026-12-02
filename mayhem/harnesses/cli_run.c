/*
 * `lkvm run <args>` command line: util/parse-options.c and every option
 * callback of builtin-run.c (memory/size parsing, -d disk specs incl. the
 * scsi:<wwpn>:<tpgt> form handled by disk_img_name_parser, --9p, -n netdev
 * specs, --vfio, transport and loglevel parsers).
 *
 * File-input target: the input is split on NUL/newline into argv and handed
 * to handle_command() exactly as main.c does, with "run" prepended.  Bad
 * options make kvmtool print usage and exit(); good ones reach kvm__init(),
 * which fails cleanly because every ioctl is mocked to fail with ENOTTY (so
 * no VM is ever started, even on a host with /dev/kvm).
 *
 * Host state: the lkvm state dir is a per-process scratch dir, and inputs
 * using --sandbox (which deletes and rewrites the named file) are rejected:
 * any long option whose name is a prefix of "sandbox", since parse-options
 * accepts unambiguous abbreviations ("--sand=x").  Other arguments, such as
 * "-p sandbox", are kept.
 */
#include "kvm/kvm.h"
#include "kvm/kvm-cmd.h"
#include "fake_kvm.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_ARGS 64

int __wrap_ioctl(int fd, unsigned long request, ...);
int __wrap_ioctl(int fd, unsigned long request, ...)
{
	(void)fd;
	(void)request;
	errno = ENOTTY;
	return -1;
}

static int is_sandbox_opt(const char *arg)
{
	size_t n;

	if (strncmp(arg, "--", 2))
		return 0;
	arg += 2;
	n = strcspn(arg, "=");
	return n && !strncmp(arg, "sandbox", n);
}

int main(int argc, char **argv)
{
	const char *args[MAX_ARGS + 2];
	uint8_t *data;
	size_t size, i, start = 0;
	int n = 0;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <input>\n", argv[0]);
		return 1;
	}
	data = fake_read_file(argv[1], &size);
	data = realloc(data, size + 1);
	if (!data)
		return 0;
	data[size] = 0;

	args[n++] = "run";
	for (i = 0; i <= size && n < MAX_ARGS + 1; i++) {
		if (data[i] == '\n' || data[i] == 0) {
			data[i] = 0;
			if (i > start) {
				if (is_sandbox_opt((char *)data + start))
					return 0;
				args[n++] = (char *)data + start;
			}
			start = i + 1;
		}
	}
	args[n] = NULL;

	kvm__set_dir("%s/", fake_scratch_dir());
	if (chdir(fake_scratch_dir()) < 0)
		return 0;
	return handle_command(kvm_commands, n, args);
}
