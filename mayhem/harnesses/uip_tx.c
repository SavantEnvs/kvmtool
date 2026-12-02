/*
 * User-mode network stack (`lkvm run -n mode=user`, the default): every frame
 * the guest transmits on virtio-net goes to uip_tx(), which parses Ethernet,
 * ARP, IPv4, ICMP, UDP (incl. the built-in DHCP server's option parsing) and
 * TCP, building replies that the guest receives via uip_rx().
 *
 * File-input target: the input is a sequence of frames, each a little-endian
 * u16 length followed by that many bytes (virtio-net header + Ethernet frame),
 * sent one by one.  After each frame the replies are drained with uip_rx(), as
 * the virtio-net RX queue would (uip_tx blocks once its 20 buffers are used).
 *
 * Environment: the stack opens host sockets towards guest-chosen addresses.
 * So no traffic leaves the process (linked with
 * -Wl,--wrap=socket,--wrap=connect,--wrap=sendto): a TCP socket is one end of
 * a local socketpair whose peer never answers, connect() succeeds at once, and
 * sendto() reports the datagram sent.  The TCP state machine therefore sees
 * an established, silent remote.  Configuration mirrors virtio/net.c's
 * defaults.
 */
#include "kvm/uip.h"
#include "kvm/virtio-net.h"
#include "fake_kvm.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/virtio_net.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

int __real_socket(int domain, int type, int protocol);
int __wrap_socket(int domain, int type, int protocol);
int __wrap_socket(int domain, int type, int protocol)
{
	int sv[2];

	if (domain == AF_INET && (type & 0xf) == SOCK_STREAM) {
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
			return -1;
		return sv[0];	/* sv[1] stays open and silent */
	}
	return __real_socket(domain, type, protocol);
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	(void)fd; (void)addr; (void)len;
	return 0;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
		      const struct sockaddr *addr, socklen_t alen);
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
		      const struct sockaddr *addr, socklen_t alen)
{
	(void)fd; (void)buf; (void)flags; (void)addr; (void)alen;
	return len;
}

static const unsigned char guest_mac[6] = { 0x02, 0x15, 0x15, 0x15, 0x15, 0x15 };
static const unsigned char host_mac[6]  = { 0x02, 0x01, 0x01, 0x01, 0x01, 0x01 };

static void drain(struct uip_info *info, unsigned char *rx, size_t rx_len)
{
	struct iovec iov = { rx, rx_len };
	int pending;

	for (;;) {
		mutex_lock(&info->buf_lock);
		pending = info->buf_used_nr;
		mutex_unlock(&info->buf_lock);
		if (!pending)
			return;
		uip_rx(&iov, 1, info);
	}
}

int main(int argc, char **argv)
{
	static struct uip_info info;
	static unsigned char rx[70 * 1024];
	uint8_t *data;
	size_t size, pos = 0;
	int i;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <frames>\n", argv[0]);
		return 1;
	}
	data = fake_read_file(argv[1], &size);

	for (i = 0; i < 6; i++) {
		info.guest_mac.addr[i] = guest_mac[i];
		info.host_mac.addr[i] = host_mac[i];
	}
	info.host_ip = ntohl(inet_addr("192.168.33.1"));
	info.guest_ip = ntohl(inet_addr("192.168.33.15"));
	info.guest_netmask = ntohl(inet_addr("255.255.255.0"));
	info.buf_nr = 20;
	info.vnet_hdr_len = sizeof(struct virtio_net_hdr_mrg_rxbuf);
	uip_static_init(&info);
	if (uip_init(&info) < 0)
		return 0;

	while (pos + 2 <= size) {
		size_t len = data[pos] | (size_t)data[pos + 1] << 8;
		struct iovec iov;
		unsigned char *frame;

		pos += 2;
		if (len > size - pos)
			len = size - pos;
		/* A private copy: uip_tx may rewrite the frame in place. */
		frame = malloc(len ? len : 1);
		if (!frame)
			return 0;
		memcpy(frame, data + pos, len);
		pos += len;
		iov.iov_base = frame;
		iov.iov_len = len;
		uip_tx(&iov, 1, &info);
		drain(&info, rx, sizeof(rx));
		free(frame);
	}
	free(data);
	return 0;
}
