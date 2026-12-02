#!/usr/bin/env python3
"""Regenerate the committed seed corpora under mayhem/<target>/testsuite/.

Run from the repo root: python3 mayhem/gen_seeds.py.  Op-stream format for the
guest targets: mayhem/harnesses/fake_kvm.h.
"""
import os
import struct

VIRTIO_MMIO_WIN, PCI_CFG_WIN, PCI_MMIO_WIN = 2, 0, 1


def out(target, name, data):
    d = os.path.join('mayhem', target, 'testsuite')
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), 'wb') as f:
        f.write(data)


def size_bits(n):
    return {1: 0, 2: 1, 4: 2, 8: 3}[n] << 3


def pio(port, val=None, size=4):
    op = 0 | size_bits(size) | (4 if val is not None else 0)
    b = bytes([op]) + struct.pack('<HB', port, 0)
    if val is not None:
        b += val.to_bytes(size, 'little')
    return b


def mmio(win, off, val=None, size=4):
    op = 1 | size_bits(size) | (4 if val is not None else 0)
    b = bytes([op, win]) + struct.pack('<I', off)
    if val is not None:
        b += val.to_bytes(size, 'little')
    return b


def ram(addr, data):
    out_ = b''
    for i in range(0, len(data), 255):
        chunk = data[i:i + 255]
        out_ += bytes([2]) + struct.pack('<IB', addr + i, len(chunk)) + chunk
    return out_


def cfg(dev, reg, val=None):
    return pio(0xcf8, 0x80000000 | dev << 11 | reg) + pio(0xcfc, val)


# Virtqueue layout in guest RAM shared by the queue seeds.
DESC, AVAIL, USED, BUF = 0x10000, 0x11000, 0x12000, 0x20000
VRING_F_NEXT, VRING_F_WRITE = 1, 2


def vring(chain):
    """chain: list of (addr, len, flags); returns RAM ops for desc table + avail ring."""
    desc = b''
    for i, (a, l, f) in enumerate(chain):
        nxt = i + 1 if i + 1 < len(chain) else 0
        desc += struct.pack('<QIHH', a, l, f | (VRING_F_NEXT if i + 1 < len(chain) else 0), nxt)
    avail = struct.pack('<HHH', 0, 1, 0)
    return ram(DESC, desc) + ram(AVAIL, avail)


def mmio_queue_setup(base, qsel=0):
    w = lambda off, v: mmio(VIRTIO_MMIO_WIN, base + off, v)
    s = w(0x70, 0) + w(0x70, 1) + w(0x70, 3)
    s += w(0x24, 1) + w(0x20, 1)          # driver features: VIRTIO_F_VERSION_1
    s += w(0x70, 11)                      # FEATURES_OK
    s += w(0x30, qsel) + mmio(VIRTIO_MMIO_WIN, base + 0x34)
    s += w(0x38, 16)
    s += w(0x80, DESC) + w(0x84, 0) + w(0x90, AVAIL) + w(0x94, 0) + w(0xa0, USED) + w(0xa4, 0)
    s += w(0x44, 1) + w(0x70, 15)
    return s


def p9(msg_type, tag, body):
    return struct.pack('<IBH', 7 + len(body), msg_type, tag) + body


def p9s(s):
    return struct.pack('<H', len(s)) + s


def guest_mmio():
    # Device order (guest_io.c): blk @0x000, 9p @0x200, rng @0x400, balloon @0x600.
    regs = b''.join(mmio(VIRTIO_MMIO_WIN, dev * 0x200 + off)
                    for dev in range(4) for off in (0, 4, 8, 0xc, 0x10, 0x34, 0x70, 0x100))
    out('kvm_guest_mmio', 'probe_regs', regs)
    # virtio-blk: read sector 2, then write it.
    for name, typ in (('blk_read', 0), ('blk_write', 1), ('blk_get_id', 8)):
        hdr = struct.pack('<IIQ', typ, 0, 2)
        s = mmio_queue_setup(0) + ram(BUF, hdr) + ram(BUF + 0x1000, b'A' * 64)
        s += vring([(BUF, 16, 0), (BUF + 0x1000, 512, VRING_F_WRITE if typ != 1 else 0),
                    (BUF + 0x2000, 1, VRING_F_WRITE)])
        s += mmio(VIRTIO_MMIO_WIN, 0x50, 0)
        out('kvm_guest_mmio', name, s)
    # virtio-9p: Tversion + Tattach.
    tv = p9(100, 0xffff, struct.pack('<I', 8192) + p9s(b'9P2000.L'))
    s = mmio_queue_setup(0x200) + ram(BUF, tv)
    s += vring([(BUF, len(tv), 0), (BUF + 0x4000, 8192, VRING_F_WRITE)])
    s += mmio(VIRTIO_MMIO_WIN, 0x200 + 0x50, 0)
    out('kvm_guest_mmio', 'p9_version', s)
    ta = p9(104, 1, struct.pack('<II', 1, 0xffffffff) + p9s(b'root') + p9s(b'') + struct.pack('<I', 0))
    s2 = s + ram(BUF + 0x8000, ta) + ram(DESC, struct.pack('<QIHH', BUF + 0x8000, len(ta), 1, 1)
                                             + struct.pack('<QIHH', BUF + 0xa000, 8192, 2, 0))
    s2 += ram(AVAIL, struct.pack('<HHHH', 0, 2, 0, 0)) + mmio(VIRTIO_MMIO_WIN, 0x200 + 0x50, 0)
    out('kvm_guest_mmio', 'p9_attach', s2)
    # rng: one buffer.
    s = mmio_queue_setup(0x400) + vring([(BUF, 64, VRING_F_WRITE)]) + mmio(VIRTIO_MMIO_WIN, 0x400 + 0x50, 0)
    out('kvm_guest_mmio', 'rng', s)


def guest_pci():
    s = b''.join(cfg(d, r) for d in range(5) for r in (0, 4, 8, 0xc, 0x10, 0x14, 0x18, 0x2c, 0x34))
    out('kvm_guest_pci', 'probe_cfg', s)
    # Size and program BAR1 (memory) of device 0, enable memory decode, read through it.
    s = cfg(0, 0x14, 0xffffffff) + cfg(0, 0x14) + cfg(0, 0x14, 0x0) + cfg(0, 4, 0x7)
    s += b''.join(mmio(PCI_MMIO_WIN, off) for off in range(0, 0x40, 4))
    out('kvm_guest_pci', 'bar_program', s)
    # ECAM writes, capability walk.
    s = b''.join(mmio(PCI_CFG_WIN, (d << 15) | r) for d in range(4) for r in range(0x40, 0x100, 4))
    s += mmio(PCI_CFG_WIN, 4, 0x7, 2) + mmio(PCI_CFG_WIN, 6, 0xffff, 2)
    out('kvm_guest_pci', 'ecam_caps', s)
    # Legacy devices: 8250 (DLAB, divisor, LCR, data), CMOS RTC registers.
    s = pio(0x3fb, 0x80, 1) + pio(0x3f8, 1, 1) + pio(0x3f9, 0, 1) + pio(0x3fb, 0x03, 1)
    s += b''.join(pio(0x3f8, c, 1) for c in b'hello\n') + pio(0x3fd, None, 1) + pio(0x3fa, None, 1)
    s += b''.join(pio(0x70, r, 1) + pio(0x71, None, 1) for r in range(0, 0x0e))
    out('kvm_guest_pci', 'legacy_io', s)
    # i8042: read/write the command byte, self-test, enable aux, write to the
    # aux port (mouse), plus status/data reads.
    s = pio(0x64, 0x20, 1) + pio(0x60, None, 1) + pio(0x64, 0x60, 1) + pio(0x60, 0x47, 1)
    s += pio(0x64, 0xaa, 1) + pio(0x60, None, 1) + pio(0x64, 0xa8, 1)
    s += pio(0x64, 0xd4, 1) + pio(0x60, 0xf4, 1) + pio(0x60, None, 1)
    s += pio(0x64, 0xd3, 1) + pio(0x60, 0x55, 1) + pio(0x64, None, 1) + pio(0x60, None, 1)
    s += pio(0x64, 0xd2, 1) + pio(0x60, 0x1c, 1) + pio(0x60, None, 1) + pio(0x64, 0xfe, 1)
    out('kvm_guest_pci', 'i8042', s)


def qcow2():
    cb = 9                      # 512-byte clusters keep the image small
    cs = 1 << cb
    size = 1 << 20
    copied = 1 << 63
    hdr = struct.pack('>IIQIIQIIQQIIQ', 0x514649fb, 2, 0, 0, cb, size, 0,
                      1, 1 * cs, 4 * cs, 1, 0, 0)
    img = bytearray(6 * cs)
    img[0:len(hdr)] = hdr
    struct.pack_into('>Q', img, 1 * cs, copied | 2 * cs)           # L1[0] -> L2
    struct.pack_into('>Q', img, 2 * cs, copied | 3 * cs)           # L2[0] -> data
    img[3 * cs:4 * cs] = bytes(range(256)) * 2
    struct.pack_into('>Q', img, 4 * cs, 5 * cs)                    # refcount table
    for c in range(6):
        struct.pack_into('>H', img, 5 * cs + 2 * c, 1)
    return bytes(img)


def qcow1():
    cb, l2b = 9, 6
    size = 1 << 20
    # struct QCowHeader (v1): magic, version, backing_file_offset(Q), backing_file_size(I),
    # mtime(I), size(Q), cluster_bits(B), l2_bits(B), padding(H), crypt_method(I), l1_table_offset(Q)
    l1_off = 512
    hdr = struct.pack('>IIQIIQBBHIQ', 0x514649fb, 1, 0, 0, 0, size, cb, l2b, 0, 0, l1_off)
    img = bytearray(4 * 512)
    img[0:len(hdr)] = hdr
    struct.pack_into('>Q', img, l1_off, 2 * 512)                   # L1[0] -> L2
    struct.pack_into('>Q', img, 2 * 512, 3 * 512)                  # L2[0] -> data
    img[3 * 512:4 * 512] = b'kvmtool-qcow1-data' * 28 + b'\0' * 8
    return bytes(img)


def disk():
    out('kvm_disk_image', 'qcow2_small.qcow2', qcow2())
    out('kvm_disk_image', 'qcow1_small.qcow', qcow1())
    out('kvm_disk_image', 'raw_8_sectors.img', b''.join(bytes([i]) * 512 for i in range(8)))


def cli():
    for name, args in {
        'mem_cpus': ['-m', '256', '-c', '2', '--name', 'g'],
        'scsi_disk': ['-d', 'scsi:naa.500140501234:1', '-d', 'img,ro'],
        'p9_net': ['--9p', '/,root', '-n', 'mode=user,trans=mmio,guest_ip=192.168.33.15'],
        'kernel_params': ['-k', 'bzImage', '-p', 'console=ttyS0', '--loglevel', 'debug'],
        'transport': ['--virtio-transport', 'mmio', '--rng', '--balloon', '--console', 'virtio'],
        'mem_suffix': ['-m', '1G@0x80000000', '--vfio-pci', '0000:00:01.0'],
    }.items():
        out('kvm_cli_run', name, '\n'.join(args).encode() + b'\n')


def csum(b):
    if len(b) % 2:
        b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


GUEST_MAC = bytes([2, 0x15, 0x15, 0x15, 0x15, 0x15])
HOST_MAC = bytes([2, 1, 1, 1, 1, 1])
GUEST_IP = bytes([192, 168, 33, 15])
HOST_IP = bytes([192, 168, 33, 1])
VNET = bytes(12)                    # struct virtio_net_hdr_mrg_rxbuf


def frame(eth_payload, ethertype, dst=HOST_MAC):
    f = VNET + dst + GUEST_MAC + struct.pack('!H', ethertype) + eth_payload
    return struct.pack('<H', len(f)) + f


def ipv4(proto, payload, src=GUEST_IP, dst=HOST_IP):
    h = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, src, dst)
    h = h[:10] + struct.pack('!H', csum(h)) + h[12:]
    return h + payload


def udp(sport, dport, payload, src=GUEST_IP, dst=HOST_IP):
    return struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload


def uip():
    arp = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1, GUEST_MAC, GUEST_IP, bytes(6), HOST_IP)
    out('kvm_uip_tx', 'arp_request', frame(arp, 0x0806, dst=b'\xff' * 6))
    icmp = struct.pack('!BBHHH', 8, 0, 0, 1, 1) + b'kvmtool-ping'
    icmp = icmp[:2] + struct.pack('!H', csum(icmp)) + icmp[4:]
    out('kvm_uip_tx', 'icmp_echo', frame(ipv4(1, icmp), 0x0800))
    dhcp = struct.pack('!BBBBIHHIIII16s64s128sI', 1, 1, 6, 0, 0x1234, 0, 0x8000, 0, 0, 0, 0,
                       GUEST_MAC, b'', b'', 0x63825363)
    dhcp += bytes([53, 1, 1, 55, 4, 1, 3, 6, 15, 255])
    out('kvm_uip_tx', 'dhcp_discover',
        frame(ipv4(17, udp(68, 67, dhcp), src=bytes(4), dst=b'\xff' * 4), 0x0800, dst=b'\xff' * 6))
    dhcpreq = dhcp[:-10] + bytes([53, 1, 3, 50, 4]) + GUEST_IP + bytes([54, 4]) + HOST_IP + bytes([255])
    out('kvm_uip_tx', 'dhcp_request',
        frame(ipv4(17, udp(68, 67, dhcpreq), src=bytes(4), dst=b'\xff' * 4), 0x0800, dst=b'\xff' * 6))
    dns = struct.pack('!HHHHHH', 0x1111, 0x0100, 1, 0, 0, 0) + b'\x07example\x03com\x00' + struct.pack('!HH', 1, 1)
    out('kvm_uip_tx', 'udp_dns', frame(ipv4(17, udp(40000, 53, dns), dst=bytes([10, 0, 0, 1])), 0x0800))
    syn = struct.pack('!HHIIBBHHH', 40001, 80, 1000, 0, 5 << 4, 0x02, 65535, 0, 0)
    out('kvm_uip_tx', 'tcp_syn', frame(ipv4(6, syn, dst=bytes([10, 0, 0, 2])), 0x0800))
    data = struct.pack('!HHIIBBHHH', 40001, 80, 1001, 1, 5 << 4, 0x18, 65535, 0, 0) + b'GET / HTTP/1.0\r\n\r\n'
    fin = struct.pack('!HHIIBBHHH', 40001, 80, 1019, 1, 5 << 4, 0x11, 65535, 0, 0)
    out('kvm_uip_tx', 'tcp_session',
        b''.join(frame(ipv4(6, t, dst=bytes([10, 0, 0, 2])), 0x0800) for t in (syn, data, fin)))


def kload(kernel, flags=3, cmdline=b'console=ttyS0 earlyprintk=serial',
          initrd=b'', initrd_size=0, vidmode=0):
    """kvm_kernel_load input: header, cmdline, initrd, kernel (kernel_load.c)."""
    return (struct.pack('<BHHHI', flags, vidmode, len(cmdline), len(initrd),
                        initrd_size) + cmdline + initrd + kernel)


def kernel():
    img = bytearray(4 * 512 + 4096)
    img[0x1f1] = 3                                     # setup_sects
    struct.pack_into('<H', img, 0x1fe, 0xaa55)         # boot_flag
    img[0x202:0x206] = b'HdrS'
    struct.pack_into('<H', img, 0x206, 0x020a)         # boot protocol 2.10
    struct.pack_into('<I', img, 0x22c, 0x37ffffff)     # initrd_addr_max
    struct.pack_into('<I', img, 0x238, 2048)           # cmdline_size
    img[4 * 512:] = bytes(range(256)) * 16
    initrd = b'070701' + bytes(122)
    out('kvm_kernel_load', 'bzimage_min', kload(bytes(img), initrd=initrd))
    out('kvm_kernel_load', 'bzimage_no_initrd', kload(bytes(img), flags=2))
    out('kvm_kernel_load', 'bzimage_vnc', kload(bytes(img), flags=7, initrd=initrd,
                                                vidmode=0x317))
    out('kvm_kernel_load', 'bzimage_big_initrd',
        kload(bytes(img), initrd=initrd, initrd_size=8 << 20))
    low = bytearray(img)
    struct.pack_into('<I', low, 0x22c, 0x00ffffff)
    out('kvm_kernel_load', 'bzimage_low_initrd_max', kload(bytes(low), initrd=initrd))
    old = bytearray(img)
    struct.pack_into('<H', old, 0x206, 0x0201)
    out('kvm_kernel_load', 'bzimage_old_proto', kload(bytes(old)))
    out('kvm_kernel_load', 'flat_binary', kload(b'\xf4' * 64, flags=0))

if __name__ == '__main__':
    uip()
    kernel()
    guest_mmio()
    guest_pci()
    disk()
    cli()
