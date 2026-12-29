"""Packet helpers shared by the lab programs: DNS, DHCP and pcap. Standard library only."""

import fcntl
import ipaddress
import json
import os
import secrets
import socket
import struct
import subprocess
import sys

A, AAAA = 1, 28
NOERROR, NXDOMAIN = 0, 3

# Two kernels on one machine share a clock whose coarse timers swallow the random
# part of WireGuard's retry interval. If both ends of a tunnel start a handshake
# at once, each cancels the other's, and they repeat that for as long as we have
# watched. Site b therefore never starts one: this matches a handshake start
# (148 bytes and the UDP header) to the given port.
PASSIVE = "udp dport PORT udp length 156 drop"
ROUTER_PORT, NAS_PORT = 51900, 51821


def require_namespace():
    """Refuse to serve anything from the machine's own network namespace."""
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        sys.exit("refusing to run in the host's network namespace")


def run(*args, check=True, **kw):
    done = subprocess.run([str(a) for a in args], capture_output=True, text=True, **kw)
    if check and done.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))}: {done.stderr.strip()}")
    return done.stdout


def load(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def save(path, value):
    """Replace the file in one step, so that readers never see half of it."""
    tmp = f"{path}.{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(value, f, indent=1)
    os.rename(tmp, path)


# --- DNS -------------------------------------------------------------------


def dns_name(name):
    labels = [p.encode() for p in name.rstrip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in labels) + b"\0"


def dns_read_name(msg, off):
    labels, end = [], None
    for _ in range(128):
        n = msg[off]
        if n >= 0xC0:
            end = end or off + 2
            off = (n & 0x3F) << 8 | msg[off + 1]
        elif n == 0:
            return ".".join(labels).lower(), end or off + 1
        else:
            labels.append(msg[off + 1 : off + 1 + n].decode("latin1"))
            off += 1 + n
    raise ValueError("name does not end")


def dns_question(msg):
    """(id, name, type), or None if this is not a query."""
    try:
        ident, flags, count = struct.unpack_from("!HHH", msg)
        if flags & 0x8000 or count != 1:
            return None
        name, off = dns_read_name(msg, 12)
        return ident, name, struct.unpack_from("!H", msg, off)[0]
    except (struct.error, IndexError, ValueError):
        return None


def dns_reply(msg, rcode, answers=(), ttl=5):
    """Answer the query msg with (type, rdata) records for the name it asks."""
    _, off = dns_read_name(msg, 12)
    flags = 0x8080 | (msg[2] & 1) << 8 | rcode
    out = msg[:2] + struct.pack("!HHHHH", flags, 1, len(answers), 0, 0) + msg[12 : off + 4]
    for kind, data in answers:
        out += struct.pack("!HHHIH", 0xC00C, kind, 1, ttl, len(data)) + data
    return out


def dns_ask(server, name, timeout=2, kind=A):
    """The IPv4 addresses for name, or None if there is no usable answer."""
    query = struct.pack("!HHHHHH", secrets.randbits(16), 0x100, 1, 0, 0, 0)
    query += dns_name(name) + struct.pack("!HH", kind, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((server, 53))
            s.send(query)
            reply = s.recv(4096)
        except OSError:
            return None
    if reply[:2] != query[:2] or reply[3] & 15:
        return None
    _, off = dns_read_name(reply, 12)
    off += 4
    found = []
    for _ in range(struct.unpack_from("!H", reply, 6)[0]):
        _, off = dns_read_name(reply, off)
        rtype, _, _, size = struct.unpack_from("!HHIH", reply, off)
        off += 10
        if rtype == A:
            found.append(socket.inet_ntoa(reply[off : off + size]))
        off += size
    return found or None


# --- DHCP ------------------------------------------------------------------

DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE = range(1, 8)
COOKIE = b"\x63\x82\x53\x63"


def dhcp_build(op, xid, mac, options, ciaddr="0.0.0.0", yiaddr="0.0.0.0", broadcast=True):
    out = struct.pack("!BBBBIHH", op, 1, 6, 0, xid, 0, 0x8000 if broadcast else 0)
    out += socket.inet_aton(ciaddr) + socket.inet_aton(yiaddr) + bytes(8)
    out += mac.ljust(16, b"\0") + bytes(192) + COOKIE
    for code, value in options:
        out += bytes([code, len(value)]) + value
    return (out + b"\xff").ljust(300, b"\0")


def dhcp_parse(msg):
    if len(msg) < 240 or msg[236:240] != COOKIE:
        return None
    options, off = {}, 240
    while off + 1 < len(msg) and msg[off] != 255:
        if msg[off] == 0:
            off += 1
            continue
        options[msg[off]] = msg[off + 2 : off + 2 + msg[off + 1]]
        off += 2 + msg[off + 1]
    return {
        "op": msg[0],
        "xid": struct.unpack_from("!I", msg, 4)[0],
        "ciaddr": socket.inet_ntoa(msg[12:16]),
        "yiaddr": socket.inet_ntoa(msg[16:20]),
        "mac": msg[28:34],
        "type": options.get(53, b"\0")[0],
        "options": options,
    }


def bound_udp(port, dev):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
    s.bind(("", port))
    return s


def mac_of(dev):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        request = struct.pack("256s", dev.encode())
        return fcntl.ioctl(s, 0x8927, request)[18:24]  # SIOCGIFHWADDR


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def udp_frame(to_mac, from_mac, src, dst, sport, dport, payload):
    """An Ethernet frame with a UDP packet, for senders without a usable address."""
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return to_mac + from_mac + b"\x08\x00" + ip + udp


# --- captures --------------------------------------------------------------


def pcap(path):
    """Yield (time, source, destination, protocol, sport, dport, payload) for both IPs.

    Ports and payload are None for anything but whole UDP and TCP packets. Those with a
    damaged header are left out: a bad line can turn any address into a private one.
    """
    with open(path, "rb") as f:
        data = f.read()
    off = 24
    while off + 16 <= len(data):
        sec, usec, size = struct.unpack_from("<III", data, off)
        frame = data[off + 16 : off + 16 + size]
        off += 16 + size
        if frame[12:14] == b"\x86\xdd" and len(frame) >= 54:
            src, dst = (ipaddress.ip_address(frame[i : i + 16]) for i in (22, 38))
            sport = dport = payload = None
            if frame[20] in (6, 17) and len(frame) >= 62:
                sport, dport = struct.unpack_from("!HH", frame, 54)
                skip = 8 if frame[20] == 17 else (frame[66] >> 4) * 4 if len(frame) > 66 else 0
                payload = frame[54 + skip : 54 + struct.unpack_from("!H", frame, 18)[0]]
            yield sec + usec / 1e6, src, dst, frame[20], sport, dport, payload
            continue
        if frame[12:14] != b"\x08\x00" or len(frame) < 34:
            continue
        ip = frame[14:]
        head = (ip[0] & 15) * 4
        words = sum(struct.unpack_from(f"!{head // 2}H", ip)) if 20 <= head <= len(ip) else 0
        if (words & 0xFFFF) + (words >> 16) != 0xFFFF:
            continue
        src, dst = (ipaddress.ip_address(ip[i : i + 4]) for i in (12, 16))
        body = ip[head : struct.unpack_from("!H", ip, 2)[0]]
        first = struct.unpack_from("!H", ip, 6)[0] & 0x1FFF == 0
        sport = dport = payload = None
        if ip[9] in (6, 17) and first and len(body) >= 8:
            sport, dport = struct.unpack_from("!HH", body)
            skip = 8 if ip[9] == 17 else (body[12] >> 4) * 4 if len(body) > 12 else 0
            payload = body[skip:]
        yield sec + usec / 1e6, src, dst, ip[9], sport, dport, payload
