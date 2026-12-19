#!/usr/bin/env python3
"""Answers the probes for the direct path of the NAS devices, as the router of the
other site does: see crates/fw/src/direct.rs.

  probes.py PORT    says "answered" after the first

WireGuard has the port already, so this reads copies of the packets, but only of those
that have the length of a probe.
"""
import ctypes
import socket
import struct
import sys

REQUEST, REPLY = b"\xf0OmP", b"\xf1OmP"
UDP_LEN = 8 + 12
# Skip the IP header, load the UDP length, and compare.
FILTER = [(0xB1, 0, 0, 0), (0x48, 0, 0, 4), (0x15, 0, 1, UDP_LEN), (0x06, 0, 0, 0xFFFF), (0x06, 0, 0, 0)]
SO_ATTACH_FILTER = 26


def main(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
    program = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *i) for i in FILTER))
    s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HP", len(FILTER), ctypes.addressof(program)))
    first = True
    while True:
        packet, (source, _) = s.recvfrom(2048)
        udp = packet[(packet[0] & 15) * 4:]
        ports, probe = struct.unpack("!HH", udp[:4]), udp[8:]
        if ports[1] == port and probe[:4] == REQUEST:
            # Without a checksum, which UDP allows.
            s.sendto(struct.pack("!HHHH", port, ports[0], UDP_LEN, 0) + REPLY + probe[4:], (source, 0))
            if first:
                print("answered", flush=True)
            first = False


if __name__ == "__main__":
    main(int(sys.argv[1]))
