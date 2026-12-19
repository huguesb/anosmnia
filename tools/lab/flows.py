#!/usr/bin/env python3
"""TCP and UDP both ways between two hosts, with every byte compared.

  flows.py serve PORT              one side; ends when its input is closed
  flows.py run HOST PORT SECONDS   the other; prints what both sides counted as JSON
"""
import json
import os
import socket
import struct
import sys
import threading
import time

# An odd length, so that all alignments come up.
PATTERN = b"".join(struct.pack(">I", i * 0x9E3779B9 & 0xFFFFFFFF) for i in range(1 << 18))[:1048573]
TWICE = PATTERN + PATTERN[:1 << 17]
UDP_PAUSE_S = 0.0005
# A router ends connections that a new config does not allow, without a word. Give up
# after this long without data, as a program would.
SILENCE_S = 2


class Count(dict):
    def __missing__(self, key):
        return 0


def tcp_out(s, stop, count):
    at = 0
    while not stop.is_set():
        try:
            n = s.send(TWICE[at:at + 65000])
        except TimeoutError:
            continue
        at = (at + n) % len(PATTERN)
        count["tcp_sent"] += n


def tcp_in(s, stop, count):
    at, last = 0, time.monotonic()
    while not stop.is_set():
        try:
            data = s.recv(1 << 16)
        except TimeoutError:
            if time.monotonic() - last > SILENCE_S:
                return
            continue
        if not data:
            return
        last = time.monotonic()
        count["tcp_bad"] += data != TWICE[at:at + len(data)]
        at = (at + len(data)) % len(PATTERN)
        count["tcp_received"] += len(data)


def tcp(s, stop, count):
    """Runs one connection until it or the test ends."""
    s.settimeout(0.5)
    over = threading.Event()

    def way(work):
        try:
            work(s, over, count)
        except OSError:
            pass
        over.set()

    threads = [threading.Thread(target=way, args=(w,)) for w in (tcp_out, tcp_in)]
    [t.start() for t in threads]
    while not stop.wait(0.1) and not over.is_set():
        pass
    over.set()
    [t.join() for t in threads]
    s.close()


def content(n):
    at = n * 7919 % len(PATTERN)
    return struct.pack(">Q", n) + TWICE[at:at + n * 131 % 1380]


def udp(s, to, stop, count):
    """`to` is a list with the other side's address, once it is known."""
    s.settimeout(0.5)

    def send():
        n = 1
        while not stop.is_set():
            if to:
                try:
                    s.sendto(content(n), to[0])
                    count["udp_sent"] += 1
                except OSError:  # no way there at the moment
                    pass
                n += 1
            time.sleep(UDP_PAUSE_S)

    sender = threading.Thread(target=send)
    sender.start()
    last, seen = 0, set()
    while not stop.is_set():
        try:
            data, source = s.recvfrom(2048)
        except OSError:
            continue
        to[:] = [source]
        n = struct.unpack(">Q", data[:8])[0] if len(data) >= 8 else 0
        if data != content(n):
            count["udp_bad"] += 1
            continue
        count["udp_received"] += 1
        count["udp_repeated"] += n in seen
        count["udp_late"] += n < last
        seen.add(n)
        last = max(last, n)
    sender.join()


def checksum_errors():
    """What the kernel dropped before we could see it."""
    lines = [l.split() for f in ("snmp", "netstat") for l in open(f"/proc/net/{f}")]
    return sum(int(v) for names, values in zip(lines[::2], lines[1::2])
               for k, v in zip(names, values) if k.endswith("CsumErrors") and v.isdigit())


def report(count, before):
    return dict(count, checksum_errors=checksum_errors() - before)


def serve(port):
    stop, count, before = threading.Event(), Count(), checksum_errors()
    listener = socket.create_server(("", port))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("", port))

    def accept():
        while True:
            s, _ = listener.accept()
            threading.Thread(target=tcp, args=(s, stop, count), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    threading.Thread(target=udp, args=(u, [], stop, count), daemon=True).start()
    print("ready", flush=True)
    sys.stdin.read()
    stop.set()
    time.sleep(0.7)
    print(json.dumps(report(count, before)), flush=True)
    os._exit(0)


def run(host, port, seconds):
    stop, count, before = threading.Event(), Count(), checksum_errors()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    flows = threading.Thread(target=udp, args=(u, [(host, port)], stop, count))
    flows.start()
    end = threading.Timer(seconds, stop.set)
    end.start()
    while not stop.is_set():
        try:
            s = socket.create_connection((host, port), 1)
        except OSError:
            time.sleep(0.1)
            continue
        count["tcp_connections"] += 1
        tcp(s, stop, count)
    flows.join()
    print(json.dumps(report(count, before)))


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(int(sys.argv[2]))
    else:
        run(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]))
