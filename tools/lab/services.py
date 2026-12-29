#!/usr/bin/env python3
"""The simulated outside world. Each service runs in its own namespace.

  services.py dhcpd DIR DEV SITE SERVER-IP    the ISP's DHCP server for one site
  services.py dhcpc DIR DEV NAME [HOSTNAME]   a DHCP client that configures DEV
  services.py dns DIR ROLE IP...              a DNS server: hub, public or isp
  services.py forge DIR DEV                   answers or spoofs DNS on the path
  services.py isp6 DIR DEV SITE               the ISP's router and DHCPv6 server for one site:
                                              it delegates a network, and no address
  services.py web IP                          HTTP: / tells who asks, /N sends N bytes

DIR is the lab's state directory. Services read DIR/state.json for every
packet, so a fault takes effect at once without restarting anything.
"""

import http.server
import json
import os
import secrets
import select
import socket
import socketserver
import struct
import sys
import threading
import time

from net import *

FORGED = "192.0.2.66"
WHOAMI = {"hub": "192.0.2.201", "public": "192.0.2.202", "isp": "192.0.2.203"}


def dhcpd(lab, dev, site, server):
    sock = bound_udp(67, dev)
    me = socket.inet_aton(server)
    while True:
        msg = dhcp_parse(sock.recv(2048))
        if not msg or msg["op"] != 1:
            continue
        state = load(f"{lab}/state.json")
        address, mode = state["address"][site], state["dhcp"][site]
        if mode == "silent" or msg["type"] not in (DISCOVER, REQUEST):
            continue
        chosen = msg["options"].get(54)
        if chosen and chosen != me:
            continue
        if msg["type"] == DISCOVER:
            if mode == "refuse":
                continue
            kind = OFFER
        else:
            wanted = msg["options"].get(50, socket.inet_aton(msg["ciaddr"]))
            kind = ACK if mode == "ok" and wanted == socket.inet_aton(address) else NAK
        options = [(53, bytes([kind])), (54, me)]
        if kind != NAK:
            options += [
                (51, struct.pack("!I", state["lease"])),
                (1, socket.inet_aton("255.255.255.0")),
                (3, socket.inet_aton(address.rsplit(".", 1)[0] + ".1")),
                (6, socket.inet_aton(state["isp_dns"])),
                (15, b"isp.example"),
            ]
        renewing = msg["ciaddr"] != "0.0.0.0" and kind == ACK
        reply = dhcp_build(
            2, msg["xid"], msg["mac"], options, msg["ciaddr"], address if kind != NAK else "0.0.0.0"
        )
        sock.sendto(reply, (msg["ciaddr"] if renewing else "255.255.255.255", 68))


def isp6(lab, dev, site):
    """RFC 8415 and RFC 4861, as far as a router that wants a network needs them. The
    link's own address must be there already."""
    index = socket.if_nametoindex(dev)
    group = lambda a: socket.inet_pton(socket.AF_INET6, a) + struct.pack("@I", index)
    icmp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    icmp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
    icmp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    icmp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    icmp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, group("ff02::2"))
    server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
    server.bind(("::", 547))
    server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, group("ff02::1:2"))
    me = b"\0\3\0\1" + mac_of(dev)
    log = open(f"{lab}/isp6-{site}.jsonl", "a", buffering=1)
    given = None

    def advertise():
        life = load(f"{lab}/state.json")["six"][site]["router"]
        if life is not None:
            mac = b"\1\1" + mac_of(dev)
            icmp.sendto(struct.pack("!BBHBBHII", 134, 0, 0, 64, 0xC0, life, 0, 0) + mac, ("ff02::1", 0, 0, index))

    def options(data):
        off = 0
        while off + 4 <= len(data):
            code, size = struct.unpack_from("!HH", data, off)
            yield code, data[off + 4 : off + 4 + size]
            off += 4 + size

    opt = lambda code, value: struct.pack("!HH", code, len(value)) + value

    def serve():
        nonlocal given
        msg, (address, *_) = server.recvfrom(2048)
        six = load(f"{lab}/state.json")["six"][site]
        asked = list(options(msg[4:]))
        log.write(json.dumps({"t": time.time(), "type": msg[0], "options": [c for c, _ in asked], "wants": [f"{socket.inet_ntop(socket.AF_INET6, o[9:25])}/{o[8]}" for c, v in asked if c == 25 for d, o in options(v[12:]) if d == 26]}) + "\n")
        client = next((v for c, v in asked if c == 1), None)
        chosen = next((v for c, v in asked if c == 2), None)
        pd = next((v for c, v in asked if c == 25), None)
        # Solicit, Request, Renew and Rebind.
        if six["mode"] == "silent" or client is None or pd is None or msg[0] not in (1, 3, 5, 6):
            return
        if (msg[0] in (3, 5)) != (chosen is not None) or chosen not in (None, me):
            return
        network, _, bits = six["network"].partition("/")
        whole = lambda net, n, preferred, valid: opt(26, struct.pack("!IIB", preferred, valid, int(n)) + socket.inet_pton(socket.AF_INET6, net))
        preferred, valid = six["preferred"], six["valid"]
        if six["mode"] == "none":
            inside = opt(13, struct.pack("!H", 6) + b"nothing to give")
        else:
            inside = whole(network, bits, preferred, valid)
            for _, old in (o for o in options(pd[12:]) if o[0] == 26):
                if msg[0] in (5, 6) and old[8:] != bytes([int(bits)]) + socket.inet_pton(socket.AF_INET6, network):
                    inside += opt(26, bytes(8) + old[8:])
            if msg[0] != 1 and given != (address, six["network"]):
                given = address, six["network"]
                run("ip", "-6", "route", "replace", six["network"], "via", address.partition("%")[0], "dev", dev)
        body = opt(1, client) + opt(2, me)
        body += opt(25, pd[:4] + struct.pack("!II", preferred // 2, preferred * 4 // 5) + inside)
        body += opt(23, socket.inet_pton(socket.AF_INET6, "2001:db8:c::53"))
        server.sendto(bytes([2 if msg[0] == 1 else 7]) + msg[1:4] + body, (address, 546, 0, index))

    due = 0
    while True:
        if time.monotonic() >= due:
            advertise()
            due = time.monotonic() + 10
        for ready in select.select([icmp, server], [], [], 1)[0]:
            if ready is server:
                serve()
            elif ready.recv(2048)[:1] == b"\x85":
                advertise()


def dhcpc(lab, dev, name, hostname=None):
    """Keep DEV configured. DIR/lease-NAME.json holds the lease, or null."""
    mac, sock = mac_of(dev), bound_udp(68, dev)
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    raw.bind((dev, 0))
    out = f"{lab}/lease-{name}.json"
    extra = [(12, hostname.encode())] if hostname else []

    def exchange(kind, options, want, ciaddr="0.0.0.0", to="255.255.255.255"):
        xid = secrets.randbits(32)
        packet = dhcp_build(1, xid, mac, [(53, bytes([kind])), *options, *extra], ciaddr)
        try:
            if to == "255.255.255.255":
                # A normal socket would pick the address of another interface.
                raw.send(udp_frame(b"\xff" * 6, mac, ciaddr, to, 68, 67, packet))
            else:
                sock.sendto(packet, (to, 67))
        except OSError:
            time.sleep(1)
            return None
        end = time.monotonic() + 1.5
        while (left := end - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                reply = dhcp_parse(sock.recv(2048))
            except OSError:
                break
            if reply and reply["xid"] == xid and reply["type"] in want:
                return reply
        return None

    def configure(reply):
        address, opt = reply["yiaddr"], reply["options"]
        bits = bin(int.from_bytes(opt[1])).count("1")
        run("ip", "addr", "flush", "dev", dev)
        run("ip", "addr", "add", f"{address}/{bits}", "dev", dev)
        router = socket.inet_ntoa(opt[3][:4])
        run("ip", "route", "replace", "default", "via", router)
        dns = socket.inet_ntoa(opt[6][:4]) if 6 in opt else None
        save(out, {"address": address, "bits": bits, "router": router, "dns": dns})

    def drop():
        run("ip", "addr", "flush", "dev", dev)
        save(out, None)

    drop()
    while True:
        offer = exchange(DISCOVER, [(55, bytes([1, 3, 6, 51]))], (OFFER,))
        if not offer:
            time.sleep(0.5)
            continue
        address, server = offer["yiaddr"], offer["options"][54]
        chosen = [(50, socket.inet_aton(address)), (54, server)]
        lease = exchange(REQUEST, chosen, (ACK, NAK))
        if not lease or lease["type"] == NAK:
            time.sleep(0.5)
            continue
        configure(lease)
        while True:
            seconds = struct.unpack("!I", lease["options"][51])[0]
            start = time.monotonic()
            time.sleep(seconds / 2)
            renewed = None
            while not renewed and time.monotonic() - start < seconds:
                late = time.monotonic() - start > seconds * 7 / 8
                to = "255.255.255.255" if late else socket.inet_ntoa(server)
                renewed = exchange(REQUEST, [], (ACK, NAK), address, to)
            if not renewed or renewed["type"] == NAK:
                drop()
                break
            lease = renewed


def dns(lab, role, *addresses):
    log = open(f"{lab}/dns-{role}.jsonl", "a", buffering=1)

    def answer(msg, source, server):
        asked = dns_question(msg)
        if not asked:
            return None
        _, name, kind = asked
        log.write(json.dumps({"t": time.time(), "from": source, "to": server, "name": name}) + "\n")
        state = load(f"{lab}/state.json")
        if role == "hub" and not state["hub_dns"]:
            return None
        names = state["names"] | (state["hub_names"] if role == "hub" else {})
        names["whoami.example.net"] = WHOAMI[role]
        # Any label in front works too, so that tests can ask past a cache.
        address = names.get(name) or names.get(name.partition(".")[2])
        if not address:
            return dns_reply(msg, NXDOMAIN)
        if kind == AAAA and name in state["names6"]:
            return dns_reply(msg, NOERROR, [(AAAA, socket.inet_pton(socket.AF_INET6, state["names6"][name]))])
        return dns_reply(msg, NOERROR, [(A, socket.inet_aton(address))] if kind == A else [])

    class Udp(socketserver.BaseRequestHandler):
        def handle(self):
            msg, sock = self.request
            if reply := answer(msg, self.client_address[0], self.server.server_address[0]):
                sock.sendto(reply, self.client_address)

    class Tcp(socketserver.StreamRequestHandler):
        timeout = 10

        def handle(self):
            while len(head := self.rfile.read(2)) == 2:
                msg = self.rfile.read(int.from_bytes(head))
                reply = answer(msg, self.client_address[0], self.server.server_address[0])
                if not reply:
                    return
                self.wfile.write(struct.pack("!H", len(reply)) + reply)

    class TcpServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    servers = [c((a, 53), h) for a in addresses for c, h in (
        (socketserver.ThreadingUDPServer, Udp), (TcpServer, Tcp))]
    for s in servers:
        threading.Thread(target=s.serve_forever).start()


def forge(lab, dev):
    """Mode "intercept" answers every query on the path (the lab also stops the
    real ones). Mode "blind" sends answers with a wrong ID, as an attacker who
    cannot see the queries would."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    sock.bind((dev, 0))
    while True:
        frame, info = sock.recvfrom(2048)
        mode = load(f"{lab}/state.json")["forge"]
        if mode == "off" or info[2] == socket.PACKET_OUTGOING:
            continue
        ip = frame[14:]
        head = (ip[0] & 15) * 4
        if ip[9] != 17 or ip[head + 2 : head + 4] != b"\0\x35":
            continue
        msg = ip[head + 8 :]
        if not dns_question(msg):
            continue
        reply = dns_reply(msg, NOERROR, [(A, socket.inet_aton(FORGED))], ttl=600)
        if mode == "blind":
            reply = bytes([reply[0] ^ 0x55]) + reply[1:]
        client, server = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
        port = int.from_bytes(ip[head : head + 2])
        sock.send(udp_frame(frame[6:12], frame[:6], server, client, 53, port, reply))


def web(address):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            size = self.path.strip("/")
            body = bytes(int(size)) if size.isdigit() else self.client_address[0].encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    class Server(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ":" in address else socket.AF_INET

    Server((address, 80), Handler).serve_forever()


if __name__ == "__main__":
    require_namespace()
    services = {f.__name__: f for f in (dhcpd, dhcpc, isp6, dns, forge, web)}
    if len(sys.argv) < 3 or sys.argv[1] not in services:
        sys.exit(__doc__)
    services[sys.argv[1]](*sys.argv[2:])
