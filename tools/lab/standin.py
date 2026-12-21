#!/usr/bin/env python3
"""A router made of Linux parts: standin.py DIR SITE [HUB-PSK SITE-PSK ENDPOINT]

It behaves as docs/architecture.md asks of our own router, so that the lab and
its scenarios are proven before our kernel is attached. It uses the kernel's
WireGuard, nftables and dnsmasq inside its own namespace. It does not have the
direct NAS path of section 6.1.1: that flow uses the site tunnel.

With the files of two preshared keys (/dev/null: none) and the ADDRESS:PORT of the other
site, it is like the OpenWrt routers that docs/migration.md replaces: it knows the other
site only from there, and nobody can look it up at the hub.
"""

import os
import secrets
import signal
import socket
import struct
import subprocess
import sys
import time

from net import *

PUBLIC = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
HERE = os.path.dirname(os.path.realpath(__file__))

RULES = """
table ip router {
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    iif lo accept
    iifname lan accept
    iifname wan udp dport ROUTER_PORT accept
    iifname wan udp sport 67 udp dport 68 accept
    iifname wg0 icmp type echo-request accept
    iifname wg0 ip saddr { PEER_NET, PEER_WG } meta l4proto { tcp, udp } th dport 53 accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    oifname wg0 tcp flags syn tcp option maxseg size set rt mtu
    ct state established,related accept
    iifname lan oifname wan ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept
    iifname lan oifname wg0 accept
    iifname wg0 oifname lan ip saddr PEER_NET accept
  }
  chain output {
    type filter hook output priority filter; policy accept;
    oifname wan ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop
    PASSIVE
  }
  chain nat {
    type nat hook postrouting priority srcnat;
    oifname wan masquerade
  }
}
"""


class Router:
    def __init__(self, lab, site, hub_psk="/dev/null", site_psk="/dev/null", endpoint=None):
        self.lab, self.site, self.at = lab, site, endpoint
        self.psk = {"hub": hub_psk, "site": site_psk}
        info = load(f"{lab}/info.json")
        self.hub, self.me = info["hub"], info["sites"][site]
        self.peer_name = "b" if site == "a" else "a"
        self.peer = info["sites"][self.peer_name]
        self.hub_up = None
        self.failures = 0

    def setup(self):
        me, peer, hub = self.me, self.peer, self.hub
        net = lambda s: s["lan"] + "/24"
        run("ip", "addr", "add", f"{me['router']}/24", "dev", "lan")
        run("ip", "link", "add", "wg0", "type", "wireguard")
        keepalive = 25 if self.at else 5
        run("wg", "set", "wg0", "listen-port", ROUTER_PORT, "private-key", f"{self.lab}/{self.site}.key",
            "peer", hub["key"], "preshared-key", self.psk["hub"], "allowed-ips", hub["net"], "persistent-keepalive", keepalive,
            "peer", peer["key"], "preshared-key", self.psk["site"], "allowed-ips", f"{net(peer)},{peer['tunnel']}/32",
            "persistent-keepalive", keepalive, *(("endpoint", self.at) if self.at else ()))
        run("ip", "addr", "add", f"{me['tunnel']}/32", "dev", "wg0")
        run("ip", "link", "set", "wg0", "mtu", 1420, "up")
        run("ip", "route", "add", hub["net"], "dev", "wg0")
        run("ip", "route", "add", net(peer), "dev", "wg0", "src", me["router"])
        # Like the present routers, that one lets the hub reach its DNS and the LAN.
        from_tunnel = f"{net(peer)}, {hub['net']}" if self.at else net(peer)
        rules = RULES.replace("{ PEER_NET,", f"{{ {from_tunnel},").replace("ip saddr PEER_NET", f"ip saddr {{ {from_tunnel} }}")
        rules = rules.replace("PEER_WG", peer["tunnel"])
        # OpenWrt knows no such rule: whoever has something to send begins.
        passive = self.site == "b" and not self.at
        rules = rules.replace("PASSIVE", PASSIVE.replace("PORT", "ROUTER_PORT") if passive else "")
        rules = rules.replace("ROUTER_PORT", str(ROUTER_PORT))
        run("nft", "-f", "-", input=rules)
        self.upstreams = f"{self.lab}/upstream-{self.site}"
        self.use_hub(False)
        self.dnsmasq = subprocess.Popen([
            "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--user=root", "--pid-file=",
            "--no-hosts", "--no-resolv", "--bind-interfaces", "--interface=lan", "--interface=wg0",
            "--no-dhcp-interface=wg0", "--except-interface=lo", "--bogus-priv", "--domain-needed",
            f"--servers-file={self.upstreams}", f"--dhcp-leasefile={self.lab}/leases-{self.site}",
            f"--dhcp-range={me['prefix']}.100,{me['prefix']}.199,2m", "--dhcp-authoritative",
            f"--dhcp-host={me['nas_mac']},{me['nas']},nas", f"--domain={me['suffix']}",
            f"--local=/{me['suffix']}/", "--dhcp-fqdn",
            f"--address=/router.{me['suffix']}/{me['router']}",
        ])
        subprocess.Popen([sys.executable, "-B", f"{HERE}/services.py", "dhcpc", self.lab, "wan", f"wan-{self.site}"])

    def use_hub(self, up):
        """Route names: private ones to one place only, the rest hub first."""
        if up == self.hub_up:
            return
        self.hub_up = up
        reverse = lambda prefix: ".".join(reversed(prefix.split("."))) + ".in-addr.arpa"
        peer, hub = self.peer, self.hub
        lines = [
            f"server=/{peer['suffix']}/{peer['router']}",
            f"server=/{reverse(peer['prefix'])}/{peer['router']}",
            f"server=/{hub['suffix']}/{hub['tunnel']}",
        ]
        lines += [f"server={s}" for s in ([hub["tunnel"]] if up else PUBLIC)]
        with open(self.upstreams, "w") as f:
            f.write("\n".join(lines) + "\n")
        if hasattr(self, "dnsmasq"):
            self.dnsmasq.send_signal(signal.SIGHUP)  # also empties the cache

    def endpoint(self, key, address, port):
        run("wg", "set", "wg0", "peer", key, "endpoint", f"{address}:{port}")

    def fresh(self, key):
        for line in run("wg", "show", "wg0", "latest-handshakes").splitlines():
            peer, when = line.split()
            if peer == key:
                return time.time() - int(when) < 150
        return False

    def probe_hub(self):
        if dns_ask(self.hub["tunnel"], "whoami.example.net", timeout=1):
            self.failures = 0
            self.use_hub(True)
            return
        self.failures += 1
        if self.failures >= 3:
            self.use_hub(False)
        if self.failures % 3 == 0:  # it may have moved: resolve its name again
            for server in PUBLIC:
                if found := dns_ask(server, self.hub["name"], timeout=1):
                    self.endpoint(self.hub["key"], found[0], 51820)
                    break

    def lookup_peer(self, wan):
        """An independent implementation of the format in crates/peerlookup."""
        nonce = secrets.token_bytes(8)
        name = self.peer_name.encode().ljust(16, b"\0")
        request = b"OPL1\x01\0\0\0" + nonce + socket.inet_aton(wan) + struct.pack("!HHI", ROUTER_PORT, 0, 0) + name
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            try:
                s.bind((self.me["tunnel"], 0))
                s.sendto(request, (self.hub["tunnel"], self.hub["lookup_port"]))
                reply = s.recv(64)
            except OSError:
                return
        if len(reply) != 44 or reply[:6] != b"OPL1\x02\0" or reply[8:16] != nonce:
            return
        address, port = socket.inet_ntoa(reply[16:20]), struct.unpack("!H", reply[20:22])[0]
        if (address, port) != getattr(self, "known", None):
            self.known = (address, port)
            self.endpoint(self.peer["key"], address, port)

    def loop(self):
        while True:
            lease = load(f"{self.lab}/lease-wan-{self.site}.json")
            if lease:
                self.probe_hub()
                if self.failures == 0 and not self.at:
                    self.lookup_peer(lease["address"])
            save(f"{self.lab}/router-{self.site}.json", {
                "wan": lease and lease["address"], "hub_up": bool(self.hub_up),
                "site_handshake": self.fresh(self.peer["key"]),
            })
            time.sleep(1)


if __name__ == "__main__":
    require_namespace()
    if len(sys.argv) not in (3, 6):
        sys.exit(__doc__)
    router = Router(*sys.argv[1:])
    router.setup()
    router.loop()
