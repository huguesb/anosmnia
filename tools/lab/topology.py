r"""Builds, breaks and checks the simulated network.

                 bridges, all in the namespace "sw"
  a-pc  a-nas ---- lan-a ---- a-rt ---- wan-a ---- isp ---- core ---- hub
  b-pc  b-nas ---- lan-b ---- b-rt ---- wan-b ----/             \---- pub, inet

Nothing here touches the machine's own network namespace: every interface is
created directly inside a namespace, and no namespace is connected to it.

With `wire`, all four ports of the routers are on one wire, as on the test bench,
where a switch joins them to a single adapter of this machine. What a router sends
goes to the bridge that belongs to the address of the port it came from, so the rest
of the lab is the same. Only the routers hear each other's broadcasts directly.
"""

import glob
import ipaddress
import os
import shutil
import signal
import subprocess
import sys
import time

import hw
from net import *

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SITES = ("a", "b")
# The router's default servers. The lab has them with an authority of its own. The last one
# has a second authority, which only a config can name.
TIME = {name: f"192.0.2.{n}" for n, name in enumerate(
    ("time.cloudflare.com", "nts.netnod.se", "ptbtime1.ptb.de", "any.time.nl", "nts.meta.com", "nts.own.example"), 91)}
OWN_AUTHORITY = ("nts.own.example",)
SEGMENTS = ("wan-a", "wan-b", "lan-a", "lan-b", "core")
NODES = ("sw", "isp", "hub", "pub", "inet", "a-rt", "a-pc", "a-nas", "b-rt", "b-pc", "b-nas")
WAN = {"a": "198.51.100", "b": "203.0.113"}
PUBLIC = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
ISP_DNS = "192.0.2.53"
HUB = {
    "name": "hub.example.net", "address": "192.0.2.10", "tunnel": "10.99.0.1", "net": "10.99.0.0/24",
    "suffix": "vpn.example", "lookup_port": 5454,
}
# Of the routers in QEMU, when they share a wire.
QEMU_PORTS = {"wan-a": "02:00:00:00:0a:01", "lan-a": "02:00:00:00:0a:02", "wan-b": "02:00:00:00:0b:01", "lan-b": "02:00:00:00:0b:02"}
CAPTURE_MB = 16
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15")]
# What the ISP delegates to each site, and our private networks with it.
NETWORK6 = {"a": "2001:db8:a00::/56", "b": "2001:db8:b00::/56"}
CORE6, ISP6 = ipaddress.ip_network("2001:db8:c::/64"), ipaddress.ip_address("fe80::ffff")
PRIVATE6 = ipaddress.ip_network("fc00::/7")
PRIVATE_SUFFIXES = ("c.f.ip6.arpa", "d.f.ip6.arpa", "home.arpa", "vpn.example", "10.in-addr.arpa", "168.192.in-addr.arpa")


def site_info(site):
    prefix = {"a": "10.1.0", "b": "10.2.0"}[site]
    n = SITES.index(site) + 1
    return {
        "prefix": prefix, "lan": f"{prefix}.0", "router": f"{prefix}.1", "nas": f"{prefix}.10",
        "suffix": f"{site}.home.arpa", "tunnel": f"10.99.0.{n + 1}",
        "nas_mac": f"02:00:00:00:0{n}:10", "backup": f"10.3.0.{n}",
    }


def default_state():
    return {
        "address": {s: f"{WAN[s]}.100" for s in SITES},
        "dhcp": {s: "ok" for s in SITES},
        "lease": 20,
        "isp_dns": ISP_DNS,
        "forge": "off",
        "hub_dns": True,
        "names": {"hub.example.net": HUB["address"], "www.example.net": "192.0.2.80"} | TIME,
        "time": {name: "good" for name in TIME},
        "names6": {"www.example.net": "2001:db8:c::80"},
        "six": {s: {"mode": "ok", "network": NETWORK6[s], "preferred": 40, "valid": 80, "router": 1800} for s in SITES},
        "hub_names": {"status.vpn.example": "10.99.0.1"},
    }


class Lab:
    def __init__(self, name="omlab"):
        self.name = name
        self.dir = f"/run/omnia-lab/{name}"
        self.fixed = {}

    # --- plumbing ---

    def ns(self, node):
        if node not in NODES:
            raise RuntimeError(f"no node '{node}': use one of {' '.join(NODES)}")
        return f"{self.name}-{node}"

    def ip(self, node, *args):
        return run("ip", "-n", self.ns(node), *args)

    def exec(self, node, *args, **kw):
        return run("ip", "netns", "exec", self.ns(node), *args, **kw)

    def spawn(self, node, tag, *args):
        with open(f"{self.dir}/{tag}.log", "ab") as log:
            subprocess.Popen(
                ["ip", "netns", "exec", self.ns(node), *map(str, args)],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
            )

    def service(self, node, tag, *args):
        self.spawn(node, tag, sys.executable, "-B", f"{HERE}/services.py", *args)

    def running(self):
        mine = {self.ns(n) for n in NODES}
        return sorted(mine & {line.split()[0] for line in run("ip", "netns", "list").splitlines()})

    def need(self):
        if not self.running():
            raise RuntimeError("the lab is not up: run tools/lab/lab up")

    def state(self, **changes):
        state = load(f"{self.dir}/state.json") | changes
        save(f"{self.dir}/state.json", state)
        return state

    # --- up and down ---

    def up(self, standins=SITES, uid=0, hubd=None, wire=None, long=False):
        """`wire` maps "wan-a" and so on to the Ethernet addresses of the routers on the
        bench, or is empty for routers in QEMU. With `long`, the captures are split into
        files that violations(forget=True) can remove."""
        if self.running():
            raise RuntimeError("the lab is already up")
        hubd = hubd or next(
            (p for p in (f"{REPO}/target/{d}/hubd" for d in ("release", "debug")) if os.path.exists(p)), None
        )
        if not hubd or not os.access(hubd, os.X_OK):
            raise RuntimeError("hubd is not built: run cargo build --release -p hubd, or give --hubd PATH")
        os.makedirs(self.dir, mode=0o755)
        try:
            self.build(standins, uid, hubd, wire, long)
        except BaseException:
            self.down()
            raise

    def build(self, standins, uid, hubd, wire, long):
        for node in NODES:
            run("ip", "netns", "add", self.ns(node))
            self.ip(node, "link", "set", "lo", "up")
            self.exec(node, "sysctl", "-qw", "net.ipv4.ping_group_range=0 2147483647",
                      "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1",
                      "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
        for node in ("isp", "a-rt", "b-rt"):
            self.exec(node, "sysctl", "-qw", "net.ipv4.ip_forward=1")

        for segment in SEGMENTS:
            self.ip("sw", "link", "add", segment, "type", "bridge", "forward_delay", 0, "mcast_snooping", 0)
            self.ip("sw", "link", "set", segment, "up")
        for node in ("isp", "hub", "pub", "inet"):
            self.join("core", node, "core")
        self.join("wan-a", "isp", "wan-a")
        self.join("wan-b", "isp", "wan-b")
        for s in SITES:
            self.join(f"wan-{s}", f"{s}-rt", "wan")
            self.join(f"lan-{s}", f"{s}-rt", "lan")
            self.join(f"lan-{s}", f"{s}-pc", "eth0")
            self.join(f"lan-{s}", f"{s}-nas", "eth0")
            self.ip(f"{s}-nas", "link", "set", "eth0", "address", site_info(s)["nas_mac"])
            for side in ("wan", "lan"):
                tap = f"tap-{side}-{s}"
                self.ip("sw", "tuntap", "add", "dev", tap, "mode", "tap", "user", uid)
                self.ip("sw", "link", "set", tap, "master", f"{side}-{s}", "up")
        if wire is not None:
            self.join_wire(wire)

        keys = {n: self.keypair(n) for n in ("hub", "a", "b", "nas-a", "nas-b")}
        sites = {s: site_info(s) | {"key": keys[s]} for s in SITES}
        save(f"{self.dir}/info.json", {"hub": HUB | {"key": keys["hub"]}, "sites": sites})
        save(f"{self.dir}/state.json", default_state())

        self.build_core(keys, long)
        self.build_hub(sites, hubd)
        for s in SITES:
            if s in standins:
                self.standin(s)
            self.build_clients(s, keys)

    def join_wire(self, addresses):
        if addresses:
            if not hw.owner():
                raise RuntimeError(f"nobody has reserved {hw.DEV}: see lab hw lock")
            adapter = hw.DEV
            run("ip", "link", "set", adapter, "netns", self.ns("sw"))
        else:
            adapter, addresses = "adapter", QEMU_PORTS
            self.ip("sw", "link", "add", "bench", "type", "bridge", "forward_delay", 0, "mcast_snooping", 0)
            self.ip("sw", "link", "set", "bench", "up")
            self.ip("sw", "link", "add", adapter, "type", "veth", "peer", "name", "bench-adapter")
            for port in ("bench-adapter", *(f"tap-{p}" for p in QEMU_PORTS)):
                self.ip("sw", "link", "set", port, "master", "bench", "up")
        self.ip("sw", "link", "set", adapter, "up")
        for segment, address in addresses.items():
            # Several, if routers take turns there.
            several = [address] if isinstance(address, str) else address
            port = f"from-{segment}"
            self.ip("sw", "link", "add", "link", adapter, "name", port, "type", "macvlan", "mode", "source", "nodst")
            for a in several:
                self.ip("sw", "link", "set", "dev", port, "type", "macvlan", "macaddr", "add", a)
            self.ip("sw", "link", "set", port, "master", segment, "up")

    def join(self, segment, node, dev):
        """Connect a node to a bridge, naming the bridge's port after the node."""
        port = f"{node}-{dev}"[:15]
        self.ip("sw", "link", "add", port, "type", "veth", "peer", "name", dev, "netns", self.ns(node))
        self.ip("sw", "link", "set", port, "master", segment, "up")
        self.ip(node, "link", "set", dev, "up")

    def keypair(self, name):
        path = f"{self.dir}/{name}.key"
        private = run("wg", "genkey")
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(private)
        return run("wg", "pubkey", input=private).strip()

    def build_core(self, keys, long):
        self.ip("isp", "addr", "add", "192.0.2.1/24", "dev", "core")
        self.ip("isp", "addr", "add", f"{ISP_DNS}/32", "dev", "lo")
        self.ip("isp", "route", "add", "blackhole", "default")
        for s in SITES:
            self.ip("isp", "addr", "add", f"{WAN[s]}.1/24", "dev", f"wan-{s}")
        for node, address in (("hub", "192.0.2.10"), ("pub", "192.0.2.8"), ("inet", "192.0.2.80")):
            self.ip(node, "addr", "add", f"{address}/24", "dev", "core")
            self.ip(node, "route", "add", "default", "via", "192.0.2.1")
        for address in PUBLIC:
            self.ip("pub", "addr", "add", f"{address}/32", "dev", "lo")
            self.ip("isp", "route", "add", f"{address}/32", "via", "192.0.2.8")
        self.apply_isp_rules()
        # Not the data between the sites, whose content nobody checks: it would fill
        # the memory that all captures of this machine share.
        bulk = f"udp port ({ROUTER_PORT} or {NAS_PORT}) and udp[8] = 4 and " + " and ".join(f"net {WAN[s]}.0/24" for s in SITES)
        for s in SITES:
            self.spawn("isp", f"capture-{s}", "tcpdump", "-Z", "root", "-i", f"wan-{s}", "-p", "-n", "-U",
                       "--immediate-mode", *(("-s", 250, "-C", CAPTURE_MB) if long else ("-s", 600)), "-w", f"{self.dir}/wan-{s}.pcap", f"not ({bulk})")
            self.service("isp", "isp-dhcp", "dhcpd", self.dir, f"wan-{s}", s, f"{WAN[s]}.1")
            self.service("isp", "isp-forge", "forge", self.dir, f"wan-{s}")
        self.service("isp", "isp-dns", "dns", self.dir, "isp", ISP_DNS, *(f"{WAN[s]}.1" for s in SITES))
        self.service("pub", "pub-dns", "dns", self.dir, "public", *PUBLIC)
        self.service("inet", "inet-web", "web", "192.0.2.80")
        self.spawn("inet", "inet-iperf", "iperf3", "-s")
        servers = f"{REPO}/target/release/examples/time-servers"
        if os.path.exists(servers):
            for address in TIME.values():
                self.ip("inet", "addr", "add", f"{address}/24", "dev", "core")
            self.time_servers(load(f"{self.dir}/state.json")["time"])
            self.spawn("inet", "inet-time", servers, "serve", f"{self.dir}/time")

    def time_servers(self, manners):
        """Each is "good", "silent", or so many seconds ahead."""
        self.state(time=manners)
        new = f"{self.dir}/time.new"
        with open(new, "w") as f:
            f.writelines(f"{name} {address} {manners[name]}{' own' if name in OWN_AUTHORITY else ''}\n"
                         for name, address in TIME.items())
        os.rename(new, f"{self.dir}/time")

    def build_hub(self, sites, hubd):
        self.ip("hub", "link", "add", "wg0", "type", "wireguard")
        self.exec("hub", "wg", "set", "wg0", "listen-port", 51820, "private-key", f"{self.dir}/hub.key")
        for s in SITES:
            self.set_peer(s, sites[s]["key"])
        self.ip("hub", "addr", "add", f"{HUB['tunnel']}/24", "dev", "wg0")
        self.ip("hub", "link", "set", "wg0", "up")
        self.service("hub", "hub-dns", "dns", self.dir, "hub", HUB["tunnel"])
        with open(f"{self.dir}/hubd.toml", "w") as f:
            f.write(f'listen = "{HUB["tunnel"]}:{HUB["lookup_port"]}"\ninterface = "wg0"\n')
            for s, other in (("a", "b"), ("b", "a")):
                f.write(f'\n[[router]]\nname = "{s}"\ntunnel = "{sites[s]["tunnel"]}"\nlookup = ["{other}"]\n')
                if s in self.fixed:
                    f.write(f'address = "{self.fixed[s]}"\n')
        self.spawn("hub", "hubd", hubd, f"{self.dir}/hubd.toml")

    def set_peer(self, site, key):
        """Tell the hub the public key of a router, for one that made its own."""
        tunnel = f"{site_info(site)['tunnel']}/32"
        for line in self.exec("hub", "wg", "show", "wg0", "allowed-ips").splitlines():
            old, *nets = line.split()
            if tunnel in nets:
                self.exec("hub", "wg", "set", "wg0", "peer", old, "remove")
        self.exec("hub", "wg", "set", "wg0", "peer", key, "allowed-ips", tunnel)

    def standin(self, site):
        self.spawn(f"{site}-rt", f"router-{site}", sys.executable, "-B", f"{HERE}/standin.py", self.dir, site)

    def build_clients(self, site, keys):
        for node in ("pc", "nas"):
            self.service(f"{site}-{node}", f"client-{site}", "dhcpc", self.dir, "eth0", f"{site}-{node}", node)
        # The NAS boxes run their own tunnel for backups, through the routers.
        nas, other = f"{site}-nas", "b" if site == "a" else "a"
        self.ip(nas, "link", "add", "wg0", "type", "wireguard")
        self.exec(nas, "wg", "set", "wg0", "listen-port", NAS_PORT, "private-key", f"{self.dir}/nas-{site}.key",
                  "peer", keys[f"nas-{other}"], "allowed-ips", f"{site_info(other)['backup']}/32",
                  "endpoint", f"{site_info(other)['nas']}:{NAS_PORT}", "persistent-keepalive", 5)
        self.ip(nas, "addr", "add", f"{site_info(site)['backup']}/24", "dev", "wg0")
        self.ip(nas, "link", "set", "wg0", "mtu", 1340, "up")
        if site == "b":
            rule = PASSIVE.replace("PORT", str(NAS_PORT))
            self.exec(nas, "nft", "-f", "-", input=f"""
                table ip passive {{
                  chain output {{ type filter hook output priority filter; {rule}; }}
                }}""")
        self.spawn(nas, f"nas-{site}", "iperf3", "-s")

    def ipv6(self):
        """Gives the whole network IPv6, but for the routers, whose config has to say it.
        Without this, there is none anywhere."""
        on = lambda node, dev, *more: self.exec(node, "sysctl", "-qw", *(
            f"net.ipv6.conf.{dev}.{s}" for s in ("disable_ipv6=0", *more)))
        self.exec("isp", "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
        self.ip("isp", "-6", "route", "add", "blackhole", "default")
        for node, last in (("isp", "1"), ("hub", "10"), ("pub", "8"), ("inet", "80")):
            on(node, "core", "accept_dad=0", "accept_ra=0")
            self.ip(node, "addr", "add", f"2001:db8:c::{last}/64", "dev", "core", "nodad")
            if node != "isp":
                self.ip(node, "-6", "route", "add", "default", "via", "2001:db8:c::1")
        self.service("inet", "inet-web6", "web", "2001:db8:c::80")
        self.exec("isp", "nft", "-f", "-", input="""
            table ip6 isp {
              chain forward {
                type filter hook forward priority filter;
                iifname "wan-*" ip6 saddr fc00::/7 drop
              }
            }""")
        on("hub", "wg0")
        self.ip("hub", "addr", "add", f"{self.private6('hub', HUB['tunnel'])}/64", "dev", "wg0", "nodad")
        keys = {n: line.split()[0] for line in self.exec("hub", "wg", "show", "wg0", "allowed-ips").splitlines()
                for n in SITES if f"{site_info(n)['tunnel']}/32" in line}
        for s in SITES:
            tunnel = site_info(s)["tunnel"]
            nets = f"{tunnel}/32,{self.private6('hub', tunnel)}/128,{self.private6(s, '0.0.0.0')}/64"
            self.exec("hub", "wg", "set", "wg0", "peer", keys[s], "allowed-ips", nets)
            self.ip("hub", "-6", "route", "add", f"{self.private6(s, '0.0.0.0')}/64", "dev", "wg0")
            on("isp", f"wan-{s}", "accept_dad=0", "accept_ra=0", "addr_gen_mode=1")
            self.ip("isp", "addr", "add", "fe80::ffff/64", "dev", f"wan-{s}", "nodad")
            self.service("isp", f"isp6-{s}", "isp6", self.dir, f"wan-{s}", s)
            for node in ("pc", "nas"):
                node = f"{s}-{node}"
                on(node, "eth0", "accept_ra_rt_info_max_plen=64", "optimistic_dad=1")
                # The kernel takes the advertisements, and this one asks for the address.
                with open(f"{self.dir}/dhcp6-{node}.conf", "w") as f:
                    f.write("ipv6only\nnoipv6rs\nduid\nnohook resolv.conf, hostname, timesyncd\ninterface eth0\nia_na 1\n")
                self.spawn(node, f"dhcp6-{node}", "sh", "-c", "mkdir -p /run/dhcpcd /var/lib/dhcpcd && "
                           "mount -t tmpfs none /run/dhcpcd && mount -t tmpfs none /var/lib/dhcpcd && "
                           f"exec dhcpcd -d -B -f {self.dir}/dhcp6-{node}.conf eth0")

    def private6(self, where, address):
        """The private address that belongs to an IPv4 address."""
        network = {"hub": 0, "a": 0xA, "b": 0xB}[where]
        return ipaddress.IPv6Address(0xFD00 << 112 | network << 64 | int(ipaddress.ip_address(address)))

    def isp6(self, site, **changes):
        """What the ISP has for a site: see default_state."""
        six = load(f"{self.dir}/state.json")["six"]
        self.state(six=six | {site: six[site] | changes})

    def down(self):
        """Stop what runs inside our namespaces, then remove them."""
        for sig in (signal.SIGTERM, signal.SIGKILL):
            pids = [int(p) for ns in self.running() for p in run("ip", "netns", "pids", ns).split()]
            for pid in pids:
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    pass
            if pids:
                time.sleep(0.3)
        if self.ns("sw") in self.running() and f" {hw.DEV}:" in self.ip("sw", "link", "show"):
            # It would come back by itself, but later.
            self.ip("sw", "link", "set", hw.DEV, "netns", 1)
            hw.bring_up()
        for ns in self.running():
            run("ip", "netns", "del", ns)
        shutil.rmtree(self.dir, ignore_errors=True)

    # --- faults ---

    def apply_isp_rules(self, mtu=None, blackhole=False):
        """The ISP carries only the addresses it has assigned, as a real one does."""
        state = load(f"{self.dir}/state.json")
        assigned = ", ".join(state["address"].values())
        stop_dns = 'iifname "wan-*" udp dport 53 drop' if state["forge"] == "intercept" else ""
        hide = "icmp type destination-unreachable icmp code frag-needed drop" if blackhole else ""
        run("ip", "netns", "exec", self.ns("isp"), "nft", "-f", "-", input=f"""
            table ip isp
            delete table ip isp
            table ip isp {{
              chain forward {{
                type filter hook forward priority filter;
                iifname "wan-*" ip saddr != {{ {assigned} }} drop
                oifname "wan-*" ip daddr != {{ {assigned} }} drop
                {stop_dns}
              }}
              chain output {{
                type filter hook output priority filter;
                {hide}
              }}
            }}""")
        if mtu is not None:
            lock = ("mtu", "lock", mtu) if mtu else ()
            for s in SITES:
                self.ip("isp", "route", "replace", f"{WAN[s]}.0/24", "dev", f"wan-{s}", "proto", "kernel",
                        "scope", "link", "src", f"{WAN[s]}.1", *lock)
            self.ip("isp", "route", "replace", "192.0.2.0/24", "dev", "core", "proto", "kernel",
                    "scope", "link", "src", "192.0.2.1", *lock)

    def ports(self, segment):
        if segment not in SEGMENTS and segment not in NODES:
            raise RuntimeError(f"no segment '{segment}': use one of {' '.join(SEGMENTS)}")
        lines = self.ip("sw", "-o", "link", "show", "master", segment).splitlines()
        return [line.split(": ")[1].split("@")[0] for line in lines]

    def netem(self, segment, settings):
        """Apply tc netem settings to a segment, in both directions."""
        for port in self.ports(segment):
            if settings:
                self.exec("sw", "tc", "qdisc", "replace", "dev", port, "root", "netem", *settings)
            elif "netem" in self.exec("sw", "tc", "qdisc", "show", "dev", port):
                self.exec("sw", "tc", "qdisc", "del", "dev", port, "root")

    def link(self, segment, up):
        for port in self.ports(segment):
            self.ip("sw", "link", "set", port, "up" if up else "down")

    def change_address(self, *sites):
        state = load(f"{self.dir}/state.json")
        for s in sites:
            last = int(state["address"][s].rsplit(".", 1)[1])
            state["address"][s] = f"{WAN[s]}.{100 + (last - 99) % 100}"
        self.state(address=state["address"])
        self.apply_isp_rules()

    def set_address(self, site, address):
        """The ISP assigns this address, perhaps of another network."""
        state = load(f"{self.dir}/state.json")
        self.ip("isp", "addr", "replace", f"{address.rsplit('.', 1)[0]}.1/24", "dev", f"wan-{site}")
        self.state(address=state["address"] | {site: address})
        self.apply_isp_rules()

    def dhcp(self, site, mode):
        self.state(dhcp=load(f"{self.dir}/state.json")["dhcp"] | {site: mode})

    def hub_link(self, up):
        self.ip("sw", "link", "set", "hub-core", "up" if up else "down")

    def hub_address(self, address):
        self.ip("hub", "-4", "addr", "flush", "dev", "core")
        self.ip("hub", "addr", "add", f"{address}/24", "dev", "core")
        self.ip("hub", "route", "replace", "default", "via", "192.0.2.1")
        self.state(names=load(f"{self.dir}/state.json")["names"] | {HUB["name"]: address})

    def hub_name(self, known):
        """Whether the world's DNS servers know the hub."""
        names = load(f"{self.dir}/state.json")["names"]
        names.pop(HUB["name"], None)
        self.state(names=names | ({HUB["name"]: HUB["address"]} if known else {}))

    def public_name(self, name, address):
        """A public name for an address, or none."""
        names = load(f"{self.dir}/state.json")["names"]
        names.pop(name, None)
        self.state(names=names | ({name: address} if address else {}))

    def forge(self, mode):
        self.state(forge=mode)
        self.apply_isp_rules()

    def clear(self):
        """Remove every fault. Assigned addresses stay as they are."""
        for segment in SEGMENTS:
            self.netem(segment, None)
            self.link(segment, True)
        self.state(dhcp={s: "ok" for s in SITES}, forge="off", hub_dns=True)
        self.apply_isp_rules(mtu=0)
        self.hub_address(HUB["address"])

    # --- observation ---

    def violations(self, forget=False):
        """What the routers let out of their WAN ports and never should. With `forget`,
        what has been checked is removed, except what is still being written."""
        time.sleep(0.3)  # let tcpdump write what it has
        found = set()
        private = lambda name: any(name == s or name.endswith("." + s) for s in PRIVATE_SUFFIXES)
        for role in ("isp", "public"):
            path = f"{self.dir}/dns-{role}.jsonl"
            for line in open(path) if os.path.exists(path) else ():
                q = json.loads(line)
                if role == "isp":
                    found.add(f"the ISP's DNS server was asked for {q['name']}")
                elif private(q["name"]):
                    found.add(f"public resolver {q['to']} was asked for the private name {q['name']}")
            if forget and os.path.exists(path):
                os.truncate(path, 0)
        for s in SITES:
            ours = ipaddress.ip_network(f"{WAN[s]}.0/24")
            isp = ipaddress.ip_address(f"{WAN[s]}.1")
            packets = 0
            files = sorted(glob.glob(f"{self.dir}/wan-{s}.pcap*"), key=lambda f: (len(f), f))
            for _, src, dst, proto, sport, dport, payload in (p for f in files for p in pcap(f)):
                packets += 1
                if any(a in n for a in (src, dst) for n in (*PRIVATE_NETS, PRIVATE6)):
                    found.add(f"site {s}: private address on the WAN: {src} to {dst}")
                if src.version == 6:
                    # The router's own, but for the ISP.
                    if dport in (53, 853) and str(dst) != "2001:db8:c::8" and src not in CORE6:
                        found.add(f"site {s}: DNS query sent to {dst}")
                    if proto == 17 and sport == 547 and src != ISP6:
                        found.add(f"site {s}: DHCPv6 server answers on the WAN")
                    continue
                if src not in ours or src == isp:
                    continue
                if dport in (53, 853) and str(dst) not in PUBLIC:
                    found.add(f"site {s}: DNS query sent to {dst}")
                if dport == 53 and payload:
                    asked = dns_question(payload if proto == 17 else payload[2:])
                    if asked and private(asked[1]):
                        found.add(f"site {s}: private name {asked[1]} sent to {dst}")
                if proto == 17 and sport == 67:
                    found.add(f"site {s}: DHCP server answers on the WAN")
            if not packets:
                found.add(f"site {s}: the WAN capture is empty, so nothing was checked")
            for f in files[:-1] if forget else ():
                os.unlink(f)
        return sorted(found)
