#!/usr/bin/env python3
r"""End-to-end test of the firewall against real Linux network stacks.

Two sites, each a Linux host behind our router (examples/tunrouter), joined by
a Linux "Internet". Everything lives in private user, mount and network
namespaces, so it needs no root and does not touch the host's network.

  lan1 -- router 1 -- inet -- router 2 -- lan2      far: behind a 1300-byte link
              \________ site tunnel _______/

Usage: cargo build --release -p fw --example tunrouter && crates/fw/tests/netns.py
"""

import fcntl, os, re, socket, struct, subprocess, sys, tempfile, threading, time

if "NETNS_TEST" not in os.environ:
    os.environ["NETNS_TEST"] = "1"
    os.execvp("unshare", ["unshare", "-Urnm", "--", sys.executable, os.path.abspath(__file__)])

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
ROUTER = ROOT + "/target/release/examples/tunrouter"
tmp = tempfile.TemporaryDirectory()
TMP = tmp.name


def sh(cmd, ns=None, check=True, timeout=60):
    if ns:
        cmd = f"nsenter --net=/run/netns/{ns} -- sh -c '{cmd}'"
    r = subprocess.run(cmd, shell=True, text=True, timeout=timeout,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}\n{r.stdout}")
    return r.stdout


def start(cmd, ns):
    p = subprocess.Popen(["nsenter", f"--net=/run/netns/{ns}", "--"] + cmd.split(),
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p


def tun(name, ns):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    IFF_TUN, IFF_NO_PI, TUNSETIFF = 1, 0x1000, 0x400454CA
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TUN | IFF_NO_PI))
    sh(f"ip link set {name} netns {ns}")
    return fd


class Router:
    def __init__(self, n, lan, wan, site):
        fds = [lan, wan, site]
        self.p = subprocess.Popen([ROUTER, str(n)] + [str(f) for f in fds], pass_fds=fds,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def command(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        return dict(f.split("=") for f in self.p.stdout.readline().split())


failures = 0


def test(name, ok, detail=""):
    global failures
    failures += not ok
    print(("ok    " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def wait_for(what, seconds):
    begin = time.time()
    while time.time() - begin < seconds:
        if what():
            return round(time.time() - begin, 1)
        time.sleep(0.2)
    return None


def mbits(ns, args):
    # A limited amount, because every packet is captured.
    amount = "-t 2" if "-u" in args else "-n 20M"
    out = sh(f"iperf3 -f m {amount} {args}", ns, check=False)
    rates = re.findall(r"([\d.]+) Mbits/sec.*receiver", out)
    if not rates:
        print(out)
    return float(rates[-1]) if rates else 0


# Topology.
sh("mount -t tmpfs none /run && mkdir /run/netns")
for ns in ["lan1", "lan2", "inet", "far"]:
    sh(f"ip netns add {ns}")
    sh("ip link set lo up; for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done", ns)
site = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
routers = []
for n in [1, 2]:
    lan, wan = tun(f"lan{n}", f"lan{n}"), tun(f"wan{n}", "inet")
    # The NAS is .9, and .50 runs the forwarded service.
    sh(f"for a in 9 20 50; do ip addr add 192.168.{n}.$a/24 dev lan{n}; done;"
       f"ip link set lan{n} up; ip route add default dev lan{n} src 192.168.{n}.9", f"lan{n}")
    sh(f"ip addr add 100.64.0.1 peer 100.64.0.1{n} dev wan{n}; ip link set wan{n} up", "inet")
    routers.append(Router(n, lan, wan, site[n - 1].fileno()))
sh("echo 1 > /proc/sys/net/ipv4/ip_forward; ip addr add 8.8.8.8/32 dev lo;"
   "ip link add far0 mtu 1300 type veth peer name far1 mtu 1300 netns far;"
   "ip addr add 10.5.0.1/24 dev far0; ip link set far0 up; ip route add 9.9.9.9 via 10.5.0.2", "inet")
sh("ip addr add 10.5.0.2/24 dev far1; ip link set far1 up; ip addr add 9.9.9.9/32 dev lo;"
   "ip route add default via 10.5.0.1", "far")
captures = [start(f"tcpdump -U -s 0 -i {i} -w {TMP}/{i}.pcap", ns)
            for i, ns in [("lan1", "lan1"), ("lan2", "lan2"), ("wan1", "inet"), ("wan2", "inet")]]
# Bound to one address, because its UDP answers would come from another.
servers = [start(f"iperf3 -s {bind}", ns)
           for ns, bind in [("inet", "-B 8.8.8.8"), ("lan2", ""), ("far", "")]]
sh(f"echo hello > {TMP}/hello")
servers.append(start(f"python3 -m http.server 80 --bind 192.168.1.50 --directory {TMP}", "lan1"))
time.sleep(1)

# One site and the Internet.
out = sh("ping -c 3 -i 0.2 -W 1 -I 192.168.1.20 8.8.8.8", "lan1", check=False)
test("ping through NAT", " 0% packet loss" in out)
test("ping the router", " 0% packet loss" in sh("ping -c 2 -i 0.2 -W 1 192.168.1.1", "lan1", check=False))
for name, args in [("TCP upload", ""), ("TCP download", "-R"), ("8 TCP flows", "-P 8")]:
    rate = mbits("lan1", f"-c 8.8.8.8 -B 192.168.1.20 {args}")
    test(name, rate > 100, f"{rate} Mbit/s, user space")
rate = mbits("lan1", "-c 8.8.8.8 -u -b 50M -l 1400")
test("UDP", rate > 49, f"{rate} Mbit/s")
rate = mbits("lan1", "-c 8.8.8.8 -u -b 20M -l 4000")
test("fragmented UDP", rate > 19, f"{rate} Mbit/s")

out = sh("ping -c 1 -W 1 -t 1 8.8.8.8", "lan1", check=False)
test("time exceeded from the router", "From 192.168.1.1" in out and "Time to live exceeded" in out)
out = sh("ping -c 1 -W 1 -t 2 9.9.9.9", "lan1", check=False)
test("time exceeded through NAT", "From 100.64.0.1 " in out and "Time to live exceeded" in out)
out = sh("ping -c 1 -W 1 -M do -s 1400 9.9.9.9", "lan1", check=False)
test("path MTU through NAT", "mtu = 1300" in out or "mtu=1300" in out)
rate = mbits("lan1", "-c 9.9.9.9")
test("TCP over a path with a smaller MTU", rate > 50, f"{rate} Mbit/s")
refused = """python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect((\\"8.8.8.8\\", 9))
s.send(b\\"x\\")
try: s.recv(1)
except Exception as e: print(type(e).__name__)
" """
test("port unreachable through NAT", "ConnectionRefusedError" in sh(refused, "lan1", check=False))

fetch = "curl -s -m 3 http://100.64.0.11:8080/hello"
test("port forward", sh(fetch, "inet", check=False).strip() == "hello")
test("port forward from the LAN", sh(fetch + " --interface 192.168.1.20", "lan1", check=False).strip() == "hello")
out = sh("curl -m 2 http://100.64.0.11:22/", "inet", check=False)
test("other ports are silent", "timed out" in out.lower())
out = sh("ip route add 192.168.1.0/24 dev wan1; ping -c 1 -W 1 192.168.1.20", "inet", check=False)
test("no way in to private addresses", "100% packet loss" in out)
sh("ip route del 192.168.1.0/24 dev wan1", "inet")

# Between the sites, through the tunnel.
out = sh("ping -c 2 -i 0.2 -W 1 192.168.2.20", "lan1", check=False)
test("ping the other site", " 0% packet loss" in out)
out = sh("ping -c 1 -W 1 -M do -s 1450 192.168.2.20", "lan1", check=False)
test("tunnel MTU is reported", "1420" in out)
sh("ip route flush cache", "lan1")
out = sh("ping -c 2 -i 0.2 -W 1 -M dont -s 3000 192.168.2.20", "lan1", check=False)
test("fragmentation by host and router", " 0% packet loss" in out)
rate = mbits("lan1", "-c 192.168.2.20")
test("TCP between sites", rate > 50, f"{rate} Mbit/s")

# Replication between the NAS devices: Linux WireGuard over the direct path.
for n in [1, 2]:
    sh(f"wg genkey > {TMP}/key{n}; wg pubkey < {TMP}/key{n} > {TMP}/pub{n}")
for n in [1, 2]:
    m = 3 - n
    sh(f"ip link add nas type wireguard; ip addr add 10.77.0.{n}/24 dev nas;"
       f"wg set nas listen-port 500{n} private-key {TMP}/key{n} peer $(cat {TMP}/pub{m})"
       f" endpoint 192.168.{m}.9:500{m} allowed-ips 10.77.0.0/24 persistent-keepalive 5;"
       f"ip link set nas up", f"lan{n}")
nas = lambda: " 0% packet loss" in sh("ping -c 1 -W 1 10.77.0.2", "lan1", check=False)
status = lambda n=1: routers[n - 1].command("status")
up = lambda: status(1)["direct_up"] == status(2)["direct_up"] == "true"
wait_for(nas, 10)
test("NAS link through the tunnel", nas() and status()["direct_sent"] == "0")
routers[0].command("peer 100.64.0.12")
routers[1].command("peer 100.64.0.11")
took = wait_for(up, 5)
test("direct path comes up", took is not None, f"{took} s")
before = int(status()["direct_sent"])
rate = mbits("lan1", "-c 10.77.0.2 -B 10.77.0.1")
sent = int(status()["direct_sent"]) - before
test("NAS link uses it", rate > 50 and sent > 1000, f"{rate} Mbit/s, {sent} packets")

sh("nft add table t; nft add chain t f \\{ type filter hook forward priority 0 \\; \\};"
   "nft add rule t f udp dport 51821 drop", "inet")
took = wait_for(lambda: status(1)["direct_up"] == status(2)["direct_up"] == "false", 25)
test("a blocked path is noticed", took is not None, f"{took} s")
test("NAS link falls back to the tunnel", nas())
sh("nft delete table t", "inet")
took = wait_for(up, 5)
test("the direct path returns", took is not None and nas(), f"{took} s")

# Site 2 gets a new WAN address while a download runs at site 1.
download = threading.Thread(target=lambda: results.append(mbits("lan1", "-c 8.8.8.8 -R -b 200M")))
results = []
download.start()
sh("ip addr flush dev wan2; ip addr add 100.64.0.1 peer 100.64.0.99 dev wan2", "inet")
routers[1].command("wan 100.64.0.99")
routers[0].command("peer 100.64.0.99")
took = wait_for(up, 5)
test("direct path after an address change", took is not None and nas(), f"{took} s")
out = sh("ping -c 2 -i 0.2 -W 1 8.8.8.8", "lan2", check=False)
test("NAT after an address change", " 0% packet loss" in out)
download.join()
test("the other site did not notice", results[0] > 100, f"{results[0]} Mbit/s")

routers[0].command("blackhole 192.168.2.0/24")
out = sh("ping -c 1 -W 1 192.168.2.20", "lan1", check=False)
test("no tunnel, no traffic", "Host Unreachable" in out)

# tcpdump, as an independent judge of every packet on the links.
for c in captures:
    c.terminate()
    c.wait()
total = bad = private = 0
for i in ["lan1", "lan2", "wan1", "wan2"]:
    text = sh(f"tcpdump -n -vv -r {TMP}/{i}.pcap 2>/dev/null", timeout=600)
    total += text.count("(tos ")
    bad += len(re.findall(r"bad cksum|cksum 0x\w+ \(incorrect|wrong icmp cksum|truncated-ip|\[bad", text))
    if i.startswith("wan"):
        private += len(re.findall(r"^\s+192\.168\.\d+\.\d+[.\d]* > ", text, re.M))
syn = sh(f"tcpdump -n -r {TMP}/lan2.pcap \"tcp[13] & 2 != 0 and host 192.168.2.20\" 2>/dev/null")
test("tcpdump finds no bad checksums", total > 100000 and bad == 0, f"{total} packets, {bad} bad")
test("no private source on the WAN", private == 0, str(private))
test("MSS is clamped for the tunnel", "mss 1380" in syn and "mss 1460" not in re.sub(r".*Flags \[S\.\].*", "", syn))
for p in servers:
    p.terminate()
for r in routers:
    r.p.stdin.close()
print(f"{failures} failures")
sys.exit(failures != 0)
