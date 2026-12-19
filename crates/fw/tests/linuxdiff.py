#!/usr/bin/env python3
"""Compares our firewall with Linux netfilter, packet by packet.

A Linux router with an nftables ruleset like the one in tests/common sits in a
private network namespace. examples/linuxdiff holds the far ends of its two
TUN devices. Needs no root and does not touch the host's network.

Usage: cargo build --release -p fw --example linuxdiff && crates/fw/tests/linuxdiff.py [packets] [seed]
"""

import fcntl, os, struct, subprocess, sys

if "NETNS_TEST" not in os.environ:
    os.environ["NETNS_TEST"] = "1"
    os.execvp("unshare", ["unshare", "-Urn", "--", sys.executable, os.path.abspath(__file__)] + sys.argv[1:])

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
RULES = """
table ip t {
    chain forward {
        type filter hook forward priority 0; policy drop;
        ct state invalid drop
        ct state established,related accept
        iifname "lan" oifname "wan" accept
        oifname "lan" ct status dnat accept
    }
    chain clamp {
        type filter hook forward priority mangle;
        tcp flags syn tcp option maxseg size set rt mtu
    }
    chain input { type filter hook input priority 0; policy drop; }
    chain pre {
        type nat hook prerouting priority dstnat;
        ip daddr 100.64.0.11 tcp dport 8080-8089 dnat to tcp dport map {
            8080 : 192.168.1.50 . 80, 8081 : 192.168.1.50 . 81, 8082 : 192.168.1.50 . 82 }
    }
    chain post {
        type nat hook postrouting priority srcnat;
        iifname "lan" oifname "wan" masquerade
    }
}
"""


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True)


def tun(name):
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    IFF_TUN, IFF_NO_PI, TUNSETIFF = 1, 0x1000, 0x400454CA
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TUN | IFF_NO_PI))
    return fd


fds = [tun("lan"), tun("wan")]
subprocess.run(["nft", "-f", "-"], input=RULES, text=True, check=True)
sh("""
echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6
ip addr add 192.168.1.1/24 dev lan; ip addr add 100.64.0.11/24 dev wan
ip link set lan up; ip link set wan up; ip route add default via 100.64.0.1
echo 1 > /proc/sys/net/ipv4/ip_forward
# As in our firewall: no connection starts in the middle, and no TCP windows.
echo 0 > /proc/sys/net/netfilter/nf_conntrack_tcp_loose
echo 1 > /proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal
""")
packets, seed = (sys.argv[1:] + ["200000", "1"][len(sys.argv) - 1:])[:2]
subprocess.run([ROOT + "/target/release/examples/linuxdiff"] + [str(f) for f in fds] + [packets, seed],
               pass_fds=fds, check=True)
