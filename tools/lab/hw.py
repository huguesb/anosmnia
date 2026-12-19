"""Exclusive use of the host interface that both routers' WAN ports share.

The interface leaves the machine's own namespace only while a command runs. The
DHCP server is started after the move and inside the namespace, so it can never
be reached from another interface. If this program is killed, removing the
namespace (tools/lab/lab hw restore) gives the interface back.
"""

import fcntl
import os
import subprocess
import time

from net import *

DEV = "enp197s0f0u2u2"
NS = "omlab-hw"
LOCK = "/run/lock/omnia-hw.lock"
ADDRESS = "10.77.0.1"


def take_lock(wait, text):
    lock = open(LOCK, "a+")
    end = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= end:
                raise RuntimeError(f"{DEV} is in use by {owner()}") from None
            time.sleep(0.5)
    lock.truncate(0)
    lock.write(text)
    lock.flush()
    return lock


def owner():
    """Who holds the interface, or None."""
    if not os.path.exists(LOCK):
        return None
    with open(LOCK) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return None
        except BlockingIOError:
            return lock.read().strip() or "unknown"


def moved():
    return any(line.split()[0] == NS for line in run("ip", "netns", "list").splitlines())


def status():
    holder = owner()
    print(f"lock:      {'held by ' + holder if holder else 'free'}")
    print(f"namespace: {NS + ' exists' if moved() else 'none'}")
    where = ("-n", NS) if moved() else ()
    print(run("ip", *where, "-br", "addr", "show", "dev", DEV, check=False).strip() or f"{DEV}: not found")


def restore():
    if moved():
        for pid in run("ip", "netns", "pids", NS).split():
            run("kill", pid, check=False)
        time.sleep(0.3)
        # Deleting a namespace returns its interfaces too, but later: do it now.
        run("ip", "-n", NS, "link", "set", DEV, "netns", 1, check=False)
        run("ip", "netns", "del", NS)
    for _ in range(50):
        if os.path.exists(f"/sys/class/net/{DEV}"):
            run("ip", "link", "set", DEV, "up")
            return
        time.sleep(0.1)
    raise RuntimeError(f"{DEV} did not come back")


def serve(inside, tftp, leases, log):
    """The DHCP server, and maybe one for TFTP, of the namespace that `inside` enters."""
    dhcp = ["dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--pid-file=", "--user=root",
            "--port=0", f"--interface={DEV}", "--except-interface=lo", "--bind-interfaces",
            "--dhcp-range=10.77.0.100,10.77.0.199,2m", "--dhcp-authoritative", "--log-facility=-",
            "--dhcp-option=3", "--dhcp-option=6", f"--dhcp-leasefile={leases}", "--log-dhcp"]
    if tftp:
        dhcp += ["--enable-tftp", f"--tftp-root={os.path.realpath(tftp)}"]
    with open(log, "w") as out:
        server = subprocess.Popen([*inside, *dhcp], stdout=out, stderr=out)
    time.sleep(0.5)
    if server.poll() is not None:
        raise RuntimeError(f"dnsmasq did not start: see {log}")
    return server


def prepare(ns):
    """Settings of the namespace once it has the interface. Returns how to enter it."""
    inside = ["ip", "netns", "exec", ns]
    run(*inside, "sysctl", "-qw", "net.ipv4.ping_group_range=0 2147483647")
    run("ip", "-n", ns, "link", "set", "lo", "up")
    run("ip", "-n", ns, "addr", "add", f"{ADDRESS}/24", "dev", DEV)
    run("ip", "-n", ns, "link", "set", DEV, "up")
    return inside


def simulate(name, command, limit, as_user, uid):
    """Run COMMAND as in a session, but with a copy of the wire that has nothing to do
    with the real one: a bridge with an interface of the same name, and TAP devices
    "wan" and "lan" for a router in QEMU."""
    ns, server = f"{name}-wire", None  # NS is that of the real one
    leases, log = f"/run/{ns}.leases", f"/run/{ns}.log"

    def remove():
        if any(line.split()[0] == ns for line in run("ip", "netns", "list").splitlines()):
            for pid in run("ip", "netns", "pids", ns).split():
                run("kill", pid, check=False)
            run("ip", "netns", "del", ns)

    remove()  # left by a run that was killed
    try:
        run("ip", "netns", "add", ns)
        link = lambda *args: run("ip", "-n", ns, "link", *args)
        link("add", "wire", "type", "bridge", "forward_delay", 0, "mcast_snooping", 0)
        link("set", "wire", "up")
        link("add", DEV, "type", "veth", "peer", "name", "host")
        link("set", "host", "master", "wire", "up")
        for tap in ("wan", "lan"):
            run("ip", "-n", ns, "tuntap", "add", "dev", tap, "mode", "tap", "user", uid)
            link("set", tap, "master", "wire", "up")
        inside = prepare(ns)
        server = serve(inside, None, leases, log)
        try:
            return subprocess.run([*inside, *as_user, *command], timeout=limit).returncode
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"stopped after {limit:g} s") from None
    finally:
        if server:
            server.terminate()
            server.wait()
        remove()
        for path in (leases, log):
            if os.path.exists(path):
                os.unlink(path)


def session(command, tftp, stay, wait, limit, as_user):
    """Run COMMAND with exclusive use of the interface, then put it back.

    With stay, the interface is only locked, not moved.
    """
    lock = take_lock(wait, f"pid {os.getpid()}: {' '.join(command)}\n")
    servers = []
    try:
        if moved():
            restore()  # left by a run that was killed
        prefix = []
        if not stay:
            run("ip", "netns", "add", NS)
            run("ip", "link", "set", DEV, "netns", NS)
            inside = prepare(NS)
            leases = f"/run/omnia-lab-hw-{os.getpid()}.leases"
            servers.append(serve(inside, tftp, leases, "/run/omnia-lab-hw.log"))
            prefix = inside
        child = subprocess.Popen([*prefix, *as_user, *command])
        try:
            return child.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"stopped after {limit:g} s") from None
        finally:
            child.terminate()
    finally:
        for server in servers:
            server.terminate()
            server.wait()
        if not stay:
            restore()
            leases = f"/run/omnia-lab-hw-{os.getpid()}.leases"
            if os.path.exists(leases):
                os.unlink(leases)
        lock.close()
