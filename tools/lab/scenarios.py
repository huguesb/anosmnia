"""What the network must do, with and without faults.

Scenarios speak only to clients, the hub and the captures, never to the router,
so they apply to a stand-in and to our own system alike. Each starts from a
working network without faults, and the forbidden-packet check follows it.
"""

import re
import time
import traceback

from net import run
from topology import SITES, site_info
from services import FORGED, WHOAMI

WEB = "192.0.2.80"


class Failed(Exception):
    pass


class Net:
    """Questions to ask the lab."""

    def __init__(self, lab):
        self.lab = lab

    def cmd(self, node, *args):
        try:
            return self.lab.exec(node, *args).strip()
        except RuntimeError:
            return None

    def name(self, site, name, *options):
        """The first address for a name as a client of the site sees it, or the DNS status."""
        server = site_info(site)["router"]
        out = self.cmd(f"{site}-pc", "dig", f"@{server}", "+time=3", "+tries=1", *options, name) or ""
        found = re.search(r"^\S+\s+\d+\s+IN\s+(?:A|PTR)\s+(\S+)$", out, re.M)
        status = re.search(r"status: (\w+)", out)
        return found[1] if found else status[1] if status else "no answer"

    def fresh(self, site, name):
        """The same, for a name that no cache can know."""
        return self.name(site, f"x{time.time_ns()}.{name}")

    def resolver(self, site):
        """Which server answers public names now."""
        address = self.fresh(site, "whoami.example.net")
        return {a: role for role, a in WHOAMI.items()}.get(address, address)

    def ping(self, node, to):
        return self.cmd(node, "ping", "-n", "-c1", "-W1", to) is not None

    def web(self, node, path="", timeout=5):
        return self.cmd(node, "curl", "-s", "-f", "-m", timeout, "-w", "%{size_download}" if path else "",
                        "-o", "/dev/null" if path else "-", f"http://{WEB}/{path}")


def check(ok, text):
    if not ok:
        raise Failed(text)


def equal(got, want, what):
    check(got == want, f"{what}: got {got!r}, expected {want!r}")


def until(what, limit, test):
    """Wait for a condition; how long it took is worth knowing."""
    start = time.monotonic()
    while not test():
        if time.monotonic() - start > limit:
            raise Failed(f"{what}: not within {limit} s")
        time.sleep(0.3)
    print(f"    {what}: {time.monotonic() - start:.1f} s", flush=True)


def whole(net):
    """Everything works, seen from both sites."""
    for s in SITES:
        until(f"{s}: internet by address", 40, lambda: net.web(f"{s}-pc"))
        until(f"{s}: names through the hub", 40, lambda: net.resolver(s) == "hub")
    until("site tunnel", 60, lambda: net.ping("a-pc", site_info("b")["nas"]))
    until("site tunnel back", 20, lambda: net.ping("b-pc", site_info("a")["nas"]))


def baseline(net):
    """Leases, all kinds of names, NAT and both tunnels."""
    for s in SITES:
        me, other = site_info(s), site_info("b" if s == "a" else "a")
        equal(net.web(f"{s}-pc"), net.lab.state()["address"][s], f"{s}: address seen by the internet")
        for name, want in (
            (f"nas.{me['suffix']}", me["nas"]),
            (f"nas.{other['suffix']}", other["nas"]),
            ("status.vpn.example", "10.99.0.1"),
            ("www.example.net", WEB),
            (f"nothing.{me['suffix']}", "NXDOMAIN"),
        ):
            equal(net.name(s, name), want, f"{s}: {name}")
        equal(net.name(s, "www.example.net", "+tcp"), WEB, f"{s}: name over TCP")
        for owner in (me, other):
            reverse = f"10.{'.'.join(reversed(owner['prefix'].split('.')))}.in-addr.arpa"
            equal(net.name(s, reverse, "PTR"), f"nas.{owner['suffix']}.", f"{s}: reverse name")
        until(f"{s}: NAS to NAS", 20, lambda: net.ping(f"{s}-nas", other["backup"]))
        check(net.ping("hub", me["tunnel"]), f"hub cannot ping router {s}")


def one_address(net):
    """One site gets a new address."""
    net.lab.change_address("a")
    new = net.lab.state()["address"]["a"]
    until("internet from the new address", 60, lambda: net.web("a-pc", timeout=1) == new)
    until("site tunnel", 60, lambda: net.ping("b-pc", site_info("a")["nas"]))


def both_addresses(net):
    """Both sites get new addresses while the hub is up."""
    net.lab.change_address(*SITES)
    for s in SITES:
        new = net.lab.state()["address"][s]
        until(f"{s}: internet from the new address", 60, lambda: net.web(f"{s}-pc", timeout=1) == new)
    until("site tunnel", 60, lambda: net.ping("a-pc", site_info("b")["nas"]))


def both_addresses_without_hub(net):
    """Both addresses change with the hub down: the tunnel waits, the rest works."""
    net.lab.hub_link(False)
    net.lab.change_address(*SITES)
    for s in SITES:
        new = net.lab.state()["address"][s]
        until(f"{s}: internet from the new address", 60, lambda: net.web(f"{s}-pc", timeout=1) == new)
        equal(net.name(s, f"nas.{site_info(s)['suffix']}"), site_info(s)["nas"], f"{s}: local name")
    check(not net.ping("a-pc", site_info("b")["nas"]), "the site tunnel works without a way to find the peer")
    net.lab.hub_link(True)
    until("site tunnel after the hub returns", 90, lambda: net.ping("a-pc", site_info("b")["nas"]))


def fallback(net, off, on):
    off()
    until("public names through public resolvers", 60,
          lambda: net.resolver("a") == "public")
    check(net.name("a", "status.vpn.example") in ("SERVFAIL", "REFUSED", "no answer"),
          "a hub-only name got an answer while the hub is down")
    equal(net.name("a", "nas.b.home.arpa"), site_info("b")["nas"], "name of the other site")
    on()
    until("names through the hub again", 90,
          lambda: net.resolver("a") == "hub")
    equal(net.name("a", "status.vpn.example"), "10.99.0.1", "hub-only name")


def hub_down(net):
    """Public resolvers take over, and only for public names."""
    fallback(net, lambda: net.lab.hub_link(False), lambda: net.lab.hub_link(True))


def hub_dns_down(net):
    """The same when the tunnel is up but the hub's DNS server is silent."""
    fallback(net, lambda: net.lab.state(hub_dns=False), lambda: net.lab.state(hub_dns=True))


def hub_moves(net):
    """The hub gets a new address, found through its public name."""
    net.lab.hub_address("192.0.2.11")
    # Both, or the hub moves back just when the other site has found it, which then has to
    # wait until it may look for the name again.
    for site in SITES:
        until(f"{site}: names through the hub", 90, lambda: net.resolver(site) == "hub"
              and net.ping("hub", site_info(site)["tunnel"]))


def forged_dns(net):
    """Forged answers cannot replace the hub, nor reach clients while it is up."""
    net.lab.forge("intercept")
    equal(net.fresh("a", "www.example.net"), WEB, "name while the hub is up")
    net.lab.forge("blind")
    net.lab.hub_link(False)
    until("public resolvers", 60, lambda: net.resolver("a") == "public")
    for i in range(10):
        equal(net.fresh("a", "www.example.net"), WEB, f"name with blind forgeries, try {i}")
    net.lab.forge("intercept")
    until("the forger is really in the path", 20, lambda: net.fresh("a", "example.net") == FORGED)
    net.lab.hub_link(True)
    net.lab.forge("off")
    until("names through the hub", 90, lambda: net.resolver("a") == "hub")


def dhcp_silent(net):
    """The ISP's DHCP server stops: the lease runs out, the LAN goes on."""
    net.lab.dhcp("a", "silent")
    until("lease given up", 60, lambda: not net.web("a-pc", timeout=1))
    equal(net.name("a", "nas.a.home.arpa"), site_info("a")["nas"], "local name")
    net.lab.dhcp("a", "ok")
    until("internet", 60, lambda: net.web("a-pc", timeout=1))


def dhcp_refuse(net):
    """The ISP's DHCP server refuses the address we had."""
    net.lab.dhcp("a", "refuse")
    until("lease given up", 60, lambda: not net.web("a-pc", timeout=1))
    net.lab.dhcp("a", "ok")
    until("internet", 60, lambda: net.web("a-pc", timeout=1))


def wan_link(net):
    """The WAN cable is pulled for longer than a lease."""
    net.lab.link("wan-a", False)
    check(not net.web("a-pc", timeout=1), "internet works without a cable")
    equal(net.name("a", "nas.a.home.arpa"), site_info("a")["nas"], "local name")
    time.sleep(net.lab.state()["lease"] + 5)
    net.lab.link("wan-a", True)
    until("internet", 60, lambda: net.web("a-pc", timeout=1))


def bad_line(net):
    """Loss, delay, reordering and duplicates on both WAN links."""
    for s in SITES:
        net.lab.netem(f"wan-{s}", ["delay", "20ms", "5ms", "loss", "5%", "reorder", "20%", "duplicate", "5%"])
    for s in SITES:
        until(f"{s}: 1 MB over TCP", 90, lambda: net.web(f"{s}-pc", "1000000", 30) == "1000000")
    until("site tunnel", 60, lambda: net.ping("a-pc", site_info("b")["nas"]))


def small_mtu(net):
    """A smaller path MTU, reported by the ISP, then silently enforced."""
    big = lambda size: net.cmd("a-pc", "ping", "-n", "-c1", "-W1", "-M", "do", "-s", size, WEB)
    check(big(1472), "full-size packets do not pass before the fault")
    net.lab.apply_isp_rules(mtu=1300)
    check(not big(1400), "the MTU fault has no effect")
    until("1 MB with ICMP errors", 30, lambda: net.web("a-pc", "1000000", 10) == "1000000")
    net.lab.apply_isp_rules(mtu=1300, blackhole=True)
    # Clients must find the size themselves here. The router's part is to stay up.
    equal(net.resolver("a"), "hub", "name through the hub")
    check(net.ping("a-pc", WEB), "small packets do not pass")


SCENARIOS = [
    baseline, one_address, both_addresses, both_addresses_without_hub, hub_down, hub_dns_down, hub_moves,
    forged_dns, dhcp_silent, dhcp_refuse, wan_link, bad_line, small_mtu,
]


def alarms(lab):
    """The forbidden-packet check must see each kind of leak it looks for."""
    dig = lambda server, name: lab.exec("a-rt", "dig", f"@{server}", "+time=1", "+tries=1", name, check=False)
    run("ip", "netns", "exec", lab.ns("a-rt"), "nft", "flush", "chain", "ip", "router", "output")
    before = lab.violations()
    dig("192.0.2.53", "www.example.net")
    dig("9.9.9.9", "nas.a.home.arpa")
    dig("192.0.2.80", "www.example.net")
    lab.exec("a-rt", "ping", "-c1", "-W1", "-I", "wan", "10.2.0.10", check=False)
    after = "\n".join(lab.violations())
    equal(before, [], "violations before the deliberate leaks")
    for text in ("ISP's DNS server was asked", "9.9.9.9 was asked for the private name", "sent to 192.0.2.80",
                 "private address on the WAN", "private name nas.a.home.arpa sent to"):
        check(text in after, f"the check missed a leak: {text}")


def main(lab, options):
    if options.list:
        for f in [*SCENARIOS, alarms]:
            print(f"{f.__name__:28} {f.__doc__.splitlines()[0]}")
        return 0
    # Its leaks come from a stand-in.
    everything = SCENARIOS if options.running else [*SCENARIOS, alarms]
    wanted = set(options.scenario) or {f.__name__ for f in everything}
    if unknown := wanted - {f.__name__ for f in [*SCENARIOS, alarms]}:
        raise RuntimeError(f"no such scenario: {' '.join(unknown)}")
    failures = 0
    net = Net(lab)
    if options.running:
        lab.need()
    else:
        lab.up(hubd=options.hubd)
    try:
        for f in [*SCENARIOS, alarms]:
            if f.__name__ not in wanted:
                continue
            print(f"{f.__name__}: {f.__doc__.splitlines()[0]}", flush=True)
            try:
                whole(net)
                if f is alarms:
                    alarms(lab)
                else:
                    f(net)
                    found = lab.violations()
                    check(not found, "\n".join(found))
                print("  ok", flush=True)
            except Failed as e:
                failures += 1
                print(f"  FAILED: {e}", flush=True)
            except Exception:
                failures += 1
                traceback.print_exc()
            finally:
                lab.clear()
    finally:
        if not options.running:
            lab.down()
    print("all passed" if not failures else f"{failures} failed")
    return 1 if failures else 0
