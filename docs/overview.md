# Overview

What the system is and how its parts work together, for someone who sees it for the first time. The reasons and the details are in [architecture.md](architecture.md), the installation in [install.md](install.md), and the move of a site to it in [migration.md](migration.md).

It is an operating system for one router model, the Turris Omnia, written in Rust: a small kernel, nine services, and a loader that starts it. There is no Linux in it, no shell, and no login on the console.

## 1. Two sites and a hub

```mermaid
flowchart TB
    lanA["LAN of site A"]
    nasA["NAS of site A"]
    ra["Router A"]
    hub["Hub on a public server: DNS, hubd, monitoring"]
    web(["Internet"])
    rb["Router B"]
    lanB["LAN of site B"]
    nasB["NAS of site B"]
    lanA --- ra
    nasA --- ra
    ra ---|"hub tunnel"| hub
    ra ===|"site tunnel"| rb
    ra -.-|"NAS to NAS"| rb
    ra ---|"no tunnel"| web
    hub ---|"hub tunnel"| rb
    web ---|"no tunnel"| rb
    rb --- lanB
    rb --- nasB
```

- **Site tunnel** (thick line). WireGuard, directly from router to router. All traffic between the two LANs uses it. If it is down, that traffic is dropped, and never sent into the internet unprotected.
- **NAS to NAS** (dotted line). The two NAS boxes have a WireGuard tunnel of their own for backups. The routers forward its packets directly, past the site tunnel, so that nothing is encrypted twice. While the direct way does not work, these packets go through the site tunnel. This is optional.
- **Hub tunnels.** Each router has one to the hub, with the same key and port as the site tunnel. DNS queries of the LANs go through it, and public resolvers are used only while the hub is down. Monitoring uses it to ping each router and to ask its DNS server for the names of the site.
- **Internet.** Other traffic leaves each site directly, with NAT for IPv4 and without it for IPv6 (architecture, section 6.5).

The WAN addresses may change at any time. The hub never carries the traffic between the sites, but its program `hubd` helps them to find each other:

```mermaid
%%{init: {"sequence": {"mirrorActors": false}}}%%
sequenceDiagram
    participant A as Router A
    participant H as hubd on the hub
    participant B as Router B
    A->>H: My address is A1. Where is B?
    H-->>A: At B1
    B->>H: My address is B1. Where is A?
    H-->>B: At A1
    Note over A,B: Router A gets a new address, A2
    A->>B: Next packet in the site tunnel, now from A2
    B-->>A: It is genuine, so answers go to A2
    Note over A,B: Both get new addresses, so neither finds the other
    A->>H: My address is A3. Where is B?
    B->>H: My address is B3. Where is A?
    Note over A,B: Both ask again until the hub knows both
    H-->>A: At B3
    A->>B: Site tunnel works again
```

Each router asks every 30 seconds, and at once when its own address changes. While it does not hear the other site, it asks more often at first. It uses the answer only if it has heard nothing from the other site since its own address changed, or for 40 seconds. A new address of the hub itself is found by its public name. The addresses are IPv4 or IPv6: a site that has only IPv6 keeps both tunnels (architecture, section 6.3). The hub can only say where a site is: whoever answers there must have the right key.

Each router also has on its disk where the other site and the hub last were. After a restart it tries them there first, so if both routers restart while the hub is down, they still find each other. If both addresses have changed as well, the site tunnel waits for the hub.

More: architecture, sections 6 and 8.2.

## 2. Inside a router

```mermaid
flowchart TB
    path["Kernel, core 1: WAN and LAN ports, firewall, NAT, routes"]
    cipher["Tunnel cipher: core 1, and core 0 when idle"]
    rest["Kernel, core 0: queues, CPU time, disk"]
    disk[("eMMC")]
    subgraph services["Isolated services, on core 0"]
        dhcpc["dhcpc: WAN address"]
        wan6["wan6: IPv6 from the provider"]
        dhcpd["dhcpd: LAN addresses, IPv4 and IPv6"]
        tunnel["tunnel: handshakes"]
        dns["dns: names"]
        admin["admin: status and changes"]
        telemetry["telemetry: numbers"]
        time["time: time of day"]
        ntp["ntp: time for the LAN"]
        dhcpd -->|"leases"| admin
        dhcpd -->|"names"| dns
        tunnel <-->|"hub's address"| dns
        time <-->|"addresses"| dns
    end
    path <--> cipher
    path <-->|"two rings"| rest
    rest <--> disk
    rest <-->|"queues and calls"| services
```

Core 1 does all the work on packets, and only that. Core 0 runs the services and the rest of the kernel, and helps with the cipher when it has nothing else to do. If core 1 does not start, core 0 does everything.

A service is a program with memory of its own. It can use only the queues and calls that a table in the kernel gives it (`kernel/src/table.rs`), and reaches neither a device nor another service's memory. The arrows between services are all that they can say to each other.

| Service | Packets that it gets | What it may do | What it never gets |
|---|---|---|---|
| `dhcpc` | DHCP on the WAN | Set the router's WAN address | Keys, the disk, anything from the LAN |
| `dhcpd` | DHCP on the LAN | Have its leases stored | Keys, anything from the WAN |
| `dns` | Queries from the LAN and the tunnels, answers from other servers | Nothing else | Keys, the disk, queries from the WAN |
| `tunnel` | WireGuard handshakes, answers of `hubd` | Read the tunnels' keys, give the kernel a session, have its time mark and the last addresses of the other ends stored | The contents of the tunnels, the admin key, a way to change the config |
| `admin` | HTTPS from the LAN and the hub, and from the other site if the config allows it | Read its own key; change config, system, keys and logins; read the log; restart the router | Tunnel keys, preshared keys and logins that are stored already, anything from the WAN |
| `telemetry` | Answers of the one server in the config | Read numbers about the router, and the login for that server | Keys, other logins, the log, anything from the WAN |
| `time` | Answers of time servers on the WAN | Set the time of day, which moves the timestamps of handshakes forward | Keys, the disk, anything that it has not asked for |
| `ntp` | Questions for the time from the LAN, and from the tunnels if the config allows it; off unless the config turns it on | Read the time of day | Keys, the disk, a way to set the time, anything from the WAN |

All of them can read the running config, which has no secrets, the state of the router, and random numbers.

**When something fails:**

- A service that panics, hangs or does what it may not is restarted alone, after 0.1 seconds, and after up to 30 if it goes on. Traffic, the open tunnels and the other services continue.
- If the kernel panics, the router restarts at once. If a core hangs, the watchdog restarts it after a minute.

More: architecture, sections 2.3, 3 and 5.

## 3. Start, update and way back

The disk has two slots, each with a complete signed system. One is in use, the other has the one before.

```mermaid
flowchart TB
    on(["Power on, or reset"]) --> uboot["U-Boot starts a watchdog of 60 s"]
    uboot -->|"rescue was requested"| rescue["Rescue shell: needs someone on site"]
    uboot -->|"otherwise"| loader["Loader picks a slot, notes the attempt, checks both signatures"]
    loader -->|"both images are bad: asks for rescue and resets"| rescue
    loader -->|"this image is good, or else the other"| run["System runs and serves the watchdog"]
    run -->|"panic, hang, power cut"| on
```

The loader notes each attempt on the disk before it starts a system, so a system that fails at once uses up its attempts too. The rescue system is part of the router's own firmware. Only two damaged slots, or a loader that cannot be loaded, lead there, never a loss of power. If the disk cannot be read, the router restarts and tries again.

An update never touches the running system:

```mermaid
flowchart TB
    old["Old system runs"] -->|"update: other slot written and read back"| trial["New system on trial, for one start"]
    trial -->|"admin confirms"| new["New system is the normal one, old one stays in its slot"]
    trial -->|"10 minutes without a confirm, or any reset"| back["Old system starts again"]
    new -->|"3 bad starts in a row"| back
```

- **Confirm.** `omniactl flash` does it by itself, once the router can be reached again and all that worked before works again.
- **A bad start** is one that does not reach good health: all services running for 30 seconds without a failure, with the stored config in use. Once it does, the count begins anew. An outage of the ISP does not count, and neither does a loss of power.
- If the old system fails three times as well, the loader goes back to the other one. It never gives up.

More: architecture, section 10.

## 4. Where to go on

- How a change of the config is tried and stored, with a diagram: architecture, section 7.
- The way of a packet, with a diagram: architecture, section 5.1.
- What we defend against: architecture, section 2.
- Who may log in, and how: architecture, section 9.
