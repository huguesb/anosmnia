# Omnia router OS: architecture

New here? Read [overview.md](overview.md) first.

Status: accepted as the working design. The firewall section is provisional until sample configs arrive.

Claims about hardware and U-Boot link to source or documentation, or come from the hardware inventory and boot experiments. Anything else is marked **[assumption]** and is assigned to a milestone that checks it.

## 1. Summary of recommendations

| Topic | Recommendation |
|---|---|
| Structure | One signed image: a small kernel plus a fixed set of processes. Protocols are pure `no_std` crates tested on the host; platform code is small and separate |
| Failure domains | Each service is an isolated user-mode process, restarted on its own. The kernel holds only drivers and the packet path |
| Hardening | `unsafe` confined to a few crates, W^X, restricted DMA windows, default deny |
| Cores | Core 1 forwards packets. Core 0 runs the services and WireGuard handshakes. Both encrypt and decrypt. Fixed-size queues between them |
| Memory | All pools sized at boot; no heap, except fixed ones inside the admin and the time service |
| WireGuard | One identity and one UDP port per router, two peers (hub and other site) |
| Peer lookup | Each router registers its own WAN endpoint with an unprivileged responder on the hub, inside the hub tunnel |
| DNS | Hub resolver first, public resolvers only when the hub is down, never the ISP. Private names never go to public resolvers |
| Admin | HTTPS (TLS 1.3 with a post-quantum key exchange) and SSH keys, for curl and `omniactl`, on LAN and hub tunnel only |
| Config | TOML on the admin host, typed binary on the router, trial apply held in RAM until confirmed |
| Updates | Signed A/B slots, chosen by a small Rust loader started by U-Boot; trial boot until confirmed |

Not in v1: Wi-Fi, USB, SFP, SSH, a shell, a web interface.

## 2. Threat model and hardening

### 2.1 What we defend against

| Attacker | Capability assumed | Goal |
|---|---|---|
| Internet or ISP | Sends any packet to the WAN port; answers or intercepts our DHCP and DNS | No code execution, no access to LAN or admin, no remote crash |
| LAN client | Sends any packet to the LAN; may spoof addresses | Cannot change config; cannot crash the router |
| Compromised hub | Holds the hub's keys, answers DNS, supplies peer endpoints | Cannot log in as admin, install firmware, or impersonate the other site |
| Bad update or config | Mistake by the admin | Automatic return to the last working state |

Physical access is out of scope for v1. The board will boot whatever is in its flash, so someone holding the router can read its keys or replace its software. Image signing protects the update path, not the hardware.

### 2.2 A boot weakness to close first

Both routers' saved U-Boot environments try, in order, eMMC, other disks, USB, then **PXE and DHCP network boot**. U-Boot's preferred network interface is `eth2`, the WAN port ([defconfig](https://github.com/u-boot/u-boot/blob/v2026.10/configs/turris_omnia_defconfig), [boot targets](https://github.com/u-boot/u-boot/blob/v2026.10/include/configs/turris_omnia.h)). If eMMC boot ever fails, the router asks the ISP side for software and runs it without any check. OpenWrt has the same exposure today.

Two measures, both recommended:

1. Our `boot.scr` never returns to U-Boot's search. Its last commands are the rescue system, then `reset`.
2. Set `boot_targets=mmc0` in the saved environment of both routers. This covers a missing or corrupt `boot.scr`. It is one write to SPI NOR, and needs the owner's approval.

### 2.3 Failure domains

Owner requirement: trouble in one service must not take down another. A panic, a hang or exhausted memory in DNS must leave DHCP, routing and updates working, and vice versa. Panics cannot be caught inside a single `no_std` image, so each domain is a user-mode process with its own address space.

| Domain | Contains | If it fails |
|---|---|---|
| Kernel | Scheduler, memory, IPC, drivers, packet path (filter, NAT, routing, WireGuard data path) | Watchdog or panic reset, then slot fallback |
| `dhcpc` | WAN lease | Current lease stays programmed until expiry; restarted |
| `wan6` | IPv6 from the provider (section 6.5) | The network and the route stay; restarted |
| `dhcpd` | LAN leases, and IPv6 for the LAN | Clients keep their leases; restarted |
| `dns` | LAN resolver | Names fail briefly; restarted |
| `tunnel` | WireGuard handshakes, peer lookup | Established sessions keep passing traffic until they expire; restarted |
| `admin` | Status, config, updates | Routing unaffected; restarted |
| `telemetry` | Sends numbers to a server (section 9.6) | Numbers are missing; restarted |
| `time` | Asks servers for the time of day (section 8.4) | The clock goes on; restarted |
| `ntp` | Answers devices that ask for the time (section 8.4.1) | They ask again later; restarted |

```mermaid
flowchart TB
    s["A service panics, hangs or breaks a rule"] --> r["The kernel restarts it alone, after 0.1 to 30 s"]
    r --> on["Everything else goes on"]
    h["A core hangs"] --> w["Nobody serves the watchdog"]
    w -->|"60 s"| reset["Reset"]
    p["The kernel panics"] --> reset
    reset --> l["Loader: other slot after 3 bad starts"]
```

- The process set is fixed at build time. There is no dynamic loading.
- Each process has a fixed memory budget, fixed-size message queues and a CPU budget enforced by a timer interrupt. A full queue drops messages from its sender only. Reading the clock is the only system call that returns without looking for other work, in 0.2 us instead of 2.5 or more; the timer still ends the turn.
- A process can only make the calls and use the queues listed for it in a static table. `dns` cannot reach storage; only `tunnel` can read WireGuard keys, and hands session keys to the kernel. `admin` passes new keys and logins on, but of the stored ones it can only read its own.
- The kernel restarts a failed process with increasing delays and never gives up. A process that keeps failing does **not** reset the router.
- Services must rebuild their state from storage or the kernel after a restart.
- Messages to a failed process are lost. Messages it sent before are still delivered, so receivers treat every message as untrusted and complete in itself.

### 2.4 Memory protection

- **W^X.** Text is read-only and executable, rodata read-only, everything else non-executable. Mappings are fixed at boot and the kernel has no path to change them afterwards.
- **Memory.** Nothing is ever allocated from a common pool: kernel and services have fixed amounts, which the build decides, so no flood and no long uptime can use up what others need. Only `admin`, `telemetry`, `log` and `time` allocate at all, inside their own. All of it together is about 113 MiB, of which 32 are the log, 22 the blocklists, 16 the buffers for packets and 16 the tables of connections. There is far more on every router, so a size is rather chosen by what it costs in time. One limit is not ours to choose: on the Omnia, the boot script on the disk puts the device tree 16 MiB behind the start of the kernel, and no update changes that. What the kernel zeroes at its start must end before that, or it would erase what it is about to read. `kernel/link.ld` refuses anything else. Large things are therefore not zeroed, and say themselves what is valid.
- **The log** keeps the last 32 MiB in memory until the next start, every line of it. The serial line is slower than what can be said, so it has a buffer of 32 KiB of its own. If that is full, it leaves lines out and says how many. `omniactl logs` shows the end of it, and `omniactl logs --all` everything.
- **Limits of the CPU.** The Cortex-A9 has no privileged-execute-never bit: Linux enables it only when `ID_MMFR0` reports 4 or more ([mmu.c](https://github.com/torvalds/linux/blob/v6.12/arch/arm/mm/mmu.c)), and QEMU's A9 model reports 3 ([cpu32.c](https://github.com/qemu/qemu/blob/v9.2.0/target/arm/tcg/cpu32.c)). This matters only once user mode exists. Ordinary execute-never is available.
- **64-bit CPUs.** The kernel also builds for ARMv8-A, for QEMU's `virt` machine (`tools/build virt64`) and the Linksys E8450 (`tools/build e8450`). On the E8450 it starts from the flash ([install-e8450.md](install-e8450.md)), and has no driver yet for the radios. Its firmware keeps memory at 48 MiB from the start of the RAM, so the kernel is behind that. For want of a serial cable, it also writes its console to the memory that OpenWrt reserves for the messages of a crash. What differs is in the crate `arch`, in `kernel/src/armv7.s` and `kernel/src/armv8.s`, and in the runtime of the services. Processes have the same 32 MiB of addresses on both, so their system calls are the same too. The kernel is in the top 4 GiB. The Cortex-A53 has no way to forbid the kernel all access to user memory, so on each entry the kernel takes away the whole page table of the process. Floating point and NEON are for the kernel alone, and `SCTLR.WXN` makes the CPU itself refuse to execute what can be written. Encryption has assembly of its own there (`crates/aead/src/neon64.s`): on one core of the E8450 at 1.35 GHz, a packet of 1,420 bytes takes 9 us, where the portable code takes 27.
- **Flash of the E8450.** 128 MiB of SPI NAND, whose first 512 KiB hold a boot loader, and the rest UBI with all else. The commands to write and erase are compiled only with `DISK_WRITE=1`, and the driver refuses them for the first 512 KiB. The driver in `plat-mt7622` lets the SoC correct errors of up to 4 bits in 512 bytes, and the crate `ubi` finds volumes by name, without trust in what is there. That is also where the router's own MAC addresses come from. The driver has read the whole chip as Linux does, bit for bit.

  To write, `ubi::Disk` makes one volume a disk of 512-byte blocks: a change goes to a new copy of a piece of 124 KiB in an erased block, and only then is the old one erased. So a loss of power at any moment leaves one whole copy, and what was removed is gone. All data is stored with each bit inverted, so that what was never written reads as zeros and needs no place. U-Boot and OpenWrt's recovery system stay as they are, since those find what they know. If more than two blocks cannot be read at all, nothing is erased, as it is rather the driver that fails.
- **WAN and LAN of the E8450.** All five sockets, that of the WAN too, are ports of one MT7531 switch, which has one link of 2.5 Gbit/s to the SoC. So it is the switch that keeps them apart, and the crate `plat-mt7622` sets that up in several ways: the WAN's port can only exchange frames with the SoC, no address is learned from the WAN, and our own addresses are fixed entries, so that no host can claim them and cut the other side off. The switch puts the number of the port into each frame for us, which no sender can forge, as what looks like it in his frame comes behind it. After a reset the switch is one network of all ports, so the sockets get no power until all is set up and has been read back. A model of the switch in the tests looks after every write that the sockets are apart, also if any one of them fails or gets lost. The kernel switches on the power, the clocks and the pins of all this itself, as the boot loader needs them only to load something over the network. It was tried on the router after all of them had been switched off. It also resets the switch at each start: after a restart of the SoC alone, the link between the two seemed to be up, but carried nothing. Both sides share one ring for received frames, and once that is full, the controller drops what comes next from either. So at every look the kernel empties all of it into a queue for each side, and drops what does not fit, which takes far less time than routing it. With 1.1 to 1.2 million small frames per second from the WAN, 17,994 of 18,000 pings from the LAN got an answer, and less than half without the queues. What did not help: pause frames, as a sender may ignore them, after which the switch runs out of memory for all ports; priorities in the switch, which come too late for the same reason; and a ring for each side with the second DMA engine, as the controller's own memory is shared too. On the bench it routes 930 Mbit/s with NAT, with core 1 idle for two thirds of the time, and carries 890 Mbit/s through the site tunnel, both about what one gigabit wire can carry.
- **Guard pages** below each stack, and address zero left unmapped.
- **DMA.** There is no general IOMMU **[assumption]**, but each Ethernet controller has its own address windows with base, size and access protection ([mvneta.c](https://github.com/torvalds/linux/blob/v6.12/drivers/net/ethernet/marvell/mvneta.c)), as does the eMMC controller ([sdhci-pxav3.c](https://github.com/torvalds/linux/blob/v6.12/drivers/mmc/host/sdhci-pxav3.c)). Linux opens them to all of RAM. We open those of Ethernet only to the packet pool, in 64 KiB units, so a wrong descriptor cannot overwrite the kernel. Those of the eMMC controller stay closed: its driver copies data with the CPU.
- **Devices.** Only the registers of drivers we use are mapped. PCIe and USB stay unconfigured.

### 2.5 Parser safety

A panic restarts a service, or resets the router if it is in the kernel, so a packet that causes a panic is a denial of service. Every parser therefore:

- uses checked reads and returns an error or `None`, as `crates/fdt` already does;
- denies the clippy lints for indexing, `unwrap`, `expect`, `panic` and unchecked arithmetic;
- allocates nothing and has a fixed bound on loops, including DNS name compression;
- has a fuzz target before it is connected to a network interface.

Overflow checks stay on in release builds, as in the current `Cargo.toml`.

### 2.6 Default deny

Without a valid config the router does nothing for the network: it forwards no packets, gives out no addresses and has no admin port. That is why a disk gets a first config when it is made (section 7). With one, WAN accepts only replies to our own traffic, DHCP client packets, the WireGuard port and what the config's rules allow. Without `[ipv6]` in the config, all IPv6 is dropped. With it, the same rules apply (section 6.5).

### 2.7 Secrets and randomness

- The router has two private keys of its own: one for WireGuard, and one with which it proves to administrators who it is. No answer contains them; `omniactl keys` and the console show the public keys. The kernel gives each key only to the one service that uses it.
- **The usual way is to bring them from outside** (section 6.1.3), so that a failed router can be replaced by one with the same identity. The machine where they are made then has a copy of every key, and must be protected accordingly.
- A router that was given none uses keys that it makes itself, and those never leave it. They are made at the first start, once the random generator is seeded, and are not used before both copies are on the eMMC. They are only made if the area was never written: if it is damaged or cannot be read, after three attempts, the router works without tunnels and admin access, says so on the console, and leaves the area alone. If only one copy is good, the other is written again.
- The preshared keys of the tunnels (section 6.1.2) and the logins for servers (section 9.6) always come from an administrator. He can add and remove these and the brought private keys, and never read them.
- So one image fits every router. Only builds for tests, and for a router that must not store anything, may contain keys; `RELEASE=1` refuses that.
- **Releases are reproducible.** The same commit and `IMAGE_KEYS` make the same loader and kernel in any folder and with any settings of cargo's, so that a second machine can check what the first one has built. `tools/release` signs and publishes a release, and `tools/get-release` builds it again before it takes it. The store that they use is not trusted. `tools/test-release` tries it with two copies on one machine, and 1.0.0 was the same on two machines; Linux on x86-64 is the only system it was tried on.
- Secrets live in a separate store on eMMC, in plain text. Encrypting them would need a key held on the same board, which gives little against the only attacker it concerns.
- Key types erase themselves on drop (`zeroize`) and compare in constant time (`subtle`).
- Randomness comes from the board microcontroller's hardware generator, which both routers expose and Linux reads over I2C ([driver](https://github.com/torvalds/linux/blob/v6.12/drivers/platform/cznic/turris-omnia-mcu-trng.c)). It seeds a ChaCha generator, once after each start. Key generation and handshakes wait until the generator is seeded. The generator hands out 64 bytes at once, and then needs about five seconds for the next ones. U-Boot would take 8 bytes of them for a `kaslr-seed` in the device tree just before it starts the loader (`fdt_kaslrseed`, as `CONFIG_DM_RNG` is set), which would hold up every start by about five seconds. It leaves a `kaslr-seed` that is there already alone, so the boot script puts one, which is not random and not used, into a copy of the device tree. Routers whose `boot.scr` is older wait.

## 3. Execution and concurrency

| | Core 0 | Core 1 |
|---|---|---|
| Runs | DHCP, DNS, admin, WireGuard handshakes, storage, supervisor; encryption when idle | Receive, filter, NAT, route, encryption, transmit |
| Style | One loop over fixed tasks, each with a work limit | Run to completion on batches of packets |
| Interrupts | Timer, services' calls | Ethernet: interrupt when idle, polling under load |

- **No async runtime and no dynamic tasks.** Each protocol is a state machine with the shape `(state, now, input) -> outputs`. It never reads a clock or touches a device itself, which is what makes it testable on the host.
- **No shared locks on the packet path.** The cores exchange packet handles over fixed-size single-producer, single-consumer queues. When a queue is full the packet is dropped and counted.
- **Config changes** reach core 1 as a new immutable table set. Core 1 switches between batches and acknowledges, after which core 0 may reuse the old one.
- **WireGuard data encryption is in the kernel** and may use both cores, because site-to-site speed is a priority. Handshakes run in the `tunnel` process. The split across cores is set by the measurements in section 6.
- **The disk is never waited for.** Core 0 gives the eMMC one block at a time and looks every 50 µs whether it has finished, without interrupts. Installing a 32 MiB image took 49 s on router b, of which core 0 worked for 7.3 s, and pings every millisecond took at most 0.51 ms. In two runs their median rose by 4 µs to 0.31 ms, and the 99th percentile by up to 0.1 ms. The longest single step was 2.0 ms: checking the Ed25519 signature. Since then there is a longer one, checking the ML-DSA signature. It takes 5.2 million instructions (counted in QEMU, built for the A9), against 3.0 million for the other, so about 3.4 ms (estimated, not yet measured on a router). It comes once in each update. Meanwhile core 0 does nothing else, so an answer from DNS or DHCP can be late by that much. Core 1 goes on forwarding.
- **Supervisor.** Core 0 services the watchdog only if the scheduler and core 1 have made progress. A failing service is restarted and never withholds the watchdog.

Starting the second core means writing its entry address to the power management unit and releasing its reset ([platsmp-a9.c](https://github.com/torvalds/linux/blob/v6.12/arch/arm/mach-mvebu/platsmp-a9.c)). Until that works, both loops can alternate on core 0.

## 4. Crates and platform boundary

```text
   host tools                     router
   ----------                     ------
   omniactl (CLI)        kernel (router)      loader (A/B boot)
   hubd (responder)           |                     |
        |                     |                     |
        |        +------------+----------+          |
        |        |                       |          |
        |   control logic           packet path     |
        |   dhcp  dns  wg           fw (filter,     |
        |   admin peerlookup        NAT, shaping)   |
        |        |                  route           |
        |        |                       |          |
        +--------+-----------+-----------+----------+
                             |
              shared: wire, config, image, store, tls
                             |
                       hal (buffers, rings, NetDev)
                             ^
                 implements  |
            +----------------+----------------+
            |                                 |
       plat-omnia                         plat-virt
       mvneta, mv88e6xxx, sdhci,          virtio-blk,
       mcu, wdt                           PCI, watchdog, timer
            |                                 |
            +------- arch (MMU, GIC, caches, SMP)
```

`plat-mt7622`, for the E8450, is a third one beside these two.

The kernel and loader each choose one platform crate at build time, as the current feature flags do. Control and packet crates never depend on a platform crate.

| Crate | Contents | `unsafe` |
|---|---|---|
| `wire` | Ethernet, ARP, IPv4, IPv6, UDP, TCP header and ICMP views | forbidden |
| `dhcp`, `dhcp6`, `dns`, `peerlookup`, `admin` | Protocol state machines | forbidden |
| `noise`, `wg` | WireGuard's handshake; its sessions and timers | forbidden |
| `tcp`, `tls` | TCP for the router itself; rustls with our one set of algorithms | forbidden |
| `fw`, `route` | Rules, connection tracking, NAT, shaping, route lookup | forbidden |
| `config`, `image`, `store` | Schema and validation; image format and slot logic; power-safe records | forbidden |
| `lists` | The file with blocklists, and how to search it | forbidden |
| `ubi` | Volumes of UBI on raw flash, only to read them | forbidden |
| `hal` | The trait `NetDev`, packet buffers, the rings between the cores | small, reviewed |
| `arch`, `plat-*` | Registers, page tables, DMA rings | allowed, documented |

There are few traits: `NetDev` in `hal` (receive batch, transmit batch, link state), and `BlockDev` and `StepDev` in `store` (read, write, flush; waiting or in steps). The rest has no traits: each module in `kernel/src/platform` exports the same small set of functions, for time, watchdog, randomness, console and reset, and connects the kernel to its `plat-*` crate. A new platform supplies these, a memory map and start-up code.

**Device tree.** Hardware addresses are compiled into the platform crate. From the device tree we take only the memory size and the MAC addresses, checked as untrusted input. This avoids a general driver-binding layer that two platforms do not justify.

**Dependencies.** RustCrypto (`chacha20poly1305`, `blake2`, `sha2`), dalek (`x25519`, `ed25519`), `subtle`, `zeroize`, `heapless`, `postcard`, `rustls`, `ml-kem` and `ml-dsa`. TCP on the router itself, for DNS and admin sessions, is our own crate `tcp`. Forwarded traffic never enters it. Versions are pinned and reviewed on update.

## 5. Packet path

### 5.1 Flow

```mermaid
flowchart TB
    rx["Frame arrives on WAN or LAN"] --> fw["Firewall: known connection or rules, NAT, route"]
    rx -->|"DHCP"| services["Services, on core 0"]
    fw -->|"to WAN or LAN"| out["Find the Ethernet address, shape on the WAN, send"]
    fw <-->|"for the router, or from it"| services
    fw -->|"into a tunnel, or data out of one"| ring["Ring of 256 cipher jobs"]
    ring --> c1["Core 1 encrypts or decrypts"]
    ring --> c0["Core 0 helps when idle"]
    c1 --> order["Core 1 takes finished jobs in the order they came"]
    c0 --> order
    order -->|"second pass"| fw
```

Only core 1 touches the ring's ends, the devices, the firewall and the routes. Section 6.2.1 explains the ring.

| From and to | Way |
|---|---|
| LAN to WAN | One pass. A new connection needs a rule and gets an entry; NAT sets the router's WAN address as the source |
| WAN to LAN | One pass. The entry of the connection restores the address of the device. Without an entry, only a port forward or a rule lets a packet in |
| LAN to a tunnel | First pass for the packet itself, then the ring encrypts it. Second pass for the WireGuard message, as a packet of the router itself, which leaves on the WAN |
| A tunnel to LAN | First pass for the WireGuard message, which is for the router, then the ring decrypts it. After the replay check comes the second pass, with the tunnel as the incoming zone |
| NAS to NAS, directly | One pass, with the addresses changed (section 6.1.1). It never enters the ring, since the NAS boxes encrypt it |

**Order.** The two cores may finish jobs in any order. Core 1 takes them out of the ring only from the front, so packets go on in the order in which they entered it.

A packet that must go into a tunnel without a session waits, up to 16 for each tunnel and at most 5 seconds. DHCP, with its checks for addresses in use, bypasses the firewall in both directions, between the ports and the two DHCP services; only a request to renew the WAN lease is sent like any other packet of the router.

**Its own address.** When the router starts or somebody plugs a cable into a LAN port, the LAN hears by ARP six times within 31 seconds which Ethernet address the router's own has. Devices that knew another router with this address, such as the one it replaces, would otherwise go on sending to that one for about half a minute. Six times, because a switch in between may need time before it passes anything on. The WAN hears no such thing.

**What providers may do.** A gateway may ask by ARP from an address outside our subnet, and gets an answer, but no place in the table of neighbours. All frames may have a tag with a priority and no VLAN (number 0), which the kernel takes off before anything else looks at them. Frames of other VLANs are dropped. A lease whose gateway is outside its subnet is refused, unlike with OpenWrt: neither site has one. `tools/test-router cables` tests the first three. So far the router has only been tested with simulated providers, never with a real one.

A gigabit link carries about 81,000 full-size (1500-byte) packets per second in each direction, so one 1.6 GHz core has roughly 9,800 cycles per packet with both directions full. Small packets are far tighter: 1.49 million per second per direction is the theoretical maximum. The design goal is full-size gigabit; the small-packet rate will be measured and reported.

### 5.2 Buffer ownership

- One pool of fixed 2 KiB buffers, allocated at boot, with headroom for WireGuard encapsulation in place.
- A buffer is represented by a handle that cannot be copied. Giving it to a ring gives up access; the driver returns it on completion. The type system enforces that software and hardware never both own a buffer.
- When the pool is empty, receive drops packets. Core 0 has a reserved share so that a flood cannot starve admin traffic.

### 5.3 Cache coherency

The Armada 385 supports hardware-coherent DMA, and Linux uses it on this chip. It requires shareable write-allocate memory, the CPU's SMP bit set, device registers mapped as strongly ordered instead of device memory to avoid a deadlock, and the L2 cache's outer sync disabled ([coherency.c](https://github.com/torvalds/linux/blob/v6.12/arch/arm/mach-mvebu/coherency.c)). It also needs a coherency attribute in each device's address window ([mvebu-mbus.c](https://github.com/torvalds/linux/blob/v6.12/drivers/bus/mvebu-mbus.c)).

Recommendation: bring the driver up with descriptors and buffers in non-cacheable memory, which is slow but simple. Then enable hardware coherency as a separate, measured step. Explicit cache maintenance is the fallback. QEMU does not model any of this, so only hardware tests count here.

### 5.4 Hardware offload

| Feature | v1 | Reason |
|---|---|---|
| LAN to LAN switching | Yes | The 88E6176 switches between its ports without the CPU |
| Receive checksum check | Yes | Supported by the Ethernet controller |
| Transmit checksum | Local traffic only | NAT adjusts existing checksums incrementally |
| Second CPU-to-switch link | No | One gigabit link is enough for a gigabit WAN; useful later for VLANs |
| Hardware buffer manager | No | Adds shared state for an unproven gain |
| Crypto engine | No | Linux's driver offers AES, DES and hashes, not ChaCha20-Poly1305 ([cesa.c](https://github.com/torvalds/linux/blob/v6.12/drivers/crypto/marvell/cesa/cesa.c)) |

### 5.5 Firewall, NAT and traffic management (provisional)

**This section will change once the owner supplies sample configs.** The starting point is:

- Zones: `wan`, `lan`, `hub`, `site` and `self` (the router).
- Ordered rules matching zone, address set, device set, protocol, port set and connection state, with verdicts accept, drop and reject, plus counters and rate limits.
- Source NAT to the WAN address, and port forwards. No NAT between the two sites. `nat.wan_masquerade = false` turns the source NAT off, for a LAN with public addresses that the provider routes to the router; masquerades of the config towards the WAN can then take its place for some hosts.
- **Ports of the router.** A masqueraded connection keeps its port only if the router has no use for it on that address: no reserved port (WireGuard, the DHCP client, the admin service, the direct flow), no port forward, and inside our networks none below 1024. Packets are compared with known connections before the rules. A port forward is not in the way of the device that it leads to. That device appears under the forwarded port, also if it speaks first, so that others can reach it where a STUN server says that it is. Otherwise a host behind the hub could send something from its port 53 to a device in the LAN, and would then get that device's DNS questions to the router and answer them itself. If forwards take nearly all ports, it gets one of theirs by chance, which the sender cannot choose. When the config changes, connections on a port that is now taken end.
- Stateful tracking with a table of 65,536 connections, timeouts, and a limit of 4096 for each source in the LAN, so that it takes 16 to fill it, or to use up the ports that connections to one server can have. Elsewhere it is a quarter of what the zone may have (below): 4096, and 2048 of the IPv6 table, where 48 bits of an address on the internet count as one source.
- When the table is full, a new connection takes the place of one that is worth less, among 32 looked at by chance. Best is one that has ended, even if its 10 s are not over, or a question to a DNS server that has its answer (at most two packets each way, so not a tunnel on that port). Next is one that has had no answer for 3 s, then the longest unanswered one, then an answered one of a source with more than 1024 connections and at least twice as many as the newcomer. So a few busy hosts cannot shut out the others, and whoever has few connections loses none in use. If there is nothing of that kind, the newcomer is refused.
  - Connections that begin on the internet, at the other site and behind the hub have at most a quarter of the places each, of the IPv4 and of the IPv6 table (32,768 places). At that limit, UDP and pings that were silent for 30 s make room for others of the same zone, but not for a source with more connections than theirs.
  - Somebody on the internet can only end connections that began there, and nobody those of the router itself, answered or not, such as its DNS questions to the hub. Whatever has ended or expired may go for anybody. A ping of the router has ended with its answer, and so has a question to one of its services, after 4 s.
  - Strangers can make the router send, such as cookies for WireGuard. With more than an eighth of the places, its new connections take those of its own that have no answer.
  - `crates/fw/tests/floods.rs` tries all this with tables of the real size.
  - The last 256 places are for the router itself and its services, such as DNS and the admin interface. The router itself always finds a place: if there is nothing else, at the cost of the longest silent connection of whoever has the most. Late answers to DNS questions that have lost their place do not count as needed.
  - At its limit, a source gets new connections for those of its own that have ended.
  - **Forged addresses on the LAN** weaken this, since a host is known by its address. With those of 220 others a device can hold all places with answered connections, and only the router itself still gets new ones. With the address of a victim it can raise his count above 256, so that connections of his in use may go. In a flood of 50,000 unanswered packets per second under many addresses, about a third of the handshakes of others succeed (simulated with an answer after 100 ms); at 10,000 per second all do.
  - A port of the WAN address can be given away again as soon as its connection has lost its place. Late packets of the same server then reach the new host, which happened to 9 of 200 that wanted exactly the port of another. TCP hosts refuse them; for UDP it is the same as with any port that is used again.
- TCP packets that would end a connection early (reset, FIN), or open one, only count if their sequence or acknowledgement number fits. Others pass, and the host decides, but the router's own record stays as it was. Otherwise anyone who knows the addresses and ports could end an idle connection. A window of 64 KB can be hit by trying, so a FIN only shortens the wait to 4 minutes, and ends its direction once the other side acknowledges exactly the number after it, and nothing else later. A host that gets a forged FIN answers with another number, which restores the full time. After a real reset, packets still pass for 10 s, as in Linux, so that a reset that was lost can be repeated. After a refused connection only a new attempt passes.
- After a restart the table is empty, and a TCP packet of an older connection belongs to nothing. Such packets are dropped unless a rule with `state = "invalid"` rejects them. The examples have one each for the LAN, the hub and the other site, so that programs connect again at once instead of waiting for minutes. There is none for the internet: it would show the router to anyone who asks, and send packets to whomever they name. A rule that accepts them does not help, since NAT needs a connection.
- TCP segment size clamping for tunnels.
- Shaping: one egress rate limit on WAN, counted with `shaping.overhead` bytes for each packet on the line (38 for Ethernet, more with PPPoE or a VLAN), with a few priority classes and fair queueing, first between hosts and then between the connections of each host. On the LAN a host is a device, by its MAC address, so other addresses or 600 connections bring it no more than one connection brings another. Devices that are not known yet (section 5.6) count as one together. Hosts behind a tunnel count by their address. What the router says for itself counts as one more host, and what others make it say, such as answers to pings, as yet another. When the queue is full (50 ms at the full rate by default, `shaping.queue_ms`, or 1024 packets), somebody loses his oldest packet: in the class that holds the most for its weight, the host that holds the most, and there the connection that holds the most. That is the most bytes if those have reached their limit, and the most packets if the places have run out. So a flood loses its own packets, a few small ones are not lost beside uploads, and a class within its share loses nothing. Nor does the router, as long as it holds no more than 8 packets in a class, whatever their size: its DNS and administration work whatever others do. These do not count for the limit in bytes, so on a slow line the queue can hold a little more. Every connection with packets has a queue of its own, so a small packet does not wait behind an upload by chance. Hosts and connections are found by hash, and those that hold the most are ranked by powers of two, so no packet costs a search through all queues, and "the most" means more than half of the largest. Some things remain. Who gets many invented MAC addresses known, with an answer and 10 seconds for each, counts as many devices, and so do many addresses behind the other site. Who floods under the MAC address of another device takes that one's share. And a host that others make answer over many connections takes the time for its answers from its own uploads. This holds inside the tunnels too: a packet for one waits before the cipher, with its own class and connection, and counts with the length that it has on the WAN. Its message gets its counter only when it leaves the queue, and the cipher keeps the order, so messages leave in the order of their counters, however full the queues are. The replay window of the other end (at least 4,065 messages here, 8,128 in Linux) therefore only has to absorb what the line reorders. The outer packet shows nothing of the class or connection, as before. The classes are those of the rules for the packets inside; a class for the outer packets only matters for handshakes.
- Anti-spoofing: a packet must arrive on the interface its source address is routed to.
- Devices: a set can hold Ethernet addresses instead of networks, whole or only the first three bytes, which stand for a vendor. A rule with `from = "lan"` can have such a set as its source, and then matches these devices whatever IP address they use. The config is refused if such a set is used anywhere else: behind a tunnel or the WAN nobody sees these addresses, so the rule would never match.
  - Rules judge the first packet of a connection, and anyone on the LAN can use another device's IP address. So a connection remembers which device sets its opener is in, and drops the packets of senders that are in others, as spoofed. After a change of the config, open connections are judged again by the address of their opener.
  - The NAS boxes' direct path goes past the rules. A device in any set does not use it: its packets are judged like others, and go through the tunnel if a rule lets them.
  - A rule without `to` also keeps the device from the router's own services, such as DNS, through whose questions it could tell somebody outside something. DHCP goes on working, as it does not pass the rules.
  - It does not help against a device that invents another Ethernet address, nor inside the LAN, where the switch forwards without the router (section 5.6). A device with a stolen IP address can also still answer connections that others open to that address. All devices behind a second router or some Wi-Fi repeaters have the Ethernet address of that one.

Rules are written as typed config, not in nftables syntax. A converter is worth considering only if the sample configs are large.

### 5.6 Hosts on the LAN, and blocking

Who is on the LAN, what each host transfers, and how to shut one out. `crates/hosts` has the logic; no part of it is in the config.

**What is a host.** A MAC address that was the source of a frame on the LAN port. Its address is the one it used last. The name and the kind of lease come from the DHCP service and the config. A router or access point with NAT of its own is one host, whatever is behind it.

**Counting.** Core 1 owns a fixed table of 384 places, found through a hash with a secret key, so nobody can choose addresses that collide. For each host it counts the bytes that the firewall let through, up and down, by where they go: internet, other site (the direct NAS path included), hub, and the router itself. The counters are 32-bit numbers that wrap and that only core 1 writes. Core 0 looks once a second, adds the differences to 64-bit totals, and gets the rate from them. So there are no locks and no atomic additions. Only when a place gets a new owner does a sequence number tell core 0 that a reading is void.

**When the table is full.** Any device can invent MAC addresses. So the places have four parts:

| Part | Places | Who gets one | Who loses it |
|---|---|---|---|
| Newcomers | 64 | Any new address, 100 a second at most | The one not heard for the longest time, if another needs the place |
| Known hosts | 192 | A newcomer that is still there after 10 seconds and got an answer through the router or from it | For one with a DHCP lease, the one without a lease that was not heard for the longest time. Otherwise only one that was silent for an hour |
| Fixed hosts | 64 | Those with a fixed address in the config | Nobody, as long as the config names them |
| Blocked | 64 | Whoever an administrator blocks | Nobody, until unblocked |

Invented addresses thus push out each other, but neither fixed nor blocked hosts, nor those with a lease. A device that also asks the router for something under each of 192 invented addresses can keep a host without a lease out of the known ones for an hour. That costs the host its totals, nothing else. Traffic of addresses without a place is counted in one line, "others". Nobody loses service because the table is full, and the search takes the same time.

The case `hosts` in `tools/test-router` tries this with 180 answered addresses and thousands of others. All of it costs 130 to 160 instructions for each packet (counted by `crates/router/tests/count-instructions` in QEMU: 1427 to 1588 on the way up, 1424 to 1557 on the way down). How much time that is on the hardware was not measured.

**What is not seen.** Traffic between two devices in the LAN goes through the switch and never reaches the CPU. It is not counted, and blocking does not stop it. The help of `omniactl hosts` says so too.

**Finding a device.** `omniactl hosts --active` shows only those with traffic now, the busiest first, and `--recent 10m` those seen in the last ten minutes, the last seen first. With `--watch` the table comes again every two seconds, so playing a video on a device is enough to see which one it is. Blocked devices are in each of these lists, so that nobody forgets one. A `*` marks a MAC address that was made up, as phones do for each network: it says nothing about the maker. `--json` is for scripts.

**Blocking** is by MAC address, on the LAN port, before everything else including DHCP. All frames from that address are dropped, whatever IP address they use, and so is all that the router would send to it. This ends open connections at once, and there is no lease, no DNS and no way to the router. The firewall forgets its connections within two seconds. The DHCP service ends the lease, but gives the address to nobody else for as long as the block lasts: the host may go on using it, and the router could not tell, as it does not hear it any more. Giving a lease and dropping by IP address would be weaker: the device could take another address, or somebody else's.

The blocked host stays in the list, with who blocked it, how long ago, the time left, the number of frames dropped and where its last one was going.

**Where blocks are kept.** In an area of their own on the disk, and nowhere else. The config cannot block anyone and says nothing about it; applying, reverting or restoring a config changes no block. `omniactl hosts` and the count in `status` are the only truth. They survive restarts and updates. An older system in the other slot that does not know the area ignores it, and blocks nobody. The answer to a command comes when the change is on the disk. If the disk fails, it takes effect all the same, and the answer says that it will not survive a restart.

**Blocks for a time.** The router does not know the time of day, so it counts the time that it runs. The time left is stored with each change, every 10 minutes, and before a planned restart. So:

- A block never ends early.
- Time without power does not count, and a power cut repeats 10 minutes at most. By the clock on the wall, a block may thus last longer, by that much.
- It ends in any case once the router has run for that time, 10 minutes without a break at least.

"How long ago" is counted in the same way.

**By name.** The API takes the MAC address only. `omniactl block` also takes an address or a name, but devices choose their names: one could call itself like the NAS. So it shows whom it found, with address, name and whether the address is fixed, and asks before it acts. If several match, it lists them and does nothing. Names have only letters, digits and hyphens by the time they leave the DHCP service, and the admin service and `omniactl` check that again.

**Mistakes.** The router refuses to block itself, broadcast and multicast addresses, and the device from which the administrator is connected, if that is in the LAN. A host with a fixed address in the config, such as a NAS, needs a second word (`--yes`, `force=1`), and so does a block if the router cannot tell which device the administrator uses. An administrator who comes through the hub can always undo a block, as blocks concern the LAN port only.

**What it cannot do.** A device can take another MAC address, as phones do by themselves for privacy, and is then a new host. A blocked one still reaches the other devices at the same switch or access point. To keep somebody out for good, change the key of the Wi-Fi.

## 6. Tunnels

### 6.1 Shape

Each router has one key pair and one UDP port, with two peers. This keeps the endpoint simple: the address and port used with the hub are the same ones the other site should use. Each peer has its own allowed addresses and firewall zone, so the policy is as separate as with two interfaces. The other site's LAN is routed only through the site peer. If that tunnel is down, its traffic is dropped, never sent out of the WAN. A second barrier does not depend on the tunnel config: nothing goes to a private address on the WAN (10/8, 172.16/12, 192.168/16, 100.64/10 and 169.254/16), whatever the rules say and even if the router itself sends it. This includes the network that the WAN port is connected to, because the ISP chooses it and could name the other site's. A router behind an ISP's private network works all the same, since only its gateway's Ethernet address is needed. There are two exceptions: requests to the ISP's DHCP server, and networks that the config lists in `private.wan`, such as that of the provider's modem. The list must not overlap the LAN or a network of a tunnel, and `omniactl` warns if it is missing.

### 6.1.1 NAS replication

Backup replication between the two sites already runs in its own WireGuard tunnel between the NAS devices. Sending it through the site tunnel would encrypt it twice and reduce its packet size. Instead, a config rule names that one UDP flow (NAS address and port at each end). The router sends it directly to the other site's current WAN address, and the other router restores the original addresses, so neither NAS changes its configuration. Only packets from the other site's current WAN address match, and only once the site has proven that it is there (section 6.3). A guess is not enough: somebody else may have that address by now. If the direct path is not available, the flow uses the site tunnel. That is also so if the hub names a private address for the other site which is not in `private.wan`.

This makes replication plain packet forwarding for the routers. The site tunnel's own speed is still a priority for all other traffic.

### 6.1.2 Preshared keys

WireGuard's key exchange uses X25519 only. Someone who records traffic now could read it once there is a large quantum computer. A preshared key, known to both ends, prevents that, so the owner wants one for the hub and another for the other site.

- **In the config** is only a name: `preshared_key = "hub-1"` in `[tunnel.hub]` and `[tunnel.site]`. Whoever has the role `read` sees that. `omniactl config check` warns about a tunnel without a preshared key, and refuses one name for both tunnels, since the hub would then know the key between the sites.
- **The key** is sent with `omniactl psk add NAME FILE` and never comes back: the admin service can only write keys, and only the tunnel service can read one whose name it knows. `omniactl status` shows which names are stored and used.
- **A key is never replaced.** A new one gets a new name, next to the old one (there is room for four), and then a config with that name goes through its usual trial. If the key is wrong, the hub tunnel does not come up, nobody can confirm through it, and the router returns to the old config, whose key is still there. The same holds if the power fails. The router refuses to remove a key that the running or the stored config names. So there is no second kind of trial.
- **Without its key a tunnel stays down.** If the key is missing or cannot be read, the tunnel service does not tell the handshake code about that peer at all, so there is no way to a session. The log and `omniactl status` say why. The other tunnel is not affected. A key of zeros counts as missing, because WireGuard takes it for none, and the router refuses to store one. A config that names a missing key is refused; only the first config on a new disk can do so. As soon as the key is stored, the tunnel starts.
- **On the disk** the keys have an area next to the router's own. A change counts as stored when both copies have it, and a config is not stored before that. So either copy alone has every key that an administrator was told about. If neither can be read, the area is left alone until `omniactl psk discard-damaged`, which works for nothing else.
- **How a key gets here.** From wherever administration is allowed: the LAN, the hub, and the other site if the config lets it (section 9.4). The admin connection only ever uses X25519MLKEM768 (section 9.3), so a recording of it helps no future quantum computer, even if the tunnel around it has no preshared key yet. The way to the hub needs the same care: SSH, for example, only with a key exchange of this kind.

`preshared_keys` in `tools/test-router` tries all of this against Linux: right, wrong and missing keys at either end, a change through the hub, loss of power, and damage.

### 6.1.3 Private keys from outside

```toml
[keys]
tunnel = "a-1"     # stored before with "omniactl tunnel-key add a-1 FILE", from wg genkey
router = "a-1"     # with "omniactl router-key add a-1 FILE", from ssh-keygen -t ed25519
```

They work like preshared keys: up to four of each kind, stored under names, never replaced, both copies on the disk before they count, and the config says which one is in use. So another key goes through the usual trial. If nobody can confirm, the router returns to the old key by itself.

- **Without a name** the router uses the key that it made at its first start.
- **A tunnel key that is named but missing** keeps all tunnels down, until it is stored. The router does not use its own instead, since the hub does not know that one. **A missing router key** is replaced by its own: otherwise nobody could log in to store the right one. The console shows which public key counts.
- **The key of the hub or of the other site** cannot be this router's as well. The router refuses a config in which that is so. In the first config on a new disk, which nobody has checked, only the tunnel to that one stays down, and the log says why.
- **Another tunnel key ends all sessions.** Otherwise the old ones would go on for minutes, and a wrong key would seem to work.
- **For programs:** nothing is asked, the secret comes from a file or standard input, storing the same again under the same name writes nothing, and `--json` says whether anything changed and what the public key is.

How to rotate keys and replace a router is in [install.md](install.md), "Keys from outside". `brought_keys` in `tools/test-router` tries a rotation through the hub with the right key and one that the hub does not know, and a new router that takes over everything from an old one. `damaged_keys` damages the config and the keys, and names a key that belongs to the other site. `key_memory` looks for a removed key in the router's memory and on its disk.

### 6.2 Measuring throughput early

No throughput figure is assumed here. What we know is that the RustCrypto ChaCha20 and Poly1305 crates have fast code for x86 and 64-bit ARM but fall back to portable code on 32-bit ARM ([chacha20](https://github.com/RustCrypto/stream-ciphers/blob/master/chacha20/src/backends.rs), [poly1305](https://github.com/RustCrypto/universal-hashes/blob/master/poly1305/src/lib.rs)). Linux has NEON versions of both for 32-bit ARM ([Kconfig](https://github.com/torvalds/linux/blob/v6.12/arch/arm/crypto/Kconfig)). The crypto code is therefore the main risk.

1. **Reference.** Before OpenWrt is replaced, measure its WireGuard throughput on these routers. This shows what the hardware can do with tuned code.
2. **Micro-benchmark.** As soon as the MMU and caches work, time encryption and decryption of 64, 512 and 1420-byte packets in cycles per byte, on one core. Repeat on both once the second core runs.
3. **Decision.** The owner wants the site tunnel as fast as this CPU allows, so add a NEON implementation behind the same trait, checked against the portable one.
4. **End to end.** Repeat over real Ethernet once both the driver and the tunnel exist.

### 6.2.1 Sharing the work between the cores

**Before (2026-12-19, router a, one TCP stream, 1420-byte tunnel packets).** Core 1 did everything and core 0 slept more than 99% of the time, even under this load.

| Share of core 1 | Site to LAN, 814 Mbit/s | LAN to site, 819 Mbit/s | Both, 394 + 403 Mbit/s |
|---|---|---|---|
| Encrypt and decrypt | 85% | 84% | 84% |
| Parse, filter, NAT, route, headers | 13% | 14% | 14% |
| Drivers and the rest | 2% | 2% | 2% |

- Encrypting or decrypting one full packet takes about 16,000 to 17,800 cycles. All other work takes about 2,900 per frame. With its share of acknowledgements, one full TCP packet costs 21,500 cycles. A full gigabit link carries 82,300 of them per second, which is 110% of one core per direction.
- The cipher is as fast on both cores at once as on one, so memory is not a limit.
- A trial of the scheme below, with a delay loop in place of the other work, took 19,900 cycles per packet on one core and 10,000 on both. Core 0 did 60% of the cipher work. A sleeping core 0 answers in about 200 cycles.

**Where packets are lost.** Only in the receive ring. Core 1 is slower than the line, so TCP speeds up until the 512 descriptors are full and the controller discards a frame. Its counter equals the retransmits (41 and 41, 92 and 92, 163 and 163). No loss was found in the transmit rings, the buffer pool, the replay check or the firewall. Below the limit nothing is lost: UDP at 750 Mbit/s and TCP held to 720 Mbit/s had no loss, also with delay.

| Added delay | Site to LAN | LAN to site | NAT, for comparison |
|---|---|---|---|
| None | 814 Mbit/s | 819 Mbit/s | 933 Mbit/s |
| 10 ms | 787 | 808 | 926 |
| 30 ms | 750 | 767 | 862 |

So a longer line costs up to 8%, though NAT also loses 8% there. That was the test: the simulated delay released packets in bursts, which the adapter of the test machine dropped. With an even rate, NAT and the direct backup flow keep the speed of two Linux hosts without a router to within 1%, at 10 and 30 ms too. A larger ring would add delay, already 7 ms when full, and not remove the cause. More speed does.

**Uneven two-way traffic.** In the hairpin test both directions wait in the same WAN ring, and TCP divides that by chance: over 30 seconds one direction drifted between 240 and 500 Mbit/s, with 370 + 427 on average. Between WAN and LAN each direction has its own ring, core 1 takes 32 frames from each in turn, and the result is even. Real site traffic is of that kind.

**Scheme.** Core 1 stays the only one to touch the devices, firewall, NAT and routes. Only the cipher is shared.

1. Core 1 takes a packet as far as the cipher, then puts it into a ring of 256 jobs. The ring is first in, first out for both directions and both peers.
2. Either core claims the next job with one atomic operation and encrypts or decrypts it in place. Core 1 does so whenever it has nothing else to do for the packets it holds, so it never depends on core 0.
3. Core 1 takes finished jobs from the front of the ring only, and does the rest: second firewall pass, headers, transmit.

- **Order.** Packets leave the ring as they entered. The send counter is assigned in step 1, so counters are also in order on the wire. If the job at the front is unfinished, core 1 does other work meanwhile. It waits at most for one packet, 11 us, because a claimed job is never interrupted.
- **Replay check.** Step 1 makes the cheap test for old counters. The window changes only in step 3, on core 1, after authentication and in order. A forged packet therefore still cannot move it, and a repeat is still accepted once at most. Timers, endpoint changes and the switch to a new session also move to step 3.
- **Sessions.** A job names its session, and the worker checks that the slot still holds it when copying the key, as now. If the session was replaced meanwhile, core 1 encrypts that packet again with the new one. Before new settings are acknowledged, core 1 empties the ring, which takes less than 1 ms.
- **Services on core 0.** They come first. Core 0 takes a job only where it would otherwise sleep, when no service can run and no housekeeping is due, and looks for interrupts after each packet. A service thus starts at most one packet, 11 us, later. The time is not charged to any budget. If services use all of their budgets, 87% of core 0, the tunnel falls back towards today's speed, not below it.
- **Failure domains.** Core 0 runs no new code on network data except the cipher, which has no branches on contents. If the second core does not start, core 0 forwards alone as now, without the ring.
- **Other traffic.** NAT never enters the ring. A single packet is done by core 1 at once, so small traffic pays no extra delay and does not wake core 0. The ring adds no new place for loss: beyond 64 jobs core 1 encrypts instead of receiving, and the rest of the ring has room for all that one batch can become.
- **A hang of core 0 in a job.** The job never ends, so the ring fills up and core 1 stops all forwarding, NAT included, until the watchdog resets the board about a minute later. We accept that: the cipher has no loops that depend on data, so this takes a hardware fault. `tools/test-tunnel hang` shows the reset.

**After (2026-12-19, router b).** Three runs of 10 seconds each gave the same within 1 Mbit/s.

| | Speed | Lost |
|---|---|---|
| Site to LAN, TCP | 895 Mbit/s | nothing |
| LAN to site, TCP held to 888 Mbit/s | 887 | nothing |
| LAN to site, TCP not held | 869 | about 120 packets, outside the router |
| Either way, UDP at 898 Mbit/s, the limit of the wire (separate runs) | 898 | nothing |
| NAT, TCP | 932 | nothing |
| Tunnel while all services use all CPU time they can get | 814 to 822 | |

- The packets lost from LAN to site left the router: its counters and those of the test machine differ by the number that TCP sent again. The WAN port and the LAN port, with the acknowledgements, share one gigabit port of the bench's switch, and together they exceed it. A real site has no such port.
- Even when all services were busy at once, each got at least its budget in every period of 100 ms, in both directions.
- Ten minutes of traffic both ways, about 810 Mbit/s together, had no wrong, repeated or lost byte in TCP, and no wrong or repeated UDP packet. Meanwhile there were 118 disturbances: new sessions, configs without the tunnel, services that stopped or used all CPU time, and for half of the time a line that damaged, repeated and reordered packets.

**Small packets and floods (2026-12-20, router b, `tools/stress-router`).** IMIX is the usual mix of sizes, 354 bytes on average.

| Without any loss | 64 bytes | IMIX |
|---|---|---|
| NAT, LAN to internet | 465,000 packets/s | 324,000, the limit of the wire |
| NAT, internet to LAN | 440,000 | 319,000, the limit of the wire |
| Tunnel, LAN to site | 242,000 to 337,000 | 225,000 to 229,000, 80% of the wire |
| Tunnel, site to LAN | 177,000 to 314,000 | 130,000 to 178,000 |

- For NAT with 64 bytes the test machine is the limit. The numbers for the tunnel differ between runs, as a single lost packet in two seconds ends a trial.
- Floods of 340,000 to 380,000 packets/s through NAT, or of SYNs from the internet, cost others nothing: no ping, DNS question or connection was lost.
- More than core 1 can do makes the LAN port lose packets of everybody: 420,000 packets/s from one device into the tunnel cost others 21%, and 380,000 SYNs/s from one device about half. All 500 connections that existed survived that, 100 of 100 new ones came about, and everything worked again within 0.3 s. A device in the LAN that does this has to be blocked.
- With a table full of real connections, other hosts get new ones, DNS and the administration as before. Core 1 is busy for 72% when 54,000 new connections per second are refused.

**Expected speed.** These were estimates from the costs above, before any losses to caches.

| | Before | Both cores | Services using all budgets |
|---|---|---|---|
| One direction | 814 to 819 Mbit/s | about 900, the limit of the wire | about 890 |
| Both at once, per direction | about 400 | about 800 | about 440 |

**Both directions full (2026-12-29, router a, `tools/measure-router --load`).** With a second machine as the host on the LAN, each direction has a wire of its own, and the router is the limit. One TCP stream each way through the site tunnel, both directions added up, average of four runs of 12 seconds:

| | Together | Core 0 idle |
|---|---|---|
| Before | 1,397 Mbit/s | 21% |
| Faster cipher: 15,200 cycles to encrypt a full packet and 14,700 to decrypt it, from 16,200 and 16,300 | 1,466 | 22% |
| Headers are not rewritten where there is no NAT | 1,472 | 22% |
| Core 0 is woken as soon as two jobs wait, not after a batch of up to 32 frames per port | 1,584 | 7% |

Core 1 is never idle in any of them. TCP divides the sum unevenly, such as 707 + 868.

**Alternatives.** One direction per core would not speed up a single backup. Running the whole path on both cores would need locks in the firewall. Making the cipher faster helps in either case, but 10% is needed for one direction and more than half for both.

**Code.** `wg` has `seal` and `open` in three parts each, `hal::Crew` is the ring, with all of its `unsafe` and the rules for who owns a job when, and `router` joins them. Loom tries all orders of its steps in `tools/check`. The case `tunnel_load` of `tools/test-router` compares every byte while sessions, configs and services change and the line damages messages. `tools/test-tunnel` does what needs a router: speed limits, CPU budgets, a hang of core 0 in a job, ten minutes of load, and the direct backup flow beside plain Linux. The limits to keep: 880 Mbit/s in one direction without loss, 930 Mbit/s for NAT, and full budgets for services during a transfer. `tools/stress-router` uses the usual programs (trafgen, netperf, flent, irtt, dnsperf) for numbers that can be compared with those of other routers: small packets, floods, a full table of connections, delay under load and DNS.

### 6.3 Finding the other site

WireGuard updates a peer's endpoint when an authenticated packet arrives from a new address ([roaming](https://www.wireguard.com/#built-in-roaming)). Both routers send keepalives, so:

| Event | Hub up | Hub down |
|---|---|---|
| One site's address changes | Repairs itself: the changed site contacts the other | Same, the hub is not needed |
| Both change at about the same time | Each learns the new address from the hub | Site tunnel stays down until the hub returns |
| Hub address changes | Resolve its name again (section 8.2) | Not applicable |
| Both routers restart | Each asks the hub, and tries the last address | Same, the hub is not needed |
| Both restart with new addresses | Each learns the new address from the hub | Site tunnel stays down until the hub returns |

The hub matters only for the double change and for first contact. In the failing case the routers keep retrying the last endpoint, and `status` shows that the site tunnel is down. Internet access, local DNS and DHCP are unaffected. This assumes WAN addresses are public; the router warns if its lease is in a private or carrier-NAT range.

**How fast.** Without a WAN address the router sends no handshakes. With a new lease it begins one with the hub and the other site at once, even if its last try was just before, and asks the hub where the other site is. The kernel wakes the tunnel service for that. If the address comes and goes, only one try a minute is made out of turn, and the others keep their distance of five seconds. In QEMU both tunnels are up 0.03 seconds after the lease. A site counts as lost if nothing has come from it since our own lease, or for 40 seconds. If it is lost, handshakes go where the hub says, at once if the hub has heard the site later than we have. While the site is lost, or the hub silent, the router asks again after 1, 2, 4, 8 and 16 seconds, then every 30, because the first answer may still be the old address of a site that is about to move. In QEMU the site tunnel works 0.3 seconds after the later of the two leases. Before that, the router has to notice that its old address is gone, which takes until it next renews its lease, or until the cable was out.

**IPv4 or IPv6.** The tunnels run over IPv4 where they can, and over IPv6 if one end has no IPv4 address any more. That needs `internet = true` in `[ipv6]`: the router's IPv6 address is its own in the LAN's public network, since it has none on the WAN.

- *Which address.* One state machine decides for both tunnels (`peerlookup::Paths`). It only says where handshakes go. The tunnel itself changes to an address when a handshake there was answered, or when packets of the newest session come from it. So a wrong guess costs one message, and never a tunnel that works.
- *Settled.* The peer was heard within 40 seconds, by data or by a handshake. If the tunnel runs over IPv6 and there may be a way over IPv4, a single handshake tries that at once, and then every 5 minutes. The NAS boxes' direct flow has nothing but IPv4.
- *In doubt.* The peer was not heard for 40 seconds, or not since we have our own address, or that is of the wrong kind now. Handshakes go to the address in use first. After 10 seconds without an answer it is the next one's turn: what the hub or a name says, what the config says, the last one on the disk, each time IPv4 before IPv6. A quiet tunnel with a peer that sends no keepalives, as Linux after it has got ours, may get here without a fault. The first answer settles it.
- *While data flows.* Packets of the session before may still arrive from the old address. For 5 seconds they do not count for where the peer is. Otherwise, with traffic in both directions, each side would follow the other's old packets back.
- *The hub* is at the IPv4 address of its name, or at `tunnel_ipv6.hub`, a fixed address. Names are looked up over IPv4 only, so a site without IPv4 finds the hub only by that address, or by the last one on its disk. `tunnel_ipv6.site` is the same for the other site, for a config without the hub's lookup.
- *Not over IPv6:* the direct flow between the NAS boxes. It goes through the site tunnel then.
- *Size.* A full packet of 1,420 bytes in a tunnel has 1,500 outside, just what fits. The firewall treats the tunnels' port alike for both kinds: it is open, and a handshake from an unknown address meets the same limits, where 48 bits of an IPv6 address count as one source.

In QEMU the site tunnel is back 0.7 seconds after the IPv4 lease has ended. On the router, TCP through it runs at 829 and 863 Mbit/s, and at 834 and 880 over IPv4; the difference is the longer header and the checksum that IPv6 demands.

This gives strangers nothing: only the hub, inside its tunnel, can name an address, and only an authentic packet proves it. Handshakes keep their usual limit of one in 5 seconds for each peer, but for the one after a new lease.

**Last addresses on the disk.** The tunnel service has the kernel store where the other site and the hub last were, each with the public key that it belongs to.

- *What is stored.* Only an address that is firm: the latest handshake came from it, and new authentic data in each of 5 checks, a second or more apart, with none from elsewhere in between. A quiet tunnel with only a keepalive every 25 seconds needs about 2 minutes for that. Somebody who catches a few packets and gets copies there first does not get his address stored. Data alone is enough after 60 such checks, as otherwise somebody whose copies of handshakes always come first could keep the right address out. Somebody who passes on all data for longer, about 65 seconds, or 5 with a handshake among it, gets his stored. He could do that before, and still can read nothing.
- *When.* 30 seconds after a change, so that both tunnels are written together, and in the long run at most once in 10 minutes. Two more writes are in reserve and come back one by one, each after 10 minutes, so that the right address soon replaces a wrong one. Attempts that fail count too. An address that has come back before the other was written needs no write. The kernel keeps count of the checks and gets the address as soon as it is firm. So it is not lost when the tunnel service starts again, for another config or after a failure, and what still waits is written before a planned restart. A change that waits when power fails is lost, and the older address remains.
- *What it is used for.* A first guess after the start, nothing else. The hub's answer replaces it at once as long as nothing was heard from the other site, and so does an authentic packet from elsewhere. In QEMU, when both have new addresses and the hub returns, the site tunnel works after about 12 seconds.
- *If it is wrong.* A record that is damaged, has another version, belongs to another key, or names an address that no host can have, counts as none. If the tunnel service fails three times in a row, the kernel no longer gives it the record, in case that is the reason.
- *If somebody else has the address by now.* He gets the first message of a handshake every few seconds. It tells him our address and that we speak WireGuard; who we are is encrypted for the other site's key. He cannot answer it, so there is no session, and no data leaves. Packets of the NAS boxes, which bypass the site tunnel, are not sent there or taken from there either (section 6.1.1). Private addresses remain blocked on the WAN.

**A fixed endpoint, and no hub.** `tunnel.site.endpoint = "host:port"` says where the other site is, by an IPv4 address or by a name, which the DNS service looks up at public resolvers as it does the hub's. The router tries it first after a start, and again in its turn while the other site is lost. A name is looked up again every 30 seconds then. What the hub says comes before it, as the hub has heard the other site at its current address, while the config may be old. `[tunnel.hub]` may be left out; then `endpoint` is needed, and the two sites are alone with each other, with DNS at public resolvers and nothing from the zone `hub`.

### 6.4 Hub responder

[overview.md](overview.md), section 1, shows the exchange as a diagram.

`hubd` is a small Rust daemon on the hub, listening on UDP on the hub's tunnel address only.

- **Request**, sent every 30 seconds, whenever the WAN lease changes, and in growing steps from 1 second while the other site is lost (section 6.3): version, random nonce, the sender's addresses for the tunnel, IPv4, IPv6 or both, each with its port, and the name of the peer it wants.
- **Reply:** the nonce, the peer's last registered addresses and ports, and the age of that entry.
- **Versions.** The first version had only IPv4. `hubd` answers each request in its own version. A router whose requests get no answer also tries the first version, if it has an IPv4 address. So the hub and the routers can be updated in any order; until all are, the sites find each other over IPv4 only.
- **Authentication** is by tunnel source address, which WireGuard ties to the sender's key. A table on the hub states which address may register and look up which name.
- **Its interface** may be made again, as `wg-quick` does with each restart. `hubd` looks every 10 seconds, and then listens on the new one.
- **State** is in memory only. After a restart it refills within one interval.
- **A router with another system** does not register. For one, the table can have a fixed `address = "IP:PORT"`, or `address6 = "[IP]:PORT"`, which is given as if it had just been seen, until that router registers another one. If it then stays silent for five minutes, as after going back to the other system, the fixed address counts again. `hubd` does not start with an address that routers ignore, such as `0.0.0.0` or port 0.

Because routers report their own address, `hubd` does not read WireGuard's state and needs no privileges. Requests and replies have fixed, equal sizes. A lying hub can break the site tunnel but cannot impersonate a site, because the peer's key is in the router config.

### 6.5 IPv6

IPv6 is off without `[ipv6]` in the config. With it, devices have two kinds of address:

| | Private | Public |
|---|---|---|
| Network | `ipv6.lan`, 64 bits, made up once and never changed | The first 64 bits of what the provider delegates, only with `internet = true` |
| Address | The network, and the device's IPv4 address in the last 32 bits: 10.1.0.20 is `fd00:0:0:a::10.1.0.20` | The device makes it up |
| How | DHCPv6 | Router advertisements |
| For | The LAN, the other site and the hub | The internet |
| Names in DNS | Yes, both ways | No |

```mermaid
flowchart LR
    isp["Provider"] -->|"network, route"| wan6["wan6"]
    wan6 -->|"what we have"| kernel["Kernel: routes, firewall"]
    kernel --> dhcpd["dhcpd"]
    dhcpd -->|"advertisements, DHCPv6"| lan["Devices in the LAN"]
    dhcpd -->|"who has an address"| dns["dns"]
    dhcpd -->|"network before the restart"| wan6
```

**From the provider.** `wan6` asks by DHCPv6 for a network (prefix delegation, [RFC 8415](https://www.rfc-editor.org/rfc/rfc8415)) and takes the default route from the provider's router advertisements. It asks for no address: the router needs none on the WAN, since its address in the LAN's public network does for the tunnels (section 6.3). The provider's DNS servers are ignored. `wan6` never gives the network back, as some providers then hand out another. After a restart it asks for the one it had, which `dhcpd` keeps on the disk. The part of the network that the LAN does not use leads nowhere, so packets for it do not go back and forth with the provider.

**In the LAN.** `dhcpd` announces the private network, the public one while there is one, and routes to the networks of the other site and the hub. It says that it leads to the internet only while the provider has given both a network and a route, so that devices do not try IPv6 in vain. A device gets its private address by its Ethernet address, from the IPv4 lease or fixed address that it has at that moment. One without gets no answer until it has. The server therefore has no leases of its own, only a list of who has asked.

- **Android** has no DHCPv6 client for addresses, as far as we know. Such devices have IPv6 for the internet, and use IPv4 for the other site.
- **When the network changes**, devices are told that the old one is not for new connections any more ([RFC 9096](https://www.rfc-editor.org/rfc/rfc9096)), also if it changed while the router was off. They are told of every renewal at once, and keep a network for 90 minutes at most without hearing from us.
- **No DNS server** is announced over IPv6. Every device has IPv4, and asks there.

**Through the tunnels.** The packets inside are IPv6, whatever those outside are (section 6.3). The same checks apply as for IPv4: the longest network wins, and what comes out of a tunnel must have a source that belongs to it. A packet for a private address that no route covers never leaves on the WAN.

**The firewall** uses the same rules in the same order, with connections in a table of their own. There is no NAT, and port forwards are for IPv4 only.

- A rule without address sets applies to both. So do device sets.
- An address set has its IPv6 networks in `[[ipv6.set]]`. A rule with a set that has none there does not match IPv6. If that rule refuses something, IPv6 may get past it, and `omniactl` names it in a warning.
- Without a rule that lets it in, nothing from the internet reaches a device, as with IPv4. Here only the firewall sees to that.
- Neighbour discovery and the errors that IPv6 needs, such as "packet too big", do not depend on rules.

**The router itself** answers pings over IPv6, if a rule allows it, and has the tunnels' port there, but nothing else. DNS, administration and the time are at its IPv4 address, so its name has no IPv6 address.

**DNS** answers AAAA questions for a name of the LAN if the device has taken its address from us, and the reverse question for that address. A device whose private address was set by hand can be named in `ipv6.names`. Reverse questions for the other site's networks go there.

**Devices that send everything through the hub** need `::/0` in their tunnel, beside `0.0.0.0/0`, before a site turns `internet` on. Otherwise their IPv6 traffic goes straight to the provider. The router cannot tell that this is not wanted.

**Going back to an older system** that knows only schema 1 leaves the LAN without IPv6, and everything else as it was. One that knows only schema 2 needs IPv4 for the tunnels.

Tests: `tools/test-router ipv6` has two sites, a provider that changes, withdraws and forgets the network, and ordinary Linux clients. In `without_ipv4`, first one site has no IPv4 and then both. `tools/measure-router a --ipv6` does the main parts on a real router.

## 7. Configuration

**Format.** The admin edits TOML. `omniactl` validates it and sends a typed binary form (`postcard`, the fields of `Config` in their order, with no names) together with the original text. The router repeats all validation and stores both, so `config get` returns the file as written, comments included. There is no text parser on the router. If text and binary ever disagree, the binary is what runs. `omniactl` compares them when it reads the config, and warns.

**Versioning.** Every config has a schema version, a generation number and a hash. An apply names the generation it was based on and is refused if that is out of date. There are three schemas so far. The second adds `ipv6`, the third `tunnel_ipv6`. A new field only ever goes at the very end of `Config`, as one `Option`, and makes a new schema; firmware reads its own schema and the older ones, where the newer fields are absent. `omniactl` refuses a document of a schema that it does not know, and says so.

**Apply, then confirm or revert:**

```mermaid
flowchart TB
    send["omniactl checks the file and sends it"]
    send -->|"router finds a mistake"| refused["Refused, nothing has changed"]
    send -->|"router accepts it"| trial["On trial: the new config runs, only from memory"]
    trial -->|"confirmed, and what worked still works"| store["Stored: first in the previous schema, then as it is"]
    trial -->|"no confirm in time, or a reset"| back["The old config runs again"]
    store -->|"the card fails"| back
    store -->|"both are on the card"| done["Confirmed: it survives a loss of power"]
```

1. Upload and validate. Any error stops here with nothing changed.
2. Record a health baseline: WAN lease, hub tunnel, site tunnel.
3. Apply to the running system. The new config is held **in RAM only**; eMMC still holds the old one.
4. A timer starts, 120 seconds by default.
5. `omniactl` opens a **new** connection, checks that everything healthy in the baseline is healthy again, and sends a confirm. Only then is the config written to eMMC. The answer to the confirm is sent once the card has it; if the card fails, the old config is restored and the answer says so.
6. If the apply fails, or no confirm arrives in time, the router restores the old config. The kernel makes sure of that: if the old config does not allow the WAN address that the ISP has assigned in the meantime, it gives up that address, and if nothing helps, it restarts.

A crash of the kernel or a power cut during the trial also returns to the old config, because the new one was never stored. The kernel keeps the deadline, so a crash of the admin service changes nothing about it (section 9.4). An existing connection cannot confirm, since it may survive a change that blocks new ones. An admin who expects a tunnel to stay down can override the health check explicitly.

**Nothing to do.** `config apply` first compares the file with the config that the router runs and has stored, in the form that counts, without comments and layout. If they are the same, it ends, and the generation stays. So a change of nothing but comments does not reach the router until something else changes too.

**In two steps.** `omniactl config try FILE` ends right after step 4, and `omniactl config confirm FILE` is one attempt at step 5. In between, somebody can change the hub or the other site. The rules are the same:

- The router does not confirm over a connection from before the change. Every `config confirm` makes a new one.
- It does not confirm while something is down that worked before. If the change concerns the tunnels or their key, the old sessions end with it, so an old one does not count as proof. Exit code 6 says that the config is still on trial, and that another attempt may succeed.
- A tunnel that was down already before the trial is not missed, for instance at a second attempt right after a failed one. And `--allow-loss`, which a change of the tunnel key needs because of the other site, asks for nothing at all. So whoever changes a tunnel says what must work: `--needs hub`. `omniactl` checks that with the status, over the same connection.
- `config confirm` gets the file, and confirms nothing else. In the same way `config revert FILE` only ends the trial of that config.
- `config try` only succeeds if all of the config was sent. If the answer is missing, it asks once over a new connection. If the router answers that it runs something else, the config has not arrived. If it does not answer, which is normal when the change cuts the way to it, the output says so.

**Interaction with updates.** While firmware is on trial, config changes are refused. A rollback therefore never meets a config it cannot read.

**Going back to an older system.** The loader may start the other slot long after an update was confirmed, when the new system fails three times or its image is damaged. A start that ended because the power went off is no failure: at the next one the kernel gives the system all its tries back. The kernel also does so after 30 seconds in which all services ran, or after 10 minutes if the admin service runs: a device in the LAN that knows how to make some service fail must not bring back an older system that way. If the older of two confirmed systems runs, the console says so. Once there is a second schema, the system there may know only the one before. So the kernel stores every config twice: as it is, and in the previous schema, in an area of its own. The rules:

- Both have the same generation and the same text. A config is written in the oldest schema that has room for all of it, so the copy is the same document unless the config uses a newer field.
- The copy leaves out what the older system does not know. If that would allow more than the config says, it has something stricter instead (`Document::write_previous`), with a test for each such field. The kernel logs what the older system would lack.
- The copy is written first. If the power fails in between, it has a higher generation, but nobody was told that this config is stored. So the kernel uses the other one, and makes both the same again at the start.
- Soon after a config is stored, it is written over the older record of its area too, so it is there twice. The next start makes up for a second record that is missing or damaged.
- Only if both records are damaged, a copy with a higher generation is used: that config was confirmed, or may have been. Then, and when a system cannot read the config, both stay as they are until an administrator applies a new one.
- An older system that starts right after such a power cut may use a config whose confirmation was not answered. The administrator had asked for it, and it had passed its trial.
- The tests use a build (`NEXT_SCHEMA=1`) that pretends to have schema 5, with one more field, `next.quiet_hub`, which closes DNS and administration to the hub. Its copy for the schema before has no tunnels. `tools/test-router older_system` goes back to a system with the schema before that way, and crate `config` tests both builds.

**First setup.** The image is the same for all routers. The disk written at installation also has a first config, which contains the admin's public key and nothing secret. The disk can also have the secrets that the config names, and is secret itself then ([install.md](install.md), "On the disk from the start"). The router makes its keys at its first start and prints the public ones on the serial console, which the installer has connected anyway. That is how the admin learns them, so neither side trusts the network. See [install.md](install.md), "The first start".

## 8. DHCP, DNS and time

### 8.1 DHCP

The WAN client requests address, mask, router and lease time. It does not request DNS servers, and ignores any it is sent. A server that refuses what it has just offered is passed over for two attempts; one that says that our old address is not valid any more is not, since it is usually the one with the new address. The LAN server is authoritative: it refuses requests for wrong addresses, supports fixed leases, and stores leases on eMMC. To spare the card there is at most one write in five minutes, except before a planned restart, so a loss of power may forget the newest ones. Client names are reduced to valid DNS labels; fixed names in the config always win over names claimed by clients. Clients are told that the router is their DNS server, unless `dhcp.dns` names up to four others, in the LAN, behind a tunnel or on the internet. The LAN has an MTU of `lan.mtu`, 1500 by default; a smaller one is told to clients (option 26).

Clients that ask for routes (option 121, [RFC 3442](https://www.rfc-editor.org/rfc/rfc3442)) are told that the networks of the other site, `tunnel.site.networks`, are behind the router. For most this says nothing new, as their default route leads there too. But a laptop that has a tunnel of its own to the hub may have a route to the other site through it, and that would be preferred to the default route. If both routes are for the same network, the client takes the one with the lower metric, so its own tunnel must have the higher one. The default route is in the option too, since clients that take it ignore the router in option 3. Without another site the option is not sent. The networks behind the hub are not in it.

IPv6 addresses for the LAN come from the same service; see section 6.5.

### 8.2 DNS

Queries are routed by the most specific matching suffix:

| Name | Goes to | If unavailable |
|---|---|---|
| Local suffix and local reverse zones | Answered here, authoritatively | Not applicable |
| Peer suffix and its reverse zones | Peer router, over the site tunnel | Server failure, never forwarded elsewhere |
| Suffixes marked hub-only | Hub DNS, over the hub tunnel | Server failure, never forwarded elsewhere |
| Names in `dns.override`, and all below them | Answered here, for the LAN only | Not applicable |
| Everything else | Hub DNS, over the hub tunnel | Public resolvers, only while the hub is down or can resolve nothing, unless `dns.public_fallback = false` |

With `dns.upstream = "public"` the last row goes to the public resolvers instead, also while the hub is up, and the hub only gets the hub-only suffixes. Without a tunnel that is the default. `tunnel.hub.dns` can have a port, as in `"10.99.0.1:5353"`.

**Other addresses for names of the internet.** `dns.override` gives a name and all names below it one IPv4 address. It works while the hub is down, the address may be private, and blocklists do not matter. Questions for other types than A get an empty answer, since an IPv6 address or a hint in an HTTPS record would lead past it. Names below the site's own suffix or that of the other site are refused in the config. A client with a resolver of its own, such as one over HTTPS, does not see any of this.

The peer answers forwarded queries only for its own names, which prevents forwarding loops. The server listens on LAN and both tunnels, never on WAN. The hub's own resolver may forward each site's suffix to that site's router, so that clients behind the hub (on its VPN) find the names of DHCP clients there; `dns.from_hub = false` stops the router from answering through the hub tunnel. Without public resolvers (`dns.public = []`, allowed with a public `tunnel.hub.fallback`), the hub is found by that address. The hub, like the other site, is only told our own names. It supports TCP as well as UDP, which [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766) requires. The cache has a fixed size, and queries use random ports and IDs. The number of queries that wait for another server is limited too, in all and for each client address. When all places are taken, the address with the most waiting loses its oldest one, so that a client which asks for names that nobody answers does not stop the others. A host can forge its address on the LAN, and its Ethernet address just as well, so it can still push out the queries of others by sending more than about 120 queries in the time that a server needs to answer: a few thousand per second for most names. DNSSEC data is passed through but not validated in v1.

**Private addresses in answers.** A web page can let a name of its own point to a device in the LAN and then read from that device as if it were its own server (DNS rebinding). An answer for a name of the last row is therefore replaced by an empty one if any record has an address that no internet host can have: private, shared, loopback, link-local or unspecified, also as IPv6 and in the hints of HTTPS records. The LAN's own public IPv6 network (section 6.5) counts as private here, since its devices can be reached from inside. The config can name exceptions in `private.names`. Zones that the hub itself answers for belong in `dns.hub_only`, which also keeps them from the public resolvers.

**Handshakes from strangers.** With more than 16 handshake messages a second, a sender must first prove its address with a cookie, as WireGuard has it. That does not stop somebody with many addresses, so all strangers together get 16 a second from then on. The hub and the other site do not share that: each has an allowance of its own, for its answers to our handshakes, and for its own handshakes from the address where it was last. Only a peer that has moved while we do not call it counts as a stranger.

The way to the service is shared less, too, as strangers who answer the cookies could otherwise fill it. There are three queues, and the service empties the first ones first:

- *Answers to our own handshakes*, which carry the random number of one of the last 8 that left. Only somebody on the path can know it, so these need no cookie either.
- *Messages from an address where a peer is.* Anybody can forge that address, and so fill this queue.
- *Strangers.* The packet path takes 10 at once of each and 5 a second, and drops the rest.

What is no handshake by its type and length is dropped at once. Strangers together get 500 cookies a second, and each address of a peer 200, so that our own messages have room to leave.

`handshake_flood` in `tools/test-router` sends 20,000 a second to a router whose hub has forgotten everything. With strangers, over IPv4 or IPv6, the hub has a new session after 6 seconds at most, as its first try may only bring the cookie. With the forged address of the hub, its own handshakes get lost, but ours do not: the router begins one 15 seconds after it has sent something that nobody answers. Now and then the flood costs it a try, and the next one is 5 seconds later. If it has nothing to send but a keepalive, that can take 40 seconds. `tools/measure-router --attack` does the same to a real router, where it took 24 at most, with the other attacks of strangers beside it.

**Detecting that the hub is down.** The hub is *up* when its DNS server answers through the tunnel. A recent handshake alone is not enough, since the DNS service may have failed. Three failures in a row, of probes or of queries without an answer within 2 seconds, mark it down. Two successful probes mark it up again. Probes run every 10 seconds when there is no traffic. On recovery, answers cached from public resolvers are discarded. Its server can also be up and resolve nothing, while answers from its cache hide this. So after a failed question about the internet, the probe asks for a random name below `.com`, which it has to look up. Until one of these is answered, other answers do not count in its favour. The failed question itself does not count against it: the fault may be with the servers of that name, and any page can ask for such a name again and again. Only failed probes mark it down then, one a second at most.

**Bootstrap.** The hub's name must be resolved before its tunnel exists:

1. Obtain the WAN lease.
2. Try the last working hub address from eMMC, if there is one, or else the optional static address from the config.
3. At the same time, ask 1.1.1.1, 8.8.8.8 and 9.9.9.9 directly for the hub's name. This internal lookup is the only query that goes to them regardless of hub state.
4. An answer wins while the hub is silent. If nobody knows the name, try the last working and the static address in turn, 30 seconds each.
5. Once the hub has proven itself, store its address (section 6.3).

A forged answer cannot impersonate the hub, because the tunnel checks its key. It can only delay the connection. The name is resolved again whenever handshakes keep failing.

**Limit of "never use ISP DNS".** Queries to public resolvers are unencrypted, so the ISP can see or intercept them while the hub is down. Preventing that needs DNS over TLS, which is left for later.

### 8.3 Time

WireGuard rejects a handshake whose timestamp is not greater than the last one from that peer ([noise.c](https://github.com/torvalds/linux/blob/v6.12/drivers/net/wireguard/noise.c)). If our clock goes backwards across a reboot, the hub ignores us until it passes the old value. The timestamp needs to increase, not to be correct.

- Store a high-water mark on eMMC, always ahead of any timestamp already used.
- At boot, start from the high-water mark, then store a new mark ten minutes ahead. Move it forward two minutes before it is reached. No handshake is sent before the mark is on the card, which takes some milliseconds. If the card has failed, the router goes on without it. The first mark is the time of the build.
- Within a boot, advance from the monotonic timer.
- **Once the time of day is known (section 8.4), follow it.** If the timestamps are behind, they jump there, and whoever has not answered is tried again at once. If they are ahead, they stand still, growing by a nanosecond each, until the time has caught up. So they never go back.

**Why the time of day.** Another router may have used the same key until a moment ago: the one that was replaced, or OpenWrt, whose timestamps are the real time. Without this rule the hub would refuse ours, which start at the build. A date that comes with the key would not do, because the key is stored days before the change. There is one mark for all keys of a router, so changing between them is safe too.

**What it does not need.** With a key that no other router has used, the tunnels work without the time service. And only the side that begins sends a timestamp: if the hub begins and has the right address, a tunnel comes up whatever ours are.

**A wrong time.** Three of five servers must agree on it. One before the build, or more than five years after it, is ignored. Within that, a wrong time would push the mark ahead, and every other router with this key would be refused until then. The remedy is the same as below.

**Going back to another system with the same key.** It is refused while our last timestamp is ahead of the real time. After the first start with the key that is never so, if the last one was long ago: our timestamps jump to the real time. Any further start begins at the mark, so they are up to ten minutes ahead, and up to ten more for each start within that time. Then they are the real time again. Tried with routers on 2026-12-21: after three starts within three minutes, OpenWrt was refused for 18 minutes. Whoever cannot wait removes the router's peer entry on the hub and at the other site and adds it again, which makes them forget the last timestamp.

The hardware clock is not used for this. If it once jumped far ahead, the other end would remember that timestamp and reject every later, correct one. The two routers' clocks appeared to differ by about two hours in the inventory, and the chip has a documented fault where register writes can fail ([rtc-armada38x.c](https://github.com/torvalds/linux/blob/v6.12/drivers/rtc/rtc-armada38x.c)). Whether it keeps time without power is unverified **[assumption]**.

The log counts seconds since the start. If eMMC state and clock are both lost, the fix is to reset the router's peer entry on the hub and on the other site.

### 8.4 Time of day

The router takes the time from public servers with NTS ([RFC 8915](https://www.rfc-editor.org/rfc/rfc8915)), which proves who says it. The crate `nts` does this without input or output, and the service `time` uses it.

**A failure domain of its own.** The service has 2 ms of CPU time promised in each 100 ms and a heap of its own with at least 180 KB. The usual work needs 45 KB at most. The first answer of a server may have 8,000 bytes, while the longest chain of certificates of the five has 5.3 KB. Filled with names of authorities of one byte, it takes 131 KB, and with such certificates 117 KB (built for ARM, on 2026-12-20). It opens no port. The kernel lets it send to port 4460 over TCP and port 123 over UDP, from ports that nobody else uses, and gives it only what comes back from there on the WAN. It visits one server at a time and gives up after a while, so a silent one delays the others by 15 seconds. Names go to the service `dns`, whose usual rules hold: the hub first, then public servers, never those of the ISP. The kernel keeps the result, so the time goes on when the service restarts, until the router does.

**Who sees it.** Every service may read the time and how wrong it can be. `omniactl status` shows it, with the state of each server; `omniactl logs` puts the date before each line; telemetry has it too (section 9.6). Fewer than three agreeing servers change nothing: the time goes on, and the error grows by 0.1 ms per second, since our crystal may be off by that much. The status and the log then say so. A single server that fails or disagrees is named with its reason long before that.

**Config.** The list below holds without a section. To replace it:

```toml
[time]
server = [
    { host = "time.cloudflare.com", authority = "ssl.com" },
    { host = "nts.netnod.se", authority = "isrg" },
    { host = "nts.meta.com", authority = "digicert" },
]
```

At least three servers, at most eight, or none, which turns the service off. Instead of `authority`, a server can have `trust` in one of the forms of `telemetry_tls.trust` (section 9.6): `{ authority = "isrg" }`, `{ ca = "PEM" }` for an authority of one's own, or `{ key = "sha256//..." }` for a server with this public key, which needs no time to be checked. There is room for one certificate: all servers with `ca` must name the same one. If one authority signs for more than half of them, `omniactl` warns; the authority of one's own counts as one, and each key as its own. Other public authorities than `isrg`, `ssl.com`, `harica`, `digicert`, `google` and `sectigo` need another image.

**What it is for.** Dates in logs, status and telemetry, the certificate of the telemetry server, and handshakes with a key that another router had before (section 8.3). Everything else works without it. Hosts that are blocked for some time count running time.

**Servers.** Five operators, each tied to the authority that signs its certificates. Three of them must say the same: more than half of all in the list, not of those that answer.

| Server | Operator | Authority | Leap seconds |
|---|---|---|---|
| `time.cloudflare.com` | Cloudflare | SSL.com | At once |
| `nts.netnod.se` | Netnod | ISRG | Not known to us |
| `ptbtime1.ptb.de` | PTB | ISRG | Not known to us |
| `any.time.nl` | TimeNL | HARICA | At once |
| `nts.meta.com` | Meta | DigiCert | Spread over some 18 hours afterwards |

As no authority signs for three of them, none can set our time alone. If an operator changes its authority, its server fails until the config says so. The image has roots of these four, of Google and of Sectigo.

**Leap seconds.** After one, Meta differs from the others by up to a second for those hours. The status then says that it disagrees, and the other four still suffice if they do not spread it too. Until the servers have been asked again, up to 90 minutes, our clock is a second off, or there is no new agreement and the old time goes on. None is due at the end of 2026.

**Certificates without a clock.** At the start we do not know the time, but certificates are valid for some time only. So the order is: finish the TLS handshake, get the time with proof, and then check the certificates at the time that the server claims. That may not be before our build. The high-water mark of section 8.3 is no lower limit, because every start moves it up to ten minutes ahead of the truth. Revocation is not checked.

**What an attacker can do.** On the way he can hold back answers. One that takes more than a second does not count, so he can shift what one server says by half a second at most. Up to two dishonest servers can put the time anywhere in the range that an honest one allows. That range grows with the age of its answer. With fresh ones it is some 30 ms, with one of three hours a second, and with answers held back as well some three seconds. The error that we state covers this. If a of n servers agree and f = n - (n / 2 + 1) may lie, the right time is where at least a - f of their ranges overlap, and the error reaches to the ends of that area. With five good servers it was 172 ms on average over nine simulated days, and 410 ms at most. To set a wrong date he must speak for three servers: with their keys, from certificates that were valid at some time since our build, or by forging signatures of their authorities at the time of the connection. Those are RSA and ECDSA, since public servers have nothing else, so somebody with a quantum computer could do it one day. He gains a wrong date in our logs, and can do harm later: a time of up to five years ahead pushes the mark for the handshakes there (section 8.3). This router's own tunnels go on, but one that replaces it with the same key, or the old system, is refused until the hub and the other site forget the last timestamp, by a reset of the peer entry. The key exchange offers X25519MLKEM768 first and accepts X25519; nothing secret is sent.

He can also take the time from us for as long as he is on the line, as anybody there can say that a server does not know its cookie any more. Afterwards all must be as before. So nothing that a server says is kept after a failed visit until its certificates are checked, nor another place to ask if its name is not found. Such a place must have a public address, whether it is named directly or found by its name.

**Politeness.** Each server gets a question every 60 to 90 minutes, by chance. TimeNL asks for one an hour at most, and not at the full hour. After failures the pauses grow from ten seconds to four hours, or to 15 minutes if the server never heard of it. RFC 8915, section 4.2, allows up to five days, but then we would stay without the time for days after a long failure. Answers bring new cookies, so TLS is rare.

**The lab** (`tools/lab`) has servers under the same five names, with an authority whose key is in the source code. Only the programs `timed-lab` and `telemetryd-lab` believe it, which `tools/build` puts into an image if `TIME_ROOT` is set, and never into a release. For them it stands for every public authority. `tools/test-router time_of_day` lets servers lie, one or all, and be silent, and shows that the tunnels work with a wrong time and without any.

**A slow handshake fails.** Measured on 2026-12-20 with a client that waits before it goes on after the server's first bytes: with one second all five servers accept it. With two or more, Cloudflare, PTB and TimeNL hang up, while Netnod and Meta wait even ten. This is one reason to check certificates only afterwards, as that work is not under this limit.

**Algorithms.** RSA with 2048 to 4096 bits, P-256 and P-384 are in this crate only. The admin interface does not accept them.

### 8.4.1 The time for the LAN

Devices in the LAN can ask the router for the time, with plain NTP ([RFC 5905](https://www.rfc-editor.org/rfc/rfc5905)), and DHCP tells them so. It is off unless the config says otherwise, so a config from before stays as it was.

```toml
[time_server]
enabled = true
# from = ["lan"]             # also "hub" and "site"; never the WAN
# per_source = 1             # answers a second for one address, on average, 1 to 100
# burst = 8                  # how many it may have at once, 1 to 64
# total = 500                # answers a second for all together, 1 to 1000
# advertise = true           # DHCP option 42
# advertise_addresses = []   # up to four in the LAN or behind a tunnel; without them, the router
```

**A service of its own.** The service `ntp` takes the questions and nothing else. It reads the clock that the time service has set in the kernel (section 8.4), and has no keys, no TLS, no disk and no way out but its answers. The time service, which holds the NTS keys and talks to the servers, never sees a packet from the LAN. The kernel gives `ntp` UDP port 123 from the LAN and both tunnels, never from the WAN, whatever the rules say. The service answers only where `from` allows. It has 1 ms of CPU time promised in each 100 ms; an answer takes some microseconds.

**Only proven time.** It answers with the time only once more than half of the time servers have agreed on it (section 8.4). Before that, and with a clock set by hand on the console, it answers that it does not know the time: leap indicator 3 and stratum 16, the origin copied and no timestamps. Clients do not use such an answer (busybox says "peer is unsynced"), but they see that the router is there, and `omniactl` and telemetry show why. Silence would look like a firewall or a dead service. An answer that says this costs as much as any other, and is just as small.

**What the answer says.**

| Field | Value |
|---|---|
| Stratum | One more than the highest stratum among the servers that agree. 16 without the time |
| Reference | The address of the agreeing server with the smallest error |
| Reference time | When the time service last set the clock |
| Origin | The client's transmit timestamp, copied |
| Receive, transmit | Our time when the question was taken, and when the answer was made |
| Root delay | 0: the way to the servers is already in the dispersion |
| Root dispersion | All that we know about our error: that of the agreement, 0.1 ms for each second since, what is still being spread (below), and 2.5 ms for the wait in the queue |
| Precision | -19: we read the clock in microseconds |
| Leap indicator | 0. We know of no leap seconds (section 8.4) |

Above 16 s of error (MAXDISP of RFC 5905), after some 44 hours without agreeing servers, it says again that it does not know the time. Clients have lower limits of their own: 1.5 s in ntpd and 3 s in chrony.

**How the clock moves.** Between answers of the servers it runs on the crystal, which may be 100 millionths off. Each new agreement, about every quarter hour with five servers, may say another time. The service does not jump with it: up to 128 ms are spread at 0.5 ms a second, as ntpd and chrony do with their own clocks, and only more is taken at once. The difference still to be spread counts in the dispersion. The speed of the crystal is not learnt.

**Where the accuracy ends.** A question waits in its queue until the service runs, which takes up to 5 ms when the router is busy (`abi::MAX_DELAY_MS`), and the receive time is taken then. The client sees half of that as part of the way. The time itself is only as good as the agreement, some 170 ms on average (section 8.4). That is enough for logs, certificates and the devices of a home. For better, a device should ask public servers itself.

**Limits.** Nobody may use the router to flood somebody else, or keep it busy:

- Each source address gets `per_source` answers a second on average, and `burst` at once, which covers clients that ask four or eight times at their start. Usual clients ask every 64 to 1024 seconds. The router remembers 256 addresses; another one takes the place of the one whose allowance is full first.
- All together get `total` a second, and a tenth of that at once. The kernel allows at most 1,000 packets a second from this port.
- An answer is 48 bytes, never more than the question. Questions with extensions or a key get an answer without them, which clients with a key or NTS do not take.
- Only questions of clients (mode 3) of versions 1 to 4 are answered. Control (mode 6) and private (mode 7) messages, so `monlist` too, symmetric and broadcast modes, and anything shorter than 48 bytes are dropped, as are questions to or from a broadcast address.
- Over the limits there is no answer at all, not even a "kiss of death", which would cost a packet too.

Addresses in the LAN can be forged. With many of them somebody can use up `total` and keep the time from others; he could do worse in the LAN anyway.

**No NTS for the LAN.** That would need a TLS server with a certificate that the devices trust (NTS-KE, RFC 8915), and keys for cookies, in the service that parses packets from the LAN. Few devices in a home can use it, and an attacker in our own LAN can do more harmful things than shift a clock. So not in v1.

**DHCP.** With the server on and `advertise`, the DHCP service names the router as NTP server (option 42), whether the client asks for it in option 55 or not, as it does with the router and DNS server. `advertise_addresses` names others instead, such as a time server in the LAN. With the server off, option 42 is not sent. Option 4 is for another protocol (RFC 868), which the router does not answer, so it is never sent.

**Numbers.** `omnia_ntp_questions_total` by result (answered, unsynchronized, limited, ignored) and `omnia_ntp_synchronized`. The status lists the service with the others. The log says when it begins to answer with the time.

### 8.5 Blocklists

Names and addresses that others collect, such as those of advertisers or malware, are refused by the router. Another computer makes one file, and the router uses it.

**Who fetches.** Not the router. A timer on another computer runs `omniactl lists make SOURCES.toml FILE`. This fetches the sources over HTTPS with `curl`, understands the usual formats (one name per line, hosts files, `||name^` for browsers, networks), merges them and writes one file for all routers.

```toml
cache = "copies"            # folder for the last good copy of each source

[[category]]                # up to four
name = "ads"
names = ["https://..."]     # or a file
block = ["ads.example.com"] # your own names, addresses and networks

[[category]]
name = "malware"
names = ["https://..."]
addresses = ["https://..."]
```

- A name stands for itself and everything below it. Names that are already covered are left out.
- If a source cannot be had, is no list, or has halved or doubled, its last copy is used and the others go on. `--accept-changes` takes the new size. The file counts as old as the oldest copy in it, so a source that keeps failing shows in the age of the lists.
- Names below which others register, such as `co.uk` or `github.io`, are not blocked as a whole. That comes from the [public suffix list](https://publicsuffix.org/), which is fetched too. The command says which names it left out; an entry in `block` is taken all the same.
- Networks for special uses are never listed: private ones, multicast, and 198.18.0.0/15, from which the dead-end address comes. A network wider than /8 is taken for a mistake. The router refuses both itself too, also when several networks in a row are wider together; only the second can be forced.
- `lists why SOURCES.toml NAME|ADDRESS` says which sources list something.

**The file** is the same on the wire, on the disk and in memory (crate `lists`). It holds up to 2,000,000 names and 500,000 address ranges, which is 11 MB. A name is a 48-bit hash with a salt that is new in each file, so nobody can prepare names that collide. 20 bits select one of a million buckets, and an entry has the other 28 and one bit for each category. Addresses are ranges that do not overlap, with an index by their first 16 bits. SHA-256 covers all of it. Nothing in it is trusted when it is searched: a wrong file gives wrong answers, no worse.

| Measured on 2026-12-20, with a full file | |
|---|---|
| A question for a name of four labels, three searches | 1,369 ARM instructions (QEMU's user mode, built for the A9) |
| A question for an address | 63 ARM instructions |
| Real lists: Hagezi Pro and its threat list, FireHOL level 1, level 2 and abusers of 30 days | 1,070,608 names, 378,220 ranges, 6.8 MB, made in 5 s |

Instructions leave out what waiting for memory costs, which the measurement on a router below includes. A question touches the same number of places with one million names as with two. Another name is taken for a listed one in 1 of 140 million searches with a full file; the allow list in the config is the way out.

**Into the router.** `omniactl lists push FILE` checks the file and sends it, best each night after `lists make`. The key for that can have the role `lists`, which may bring lists and see their state, and nothing else. That key lies on a computer that nobody looks after, so whoever steals it should be able to do little:

- **Size.** Names and address ranges are compared with a reference. Less than half or more than twice as much is refused, as is nothing where there was something, or something where there was nothing. An administrator's lists set the reference at once. Otherwise it follows the lists in use, but only once in 24 hours. So a thief needs a day for each time that he halves the lists, and the first address ranges have to come from an administrator. More than a sixteenth of all addresses is refused as well. An administrator can force all this with `--force`.
- **Writes.** The role `lists` can bring four new lists in 24 hours. The same ones again are answered as done and written nowhere. An administrator has no limit, and his lists let the role bring four again.
- **Time.** The whole upload may take the role `lists` two minutes. An administrator's upload of anything interrupts it, and so do his lists if those of the role are still being checked, but not the other way round.
- **What is left.** Within these limits he can list what he likes for a while. He can also keep the owner's nightly lists out: by using up the four, by moving the reference, or by connecting again and again with the same key, which ends the owner's upload. The date in his lists may look fresh. So look now and then whether the nightly push succeeds, and why not. The way back is to replace the key in the config and to bring good lists as an administrator; until then, `lists off` helps.

The 24 hours are time that the router has run, never the date. The reference and the times of the four are in the mark of each copy on the disk, so they cost no writes of their own and hold after a restart. How long the router ran between the last upload and a restart is not known then, so it does not count. A router that restarts each day therefore refuses the nightly lists after four nights, until it has run for long enough or an administrator brings some.

Lists dated more than a day ahead are used, as the clock that is wrong may be the router's. The status warns about them.

There are two places in memory. One is in use while the other is filled, and checked in small steps on core 0. Then one atomic number switches to it, and the old place is free as soon as core 1 has said that it looks there no more. Afterwards the lists are stored. The disk has two copies as well, and the one in use is never written over (section 10.1), so a power cut at any moment leaves good lists. After a start the lists come from there. **Until they are loaded, nothing is blocked.** The status says so.

| In QEMU, on 2026-12-20, with 1,500,001 names | |
|---|---|
| From the first byte until they are used and stored | 3.3 s |
| Pings to the other site meanwhile, one every 10 ms | All came back, the slowest after 1 ms |
| After a start, until they are in use | 2.8 s |

On router b, on 2026-12-20, with 1,500,000 names and 32,768 ranges (7.0 MB): in use 2.60 s after the push began, stored after 8.50 s, and in use 2.85 s after the start of the kernel. Meanwhile no ping was lost, the slowest came back after 0.95 ms, and the slowest DNS answer took 2.06 ms. Looking up a name takes 1.0 µs, an address 0.09 µs. NAT (932 Mbit/s) and the tunnel (895 and 887 Mbit/s) are as fast as without lists.

**What is blocked** says the config:

```toml
[blocklists]
categories = ["ads", "malware"]     # of those in the file
allow_names = ["shop.example.com"]  # with all names below
allow_addresses = ["192.0.2.0/24"]
outdated_days = 14                  # after so many days the status says that they are old
max_off_days = 7                    # longest "lists off", at most 90
```

`dns.redirect = true` sends every question to another DNS server on the internet to ours.

- **Names.** The answer is 198.18.0.1 for an A question, valid for 30 seconds, and otherwise that there is nothing of that kind. `dnsd` asks the kernel before it looks into its cache, so a list counts at once, and a device that asks again and again costs no more than with any other name. Only what would go to the internet is looked up: our own names, the other site's and the hub's cannot be blocked. The hub's public name and the time servers are never blocked either, for nobody.
- **198.18.0.1** never leaves the router on any interface, nor does anything else in 198.18.0.0/15, also without lists. A connection there is refused at once, so programs do not wait. No config may use that network, and a lease from the ISP in it is refused.
- **Addresses** are looked up when a connection between the WAN and the inside begins, in both directions. New lists or another config count for existing connections too. Neither the tunnels nor the router's own connections are concerned.
- **DNS elsewhere.** With `dns.redirect`, questions to port 53 of any server on the internet are answered by the router. That also catches a device on the LAN that resolves names by itself, asking one name server after the other: it gets our answers instead of theirs, and may fail. Leave it off if there is one, since there is no exception for single devices. Questions to a private address without a route are not redirected but refused, so that they do not get to a public resolver.
- **For a while.** `omniactl lists off [CATEGORY] --for 1h` ends the blocking for up to `max_off_days`, a week by default, and `lists on` brings it back. So does a restart. Without a category it holds for all, also for those that new lists bring meanwhile.
- **Why?** `omniactl lists ask NAME|ADDRESS` says which categories something is in, and whether the config makes an exception.
- **Old lists** stay in use. After `outdated_days`, two weeks by default, the status says that they are out of date, and the telemetry has the time when they were made.

**Where it is searched.** The packet path reads the lists itself. `dnsd` asks with a system call (`listed`), as does the admin service, and has no access to the 11 MB. Both places are in the kernel's memory, 22 MB in all.

`tools/test-router blocklists` tries all of this with 1.5 million names, two power cuts, a damaged file, and a second router whose disk has no room.

**What it cannot do.** Devices with their own encrypted DNS do not ask the router. A listed name behind an alias (CNAME) of another one is not seen. An address can belong to many, and then all of them are blocked.

## 9. Admin interface

HTTP/1.1 over TLS 1.3 on TCP port 443, or the one that `admin.port` names (1 to 14999, not 53), in the admin service. When a config changes the port, `omniactl config apply` confirms it at the new one, and so do `config confirm` and `config revert FILE` when `--router` has no port. Both sides prove a key: administrators use their SSH keys, so curl, openssl and other standard tools work. `omniactl` speaks the same and is the comfortable way. There are no passwords, no CA and no web pages. The serial console prints logs and accepts no commands.

### 9.1 Requests

| Request | Role | |
|---|---|---|
| `GET /status`, `/leases`, `/keys` | read | JSON. The status has the role of whoever asks, version, slot, hash of the running image, another image that waits for a restart, state of the disk, uptime, last reset, links, WAN address, tunnels, DNS state, services, who is connected and who applied the config |
| `GET /metrics` | read | Numbers about the router as text for Prometheus (section 9.6) |
| `GET /logs?from=N` | read | The log from byte N on, as much as fits, or from the oldest that is still there. The header `Log-Position` says where the answer begins. Empty at the end |
| `GET /logs`, `/config` | read | Text. The config as it was written, with its generation in a header; it has no secrets |
| `PUT /config?seconds=N`, `&without_me=1` | admin | Starts a trial (section 7). Without the second field, a config is refused in which the client's key is no administrator any more (section 9.2). The body is what `omniactl config pack --generation N FILE` prints |
| `POST /config/confirm?hash=H`, `&force=1` | admin | Over a new connection. curl makes one each time |
| `POST /config/revert`, `?hash=H` | admin | Ends the trial. With the hash, only if that config is on trial |
| `GET /lists` | any | The blocklists in use, and how far new ones are (section 8.5), as JSON |
| `GET /lists/why?of=NAME` | read | The categories of a name or an address, and which are blocked |
| `PUT /lists` | lists, admin | `curl -T FILE`. The answer comes when all has arrived; `GET /lists` says what became of it |
| `PUT /lists?force=1` | admin | The same, also for unusual lists |
| `POST /lists/off?seconds=N`, `&category=C`, `POST /lists/on` | admin | Does not block for a while |
| `GET /hosts` | read | Who is on the LAN, with traffic and blocks (section 5.6), as JSON |
| `PUT /hosts/MAC/block?seconds=N`, `&force=1`, `DELETE /hosts/MAC/block` | admin | Block a host, for a time or for good, and unblock it |
| `PUT /psk/NAME`, `DELETE /psk/NAME`, `POST /psk/discard-damaged` | admin | Preshared keys (section 6.1.2). The answer says whether anything changed |
| The same with `/tunnel-key` and `/router-key` | admin | The router's own private keys (section 6.1.3) |
| `PUT /login/NAME`, `DELETE /login/NAME`, `POST /login/discard-damaged` | admin | Logins for servers (section 9.6). The body is what the header `Authorization` will say |
| `PUT` or `DELETE` of one of these with `?check=1` | admin | The same answer, but nothing changes |
| `PUT /image`, `?older=1` | admin | `curl -T IMAGE` (section 10). Both signatures, in the first 6 KiB, are checked before anything is written. The answer comes when the image has been read back |
| `DELETE /image` | admin | The image that waits for a restart will not be started |
| `POST /image/confirm`, `/reboot` | admin | |

A refusal has a fitting status code and `{"error": "..."}`. A client that asks with `Expect: 100-continue`, as curl does for large bodies, is refused before it sends them.

A TOML parser in the router would let curl send a config as it is written, for 500 KB more code. So `omniactl` translates, and the router has no text parser for configs.

The HTTP parser is our own, small and without allocation. It takes at most 4 KiB of headers, 32 of them, and one `Content-Length` with digits only. It knows no chunked bodies, no folded headers and no pipelining. Anything unusual ends the connection. Tests give it, and the whole server, thousands of damaged requests.

**Browsers.** If somebody installs an administrator's certificate in a browser, any web page could make it send requests to the router. So a request is refused if it has `Origin`, `Referer`, `Cookie` or any `Sec-` header, one of which every browser sends, or if `Host` is not an address or name of the router. The latter also stops foreign names that are pointed at the router (DNS rebinding). `OPTIONS` is unknown, and no answer allows other origins or storing. `omniactl` always says `Host: omnia.internal`, so it also works through a forwarded port.

### 9.2 Keys

**Who the client is.** The config takes the line from an SSH `.pub` file:

```toml
[[admin.key]]
name = "laptop"
ssh = "ssh-ed25519 AAAA... me@laptop"
role = "admin"
```

There is room for eight keys, one for each computer, so one that is lost can be removed without the others. The names appear in two places:

- **The log** says who is there, from which address, and who asks for which change. curl makes a connection for each request, so whoever comes back within ten minutes gets no new line.
- **The status** lists who is connected, and who applied the config that runs or is on trial. The router remembers that for a trial even if the admin service fails, but for a stored config only until that service starts again. The log has it too, also only in memory.

**Choosing a key.** Without `--key`, `omniactl` tries the usual SSH keys of its user one after the other, each with a connection of its own ([install.md](install.md), "Routers that `omniactl` knows"). The router is told only the public halves, and only after it has proven who it is.

**Removing a key** ends its connections as soon as the config runs, once the answer has been sent. A config in which the key that sends it is no administrator is refused, so that nobody locks himself out by mistake. Whoever wants that says `omniactl config apply FILE --confirm-with OTHER-KEY`. The router then takes the config, and `omniactl` confirms it with the other key, which shows that somebody can still get in. If that fails, the old config returns. With curl it is `?without_me=1`, and the confirm needs the other key in any case.

The client shows a self-signed certificate. The router looks only at its public key, checks the signature that TLS demands, and then whether the key is in the list. Whoever cannot sign gets the same answer after the same work for any key, so he does not learn whose public keys the router knows. The only one who learns that a key is unknown is its owner. Name, validity, issuer and extensions are ignored, so there is no CA and no clock.

| SSH key | |
|---|---|
| ML-DSA-44 with Ed25519 (`ssh-mldsa44-ed25519`) | Yes, with `omniactl` |
| Ed25519, ECDSA P-256 | Yes |
| RSA | No, for 101 KB of code. It worked in the prototype and can be added in `crates/tls` and `SshKey` |
| `ssh-mldsa87-p384` | No. Can be added in the same places |
| Keys on a security key (`sk-...`) | No. They sign in a format of their own, which TLS does not have |
| Keys only in an agent, or on a smart card | No. `omniactl` could ask the agent to sign; not done |

A signature for TLS cannot be used for an SSH login, or the other way round: what is signed begins with different fixed text.

**Other kinds of keys.** The router's form of the config has the SHA-256 of each public key, in the form that certificates have, and not the key. That has the same size for every kind. So a new kind needs a case where the line is read (`config::SshKey`) and one where signatures are checked (`tls::PublicKey`), but no new format of the config.

**Hybrid keys.** `ssh-mldsa44-ed25519`, which OpenSSH 10.6 makes, has a key for ML-DSA-44 and one for Ed25519. The router accepts a login only if both have signed, as RFC 10073 describes it. So it stays safe if a quantum computer breaks Ed25519, and also if somebody finds a mistake in ML-DSA or in the crate `ml-dsa`, which is young and has not been audited independently.

- **The number in TLS.** As of December 2026 the draft for such signatures in TLS (draft-ietf-tls-composite-mldsa) has no numbers yet, and OpenSSL 4.1 does not know them. `omniactl` and the routers use 0xfe44, from the range for private use. Once there is an official number, the router can accept both for a while.
- **Not with curl.** It could only use the ML-DSA half, and we do not accept one half. Whoever wants curl adds an Ed25519 key for it.
- **RAM.** Key and signatures make the client's message some 7 KB. So `FIRST_INPUT` is 8 KB, and the buffers of idle connections are freed. More would be dangerous: a stranger can fill the message with thousands of empty certificates, each of which takes ten times its size in the memory of rustls, and then stop. With 8 KB, eight such connections need 0.85 MB of the 1.3 MB (`crates/admin/tests/strangers.rs`).

**With curl.** `omniactl` reads the OpenSSH key directly. curl cannot. `omniactl --key KEY curl-key FOLDER` makes what it needs, the certificate and the key in PEM: new files only, readable by the owner only. If the SSH key has a passphrase, the copy is encrypted with it too. It is still a second copy of the SSH key, which the command says. Whoever does not want that makes another SSH key for the router. The command also says so if the curl on this computer is too old.

```
curl -k --pinnedpubkey sha256//PIN --cert FOLDER/omnia.crt --key FOLDER/omnia.key https://ROUTER/status
curl --cacert router.pem ...      # from "omniactl certificate", which checks the pin first
```

**Who the router is.** It has a secret of 32 bytes, brought from outside (section 6.1.3) or made at its first start. From this it derives two keys with HKDF, and the client's first message says which one it can check:

| Key | For | On the console |
|---|---|---|
| ML-DSA-44 with Ed25519 | `omniactl`, which accepts nothing else | `public keys: admin sha256//...` |
| ECDSA P-384 | curl and other programs | `public keys: curl sha256//...` |

So nobody on the way can make `omniactl` accept the weaker one. curl has to know the second hash, which `omniactl keys` and `omniactl router-key show --curl FILE` print too. A key from outside is the file of an Ed25519 SSH key, of which only the secret is used: its public half says nothing about the two keys.

The console prints the hashes of the public keys at each start, in curl's form. The certificates are made from the keys each time and not stored. They carry the router's addresses and names from the config, and is valid until 9999. With a wrong pin, curl and `omniactl` end before they send a request. With `-k` only the pin counts, whatever the address. The pin survives changes of the address; the certificate does not.

### 9.3 TLS

rustls 0.23 has a server for `no_std` that works on buffers of ours, does no input or output, and forbids unsafe code in itself. `crates/tls` gives it one set of algorithms, from crates that are established.

| Choice | Value | Reason |
|---|---|---|
| Version | 1.3 only | |
| Key exchange | X25519MLKEM768 only | A plain X25519 session could be recorded now and read by a future quantum computer. With one group, an old client fails visibly and does not get a weaker session in silence |
| Cipher | ChaCha20-Poly1305 with SHA-256 only | No AES instructions on this CPU, and table-based AES leaks through the cache |
| Resumption, tickets, early data | None | Every connection proves the key again. Early data could be replayed |
| Router's signature | ML-DSA-44 with Ed25519, or ECDSA P-384 | Section 9.2 |

OpenSSL offers this group by default since 3.5 of April 2025 ([NEWS](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md)), and curl offers what its TLS library does. So curl does not work with OpenSSL 3.0 to 3.4, nor, by reports not checked here, as it comes with macOS (LibreSSL 3.3); curl from Homebrew does. `omniactl` has its own TLS and works everywhere.

With a classical SSH key, or with curl, one of the signatures is classical. That matters only once an attacker has a quantum computer during the login. It does not expose recorded traffic.

### 9.4 Limits

- **Listening.** LAN and the hub tunnel. Never WAN. The site tunnel is off by default, so that one compromised site does not expose the other's admin port (`admin.from_site`). `admin.from_hub = false` closes the hub tunnel too, for those who never come through the hub's VPN.
- **Connections.** Eight, and idle ones end. One is only worth something after its client has proven its key: strangers make room for new connections, then those with role `read` or `lists`, who get half of the places; administrators never do. An address gets half of the places at most, and one direction (LAN, hub, other site) all but two.
- **Time.** A handshake with a stranger costs milliseconds, and the service does one thing at a time. So it serves all known clients first, and then does one step of one stranger before it looks again. The directions take turns. Whoever is logged in thus waits for one stranger at most, and whoever comes through the hub for one or two.
- **Floods.** The router keeps nothing about someone who asks for a connection until he has answered. Its first sequence number is his plus a hash of who he is, with a secret that changes every minute (SYN cookies, RFC 4987). So invented addresses cost little and use nothing up. After that, connections are limited for each address and each direction. One beyond the limit gets no answer, and the client repeats its first message, which is all that is needed to try again. The kernel has separate queues for each direction, so nothing in the LAN keeps out an administrator who comes through the hub.
- **Memory.** The admin service has a heap of 1280 KiB in its own memory, and 192 KiB for the config's text, the table for P-384 and the text of answers; only the time and telemetry services have one too. Until a client has proven who it is, all that its connection needs comes from a part of 64 KiB, one for each of the 8 connections. A login takes 44 KB of it. So strangers can neither fill the rest, 768 KiB, nor leave holes in it, in whatever order they come and go. One who needs more than his part, as with a thousand certificates, is cut off. Answers together are limited to 400 KiB, and those for readers to half of that.
- **Stack.** 1216 KB, of which applying a config takes 1006. A config takes 47 KB in memory, and reading one some 270 KB of stack. `tools/test-loader k-config` and every group of `tools/test-router` measure all services and want an eighth of each stack free. The connections take 213 KB, for as long as the service runs.
- **Long requests.** Only one client at a time can send a body. It must be complete after a minute, and an image after ten. An answer must have been taken after two minutes, also by a client whose key was removed in the meantime. The role counts for each part of a body, not only when the request begins.
- **Secrets in memory.** The libraries erase their keys, but not every copy: rustls leaves one secret of its key schedule in memory that it has freed. So the heap of this service erases whatever is freed (`crates/erase`), some 60 KB for each login, which should cost about 1% of its time (estimated, not measured), and a body with a preshared key or a login is erased however it ends. Copies on the stack last until something else is written there. Only this service could read any of it.
- **Failures.** If the heap is full or anything panics, only this service starts again, which takes 0.1 s. A config on trial goes on: the kernel keeps its deadline and restores the old one when that has passed. The service does not confirm it either; that takes an administrator with a new connection. If the service fails three times in a row, the kernel restores the old config at once, as it may be the reason.

Measured in QEMU, which says little about the CPU of the Omnia. A LAN host with 20 addresses attacks, and an administrator logs in ten times with `omniactl status`, a new connection each time:

| The attacker sends | Administrator | Logs in | One who is logged in waits |
|---|---|---|---|
| real first messages of TLS and silent connections, and packets as fast as it can | through the hub | 10 of 10, 0.2 s at most | 5 ms at most |
| real first messages and silent connections, as many as it can hold | in the LAN | 10 of 10, 1.6 s at most | 13 ms at most |
| 300 requests a second from invented addresses | in the LAN | 10 of 10, 0.2 s at most | 2 ms at most |

Nothing helps the LAN itself against packets as fast as an attacker there can send them, about 50,000 a second. The hub is not affected.

**Many addresses.** A host in the LAN can take more than 20. So the last 8 addresses where an administrator has logged in, since the service started, have connections that strangers cannot use up: 5 a second together. Whoever is new shares a reserve, of which each address gets one connection in two minutes. In a model with `crates/admin/src/lockout.rs`, against one host that has used up its first connections, an administrator who was there before got in 50 of 50 times beside 250 addresses, and one who was new 47 of 50 times beside 200. What remains: for about a minute after such an attack begins, somebody new does not get in, and in a LAN larger than 254 addresses perhaps never. A host that takes the address of the administrator can shut him out too. Then the way is through the hub.

### 9.5 CPU time

Measured with `tools/measure-router a --admin` on 2026-12-23, from a host in the LAN. 40 logins each, without the 1 ms that a packet takes there and back:

| Key of the administrator | Key of the router | First message | Longest | The rest, with an answer |
|---|---|---|---|---|
| ML-DSA-44 with Ed25519 | The same kind | 13.5 ms | 23 ms (41 ms in an earlier run) | 5.5 ms |
| Ed25519 | P-384, as for curl | 10.5 ms | 13 ms | 2.9 ms |
| P-256 | P-384, as for curl | 10.5 ms | 11 ms | 6.3 ms |

A stranger who sends nothing more costs the first message. One who shows a certificate costs almost as much as a login, as the router checks the signature of a client whose key it does not know. ML-DSA signs by trying until a result is good, so its time varies.

**P-384 has a table.** Without one, the first message took 24 ms. The table takes 57 KB of the service's memory and is made at its first use (`precomputed-tables` of the crate `p384`).

The limits allow 5 connections a second from one direction and as many again in reserve. So first messages from the LAN cost some 135 ms a second, just within the 15% of core 0 that the service always has. Strangers who show certificates can go beyond that, and then the service takes time that nobody else wants. Addresses where administrators have logged in may use another 5 a second. The hub has its own share.

The attacks of section 9.4 on the hardware, with the attacker in the LAN. Router a, ten logins each. The first messages ask for the P-384 key:

| The attacker sends | Administrator | Logs in | One who is logged in waits |
|---|---|---|---|
| nothing | either | 10 of 10, 0.08 s at most | 3 ms at most |
| packets as fast as its adapter takes them, with first messages and silent connections | through the hub | 10 of 10, 0.06 s | 14 ms |
| first messages and silent connections | through the hub | 10 of 10, 0.07 s | 11 ms |
| the same | in the LAN | 10 of 10, 0.07 s | 10 ms |
| 300 requests a second from invented addresses | in the LAN | 10 of 10, 0.05 s | 1 ms |
| packets as fast as its adapter takes them | in the LAN | 2 of 10 | loses the connection |

The last row is as expected: nothing helps the LAN against that, and the way through the hub stays open.

### 9.6 Telemetry

The service `telemetry` sends numbers about the router to a [VictoriaMetrics](https://docs.victoriametrics.com/victoriametrics/) server: `POST /write`, in the InfluxDB line protocol, every 15 seconds. `GET /metrics` and `omniactl metrics` show the same numbers in the Prometheus text format; the names in VictoriaMetrics are the same too. It is off until the config has a section for it:

```toml
[telemetry]
server = "10.1.0.40:8428"
# path = "/write"             # or "/api/v2/write", also with "?db=..."; not ".../import/prometheus"
# interval_secs = 15          # 5 to 3600
# hosts = 0                   # LAN hosts with series of their own, at most 64
labels = [{ name = "site", value = "a" }]

[telemetry_tls]               # without it: plain HTTP, and no login
name = "metrics.example.org"
trust = { authority = "isrg" }
login = "metrics-1"
```

**A failure domain of its own.** The service has 336 KB of its own memory, 80 of them for the text of a sample and the rest for TLS, and 2 ms of CPU time promised in each 100 ms. It is in no hurry: a sample may take a second. It can read numbers and send TCP packets from its own ports to one port of one address, and nothing else: no keys but the one login that the config names, no log, no changes. The kernel takes that address from the config and holds the service to it, in both directions. Nobody waits for it, and nobody receives messages from it. If it hangs or panics, only the numbers are missing.

**Sending.** A sample is made when it is sent. The connection stays open for the next one if the interval is a minute or less and the server answers with status 204, which has no body, as VictoriaMetrics does. A server may end it at any time; then the sample goes over a new one, and is not lost. If the server does not answer within 10 seconds, or before the next sample is due, the connection is dropped and the sample with it. Nothing is queued, so an absent server costs a few packets per interval. Counters go on counting meanwhile, so rates over a gap are still right; only the detail is lost. The log says when sending begins to fail and when it works again, not each time. Of the answer only the status counts, and at most 2 KB of it are read.

**Time.** Samples have no timestamp, since the router may not know the time. The server uses the time of arrival. The router's own time is a number like the others.

**Where it may go.** The server must be in the LAN, in a network of the other site, or in one of the hub's. `omniactl` and the router refuse any other address. Networks behind a tunnel are routed into that tunnel even while it is down, so nothing falls back to the WAN.

**HTTPS.** TLS 1.3, with the same code as for the time servers (section 8.4), in the crate `webtls`. The address is always in the config and `name` is only what the certificate must say, so the service needs no DNS. Nothing of a sample or a login is sent before the certificate is checked, during the handshake. `trust` is one of:

| `trust` | For | Needs the time of day |
|---|---|---|
| `{ authority = "isrg" }` | A public certificate; "isrg" is Let's Encrypt. The other names are those of section 8.4 | Yes |
| `{ ca = """...""" }` | An authority of one's own: its certificate in PEM, up to 1.5 KB without the PEM. `omniactl` refuses what is not a certificate | Yes |
| `{ key = "sha256//..." }` | One public key, as for `curl --pinnedpubkey`, whatever its certificate says | No |

- **Before the clock is set** the first two cannot tell whether a certificate has expired. So the service does not even connect, counts the samples as lost and says why in the log. The time service needs some seconds after a start, if it reaches its servers. A config with one of them and no time servers is refused.
- **With `key`** the server has to keep its key. Let's Encrypt's client makes a new one at each renewal, unless it is told `--reuse-key`.
- **No TLS 1.2.** nginx has TLS 1.3 since version 1.13 and switches it on by default since 1.23.4; before that `ssl_protocols` must name it. A server without it is refused, and the log says so.
- **Kinds of keys.** RSA with 2048 to 4096 bits, P-256 and P-384, with SHA-256 or SHA-384. Neither Ed25519 nor SHA-512, which matters only to an authority of one's own.
- **When the roots of "isrg" end.** X1 on 2035-06-04, X2 on 2040-09-17, and the next generation, YE and YR, on 2045-09-02. The image has all four, so a system that is never updated loses nothing before 2035.
- **Revocation** is not checked. A connection is not kept for more than 12 hours, so a certificate that has expired is soon noticed.
- **Work for strangers is limited.** Somebody on the way can send any certificates, and he has not proven anything when we look at them. If all have the public name of a root, there are very many ways to put them in a row. So at most five certificates are accepted, and six signatures checked in them; the servers of today, for the time and of Let's Encrypt, need three certificates and two or three checks. On the router, the worst such chain keeps core 0 busy for 113 ms with P-384, the slowest, and 68 ms with RSA. The 100 checks that webpki allows would take more than a second. DNS and pings through the router go on meanwhile: none was lost, and none took more than about 2 ms. This holds for the time servers too.

**The login** is a name and a password (Basic) or a token (Bearer). It is a secret, so the config only has its name, as for preshared keys, and the same rules hold (section 6.1.2): `omniactl login add NAME --user USER FILE`, or `--token FILE`, stores it, there is room for four, it is never replaced, the router never shows it, and one that a config names cannot be removed. **It is not a secret from administrators:** the config says which server gets it, so whoever may apply configs can have it sent to a server of his own and read it there. Use a login that may do nothing but write samples. It can only be named in `[telemetry_tls]`, so it never goes over plain HTTP. The kernel gives the service the one that the running config names, and no other. Without it no sample goes out until it is stored. The service's heap erases what it frees, and nothing of it reaches the log or the status. If the server refuses it, the log says `it does not accept the login (status 401)`.

**What a sample costs.** Measured on the Omnia, for a sample of 7.9 KB: the service uses 0.9 ms of CPU time over a connection that is kept, and over a new one 24 ms with a chain of RSA certificates and 50 ms with P-384. All of it is on core 0, so the packet path only sees a few packets more. Between samples 9 KB of the heap are in use; a handshake needs 15 to 26 KB, and 104 KB if the server sends as many tiny things as we accept. The image is 0.9 MB larger than with HTTP only, as each service with TLS has the code for itself. `tools/test-telemetry` measures all this on a router, also what a stranger with false certificates can cause.

**What plain HTTP means.** Without `[telemetry_tls]` there is no TLS and no login. Inside the tunnels the text is encrypted up to the hub or the other router. In a LAN, whoever can listen on the way can read it, and whoever can answer in the server's place can swallow it; anyone who reaches the server can also send it false numbers in our name. The text has no keys, addresses or names, except with `hosts`. So it is good for watching, and no decision should rest on it alone.

**What is sent.** About 125 series, some 10 KB of text. All names begin with `omnia_`, units are seconds and bytes, and what only grows ends in `_total`:

| About | Series |
|---|---|
| CPU | Seconds of core 0 for each service, for the tunnels' cipher and idle; of core 1 idle. The rest of core 0 is the kernel, the rest of core 1 the packet path |
| Memory | What each service has; heap in use of `admin`, `time`, `telemetry` and `log`, the only ones with a heap; free packet buffers |
| Disk | Blocks read and written, flushes, errors, state |
| Ports | For WAN and LAN: bytes, frames, errors, frames dropped for want of room, and received frames for others that the port refused, which are no loss; link speed of each socket |
| Packet path | Connections in the table, and dropped packets for each reason |
| Tunnels | For hub and site: up or not, age of the session, bytes |
| WAN | Whether there is an address, how often it has changed, end of the lease |
| DNS | Answers to clients by result, questions asked of each kind of server, whether the hub is used, questions for blocked names |
| Blocklists | For each category: names, addresses and whether it is blocked; when the lists were made, whether they are still loading and are stored |
| LAN | Leases |
| System | Uptime, version and slot, config generation, trials, restarts of each service |
| Time | The time and how wrong it can be, how many servers agree, and for each whether it is good, what its problem is and how far ahead it is; visits and TLS handshakes |
| Itself | Samples that arrived, and that did not |

- **Cost.** Nothing is counted for each packet that was not counted before. The Ethernet controllers count by themselves. CPU time is measured where a core goes to sleep and wakes up, not at each packet; so the cipher's share of core 1 is not known, only that of core 0.
- **One source.** The kernel's numbers are `abi::COUNTERS`, which the status shows too. One function in the crate `telemetry` turns them into text, for the service and for `GET /metrics`.
- **After a restart** counters begin at zero, which Prometheus's functions expect. Those of a service do so when only that service restarts.
- **Lost or refused.** The Ethernet controller has one counter for frames that found no free descriptor and for those that its address filter refuses. The driver reads it once a second. It takes them for lost if the receive ring was seen full since the last time, or the controller has set its bit for a missing descriptor, and else for refused. So a refused frame can count as lost in a second with a full ring, but hardly the other way round. The bit has its meaning from the headers of the BSD drivers and is not yet tested on a router; the full ring is seen without it.
- **Dropped as "no address".** Packets that arrive on the WAN before the ISP has given an address used to count as spoofed, since no route led back to anyone. This was the case for some two seconds after each start, while the other site kept sending. They are still dropped, but have the reason that applies.
- **No temperature yet.** The chip has a sensor, which U-Boot starts when it sets up the memory, so the kernel would only have to read a register (0xe4078, with a bit that says whether the value is valid). It is left out until the value has been compared on a router; QEMU has no such sensor.
- **Tested** by `tools/test-router telemetry_https` with a VictoriaMetrics 1.158.0 behind an nginx 1.30.9 with TLS and a password, which `tools/get-telemetry-server` fetches without installing them: every name of `GET /metrics` arrives. Certificates of another authority, for another name or expired, TLS 1.2, a wrong key and a wrong password are refused, and none of them gets a login; servers that send nonsense, too slowly or without end do no harm. The case `telemetry` does the rest with a small server of our own. VictoriaMetrics answers 204 even to lines that it cannot read, so "sent" means that the server took the sample, not that it understood it.

**LAN hosts** (`hosts = N`) are off because they cost space on the server, four series for each, and show who is at home and when. The labels are the MAC and the name. Hosts with a name in the config come first, then the others in the order of the router's table, and what is left over is not sent. The number of series the server ever sees can still grow, as phones change their MAC.

### 9.7 The log on a server

The log is only in memory, so a restart ends it. With a section `log`, the service `log` sends it to a [VictoriaLogs](https://docs.victoriametrics.com/victorialogs/) server:

```toml
[log]
server = "10.1.0.40:9428"
# path = "/insert/jsonline"
# interval_secs = 5           # 1 to 3600
# devices = false             # whether lines may have addresses of devices on the LAN

[log.tls]                     # without it: plain HTTP, and no login
name = "logs.example.org"
trust = { authority = "isrg" }
login = "logs-1"
```

It is the program of the telemetry service, started a second time with memory, CPU time, ports and a login of its own, so what section 9.6 says about HTTPS, logins and where the server may be holds here too. It can read the whole log and talk to that one server, and nothing else.

**Each line** is a JSON object, as `POST` bodies of at most 192 KB:

```json
{"time":"1798864561.123456000","host":"a-ingress","service":"tunnel","level":"warn","msg":"session with the hub"}
```

- `host` and `service` are meant as the fields of a stream: the router's name, and the service or `kernel`. The server has to be told, as by a proxy in front of it or with `VL-*` headers, that `time` is the time and `msg` the message.
- Lines of the same microsecond differ in the last three digits of their time, as the server knows no other order.
- `level` is `warn` if somebody should look at it, otherwise `info`.
- Lines from before the clock was set get their time afterwards, so the start is complete. Without a clock the service waits for 3 minutes, and then sends lines without `time`, with the time since the start as `up`, such as "12.000345 s". With a certificate to check it cannot do that, and keeps waiting.
- **Devices.** Unless `devices = true`, MAC addresses, IPv4 addresses in the LAN and all IPv6 addresses are replaced with `(device)`. Names stay that administrators have given to keys, tunnels and the like.

**Nothing is lost by an outage.** The service keeps the place up to which the server has answered with a status of 2xx, and sends from there again, after a pause that grows to a minute. The kernel keeps that place if the service fails. If more than the 32 MiB of the log went by meanwhile, a line says how much is missing. If an answer gets lost, lines can arrive twice. Only what the server refuses five times with 400, 413 or 422 is left out, as nothing could ever come after it.

**Sending is no news.** The service says when the server first takes the log, and each reason for a failure once in an outage. Nothing is sent if there is nothing new.

**What is not there:** the last lines before a crash, if they were not sent yet. The log of the next start begins with the reason.

## 10. Storage, boot and rollback

### 10.1 eMMC layout

OpenWrt's two partitions use about 121 MB of an 8 GB device, and we leave them alone during development. One new partition of 1 GiB after them holds everything of ours:

| Area | Size | Contents |
|---|---|---|
| FAT partition (existing) | 16 MB | `boot.scr`, loader, device tree; OpenWrt's files while it is still in use |
| OpenWrt root (existing) | about 104 MB | Kept as a fallback until the last milestone |
| Boot state | 0.5 MB | Two alternating records of slot status and attempts left |
| Preshared keys | 0.5 MB | Two records with the same contents |
| Secrets | 1 MB | Two records with the same contents |
| Config | 4 MB | Two alternating records |
| Time mark | 0.5 MB | Two alternating records, section 8.3 |
| Leases | 0.5 MB | Two alternating records |
| Older config | 4 MB | Two alternating records: the config in the previous schema, section 7 |
| Last addresses | 0.5 MB | Two alternating records, section 6.3 |
| Blocked hosts | 0.5 MB | Two alternating records, section 5.6 |
| Logins | 0.5 MB | Two records with the same contents, section 9.6 |
| Tunnel keys, router keys | 0.5 MB each | Two records with the same contents, section 6.1.3 |
| Free | 8.5 MB | Not used |
| Slot A, slot B | 32 MB each | Signed images |
| Blocklists | 64 MB | Two alternating copies |
| Free | 874 MB | Not used |

The partition was 86 MB until 2026-12-20 and ended behind slot B. A router with that size works, but has no room for blocklists, and says so in its log. Only a new installation changes it. An installation does not write to the free part, so an area that begins there later must recognise what is not its own.

Exact positions are in `crates/layout`; `host/mkdisk` builds a complete disk. What an installation writes, and the way back, is in [install.md](install.md).

Records carry a sequence number and checksum. The newest valid one wins, so an interrupted write leaves the previous record intact. A record that claims to be longer than its contents can be counts as damaged and is not read. What cannot be read is tried three times before the older record is used, and the log says so. SPI NOR is not written after the one environment change in section 2.2.

### 10.2 Why a loader

U-Boot could choose the slot in a script, but this build has neither signature checking nor boot counting enabled ([defconfig](https://github.com/u-boot/u-boot/blob/v2026.10/configs/turris_omnia_defconfig)). Shell logic for either would be fragile and hard to test. We recommend a small loader in Rust that shares the `image`, `store` and eMMC code with the kernel. U-Boot starts it with `bootz`, as it started our test kernel. It has no network code and should rarely change.

It moves itself out of the way, then loads the image to the address where U-Boot would have put it. It uses the data cache, because hashing without it runs at about 1 MB/s, and turns it and the MMU off again before the kernel starts. It passes the slot, and whether it is on trial, to the kernel in register r1 (`image::Started`).

On a 64-bit CPU the same loader runs with its own start-up code and page tables (`loader/src/boot64.s`, `loader/src/cache/armv8.rs`), and uses register x1. It stays at the level where it was started, EL2 on the MT7622, and so does the start of the kernel, which learns from that how to call the firmware. So far it runs only in QEMU: `tools/test-loader --64` has the same cases as without.

### 10.3 Images

An image is a header of 6 KiB, then the kernel. The header has platform, version, length and hash, and two signatures of them: Ed25519 and ML-DSA-65 (FIPS 204). `crates/image` has the exact format.

**Both signatures must be right.** Ed25519 falls to a quantum computer. The crate `ml-dsa` has not been audited independently, and the method is young. An attacker needs both secrets, or a fault in both. This matters from the first installation on, because the normal update does not replace the loader: a router whose loader believes Ed25519 alone would have to be installed again.

**Keys.** `omniactl keygen` puts the two secrets into one file, which stays on the admin's machine. What it prints, and what `IMAGE_KEYS` has, is one SHA-256 for both public keys. The loader and kernel know two such hashes, so one pair can be replaced. Halves of different pairs do not work together. ML-DSA signs with a random number (hedged), which protects the key from faults while signing.

**Order of the checks.** The first block has the Ed25519 public key, the hash of the other one, and the Ed25519 signature. So it is enough to refuse images of strangers, for another platform, or of an older version. The next 11 blocks have the ML-DSA key and signature. Until they are there and right, the other slot and the loader's state stay as they are. Then all of the image is written, the first block last, and read back.

The signatures are checked twice: before anything is written, and by the loader on every boot. One check of ML-DSA takes 201 KB of stack (measured in QEMU's user mode). The loader has 512 KB, of which it used 162 KB in QEMU; the kernel's start needs 323 KB of its 1 MB, more than an update does. `tools/test-loader k-stack` watches both. The code made the loader 47 KB larger and the kernel 70 KB. The hash of the payload is checked after reading the slot back, before it is marked bootable. Installing an older version needs an explicit flag, and so does any version if that of the running system could not be read.

### 10.4 Boot sequence

[overview.md](overview.md), section 3, shows this and an update as diagrams.

1. U-Boot starts the watchdog with a 60-second limit and runs `boot.scr`.
2. `boot.scr` looks for a request for rescue in memory, where the loader leaves it before a reset. If there is one, it clears it and starts the rescue system. Otherwise it loads and starts the loader. The script writes nothing to the eMMC: writes from this U-Boot sometimes fail, because it does not apply the workaround for erratum FE-2946959 of the eMMC controller.
3. The loader starts the WAN PHY, picks a slot, reduces its attempt count **on eMMC first**, verifies the signature and starts the kernel. It leaves the watchdog running.
4. The kernel starts, services the watchdog, and reports health.

| Slot state | Attempts | Leaves this state when |
|---|---|---|
| Trial (new image) | 1 | The admin confirms, or any reset occurs: then the old slot boots |
| Confirmed | 3, restored once the system is healthy | Attempts run out: the other slot is tried if valid. If neither becomes healthy, the loader keeps alternating between them |
| Bad | 0 | The signature check failed. A new image is written |

*Healthy*, for the purpose of attempt counts, means that all services have run for 30 seconds without a failure, and that the kernel could use the stored config, if there is one. It does not require WAN or LAN, so an ISP outage never causes a rollback. Repeated power cuts within seconds of start-up do count as failures; the loader cannot tell them from crashes. For that reason, running out of attempts never leads to rescue by itself: a router at a remote site must come back after unstable power.

**Updating.** `flash` does nothing if the running system has the version and the SHA-256 of this image and is confirmed. If another image waits for a restart then, as after an update that was interrupted, that one is discarded: its slot becomes empty. If the image that waits is the wanted one, it is not sent again. Otherwise `flash` writes the unused slot, verifies it by reading it back, marks it trial and reboots. `omniactl` reconnects, sees that the wanted image runs, compares health with the state before the update and confirms. Without a confirm in 10 minutes, the kernel resets and the old slot returns. The running slot, and any slot while the system is on trial, cannot be overwritten. The admin service hands each part to the kernel and waits until there is room, until the check is over, and until a confirm is on the card; other admin sessions wait meanwhile. On router b, `omniactl flash` took 12 s for a system of 0.9 MB, including the restart. A kernel that hangs is reset by the watchdog, which was demonstrated on this hardware.

**How soon the WAN has an address.** After every reset of the board the WAN PHY is in a mode that does not suit the SoC. Changing it ends the link that the PHY may have made by itself, and the next one takes some 3.5 seconds to negotiate. The loader changes it first thing, about half a second before the kernel could, and the kernel keeps the link that it finds. The kernel wakes the DHCP client when the WAN link comes up or goes down, and the client sends its first message at once and again after 0.25 seconds: on the test bench the first one after the link came up was lost every time. What the ISP's server takes comes on top: on the bench dnsmasq checks a new address for 3 seconds before it offers it.

**Reason of the last restart.** The kernel keeps a note in a page of RAM that nothing else uses, and renews it every second. After a reset it tells whether the restart was planned or a failure, with the text, or came without a word, as from the watchdog. Without a note, the power was off.

**Without a disk.** A missing or failing card stops neither routing nor any service. The kernel then uses the config in its image, if any, and the status shows the failure. But the loader has just read this system from the disk, so the kernel tries for some 8 s to open it, and then restarts the router once. A system on trial goes away with that, as the loader has already noted that it had its start.

**Without the network.** If the PHY of the WAN or the switch of the LAN does not answer, the kernel tries three times at the start, and again after 5 s, 10 s and so on, up to every 5 minutes. The console says what failed, and `works now` after that. An attempt can hold up the packets of the other side for a second or more.

**A bad sector.** The driver may need 3 s to give up on a block. So the state is read in the order of need, with at most 7 s for each area and 25 s for all, well within the minute of U-Boot's watchdog, and a block that was slow to fail is not tried again. One such block costs nothing but time, as each area has a second copy. If the time runs out, the console says `NOT EVERYTHING COULD BE READ IN TIME`.

**Which builds can write.** The code that writes to the eMMC is only in builds made with `DISK_WRITE=1`. `tools/check` looks for it in the default build. Such a kernel reads what is stored, but keeps nothing, and cannot tell the loader that it is healthy.

### 10.5 When both slots fail

This applies only when neither slot holds a correctly signed image. The loader leaves a request in memory and resets, and `boot.scr` starts the rescue system from SPI NOR. Memory keeps its contents during a reset (25 of 25 tries on router b), but not without power, so a request can never stay behind. If it were lost, the loader would run and ask again. U-Boot restores the stock rescue command on every boot ([turris_omnia.c](https://github.com/u-boot/u-boot/blob/v2026.10/board/CZ.NIC/turris_omnia/turris_omnia.c)). Independently of our software, holding the reset button makes U-Boot ignore the saved boot order and start rescue.

- Rescue has modes for reflashing from USB, a shell, and SSH without a password on one LAN port ([Turris documentation](https://docs.turris.cz/hw/omnia/rescue-modes/)). Our script must select the shell mode explicitly.
- Tested on router b, with rescue version 3.6.1-1: our script starts the shell on the serial console, and that mode writes nothing. For 4 seconds before, pressing the reset button selects another mode; some of those erase the eMMC and write the U-Boot environment.
- If the loader itself hangs, the board resets every 60 seconds until someone uses the reset button. The loader is therefore not updated by the normal `flash` command.
- A router in rescue does not route. Recovery needs someone on site.

## 11. Test strategy

| Level | What it covers |
|---|---|
| Host unit tests | Every protocol crate, with simulated time. Power loss simulated at each write in `store` |
| Known vectors | Crypto and handshakes; interoperability with an independent WireGuard implementation |
| Fuzzing | Everything that reads what others send or what is on the disk, guided by coverage, against simple models; section 11.1 |
| Miri and sanitizers | The unsafe code that can run on a PC, the threads, and all host tests; section 11.1 |
| System calls | In QEMU, services with every right make random calls, beside others that must not notice |
| QEMU, single router | Boot, W^X faults, storage, A/B logic, panic and reset paths. Without storage and A/B logic also on a 64-bit CPU, as the tests with two routers |
| QEMU network | Two routers, a hub and LAN clients, joined by QEMU [socket networking](https://www.qemu.org/docs/master/system/invocation.html), which needs no host privileges |
| Hardware | Drivers, coherency, second core, watchdog, throughput, long runs. A flood from the LAN port must not make a service late (`tools/test-kernel --hardware a flood`): the emulator cannot tell, as its cores wait for each other at every access to a device |

The network test harness must be able to drop, delay and reorder packets, change either site's WAN address, stop the hub and forge DNS answers. Each failure row in sections 6.3 and 8.2 becomes a test.

QEMU limits: the `virt` machine offers the Cortex-A15 but not the A9 ([virt.c](https://github.com/qemu/qemu/blob/v9.2.0/hw/arm/virt.c)), and it does not model our Ethernet, switch, L2 cache or coherency. Timing in QEMU says nothing about performance. The boot script can be tested with U-Boot's own QEMU build. Hardware tests load kernels into RAM over the serial or network path, so that eMMC stays untouched until milestone 9.

### 11.1 Fuzzing and sanitizers

`tools/fuzz` looks for inputs that break the code or a promise that it makes. The targets are plain functions in `fuzz/src`. They get valid keys, checksums and signatures where needed, so that inputs get past the first check, and compare the result with a simple model where there is one: for example, a packet from the WAN gets inside only if the model remembers what it answers, and after a power cut there is the old record or the new one. The product needs only the stable compiler; the fuzzer has a pinned nightly one.

| When | What | Compiler |
|---|---|---|
| `tools/check` | Every target with the inputs kept in `fuzz/seeds`, a few seconds | stable |
| Before a merge | `tools/fuzz short`, a minute per target | nightly |
| At night | `tools/fuzz start --hours 8`, and `tools/sanitize` | nightly |

After a longer run `tools/fuzz pack` renews the kept inputs, and `tools/fuzz coverage` shows what no input reaches. Every finding becomes an ordinary test.

`tools/sanitize` runs Miri on the unsafe code of `hal`, `aead` and the Ethernet driver, which works there against a made-up controller, AddressSanitizer on all host tests and kept inputs, and ThreadSanitizer on the code with threads. None of them reaches caches, exceptions, or the loader: that code only runs in QEMU and on the router. The checks of the pointers in system calls run on the PC too.

Three parts have tests of their own with random inputs. The eMMC driver is a target of the fuzzer, against a made-up controller and card that lose commands, damage blocks and answer late, and so are QEMU's disk and network, whose made-up devices follow the rings in memory. The page tables that `arch-armv7` builds are walked on the PC and compared with a plain list of what was asked for. The NEON code is compared with the portable code in an emulator of the CPU (`crates/aead/test-arm`, also in `tools/check`), with messages that end where memory ends. `FUZZ_ITERATIONS` and `FUZZ_SEED` make that run longer.

## 12. Milestones

| # | Milestone | Done when | Needs |
|---|---|---|---|
| 1 | CPU foundation | On both platforms: MMU and caches on, interrupts work, and writing to text or executing data faults as expected | none |
| 2 | Crypto measurement | Cycles per byte recorded on hardware for three packet sizes, next to the OpenWrt reference | 1 |
| 3 | Protocol crates | `wire`, `dhcp`, `dns`, `wg`, `fw`, `config`, `store`, `image` pass unit tests and fuzz without a crash | none |
| 4 | QEMU router | A LAN client gets a lease, resolves a name and reaches the simulated internet through NAT | 1, 3 |
| 5 | Omnia networking | The same test passes on hardware; full-size gigabit routing measured and any shortfall explained | 1, 4 |
| 6 | Tunnels and lookup | In QEMU, both tunnels come up, every row in 6.3 behaves as stated, and DNS fallback works | 4 |
| 7 | Admin and config | `omniactl` works; a config that cuts off the admin is reverted automatically | 4 |
| 8 | A/B boot in QEMU | Good, hanging, panicking and badly signed images each end in the right slot, with power cut at every step | 1, 3 |
| 9 | A/B boot on hardware | The same on one router, two badly signed slots lead to rescue, and rescue restores the router | 5, 7, 8 |
| 10 | Second core | Packet path on core 1; throughput and latency compared with one core | 5, 6 |
| 11 | Two-site trial | Both routers on a bench with a test hub run for an agreed period with no resets or leaks | 6, 7, 9, 10 |
| 12 | Production | One site is moved, then the other, with an OpenWrt router ready as a spare ([migration.md](migration.md)) | 11 |

**In parallel.** Milestones 1 and 3 can start together, and the crates in 3 are independent of each other. After 4, milestones 5, 6 and 7 can proceed separately. Milestone 8 needs only 1 and 3. The Omnia eMMC driver, needed for 9, can be written alongside 5. `hubd` and `omniactl` are ordinary host programs and depend only on the shared crates.

## 13. Main risks and unverified assumptions

The largest risk is that portable crypto is too slow on this CPU, which milestone 2 settles before other work depends on it. The next is rare corruption from a coherency mistake, which milestone 5 looks for with long checksum-verified transfers in each cache mode.

Assumptions, with the milestone that checks each:

| Assumption | Checked in |
|---|---|
| The chip has no general IOMMU; NEON is present and usable | 1 |
| Both WAN addresses are public | Before 6 |
| The kernel can record a panic to eMMC | 8 |
| The rescue shell can restore a router | 9 |

## 14. Owner decisions (2026-12-18)

- Services need distinct failure domains (section 2.3).
- Hub tunnel speed is not critical. Site tunnel speed is, for NAS replication.
- WAN addresses are dynamic, but each site can reach the other directly.
- Wi-Fi and SFP are unused.
- The hub is an ansible-provisioned Arch Linux server. A small Rust service there is acceptable.

Defaults in use unless the owner objects: explicit firmware confirm; admin on LAN and hub tunnel only; the site tunnel may stay down if both addresses change while the hub is down; keys can be extracted by someone with physical access.
