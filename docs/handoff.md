# Hand-off

Where the work stands, and how to pick it up again from this repository alone. Written on
2026-12-22. Other documents: [overview.md](overview.md) (what and why),
[architecture.md](architecture.md) (how, in full), [install.md](install.md),
[migration.md](migration.md). Details of the bench that must stay out of the repository are
in `~/.local/state/omnia/HANDOFF-local.md`.

## The goal

A hardened, minimal router OS in `no_std` Rust for the Turris Omnia (Armada 385, 2 x
Cortex-A9, 2 GB, 88E6176 switch), as the ingress router of two sites. QEMU first, then the
real routers; other boards later.

It must do: status; read, write and apply a config with automatic rollback; install a new
version with automatic rollback; DHCP client on the WAN (1 Gbit/s); authoritative DHCP in
the LAN; WireGuard to a hub with a static address and to the other site, whose address
changes and which the hub helps to find; a firewall like nftables; DNS for the LAN; time
(NTS) and serving it to the LAN; telemetry; optional blocklists. Speed between the sites
matters most: it carries the backups between two NAS.

## State

- `main` is complete for these and passes `tools/check --full`.
- Last long run on both real routers (`tools/soak`): 9 h 53 min on 8abd17e without a
  fault, every disturbance repaired within about 5 s of its end. The one before: 4 h 15 min
  on the version before, also without a fault.
- Power cuts by smart plug during eMMC writes: 150 on each router without a failure
  (`tools/test-storage power`).
- Fuzzing ran 29 h over all targets. Its one failure was in the fuzzer's own stand-in
  server, fixed in 9124331.
- Nothing runs now: no long run, no fuzzing, no QEMU, no lab.

### Done on 2026-12-22

- Randomness at start: U-Boot's `fdt_kaslrseed` emptied the MCU's random pool, so the
  loader waited 5.7 s. `loader/boot.cmd` now gives the kernel a fixed `kaslr-seed`. Our
  kernel does not use it.
- WAN address 1.5 s sooner: the loader starts the PHY early, the kernel keeps the link when
  it is already right, and DHCP repeats its first message after 250 ms.
- Config instead of build for everything specific to one network (steps 1 to 7): on/off and
  parameters for hub access, DNS upstreams and fallback, NAT, shaping, MTU, DHCP DNS,
  blocklists, the LAN time server (DHCP option 42), no hub at all, a fixed address for the
  other site, a CA or a key for time servers, the admin port (default 443). The playbook
  works without the site key, the metrics login, or with another WireGuard interface.
- Three config schemas; the second adds IPv6, the third tunnels over it. The two-record copy for an older system after a rollback
  stays, and is tested with a build that pretends to have schema 5 (`NEXT_SCHEMA=1`).

## Decisions that are not in the code

- No SSH, no Wi-Fi or SFP in version 1. Preshared keys are required on every
  tunnel. Admin is HTTPS with mutual TLS and the administrators' SSH keys, from the LAN or
  through the hub, never from the WAN.
- DNS: the hub's resolver first, public resolvers only as a fallback, the ISP's never. The
  hub's resolver sends each site's domain to that site's router.
- Telemetry goes to VictoriaMetrics behind nginx (HTTPS, login, Influx lines) in one
  site's LAN; the other site reaches it through the site tunnel. The two LANs do not
  overlap.
- Everything is provisioned with Ansible; private keys are made on the provisioning
  machine. A migration keeps the old tunnel key, so the hub needs no change.
- No ISP modem: the WAN port takes the fibre's Ethernet, plain DHCP, no VLAN.
- Blocklists are a nice to have; no more features for them unless asked.
- Before the first real deployment the config could change freely. From the first
  deployment on, a new config field needs a new schema at the end of `Config` and a
  stricter copy for the schema before (`crates/config/src/wire.rs`).

## Rules for working on the bench

- Never write SPI flash or U-Boot settings, eMMC boot partitions, RPMB or permanent
  EXT_CSD, or anything to the MCU. The eMMC user area of both test routers may be written,
  after checking the serial number on the console.
- The work runs in a VM that is lent the bench: the adapter is `bench0`, the consoles are
  `/dev/bench/a` and `/dev/bench/b`. They are missing while the VM does not hold it.
- Never touch the VM's other network interface or its default route. No DHCP or NTP
  server may be reachable from it, and no router may give the VM an address, a route or
  DNS. The bench adapter is only used through `tools/lab/lab hw` and its lock.
- No serial numbers, MAC addresses, private keys, host names of the homelab or MQTT details
  in the repository.
- Both routers never run with the same tunnel key at once.
- The smart plugs are left on.

## The dev loop

- `tools/check`: everything short, 10 to 40 s. Times go to
  `~/.local/state/omnia/devloop.tsv`; `tools/check --times` shows them.
- `tools/check --full`: about 18 min after a change of what goes into a router. It leaves out
  what has passed with the same inputs (`tools/inputs.py`), so a change of `omniactl` alone
  takes some 6 min, and one of the docs hardly longer than `tools/check`. `tools/check
  --release` leaves out nothing and also builds a release in two places: for the commit that
  becomes a release. Both need, from outside the repository:
  - `ANSIBLE_PLAYBOOK=`: an ansible-core 2.22 in a venv
    (`python -m venv V && V/bin/pip install ansible-core`);
  - `TELEMETRY_SERVER=`: a folder made by `tools/get-telemetry-server FOLDER`. A copy is in
    `~/.local/state/omnia/tools/telemetry-server`.
  Without them those two cases say NOT RUN.
- QEMU cases one by one: `tools/test-router CASE` (the cases are in the script, and those of
  `tools/lab/lab test --list`). The lab: `tools/lab/lab`.
- Fuzzing: `tools/fuzz start --hours 72`, `tools/fuzz list`, `tools/fuzz wait`.
- Long run: `tools/soak start --new --routers FILE` (real routers) or without
  `--routers` (QEMU); `tools/soak status`, `tools/soak stop`.
- Power cuts: `tools/test-storage power`, needs the plugs; `--simulate` uses console
  resets instead.
- Serial consoles: `tools/console start`, logs in `~/.local/state/omnia/console/`.
- /tmp is in RAM here: large worktrees and `target` folders belong under /home.
- Commits: author Hugues Bruant, with a `Co-Authored-By` trailer for the Claude model that
  helped. Work reaches `main` as a change request (`crq submit`), which the user reviews and
  lands, after `tools/check --full` on exactly the commit that is submitted.

## Open

- Waiting for the user: which site migrates first, and when the bench is free for it
  ([migration.md](migration.md)).
- Proposed, not decided: poll the MCU every 0.1 s (2.7 s to 2.0 s from
  cold); find why the first DHCP message after link-up is sometimes lost; change the
  kernel's memory layout before the next service, since the services fill their area;
  a command that only rewrites `boot.scr` and `loader.bin` on an installed router.
- Telemetry fuzzing stopped at the stand-in's failure; the next `tools/fuzz start`
  covers it again.

## Branches kept besides main

They are not on the server, only in `omnia.bundle` of the hand-off kit
(`git fetch ~/omnia-handoff/omnia.bundle BRANCH`).

- `review-2`, `review-3`, `review-4`: tests that showed attacks found in reviews. The
  fixes are in `main`; these keep the demonstrations.
- `quick-random`: storing a seed for the next start, dropped for the `kaslr-seed` fix.
- `wireguard-measure`: measurement of where the packet path spends its time, not for
  merging.
