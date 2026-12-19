//! What the admin protocol may ask of the router.

use abi::{ConfigChange, Error, Network, PresharedAnswer, ServiceState, UpdateAnswer, UpdateStep};
use admin::{
    ConfigStatus, Disk, Failed, Health, Keys, Link, Preshared, PresharedChange, PresharedRefusal,
    Refusal, Router, Service, Status, TunnelStatus, WanLease,
};
use common::lease::Lease;
use config::{AdminKey, Document, Key, MAX_POOL, Name, Net, Role};
use core::fmt::Write;
use core::net::Ipv4Addr;
use heapless::Vec;
use image::{Reject, Slot, Version};
use wg::PeerReport;

const HUB: u8 = 0;
const SITE: u8 = 1;
/// Peers send something every 25 seconds.
const ALIVE_MS: u64 = 60_000;

/// The disk needs milliseconds for each of these, so a client can wait for it. The
/// time is only used up if it hangs.
const STORE_LIMIT_MS: u64 = 10_000;
/// Reading back the largest image takes some 15 seconds.
const CHECK_LIMIT_MS: u64 = 50_000;

/// Part of something longer: its total length, and how much was copied.
type Part = Option<(u32, usize)>;

pub struct Gate {
    /// Who may do what, from the config that is running.
    keys: Vec<AdminKey, 8>,
    pub from_site: bool,
    /// The preshared keys that the tunnels need, by peer.
    preshared: [Option<Name>; 2],
    /// Of the stored config.
    generation: u32,
    /// Room for a document.
    document: &'static mut [u8],
    /// The log as it was when a client began to read it.
    log: &'static mut [u8],
    log_len: usize,
    leases: [Option<Entry>; MAX_POOL],
}

/// A lease of the LAN.
#[derive(Clone, Copy)]
struct Entry {
    address: Ipv4Addr,
    hwaddr: [u8; 6],
    expiry_secs: u32,
    name: [u8; 63],
    name_len: usize,
}

/// Formats text but keeps only the part that is asked for.
struct Window<'a> {
    skip: usize,
    out: &'a mut [u8],
    len: usize,
    total: usize,
}

impl Write for Window<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.total += s.len();
        let skipped = self.skip.min(s.len());
        self.skip -= skipped;
        for b in s.bytes().skip(skipped) {
            if let Some(place) = self.out.get_mut(self.len) {
                *place = b;
                self.len += 1;
            }
        }
        Ok(())
    }
}

impl Gate {
    /// `None` if there is no config.
    pub fn new(document: &'static mut [u8], log: &'static mut [u8]) -> Option<Self> {
        let mut gate = Self {
            keys: Vec::new(),
            from_site: false,
            preshared: [None, None],
            generation: 0,
            document,
            log,
            log_len: 0,
            leases: [None; MAX_POOL],
        };
        // The kernel goes back to the stored config when this service fails.
        gate.generation = gate.load()?;
        Some(gate)
    }

    /// Read the running config. Returns its generation.
    fn load(&mut self) -> Option<u32> {
        let len = abi::config(self.document)?;
        let document = Document::parse(&self.document[..len]).ok()?;
        self.keys.clone_from(&document.config.admin.key);
        self.from_site = document.config.admin.from_site;
        let tunnel = document.config.tunnel.as_ref();
        self.preshared = tunnel.map_or([None, None], |t| t.preshared_keys().map(|n| n.cloned()));
        // The DHCP service starts again and reports on its new pool only.
        let pool = document.config.dhcp.first..=document.config.dhcp.last;
        for lease in &mut self.leases {
            lease.take_if(|l| !pool.contains(&l.address));
        }
        Some(document.generation)
    }

    /// The DHCP service says who has an address.
    pub fn set_lease(&mut self, lease: &Lease) {
        let same = |e: &Option<Entry>| e.is_some_and(|e| e.address == lease.address);
        let place = self.leases.iter().position(same);
        let place = place.or_else(|| self.leases.iter().position(Option::is_none));
        let Some(place) = place else { return };
        self.leases[place] = lease.owner.map(|o| {
            let mut name = [0; 63];
            let name_len = o.name.len().min(63);
            name[..name_len].copy_from_slice(&o.name.as_bytes()[..name_len]);
            Entry {
                address: lease.address,
                hwaddr: o.hwaddr,
                expiry_secs: o.expiry_secs,
                name,
                name_len,
            }
        });
    }
}

/// Text up to the first zero.
fn text(bytes: &[u8]) -> &str {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    str::from_utf8(&bytes[..len]).unwrap_or("?")
}

fn report(peer: u8) -> Option<PeerReport> {
    let mut bytes = [0; wg::REPORT_LEN];
    abi::tunnel_report(peer, &mut bytes).ok()?;
    PeerReport::decode(&bytes)
}

fn tunnel(peer: u8, preshared_key: Option<&Name>) -> Option<TunnelStatus> {
    report(peer).map(|r| TunnelStatus {
        preshared_key: preshared_key.cloned(),
        endpoint: r.endpoint,
        handshake_age: r.session_age.map(|ms| (ms / 1000) as u32),
        received: r.received_bytes,
        sent: r.sent_bytes,
    })
}

fn is_alive(peer: u8) -> bool {
    // A new session shows it too: the peer has taken part in that.
    report(peer).is_some_and(|r| {
        let ages = [r.last_receive, r.session_age];
        ages.into_iter().flatten().any(|age| age < ALIVE_MS)
    })
}

fn copy(from: &[u8], offset: u32, out: &mut [u8]) -> Part {
    let rest = from.get(offset as usize..)?;
    let count = rest.len().min(out.len());
    out[..count].copy_from_slice(&rest[..count]);
    Some((from.len() as u32, count))
}

/// Ask the kernel until it has a result. The other clients wait too.
fn wait_for<T>(limit_ms: u64, mut ask: impl FnMut() -> Option<T>) -> Option<T> {
    let end = abi::now_ms() + limit_ms;
    loop {
        let result = ask();
        if result.is_some() || abi::now_ms() >= end {
            return result;
        }
        abi::sleep_ms(1);
    }
}

/// Carry out a step of an update to its end.
fn update(step: UpdateStep, data: &[u8], limit_ms: u64) -> Result<usize, Refusal> {
    let answer = wait_for(limit_ms, || {
        let (answer, taken) = abi::update(step, data);
        (answer != UpdateAnswer::Wait).then_some((answer, taken))
    });
    let (answer, taken) = answer.ok_or(Refusal::Storage)?;
    Err(match answer {
        UpdateAnswer::Done => return Ok(taken),
        UpdateAnswer::Wait | UpdateAnswer::Disk => Refusal::Storage,
        UpdateAnswer::Unsupported => Refusal::Unsupported,
        UpdateAnswer::OnTrial => Refusal::SystemOnTrial,
        UpdateAnswer::Older => Refusal::OlderImage,
        UpdateAnswer::NotAnImage => Refusal::Image(Reject::NotAnImage),
        UpdateAnswer::WrongSignature => Refusal::Image(Reject::WrongSignature),
        UpdateAnswer::WrongPlatform => Refusal::Image(Reject::WrongPlatform),
        UpdateAnswer::WrongPayload => Refusal::Image(Reject::WrongPayload),
        UpdateAnswer::WrongLength => Refusal::WrongLength,
    })
}

impl Router for Gate {
    fn status(&mut self) -> Status {
        let network = abi::network();
        let now = (abi::now_ms() / 1000) as u32;
        let mut published = [0; 2];
        let mut dns = false;
        let mut services = Vec::new();
        for n in 0.. {
            let Some(s) = abi::service(n) else { break };
            let name = text(&s.name);
            match name {
                "dhcpc" => published[0] = s.published,
                "dhcpd" => published[1] = s.published,
                "dns" => dns = s.published == 1,
                _ => {}
            }
            let _ = services.push(Service {
                name: name.try_into().unwrap_or_default(),
                running: s.state == ServiceState::Running,
                running_secs: s.running_secs,
                failures: s.failures,
                last_failure: text(&s.reason).try_into().unwrap_or_default(),
            });
        }
        // As on the case of the Omnia.
        const SOCKETS: [&str; abi::SOCKETS] = ["wan", "lan0", "lan1", "lan2", "lan3", "lan4"];
        let sockets = SOCKETS.into_iter().zip(network.speeds);
        let sockets = sockets.filter(|(_, speed)| *speed != Network::NO_SOCKET);
        let system = abi::system();
        let version = system.version.and_then(|[major, minor, patch]| {
            Some(Version {
                major: major.try_into().ok()?,
                minor: minor.try_into().ok()?,
                patch,
            })
        });
        Status {
            version: version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").parse().expect("version")),
            slot: system.slot.map(|s| if s == 0 { Slot::A } else { Slot::B }),
            disk: match system.disk {
                abi::Disk::Good => Disk::Good,
                abi::Disk::Failing => Disk::Failing,
                abi::Disk::Missing => Disk::Missing,
                abi::Disk::ReadOnly => Disk::ReadOnly,
            },
            system_on_trial: system.on_trial,
            uptime_secs: now,
            last_reset: text(&system.last_start).try_into().unwrap_or_default(),
            keys: Keys {
                tunnel: (system.keys != abi::Keys::None).then_some(Key(system.tunnel_key)),
                in_image: system.keys == abi::Keys::Image,
            },
            config: ConfigStatus {
                generation: self.generation,
                trial: None,
            },
            health: self.health(),
            wan: network.lease.and_then(|l| {
                Some(WanLease {
                    address: Net::new(l.address, l.prefix)?,
                    router: l.gateway,
                    seconds_left: published[0].saturating_sub(now),
                })
            }),
            links: sockets
                .map(|(name, speed)| Link {
                    name: name.try_into().unwrap_or_default(),
                    speed: match speed {
                        Network::DOWN => None,
                        Network::UNKNOWN_SPEED => Some(0),
                        speed => Some(speed),
                    },
                })
                .collect(),
            lan_leases: published[1] as u16,
            hub: tunnel(HUB, self.preshared[0].as_ref()),
            site: tunnel(SITE, self.preshared[1].as_ref()),
            preshared: self.preshared(),
            dns_uses_hub: dns,
            services,
            counters: Vec::new(),
        }
    }

    fn health(&mut self) -> Health {
        let network = abi::network();
        Health {
            wan: network.wan_link && network.lease.is_some(),
            hub: is_alive(HUB),
            site: is_alive(SITE),
        }
    }

    fn logs(&mut self, offset: u32, out: &mut [u8]) -> Part {
        if offset == 0 {
            self.log_len = abi::read_log(self.log).len();
        }
        copy(&self.log[..self.log_len], offset, out)
    }

    fn leases(&mut self, offset: u32, out: &mut [u8]) -> Part {
        let mut window = Window {
            skip: offset as usize,
            out,
            len: 0,
            total: 0,
        };
        let now = (abi::now_ms() / 1000) as u32;
        for e in self.leases.iter().flatten().filter(|e| e.expiry_secs > now) {
            let [a, b, c, d, f, g] = e.hwaddr;
            let name = text(&e.name[..e.name_len]);
            let left = e.expiry_secs - now;
            let _ = writeln!(
                window,
                "{:15} {a:02x}:{b:02x}:{c:02x}:{d:02x}:{f:02x}:{g:02x} {left:6} s {name}",
                e.address,
            );
        }
        Some((window.total as u32, window.len))
    }

    fn role(&mut self, key: &[u8; 32]) -> Option<Role> {
        let known = self.keys.iter().find(|k| k.key.0 == *key);
        known.map(|k| k.role)
    }

    fn generation(&mut self) -> u32 {
        self.generation
    }

    fn config(&mut self, offset: u32, out: &mut [u8]) -> Part {
        let len = abi::config(self.document)?;
        copy(&self.document[..len], offset, out)
    }

    fn apply(&mut self, _document: &Document<'_>, bytes: &[u8]) -> Result<(), Failed> {
        abi::stage_config(0, bytes).map_err(|_| Failed)?;
        abi::change_config(ConfigChange::Run, bytes.len()).map_err(|_| Failed)?;
        self.load().ok_or(Failed)?;
        Ok(())
    }

    fn store(&mut self, _document: &[u8]) -> Result<(), Refusal> {
        if matches!(abi::system().disk, abi::Disk::Missing | abi::Disk::ReadOnly) {
            return Err(Refusal::CannotStore);
        }
        let kept = wait_for(STORE_LIMIT_MS, || {
            let result = abi::change_config(ConfigChange::Keep, 0);
            (result != Err(Error::Pending)).then_some(result)
        });
        kept.and_then(Result::ok).ok_or(Refusal::Storage)?;
        self.generation = self.load().ok_or(Refusal::Storage)?;
        abi::log!("config: generation {} is confirmed", self.generation);
        Ok(())
    }

    fn restore(&mut self) {
        // The kernel sees to it that this works, if need be with a restart.
        let _ = abi::change_config(ConfigChange::Restore, 0);
        let _ = self.load();
    }

    fn preshared(&mut self) -> Preshared {
        let there = abi::preshared();
        let names = there.names.iter().map(|n| text(n));
        Preshared {
            stored: names
                .filter(|n| !n.is_empty())
                .filter_map(|n| n.try_into().ok())
                .collect(),
            damaged: there.damaged,
        }
    }

    fn change_preshared(&mut self, change: PresharedChange<'_>) -> Result<(), Refusal> {
        let (step, name, key) = match change {
            PresharedChange::Add { name, key } => (abi::PresharedChange::Add, name, key.0),
            PresharedChange::Remove { name } => (abi::PresharedChange::Remove, name, &[0; 32][..]),
            PresharedChange::DiscardDamaged => {
                (abi::PresharedChange::DiscardDamaged, "", &[0; 32][..])
            }
        };
        let bad = Refusal::Preshared(PresharedRefusal::BadName);
        let known = name.len() <= abi::PRESHARED_NAME && config::is_label(name);
        if !known && step != abi::PresharedChange::DiscardDamaged {
            return Err(bad);
        }
        let mut answer = abi::change_preshared(step, name, key.try_into().map_err(|_| bad)?);
        if answer == PresharedAnswer::Wait {
            let finished = wait_for(STORE_LIMIT_MS, || {
                let answer = abi::change_preshared(abi::PresharedChange::Finish, "", &[0; 32]);
                (answer != PresharedAnswer::Wait).then_some(answer)
            });
            answer = finished.unwrap_or(PresharedAnswer::Disk);
        }
        Err(Refusal::Preshared(match answer {
            PresharedAnswer::Done => {
                match change {
                    PresharedChange::Add { .. } => abi::log!("preshared key {name} is stored"),
                    PresharedChange::Remove { .. } => abi::log!("preshared key {name} is gone"),
                    PresharedChange::DiscardDamaged => {
                        abi::log!("the damaged preshared keys are gone");
                    }
                }
                return Ok(());
            }
            PresharedAnswer::CannotStore => return Err(Refusal::CannotStore),
            PresharedAnswer::Wait | PresharedAnswer::Disk => return Err(Refusal::Storage),
            PresharedAnswer::Exists => PresharedRefusal::Exists,
            PresharedAnswer::Full => PresharedRefusal::Full,
            PresharedAnswer::Unknown => PresharedRefusal::Unknown,
            PresharedAnswer::InUse => PresharedRefusal::InUse,
            PresharedAnswer::Damaged => PresharedRefusal::Damaged,
            PresharedAnswer::NotDamaged => PresharedRefusal::NotDamaged,
            PresharedAnswer::BadName => PresharedRefusal::BadName,
            PresharedAnswer::NoKey => PresharedRefusal::NoKey,
        }))
    }

    fn flash_begin(&mut self, header: &store::Block, allow_older: bool) -> Result<(), Refusal> {
        let step = if allow_older {
            UpdateStep::BeginOlder
        } else {
            UpdateStep::Begin
        };
        update(step, header, STORE_LIMIT_MS)?;
        abi::log!("an update begins");
        Ok(())
    }

    fn flash_data(&mut self, mut data: &[u8]) -> Result<(), Refusal> {
        let mut end = abi::now_ms() + STORE_LIMIT_MS;
        while !data.is_empty() {
            let taken = update(UpdateStep::Data, data, STORE_LIMIT_MS)?;
            data = &data[taken..];
            if taken > 0 {
                end = abi::now_ms() + STORE_LIMIT_MS;
            } else if abi::now_ms() >= end {
                return Err(Refusal::Storage);
            }
            if !data.is_empty() {
                abi::sleep_ms(1); // until the disk has made room
            }
        }
        Ok(())
    }

    fn flash_finish(&mut self) -> Result<(), Refusal> {
        update(UpdateStep::Finish, &[], CHECK_LIMIT_MS)?;
        abi::log!("the next start tries the new system");
        Ok(())
    }

    fn flash_confirm(&mut self) -> Result<(), Refusal> {
        update(UpdateStep::Confirm, &[], STORE_LIMIT_MS)?;
        abi::log!("this system is confirmed");
        Ok(())
    }
}
