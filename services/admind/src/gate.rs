//! What the admin interface may ask of the router.

use abi::time::{SERVERS, Server};
use abi::{
    ConfigChange, Error, Listed, ListsStep, Network, SecretAnswer, ServiceState, ServiceStatus,
    UpdateAnswer, UpdateStep,
};
use admin::{
    Access, BlockRefusal, ConfigStatus, Counter, Disk, HashText, Health, Keys, Link, Lists,
    ListsRefusal, Refusal, Router, SAVED, SecretChange, SecretKind, SecretNames, SecretRefusal,
    Sender, Service, Status, Subject, Time, TimeServer, TunnelStatus, Uplink6, Waiting, WanLease,
};
use common::lease::Lease;
use config::{Document, Key, MAX_POOL, Mac, Name, Net, Net6, OwnKeys, is_label};
use core::fmt::Write as _;
use core::net::Ipv4Addr;

use heapless::{String, Vec};
use hosts::{Blocks, Command, Report};
use image::{Reject, Slot, Version};
use logs::Mark;
use numbers::{Format, HUB, SITE, report};
use tls::{HostKeys, Pins};
use zeroize::Zeroizing;

/// The disk needs milliseconds for each of these, so a client can wait for it. The
/// time is only used up if it hangs.
const STORE_LIMIT_MS: u64 = 10_000;
/// Reading back the largest image takes some 15 seconds.
const CHECK_LIMIT_MS: u64 = 50_000;

pub struct Gate {
    /// Who may do what, from the config that is running.
    access: Access,
    pub from_site: bool,
    pub from_hub: bool,
    /// From `blocklists` in the config.
    outdated_secs: u64,
    max_off_secs: u32,
    /// The public key that we prove now.
    pins: Option<Pins>,
    /// The preshared keys that the tunnels need, by peer.
    preshared: [Option<Name>; 2],
    /// The login for the server that gets the numbers.
    login: Option<Name>,
    /// And for the one that gets the log.
    log_login: Option<Name>,
    own_keys: OwnKeys,
    /// Who is asked for the time, and how many must agree.
    time_servers: Vec<String<63>, SERVERS>,
    time_needed: u8,
    /// Of the stored config.
    generation: u32,
    /// Room for a document.
    document: &'static mut [u8],
    /// Room for the log.
    log: &'static mut [u8],
    leases: [Option<Entry>; MAX_POOL],
    /// Room for the blocked hosts.
    blocks: [u8; Blocks::SIZE],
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

impl Gate {
    /// `None` if there is no config.
    pub fn new(document: &'static mut [u8], log: &'static mut [u8]) -> Option<Self> {
        let mut gate = Self {
            access: Access::default(),
            from_site: false,
            from_hub: false,
            outdated_secs: admin::OUTDATED_SECS,
            max_off_secs: 7 * 86_400,
            pins: None,
            preshared: [None, None],
            login: None,
            log_login: None,
            own_keys: OwnKeys::default(),
            time_servers: Vec::new(),
            time_needed: 0,
            generation: 0,
            document,
            log,
            leases: [None; MAX_POOL],
            blocks: [0; Blocks::SIZE],
        };
        // We may have failed while a new one was on trial.
        let on_trial = abi::system().config_on_trial;
        gate.generation = gate.load()? - u32::from(on_trial);
        Some(gate)
    }

    /// Read the running config. Returns its generation.
    fn load(&mut self) -> Option<u32> {
        let len = abi::config(self.document)?;
        let document = Document::parse(&self.document[..len]).ok()?;
        self.access = Access::new(&document.config);
        self.from_site = document.config.admin.from_site;
        self.from_hub = document.config.admin_from_hub();
        let lists = document.config.blocklists.clone().unwrap_or_default();
        self.outdated_secs = u64::from(lists.outdated_days) * 86_400;
        self.max_off_secs = u32::from(lists.max_off_days) * 86_400;
        let tunnel = document.config.tunnel.as_ref();
        self.preshared = tunnel.map_or([None, None], |t| t.preshared_keys().map(|n| n.cloned()));
        self.login = document.config.login().cloned();
        self.log_login = document.config.log_login().cloned();
        self.own_keys = document.config.keys.clone().unwrap_or_default();
        let time = document.config.time.clone().unwrap_or_default();
        self.time_needed = time.needed() as u8;
        self.time_servers = time.server.into_iter().map(|s| s.host).collect();
        // The DHCP service starts again and reports on its new pool only.
        let pool = document.config.dhcp.first..=document.config.dhcp.last;
        for lease in &mut self.leases {
            lease.take_if(|l| !pool.contains(&l.address));
        }
        Some(document.generation)
    }

    fn time(&self, service: &ServiceStatus) -> Time {
        let now = abi::now_us();
        let clock = abi::clock();
        let names = self.time_servers.iter().zip(service.counts);
        Time {
            unix_ms: clock.map(|c| c.at(now) / 1000),
            error_ms: clock.map_or(0, |c| (c.error(now) / 1000) as u32),
            age_secs: clock.map_or(0, |c| ((now - c.set_us) / 1_000_000) as u32),
            agreeing: service.published as u8,
            needed: self.time_needed,
            servers: names
                .map(|(host, word)| {
                    let server = Server::decode(word);
                    TimeServer {
                        host: host.clone(),
                        good: server.is_good(),
                        problem: server.problem().and_then(|p| p.try_into().ok()),
                        ahead_ms: server.ahead.map(|a| a / 10),
                    }
                })
                .collect(),
        }
    }

    /// The DHCP service says who has an address.
    pub fn set_lease(&mut self, lease: &Lease) {
        let same = |e: &Option<Entry>| e.is_some_and(|e| e.address == lease.address);
        let place = self.leases.iter().position(same);
        let place = place.or_else(|| self.leases.iter().position(Option::is_none));
        let Some(place) = place else { return };
        self.leases[place] = lease.owner.map(|o| {
            // The device chose it. Nothing else may get into our answers or onto the disk.
            let given = if is_label(o.name) { o.name } else { "" };
            let (mut name, name_len) = ([0; 63], given.len());
            name[..name_len].copy_from_slice(given.as_bytes());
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

impl Entry {
    /// `None` if it has ended.
    fn lease(&self, now: u32) -> Option<admin::Lease> {
        let seconds_left = self.expiry_secs.checked_sub(now).filter(|s| *s > 0)?;
        Some(admin::Lease {
            address: self.address,
            mac: Mac(self.hwaddr),
            seconds_left,
            name: text(&self.name[..self.name_len])
                .try_into()
                .unwrap_or_default(),
        })
    }
}

fn now_secs() -> u32 {
    (abi::now_ms() / 1000) as u32
}

/// Text up to the first zero.
fn text(bytes: &[u8]) -> &str {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    str::from_utf8(&bytes[..len]).unwrap_or("?")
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
    report(peer).is_some_and(|r| numbers::is_alive(&r))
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

/// Carry out a step of bringing new blocklists.
fn change_lists(step: ListsStep, data: &[u8]) -> Result<(), Refusal> {
    match admin::refusal(abi::change_lists(step, data)) {
        Some(refusal) => Err(Refusal::Lists(refusal)),
        None => Ok(()),
    }
}

impl Router for Gate {
    fn status(&mut self) -> Status {
        let network = abi::network();
        let now = now_secs();
        let mut published = [0; 2];
        let mut dns = false;
        let mut time = Time::default();
        let mut services = Vec::new();
        for n in 0.. {
            let Some(s) = abi::service(n) else { break };
            let name = text(&s.name);
            match name {
                "dhcpc" => published[0] = s.published,
                "dhcpd" => published[1] = s.published,
                "dns" => dns = s.published == 1,
                "time" => time = self.time(&s),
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
        let waiting = system.waiting.and_then(|w| {
            let [major, minor, patch] = w.version;
            let (major, minor) = (major.try_into().ok()?, minor.try_into().ok()?);
            Some(Waiting {
                version: Version {
                    major,
                    minor,
                    patch,
                },
                image: HashText(w.image),
            })
        });
        Status {
            role: None,
            waiting,
            version: version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").parse().expect("version")),
            slot: system.slot.map(|s| if s == 0 { Slot::A } else { Slot::B }),
            image: (system.image != [0; 32]).then_some(HashText(system.image)),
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
                curl: self.pins.and_then(|pins| {
                    let mut text = String::new();
                    write!(text, "{}", pins.curl).ok()?;
                    Some(text)
                }),
                in_image: system.keys == abi::Keys::Image,
            },
            config: ConfigStatus {
                generation: self.generation,
                applied_by: None,
                trial: None,
                older_form: system.config_is_older_form,
            },
            clients: Vec::new(),
            health: self.health(),
            wan: network.lease.and_then(|l| {
                Some(WanLease {
                    address: Net::new(l.address, l.prefix)?,
                    router: l.gateway,
                    seconds_left: published[0].saturating_sub(now),
                })
            }),
            wan6: network.wants_uplink.then(|| {
                let given = network.uplink.network;
                Uplink6 {
                    network: given.and_then(|g| Net6::new(g.network, g.len)),
                    seconds_left: given.map_or(0, |g| g.valid_until.saturating_sub(now)),
                    router: network.uplink.gateway,
                }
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
            blocked_hosts: self.blocks().list().len() as u16,
            hub: tunnel(HUB, self.preshared[0].as_ref()),
            site: tunnel(SITE, self.preshared[1].as_ref()),
            preshared: self.secrets(SecretKind::Preshared),
            logins: self.secrets(SecretKind::Login),
            login: self.login.clone(),
            log_login: self.log_login.clone(),
            tunnel_keys: self.secrets(SecretKind::Tunnel),
            router_keys: self.secrets(SecretKind::Router),
            own_keys: self.own_keys.clone(),
            dns_uses_hub: dns,
            time,
            lists: self.lists(),
            services,
            counters: abi::COUNTERS
                .into_iter()
                .zip(abi::counters())
                .map(|(name, value)| Counter {
                    name: name.try_into().unwrap_or_default(),
                    value,
                })
                .collect(),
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

    fn log(&mut self, line: core::fmt::Arguments<'_>) {
        abi::log!("{line}");
    }

    fn logs(&mut self) -> &[u8] {
        abi::read_log(self.log)
    }

    fn logs_from(&mut self, from: u64) -> (u64, &[u8]) {
        let (at, text) = abi::follow_log(from, self.log);
        let len = text.len();
        let text = &mut self.log[8..][..len];
        for b in &mut *text {
            if Mark::from_byte(*b).is_some() {
                *b = b'\r';
            }
        }
        (at, text)
    }

    fn metrics(&mut self) -> &[u8] {
        let len = abi::config(self.document).unwrap_or(0);
        let document = Document::parse(&self.document[..len]);
        let len = document.map_or(0, |d| numbers::write(&d, Format::Prometheus, self.log));
        &self.log[..len]
    }

    fn leases(&mut self, each: &mut dyn FnMut(&admin::Lease)) {
        let now = now_secs();
        let leases = self.leases.iter().flatten();
        leases.filter_map(|e| e.lease(now)).for_each(|l| each(&l));
    }

    fn lease_of(&mut self, mac: Mac) -> Option<admin::Lease> {
        let mut theirs = self.leases.iter().flatten().filter(|e| e.hwaddr == mac.0);
        theirs.find_map(|e| e.lease(now_secs()))
    }

    fn host(&mut self, n: usize) -> Option<Report> {
        let mut bytes = [0; Report::LEN];
        abi::host(n, &mut bytes).then(|| Report::decode(&bytes))?
    }

    fn blocks(&mut self) -> Blocks {
        Blocks::decode(abi::blocks(&mut self.blocks)).unwrap_or_default()
    }

    fn change_block(&mut self, command: Command) -> Result<bool, Refusal> {
        abi::change_block(&command.encode()).map_err(|e| {
            Refusal::Block(match e {
                Error::Full => BlockRefusal::Full,
                Error::Empty => BlockRefusal::NotBlocked,
                _ => BlockRefusal::BadAddress,
            })
        })?;
        let stored = wait_for(STORE_LIMIT_MS, || {
            let result = abi::blocks_stored();
            (result != Err(Error::Pending)).then_some(result.is_ok())
        });
        Ok(stored == Some(true))
    }

    fn access(&mut self) -> Access {
        self.access.clone()
    }

    fn generation(&mut self) -> u32 {
        self.generation
    }

    fn running(&mut self) -> &[u8] {
        let len = abi::config(self.document).unwrap_or(0);
        &self.document[..len]
    }

    fn apply(&mut self, _: &Document<'_>, bytes: &[u8], seconds: u16) -> Result<(), Refusal> {
        let why = |e| match e {
            Error::PeerKey => Refusal::PeerKey,
            _ => Refusal::NotApplied, // the log says why
        };
        abi::stage_config(0, bytes).map_err(why)?;
        abi::run_config(bytes.len(), seconds).map_err(why)?;
        self.load().ok_or(Refusal::NotApplied)?;
        Ok(())
    }

    fn store(&mut self) -> Result<(), Refusal> {
        if matches!(abi::system().disk, abi::Disk::Missing | abi::Disk::ReadOnly) {
            return Err(Refusal::CannotStore);
        }
        let kept = wait_for(STORE_LIMIT_MS, || {
            let result = abi::change_config(ConfigChange::Keep);
            (result != Err(Error::Pending)).then_some(result)
        });
        kept.and_then(Result::ok).ok_or(Refusal::Storage)?;
        self.generation = self.load().ok_or(Refusal::Storage)?;
        abi::log!("config: generation {} is confirmed", self.generation);
        Ok(())
    }

    fn remember(&mut self, trial: &[u8]) {
        abi::save(trial);
    }

    fn remembered(&mut self) -> Option<Vec<u8, SAVED>> {
        let on_trial = abi::system().config_on_trial;
        on_trial.then(|| Vec::from_slice(abi::saved(&mut [0; SAVED])).unwrap_or_default())
    }

    fn restore(&mut self) {
        // The kernel sees to it that this works, if need be with a restart.
        let _ = abi::change_config(ConfigChange::Restore);
        let _ = self.load();
    }

    fn secrets(&mut self, kind: SecretKind) -> SecretNames {
        let there = match kind {
            SecretKind::Preshared => abi::preshared(),
            SecretKind::Login => abi::logins(),
            SecretKind::Tunnel => abi::tunnel_keys(),
            SecretKind::Router => abi::router_keys(),
        };
        let names = there.names.iter().map(|n| text(n));
        SecretNames {
            stored: names
                .filter(|n| !n.is_empty())
                .filter_map(|n| n.try_into().ok())
                .collect(),
            damaged: there.damaged,
        }
    }

    fn identity(&mut self) -> Option<HostKeys> {
        let mut bytes = Zeroizing::new([0; 32]);
        abi::key(&mut bytes).ok()?;
        let keys = HostKeys::derive(&bytes);
        let pins = keys.pins();
        if self.pins.replace(pins) != Some(pins) {
            abi::log!("public keys: admin {}", pins.hybrid);
            abi::log!("public keys: curl {}", pins.curl);
        }
        Some(keys)
    }

    fn change_secret(
        &mut self,
        kind: SecretKind,
        change: SecretChange<'_>,
        check: bool,
    ) -> Result<bool, Refusal> {
        use abi::SecretChange as Step;
        let (step, name, secret) = match change {
            SecretChange::Add { name, secret } if check => (Step::WouldAdd, name, secret),
            SecretChange::Add { name, secret } => (Step::Add, name, secret),
            SecretChange::Remove { name } if check => (Step::WouldRemove, name, &[][..]),
            SecretChange::Remove { name } => (Step::Remove, name, &[][..]),
            SecretChange::DiscardDamaged => (Step::DiscardDamaged, "", &[][..]),
        };
        let bad = Refusal::Secret(kind, SecretRefusal::BadName);
        let mut padded = Zeroizing::new([0; abi::LOGIN_LEN]);
        let place = padded.get_mut(..secret.len()).ok_or(bad)?;
        place.copy_from_slice(secret);
        // The first bytes, if it is a key.
        let key = padded.first_chunk().unwrap_or(&[0; 32]);
        let ask = |step, name| match kind {
            SecretKind::Preshared => abi::change_preshared(step, name, key),
            SecretKind::Login => abi::change_login(step, name, &padded),
            SecretKind::Tunnel => abi::change_tunnel_key(step, name, key),
            SecretKind::Router => abi::change_router_key(step, name, key),
        };
        let mut answer = ask(step, name);
        if answer == SecretAnswer::Wait {
            let finished = wait_for(STORE_LIMIT_MS, || {
                let answer = ask(Step::Finish, "");
                (answer != SecretAnswer::Wait).then_some(answer)
            });
            answer = finished.unwrap_or(SecretAnswer::Disk);
        }
        let what = kind.name();
        Err(Refusal::Secret(
            kind,
            match answer {
                SecretAnswer::Done if check => return Ok(true),
                SecretAnswer::Same if check => return Ok(false),
                SecretAnswer::Done => {
                    match change {
                        SecretChange::Add { .. } => abi::log!("{what} {name} is stored"),
                        SecretChange::Remove { .. } => abi::log!("{what} {name} is gone"),
                        SecretChange::DiscardDamaged => abi::log!("the damaged {what}s are gone"),
                    }
                    return Ok(true);
                }
                SecretAnswer::Same => {
                    abi::log!("{what} {name} was there already");
                    return Ok(false);
                }
                SecretAnswer::CannotStore => return Err(Refusal::CannotStore),
                SecretAnswer::Wait | SecretAnswer::Disk => return Err(Refusal::Storage),
                SecretAnswer::Exists => SecretRefusal::Exists,
                SecretAnswer::Full => SecretRefusal::Full,
                SecretAnswer::Unknown => SecretRefusal::Unknown,
                SecretAnswer::InUse => SecretRefusal::InUse,
                SecretAnswer::Damaged => SecretRefusal::Damaged,
                SecretAnswer::NotDamaged => SecretRefusal::NotDamaged,
                SecretAnswer::BadName => SecretRefusal::BadName,
                SecretAnswer::NoSecret => SecretRefusal::NoSecret,
            },
        ))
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

    fn flash_discard(&mut self) -> Result<bool, Refusal> {
        let waits = abi::system().waiting.is_some();
        update(UpdateStep::Discard, &[], STORE_LIMIT_MS)?;
        if waits {
            abi::log!("the image that waited for a restart will not be started");
        }
        Ok(waits)
    }

    fn lists(&mut self) -> Lists {
        let now = abi::clock().map(|c| c.at(abi::now_us()) / 1_000_000);
        Lists::new(&abi::lists(), now, self.outdated_secs)
    }

    fn listed(&mut self, subject: &Subject) -> (u8, u8) {
        let kind = match subject {
            Subject::Name(_) => Listed::Name,
            Subject::Address(_) => Listed::Address,
        };
        abi::listed(kind, &subject.encode())
    }

    fn longest_off(&mut self) -> u32 {
        self.max_off_secs
    }

    fn switch_lists(&mut self, category: Option<u8>, seconds: u32) -> Result<(), Refusal> {
        let done = abi::switch_lists(category, seconds);
        done.map_err(|_| Refusal::Lists(ListsRefusal::Unknown))
    }

    fn lists_begin(&mut self, header: &store::Block, sender: Sender) -> Result<(), Refusal> {
        let step = match sender {
            Sender::Lists => ListsStep::Begin,
            Sender::Admin => ListsStep::BeginAsAdmin,
            Sender::Insisting => ListsStep::BeginForced,
        };
        change_lists(step, header)
    }

    fn lists_data(&mut self, data: &[u8]) -> Result<(), Refusal> {
        change_lists(ListsStep::Data, data)
    }

    fn lists_finish(&mut self) -> Result<(), Refusal> {
        change_lists(ListsStep::End, &[])
    }
}
