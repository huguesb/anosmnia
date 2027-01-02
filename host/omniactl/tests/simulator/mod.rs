//! A router on this machine: the real protocol, storage and slot code, with a
//! disk in memory and a kernel that only pretends.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use admin::*;
use config::{Config, Document};
use image::{BootState, Check, Loader, Slot, Start, Trust, Update};
use store::{BLOCK, Block, BlockDev, Record, Region};
use tls::HostKeys;

const STATE: Region = Region {
    first: 0,
    blocks: 8,
};
const CONFIG: Region = Region {
    first: 8,
    blocks: 260,
};

fn region(slot: Slot) -> Region {
    let first = if slot == Slot::A { 300 } else { 400 };
    Region { first, blocks: 100 }
}

#[derive(Default)]
pub struct Disk(Vec<Block>);

impl BlockDev for Disk {
    type Error = ();
    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), ()> {
        let blocks = self.0.get(first as usize..).ok_or(())?;
        for (out, block) in data.as_chunks_mut::<BLOCK>().0.iter_mut().zip(blocks) {
            *out = *block;
        }
        Ok(())
    }
    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), ()> {
        let blocks = self.0.get_mut(first as usize..).ok_or(())?;
        for (block, new) in blocks.iter_mut().zip(data.as_chunks::<BLOCK>().0) {
            *block = *new;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), ()> {
        Ok(())
    }
}

/// What survives a restart, and what the tests can change from outside.
pub struct Shared {
    /// How many connections there were.
    pub connections: usize,
    disk: Disk,
    trust: Trust,
    /// Added to the clock.
    skip: Duration,
    power_cut: bool,
    stop: bool,
    /// Payloads of the images that were started.
    pub started: Vec<String>,
    /// How many configs were put to the test.
    trials: usize,
    pub preshared: Vec<(String, Vec<u8>)>,
    pub logins: Vec<(String, Vec<u8>)>,
    pub tunnel_keys: Vec<(String, Vec<u8>)>,
    pub router_keys: Vec<(String, Vec<u8>)>,
    /// The router's own key for the admin interface.
    secret: [u8; 32],
    /// The file with the blocklists in use, and one that arrives.
    lists: Option<Vec<u8>>,
    new_lists: Vec<u8>,
    arrival: Arrival,
    /// Seconds for which each category is not blocked.
    off: [u32; 4],
    blocks: hosts::Blocks,
    /// The original LAN address: with any other, the test cannot reach us.
    home: config::Net,
}

/// How many times faster time passes here, and in omniactl.
pub const RATE: u32 = 10;

pub fn wait_until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(10), "waited too long");
        std::thread::sleep(Duration::from_millis(2));
    }
}

pub struct Simulator {
    pub address: SocketAddr,
    pub shared: Arc<Mutex<Shared>>,
    thread: Option<JoinHandle<()>>,
}

impl Simulator {
    /// `document` is the stored config, `image` is in slot A.
    pub fn start(secret: [u8; 32], trust: Trust, document: &[u8], image: &[u8]) -> Self {
        let mut disk = Disk(vec![[0; BLOCK]; 500]);
        Record::open(&mut disk, CONFIG, config::MAX_DOCUMENT)
            .write(&mut disk, document)
            .unwrap();
        let (header, payload) = image.split_first_chunk().unwrap();
        let slot = region(Slot::A);
        let mut update = Update::begin::<()>(slot, header, &trust, None).unwrap();
        update.write(&mut disk, payload).unwrap();
        update.finish().unwrap();

        let shared = Arc::new(Mutex::new(Shared {
            disk,
            trust,
            skip: Duration::ZERO,
            power_cut: false,
            stop: false,
            started: Vec::new(),
            trials: 0,
            lists: None,
            new_lists: Vec::new(),
            arrival: Arrival::None,
            off: [0; 4],
            blocks: hosts::Blocks::default(),
            connections: 0,
            preshared: ["hub-1", "site-1"].map(|n| (n.into(), vec![1; 32])).into(),
            logins: vec![("metrics-1".into(), b"Bearer x".into())],
            tunnel_keys: vec![("a-tunnel-1".into(), vec![8; 32])],
            router_keys: vec![("a-router-1".into(), secret.to_vec())],
            secret: [1; 32],
            home: Document::parse(document).unwrap().config.lan.address,
        }));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let for_thread = shared.clone();
        let thread = std::thread::spawn(move || run(listener, secret, for_thread));
        Self {
            address,
            shared,
            thread: Some(thread),
        }
    }

    /// Returns once the router has restarted because of the time that passed.
    pub fn skip(&self, time: Duration) {
        self.restart(|shared| shared.skip += time);
    }

    /// What "flash" leaves if it is interrupted before the restart.
    pub fn prepare(&self, image: &[u8]) {
        let mut shared = self.shared.lock().unwrap();
        let trust = shared.trust;
        let (header, payload) = image.split_first_chunk().unwrap();
        let state = shared.state().unwrap().begin_update(Slot::A).unwrap();
        let slot = region(Slot::B);
        let mut update = Update::begin::<()>(slot, header, &trust, None).unwrap();
        update.write(&mut shared.disk, payload).unwrap();
        update.finish().unwrap();
        shared.save(&state.finish_update(Slot::A));
    }

    pub fn power_cut(&self) {
        self.restart(|shared| shared.power_cut = true);
    }

    fn restart(&self, cause: impl FnOnce(&mut Shared)) {
        let before = {
            let mut shared = self.shared.lock().unwrap();
            cause(&mut shared);
            shared.started.len()
        };
        wait_until(|| self.shared.lock().unwrap().started.len() > before);
    }

    /// Waits until a config is on trial for the first time.
    pub fn wait_trial(&self) {
        wait_until(|| self.shared.lock().unwrap().trials > 0);
    }

    pub fn started(&self) -> Vec<String> {
        self.shared.lock().unwrap().started.clone()
    }
}

impl Drop for Simulator {
    fn drop(&mut self) {
        if let Ok(mut shared) = self.shared.lock() {
            shared.stop = true;
        }
        let ended = self.thread.take().map(JoinHandle::join);
        if !std::thread::panicking() {
            ended.unwrap().unwrap();
        }
    }
}

impl Loader for Shared {
    fn save(&mut self, state: &BootState) -> bool {
        let mut record = Record::open(&mut self.disk, STATE, BootState::SIZE);
        record.write(&mut self.disk, &state.encode()).is_ok()
    }
    fn check(&mut self, slot: Slot) -> Check {
        match image::verify(&mut self.disk, region(slot), &self.trust) {
            Ok(_) => Check::Good,
            Err(_) => Check::Bad,
        }
    }
}

impl Shared {
    fn ring(&mut self, kind: SecretKind) -> &mut Vec<(String, Vec<u8>)> {
        match kind {
            SecretKind::Preshared => &mut self.preshared,
            SecretKind::Login => &mut self.logins,
            SecretKind::Tunnel => &mut self.tunnel_keys,
            SecretKind::Router => &mut self.router_keys,
        }
    }

    fn state(&mut self) -> Option<BootState> {
        let mut out = [0; BLOCK];
        let record = Record::open(&mut self.disk, STATE, BootState::SIZE);
        BootState::decode(record.read(&mut self.disk, &mut out).ok()??)
    }

    fn document(&mut self) -> Vec<u8> {
        let mut out = vec![0; config::MAX_DOCUMENT];
        let record = Record::open(&mut self.disk, CONFIG, config::MAX_DOCUMENT);
        record
            .read(&mut self.disk, &mut out)
            .unwrap()
            .unwrap()
            .to_vec()
    }
}

/// The running system.
struct Kernel {
    shared: Arc<Mutex<Shared>>,
    slot: Slot,
    version: image::Version,
    /// The hash of its payload.
    image: [u8; 32],
    /// This image never brings the hub tunnel up.
    broken: bool,
    last_reset: &'static str,
    born: Instant,
    config: Config,
    document: Vec<u8>,
    log: Vec<u8>,
    update: Option<Update>,
}

impl Kernel {
    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap()
    }

    fn reachable(&self) -> bool {
        self.config.lan.address == self.shared().home
    }

    fn update(
        &mut self,
        act: impl FnOnce(&mut Shared, Update) -> Result<Option<Update>, image::Error<()>>,
    ) -> Result<(), Refusal> {
        let update = self.update.take().ok_or(Refusal::WrongLength)?;
        let result = act(&mut self.shared(), update);
        self.update = result.map_err(refusal)?;
        Ok(())
    }
}

fn refusal(error: image::Error<()>) -> Refusal {
    match error {
        image::Error::Device(()) => Refusal::Storage,
        image::Error::Rejected(reject) => Refusal::Image(reject),
        image::Error::Older => Refusal::OlderImage,
    }
}

impl Router for Kernel {
    fn status(&mut self) -> Status {
        let curl = self.identity().unwrap().pins().curl.to_string();
        let waiting = {
            let slot = self.slot.other();
            let mut shared = self.shared();
            let trust = shared.trust;
            let new = image::SlotState::Trial { started: false };
            let waits = shared.state().is_some_and(|s| s.get(slot) == new);
            let header = waits.then(|| image::verify(&mut shared.disk, region(slot), &trust));
            header.map(|h| h.unwrap()).map(|h| Waiting {
                version: h.version,
                image: HashText(*h.hash()),
            })
        };
        Status {
            role: None,
            waiting,
            version: self.version,
            slot: Some(self.slot),
            disk: admin::Disk::Good,
            image: Some(HashText(self.image)),
            system_on_trial: false,
            uptime_secs: (self.born.elapsed() * RATE).as_secs() as u32,
            last_reset: self.last_reset.try_into().unwrap(),
            keys: admin::Keys {
                tunnel: Some(config::Key([7; 32])),
                curl: Some(curl.as_str().try_into().unwrap()),
                in_image: false,
            },
            config: ConfigStatus {
                generation: 0,
                applied_by: None,
                trial: None,
                older_form: false,
            },
            clients: heapless::Vec::new(),
            health: self.health(),
            wan: Some(WanLease {
                address: "198.51.100.7/24".parse().unwrap(),
                router: "198.51.100.1".parse().unwrap(),
                seconds_left: 1000,
            }),
            wan6: Some(admin::Uplink6 {
                network: "2001:db8:a00::/56".parse().ok(),
                seconds_left: 7200,
                router: "fe80::1".parse().ok(),
            }),
            links: heapless::Vec::new(),
            lan_leases: 3,
            blocked_hosts: self.blocks().list().len() as u16,
            hub: None,
            site: None,
            preshared: self.secrets(SecretKind::Preshared),
            logins: self.secrets(SecretKind::Login),
            login: self.config.login().cloned(),
            log_login: self.config.log_login().cloned(),
            tunnel_keys: self.secrets(SecretKind::Tunnel),
            router_keys: self.secrets(SecretKind::Router),
            own_keys: self.config.keys.clone().unwrap_or_default(),
            dns_uses_hub: true,
            time: admin::Time {
                unix_ms: Some(1_797_000_000_000),
                ..admin::Time::default()
            },
            lists: self.lists(),
            services: heapless::Vec::new(),
            counters: heapless::Vec::new(),
        }
    }
    fn health(&mut self) -> Health {
        let hub = self.config.tunnel.is_some() && !self.broken;
        Health {
            wan: true,
            hub,
            site: false,
        }
    }
    fn metrics(&mut self) -> &[u8] {
        b"omnia_uptime_seconds 1\n"
    }
    fn leases(&mut self, each: &mut dyn FnMut(&Lease)) {
        each(&Lease {
            address: "10.1.0.77".parse().unwrap(),
            mac: "02:00:00:00:00:07".parse().unwrap(),
            seconds_left: 1000,
            name: "printer".try_into().unwrap(),
        });
    }
    fn lease_of(&mut self, mac: config::Mac) -> Option<Lease> {
        let mut found = None;
        self.leases(&mut |l| found = Some(l.clone()));
        found.filter(|l| l.mac == mac)
    }
    /// One device without a lease.
    fn host(&mut self, n: usize) -> Option<hosts::Report> {
        (n == 0).then(|| hosts::Report {
            mac: Some([2, 0, 0, 0, 0, 8]),
            address: Some("10.1.0.78".parse().unwrap()),
            seen_secs: 1,
            up: [1500, 0, 0, 0],
            down: [2_000_000, 0, 3000, 0],
            rates: [0, 1000],
            dropped: 0,
            tried: None,
        })
    }
    fn blocks(&mut self) -> hosts::Blocks {
        hosts::Blocks::decode(&self.shared().blocks.encode()).unwrap()
    }
    fn change_block(&mut self, command: hosts::Command) -> Result<bool, Refusal> {
        let done = self.shared().blocks.change(command);
        done.map_err(|_| Refusal::Block(BlockRefusal::NotBlocked))?;
        Ok(true)
    }
    fn log(&mut self, _: std::fmt::Arguments<'_>) {}
    fn logs(&mut self) -> &[u8] {
        &self.log
    }
    fn logs_from(&mut self, from: u64) -> (u64, &[u8]) {
        // The first hundred bytes are gone, and a part is small.
        let at = from.clamp(100, 100 + self.log.len() as u64);
        let rest = &self.log[(at - 100) as usize..];
        (at, &rest[..rest.len().min(1000)])
    }
    fn access(&mut self) -> Access {
        Access::new(&self.config)
    }
    fn generation(&mut self) -> u32 {
        let document = self.shared().document();
        Document::parse(&document).unwrap().generation
    }
    fn running(&mut self) -> &[u8] {
        &self.document
    }
    fn apply(&mut self, document: &Document<'_>, bytes: &[u8], _: u16) -> Result<(), Refusal> {
        self.config = document.config.clone();
        self.document = bytes.to_vec();
        self.shared().trials += 1;
        Ok(())
    }
    fn store(&mut self) -> Result<(), Refusal> {
        let disk = &mut self.shared().disk;
        Record::open(disk, CONFIG, config::MAX_DOCUMENT)
            .write(disk, &self.document)
            .map_err(|_| Refusal::Storage)
    }
    fn remember(&mut self, _: &[u8]) {}
    fn remembered(&mut self) -> Option<heapless::Vec<u8, SAVED>> {
        None
    }
    fn restore(&mut self) {
        let document = self.shared().document();
        self.config = Document::parse(&document).unwrap().config;
        self.document = document;
    }
    fn secrets(&mut self, kind: SecretKind) -> admin::SecretNames {
        let mut shared = self.shared();
        let names = shared.ring(kind).iter();
        admin::SecretNames {
            stored: names.map(|(n, _)| n.as_str().try_into().unwrap()).collect(),
            damaged: false,
        }
    }
    /// The real rules are in the kernel.
    fn change_secret(
        &mut self,
        kind: SecretKind,
        change: SecretChange,
        check: bool,
    ) -> Result<bool, Refusal> {
        let mut shared = self.shared();
        let ring = shared.ring(kind);
        match change {
            SecretChange::Add { name, secret }
                if ring.iter().any(|(n, s)| n == name && s == secret) =>
            {
                return Ok(false);
            }
            SecretChange::Add { name, .. } if ring.iter().any(|(n, _)| n == name) => {
                return Err(Refusal::Secret(kind, SecretRefusal::Exists));
            }
            SecretChange::Remove { name } if ring.iter().all(|(n, _)| n != name) => {
                return Err(Refusal::Secret(kind, SecretRefusal::Unknown));
            }
            _ if check => {}
            SecretChange::Add { name, secret } => ring.push((name.into(), secret.to_vec())),
            SecretChange::Remove { name } => ring.retain(|(n, _)| n != name),
            SecretChange::DiscardDamaged => {
                return Err(Refusal::Secret(kind, SecretRefusal::NotDamaged));
            }
        }
        Ok(true)
    }
    fn identity(&mut self) -> Option<HostKeys> {
        let [_, name] = self.config.own_keys();
        let shared = self.shared();
        let mut keys = shared.router_keys.iter();
        let named = keys.find(|(n, _)| name.is_some_and(|name| n == name.as_str()));
        let key = named.map_or(shared.secret, |(_, key)| key[..].try_into().unwrap());
        Some(HostKeys::derive(&key))
    }
    fn flash_begin(&mut self, header: &Block, allow_older: bool) -> Result<(), Refusal> {
        let (slot, oldest) = (self.slot, (!allow_older).then_some(self.version));
        let mut shared = self.shared();
        let trust = shared.trust;
        // Nothing may change unless the first block is acceptable. The kernel also waits for
        // the second signature.
        image::Claim::check(header, &trust).map_err(Refusal::Image)?;
        let state = shared.state().unwrap().begin_update(slot);
        let state = state.map_err(|_| Refusal::SystemOnTrial)?;
        let target = region(slot.other());
        let update = Update::begin::<()>(target, header, &trust, oldest);
        let update = update.map_err(refusal)?;
        if !shared.save(&state) {
            return Err(Refusal::Storage);
        }
        drop(shared);
        self.update = Some(update);
        Ok(())
    }
    fn flash_data(&mut self, data: &[u8]) -> Result<(), Refusal> {
        self.update(|shared, mut update| {
            update.write(&mut shared.disk, data)?;
            Ok(Some(update))
        })
    }
    fn flash_finish(&mut self) -> Result<(), Refusal> {
        self.update(|_, update| Ok(update.finish().map(|()| None)?))?;
        let slot = self.slot;
        let mut shared = self.shared();
        let state = shared.state().unwrap().finish_update(slot);
        shared.save(&state).then_some(()).ok_or(Refusal::Storage)
    }
    fn flash_confirm(&mut self) -> Result<(), Refusal> {
        let slot = self.slot;
        let mut shared = self.shared();
        let state = shared.state().unwrap().confirm(slot);
        shared.save(&state).then_some(()).ok_or(Refusal::Storage)
    }
    fn flash_discard(&mut self) -> Result<bool, Refusal> {
        let slot = self.slot;
        let mut shared = self.shared();
        let state = shared.state().unwrap().begin_update(slot).unwrap();
        shared.save(&state).then_some(true).ok_or(Refusal::Storage)
    }
    fn lists(&mut self) -> Lists {
        let shared = self.shared();
        let Some((header, _)) = shared.lists.as_deref().and_then(lists::build::read) else {
            return Lists {
                arrival: shared.arrival,
                ..Lists::default()
            };
        };
        let categories = header.categories.iter().zip(shared.off);
        let categories = categories.filter(|(c, _)| !c.name().is_empty());
        Lists {
            arrival: shared.arrival,
            kept: Kept::Yes,
            made: Some(header.made),
            names: header.names,
            ranges: header.ranges,
            categories: categories
                .map(|(c, off)| Category {
                    name: c.name().try_into().unwrap(),
                    names: c.names,
                    addresses: c.addresses,
                    wanted: true,
                    off_seconds: off,
                })
                .collect(),
            ..Lists::default()
        }
    }
    fn listed(&mut self, subject: &Subject) -> (u8, u8) {
        let shared = self.shared();
        let Some((header, words)) = shared.lists.as_deref().and_then(lists::build::read) else {
            return (0, 0);
        };
        let lists = lists::Lists::new(&header, &words).unwrap();
        let all = match subject {
            Subject::Name(_) => lists.name(&subject.encode(), 15),
            Subject::Address(a) => lists.address((*a).into()),
        };
        let on = (0..4).filter(|n| shared.off[*n] == 0);
        (all, all & on.fold(0, |set, n| set | 1 << n))
    }
    fn longest_off(&mut self) -> u32 {
        7 * 86_400
    }

    fn switch_lists(&mut self, category: Option<u8>, seconds: u32) -> Result<(), Refusal> {
        for (n, off) in (0..).zip(&mut self.shared().off) {
            if category.is_none_or(|wanted| wanted == n) {
                *off = seconds;
            }
        }
        Ok(())
    }
    fn lists_begin(&mut self, header: &Block, _: Sender) -> Result<(), Refusal> {
        self.shared().new_lists = header.to_vec();
        Ok(())
    }
    fn lists_data(&mut self, data: &[u8]) -> Result<(), Refusal> {
        self.shared().new_lists.extend(data);
        Ok(())
    }
    /// Those from the first second of 1970 count as unusual.
    fn lists_finish(&mut self) -> Result<(), Refusal> {
        let mut shared = self.shared();
        let new = std::mem::take(&mut shared.new_lists);
        let (header, _) = lists::build::read(&new).ok_or(Refusal::Lists(ListsRefusal::Damaged))?;
        if header.made == 1 {
            shared.arrival = Arrival::Refused(ListsRefusal::Unusual);
            return Ok(());
        }
        shared.lists = Some(new);
        shared.arrival = Arrival::Used;
        Ok(())
    }
}

fn run(listener: TcpListener, secret: [u8; 32], shared: Arc<Mutex<Shared>>) {
    let mut last_reset = "power";
    while !shared.lock().unwrap().stop {
        let mut memory = shared.lock().unwrap();
        let state = memory.state();
        let Start::Image { slot, trial } = image::boot(state, &mut *memory) else {
            panic!("the loader found nothing to start");
        };
        let mut payload = vec![0; 60 * BLOCK];
        let trust = memory.trust;
        let header = image::load(&mut memory.disk, region(slot), &trust, &mut payload).unwrap();
        payload.truncate(header.len as usize);
        let name = String::from_utf8_lossy(&payload[..4]).into_owned();
        memory.started.push(name.clone());
        if name == "hang" {
            drop(memory);
            std::thread::sleep(Duration::from_secs(3) / RATE);
            last_reset = "watchdog";
            continue;
        }
        let state = memory.state().unwrap().healthy(slot);
        memory.save(&state);
        let document = memory.document();
        drop(memory);
        let kernel = Kernel {
            shared: shared.clone(),
            slot,
            version: header.version,
            image: *header.hash(),
            broken: name == "lame",
            last_reset,
            born: Instant::now(),
            config: Document::parse(&document).unwrap().config,
            document,
            log: "a line of log\n".repeat(700).into_bytes(),
            update: None,
        };
        last_reset = serve(&listener, secret, trial, kernel);
    }
}

/// Runs until a restart and returns the reason for it.
fn serve(
    listener: &TcpListener,
    secret: [u8; 32],
    trial: bool,
    mut kernel: Kernel,
) -> &'static str {
    let shared = kernel.shared.clone();
    let (mut time, mut looked) = (Duration::ZERO, Instant::now());
    // Only waiting is sped up. While somebody is connected, a slow machine needs all of the
    // time that the server gives him.
    let mut clock = |connected: bool| {
        time += looked.elapsed() * if connected { 1 } else { RATE };
        looked = Instant::now();
        (time + shared.lock().unwrap().skip).as_millis() as u64
    };
    let random: fn(&mut [u8]) = |out| getrandom::fill(out).unwrap();
    let key = HostKeys::derive(&secret);
    let server = Server::<4>::new(clock(false), tls::provider(random), key, trial, &mut kernel);
    let mut server = Box::new(server);
    let mut clients: Vec<(u32, TcpStream)> = Vec::new();
    loop {
        {
            let mut shared = shared.lock().unwrap();
            if std::mem::take(&mut shared.power_cut) || shared.stop {
                return "power";
            }
        }
        std::thread::sleep(Duration::from_millis(1));
        let now = clock(!clients.is_empty());
        if server.poll(now, &mut kernel) {
            return "not confirmed";
        }
        while let Ok((stream, _)) = listener.accept() {
            shared.lock().unwrap().connections += 1;
            if let Some(id) = server
                .connect(now, [127, 0, 0, 1].into())
                .filter(|_| kernel.reachable())
            {
                stream.set_nonblocking(true).unwrap();
                clients.push((id, stream));
            }
        }
        let mut reboot = false;
        clients.retain_mut(|(id, stream)| {
            let mut input = [0; 3000];
            let len = match stream.read(&mut input) {
                Ok(0) => {
                    server.disconnect(*id);
                    return false;
                }
                Ok(len) => len,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return server.is_open(*id),
                Err(_) => return false,
            };
            let mut rest = &input[..len];
            while !rest.is_empty() || server.has_output(*id) {
                let mut out = [0; MAX_OUT];
                let step = server.step(*id, now, rest, &mut kernel, &mut out);
                rest = &rest[step.used..];
                if !kernel.reachable() {
                    return false; // the change also loses this answer
                }
                stream.set_nonblocking(false).unwrap();
                let _ = stream.write_all(&out[..step.reply]);
                stream.set_nonblocking(true).unwrap();
                reboot |= step.reboot;
                if step.close {
                    return false;
                }
            }
            true
        });
        if reboot {
            return "requested";
        }
    }
}
