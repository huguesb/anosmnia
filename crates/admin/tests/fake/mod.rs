//! Both sides of a connection, for the tests of this crate and of its memory.

// Neither user needs everything.
#![allow(dead_code)]

use std::sync::OnceLock;

use config::Document;
use heapless::Vec as Small;
use image::{Reject, Slot};
use store::Block;
use tls::client::connect;
use tls::client::rustls::ClientConnection;
use tls::{HostKeys, PrivateKey, Provider};

use hosts::{Blocks, Command, Report};

use super::*;

const EXAMPLE: &str = include_str!("../../../config/example.toml");

pub fn random(out: &mut [u8]) {
    use std::cell::Cell;
    std::thread_local!(static STATE: Cell<u64> = const { Cell::new(1) });
    for byte in out {
        let next = STATE
            .get()
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(11);
        STATE.set(next);
        *byte = (next >> 56) as u8;
    }
}

pub fn provider() -> Provider {
    static PROVIDER: OnceLock<Provider> = OnceLock::new();
    PROVIDER.get_or_init(|| tls::provider(random)).clone()
}

pub const ROUTER: u8 = 9;
pub const ADMIN: u8 = 1;
pub const READER: u8 = 2;
pub const STRANGER: u8 = 3;

pub fn secret(n: u8) -> PrivateKey {
    PrivateKey::ed25519(&[n; 32])
}

/// The router's own keys.
pub fn host_keys(n: u8) -> HostKeys {
    HostKeys::derive(&[n; 32])
}

pub fn client(who: u8) -> ClientConnection {
    let mut client = connect(&provider(), &secret(who), host_keys(ROUTER).pins().hybrid).unwrap();
    client.set_buffer_limit(None);
    client
}

/// What a client wants to send now.
pub fn output(client: &mut ClientConnection) -> Vec<u8> {
    let mut out = vec![];
    while client.wants_write() {
        client.write_tls(&mut out).unwrap();
    }
    out
}

/// The line of an SSH key.
pub fn ssh(who: u8) -> String {
    use base64ct::{Base64, Encoding};
    let tls::PublicKey::Ed25519(key) = secret(who).public() else {
        unreachable!()
    };
    let kind = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
    let fields = [&kind[..], &key].concat();
    format!("ssh-ed25519 {}", Base64::encode_string(&fields))
}

/// The example with these keys, given with their names and roles, and with nothing about
/// the time and blocklists.
pub fn example_with(keys: &[(u8, &str, &str)]) -> String {
    let at = |text| EXAMPLE.find(text).unwrap();
    let telemetry = at("# Sends numbers about")..at("# Who says what time");
    let keys = keys.iter().map(|(who, name, role)| {
        let ssh = ssh(*who);
        format!("[[admin.key]]\nname = \"{name}\"\nssh = \"{ssh}\"\nrole = \"{role}\"\n")
    });
    let keys: String = keys.collect();
    [
        &EXAMPLE[..at("[[admin.key]]")],
        &keys,
        &EXAMPLE[telemetry],
        &EXAMPLE[at("# Nothing else with a private")..],
    ]
    .concat()
}

pub const KEYS: [(u8, &str, &str); 2] = [(ADMIN, "laptop", "admin"), (READER, "monitor", "read")];

pub fn document(generation: u32) -> (Vec<u8>, HashText) {
    document_with(generation, &KEYS)
}

pub fn document_with(generation: u32, keys: &[(u8, &str, &str)]) -> (Vec<u8>, HashText) {
    written(generation, &example_with(keys))
}

pub fn written(generation: u32, text: &str) -> (Vec<u8>, HashText) {
    let config = toml::from_str(text).unwrap();
    let mut out = vec![0; config::MAX_DOCUMENT];
    let len = Document::write(generation, &config, text, &mut out).unwrap();
    out.truncate(len);
    let hash = HashText(*out.last_chunk().unwrap());
    (out, hash)
}

/// Records what the server asks for.
pub struct Fake {
    pub stored: Vec<u8>,
    pub running: Vec<u8>,
    pub health: Health,
    pub refuse_apply: bool,
    pub refuse_store: bool,
    pub restored: u32,
    pub remembered: Vec<u8>,
    pub flash: Vec<String>,
    pub log: Vec<u8>,
    /// Lines that were added to the log.
    pub lines: Vec<String>,
    pub leases: usize,
    pub hosts: Vec<Report>,
    /// So many times, `host` finds none yet.
    pub silent_looks: usize,
    pub blocks: Vec<hosts::Block>,
    pub preshared: Vec<(config::Name, Vec<u8>)>,
    pub logins: Vec<(config::Name, Vec<u8>)>,
    pub tunnel_keys: Vec<(config::Name, Vec<u8>)>,
    pub router_keys: Vec<(config::Name, Vec<u8>)>,
    pub lists: Lists,
    /// What happened to them.
    pub pushes: Vec<String>,
}

impl Fake {
    fn ring(&mut self, kind: SecretKind) -> &mut Vec<(config::Name, Vec<u8>)> {
        match kind {
            SecretKind::Preshared => &mut self.preshared,
            SecretKind::Login => &mut self.logins,
            SecretKind::Tunnel => &mut self.tunnel_keys,
            SecretKind::Router => &mut self.router_keys,
        }
    }
}

impl Default for Fake {
    fn default() -> Self {
        Self {
            stored: document(1).0,
            running: document(1).0,
            health: Health {
                wan: true,
                hub: true,
                site: false,
            },
            refuse_apply: false,
            refuse_store: false,
            restored: 0,
            remembered: vec![],
            flash: vec![],
            log: b"log text".to_vec(),
            lines: vec![],
            leases: 2,
            hosts: vec![],
            silent_looks: 0,
            blocks: vec![],
            preshared: ["hub-1", "site-1"]
                .map(|n| (n.try_into().unwrap(), vec![1; 32]))
                .into(),
            logins: vec![("metrics-1".try_into().unwrap(), b"Bearer x".into())],
            tunnel_keys: vec![("a-tunnel-1".try_into().unwrap(), vec![2; 32])],
            router_keys: vec![("a-router-1".try_into().unwrap(), vec![ROUTER; 32])],
            lists: Lists {
                made: Some(1),
                categories: ["ads", "tracking"]
                    .map(|name| Category {
                        name: name.try_into().unwrap(),
                        wanted: true,
                        ..Category::default()
                    })
                    .into_iter()
                    .collect(),
                ..Lists::default()
            },
            pushes: vec![],
        }
    }
}

impl Fake {
    /// The generation that runs.
    pub fn runs(&self) -> u32 {
        Document::parse(&self.running).unwrap().generation
    }
}

impl Router for Fake {
    fn access(&mut self) -> Access {
        Access::new(&Document::parse(&self.running).unwrap().config)
    }
    fn status(&mut self) -> Status {
        Status {
            role: None,
            waiting: None,
            version: "1.0.0".parse().unwrap(),
            slot: Some(Slot::A),
            disk: Disk::Good,
            image: None,
            system_on_trial: false,
            uptime_secs: 5,
            last_reset: "power".try_into().unwrap(),
            keys: Keys {
                tunnel: None,
                curl: None,
                in_image: false,
            },
            config: ConfigStatus {
                generation: 0,
                applied_by: None,
                trial: None,
                older_form: false,
            },
            clients: Small::new(),
            health: self.health,
            wan: None,
            wan6: Some(Uplink6 {
                network: "2001:db8:aaaa:ff00::/56".parse().ok(),
                seconds_left: u32::MAX,
                router: "fe80:0:0:0:ffff:ffff:ffff:ffff".parse().ok(),
            }),
            links: Small::new(),
            lan_leases: 0,
            blocked_hosts: 0,
            hub: None,
            site: None,
            preshared: SecretNames::default(),
            logins: SecretNames::default(),
            login: None,
            log_login: None,
            tunnel_keys: SecretNames::default(),
            router_keys: SecretNames::default(),
            own_keys: config::OwnKeys::default(),
            dns_uses_hub: true,
            time: Time::default(),
            lists: self.lists.clone(),
            services: Small::new(),
            counters: Small::new(),
        }
    }
    fn health(&mut self) -> Health {
        self.health
    }
    fn log(&mut self, line: std::fmt::Arguments<'_>) {
        self.lines.push(line.to_string());
    }
    fn logs(&mut self) -> &[u8] {
        &self.log
    }
    fn logs_from(&mut self, from: u64) -> (u64, &[u8]) {
        // The first hundred bytes are gone, and a part is small.
        let at = from.clamp(100, 100 + self.log.len() as u64);
        let rest = &self.log[(at - 100) as usize..];
        (at, &rest[..rest.len().min(1000)])
    }
    fn metrics(&mut self) -> &[u8] {
        b"omnia_uptime_seconds 1\n"
    }
    fn leases(&mut self, each: &mut dyn FnMut(&Lease)) {
        for n in 0..self.leases {
            each(&Lease {
                address: (u32::MAX - n as u32).into(),
                mac: config::Mac([0xff; 6]),
                seconds_left: u32::MAX,
                name: "x".repeat(63).as_str().try_into().unwrap(),
            });
        }
    }
    fn lease_of(&mut self, mac: config::Mac) -> Option<Lease> {
        let mut found = None;
        self.leases(&mut |l| {
            if l.mac == mac {
                found = Some(l.clone());
            }
        });
        found
    }
    fn host(&mut self, n: usize) -> Option<Report> {
        if self.silent_looks > 0 {
            self.silent_looks -= 1;
            return None;
        }
        self.hosts.get(n).copied()
    }
    fn blocks(&mut self) -> Blocks {
        let mut blocks = Blocks::default();
        for b in &self.blocks {
            blocks.change(Command::Block(b.clone())).unwrap();
        }
        blocks
    }
    fn change_block(&mut self, command: Command) -> Result<bool, Refusal> {
        let mut blocks = self.blocks();
        blocks
            .change(command)
            .map_err(|_| Refusal::Block(BlockRefusal::NotBlocked))?;
        self.blocks = blocks.list().to_vec();
        Ok(!self.refuse_store)
    }
    fn generation(&mut self) -> u32 {
        Document::parse(&self.stored).unwrap().generation
    }
    fn running(&mut self) -> &[u8] {
        &self.running
    }
    fn apply(&mut self, _: &Document<'_>, bytes: &[u8], _: u16) -> Result<(), Refusal> {
        assert!(!self.remembered.is_empty());
        if self.refuse_apply {
            return Err(Refusal::NotApplied);
        }
        self.running = bytes.to_vec();
        Ok(())
    }
    fn store(&mut self) -> Result<(), Refusal> {
        if self.refuse_store {
            return Err(Refusal::Storage);
        }
        self.stored = self.running.clone();
        Ok(())
    }
    fn restore(&mut self) {
        self.restored += 1;
        self.running = self.stored.clone();
    }
    fn remember(&mut self, trial: &[u8]) {
        self.remembered = trial.to_vec();
    }
    fn remembered(&mut self) -> Option<Small<u8, SAVED>> {
        let on_trial = self.running != self.stored;
        on_trial.then(|| Small::from_slice(&self.remembered).unwrap())
    }
    fn secrets(&mut self, kind: SecretKind) -> SecretNames {
        SecretNames {
            stored: self.ring(kind).iter().map(|(n, _)| n.clone()).collect(),
            damaged: false,
        }
    }
    fn identity(&mut self) -> Option<HostKeys> {
        let document = Document::parse(&self.running).unwrap();
        let [_, name] = document.config.own_keys();
        let key = self.router_keys.iter().find(|(n, _)| Some(n) == name);
        Some(match key {
            Some((_, key)) => HostKeys::derive(key[..].try_into().unwrap()),
            None => host_keys(ROUTER),
        })
    }
    fn change_secret(
        &mut self,
        kind: SecretKind,
        change: SecretChange,
        check: bool,
    ) -> Result<bool, Refusal> {
        let ring = self.ring(kind);
        match change {
            SecretChange::Add { name, secret }
                if ring.iter().any(|(n, s)| n == name && s == secret) =>
            {
                return Ok(false);
            }
            // The real rules are in the kernel.
            SecretChange::Add { name, .. } if ring.iter().any(|(n, _)| n == name) => {
                return Err(Refusal::Secret(kind, SecretRefusal::Exists));
            }
            _ if check => {}
            SecretChange::Add { name, secret } => {
                ring.push((name.try_into().unwrap(), secret.to_vec()));
            }
            SecretChange::Remove { name } => ring.retain(|(n, _)| n != name),
            SecretChange::DiscardDamaged => {
                return Err(Refusal::Secret(kind, SecretRefusal::NotDamaged));
            }
        }
        Ok(true)
    }
    fn flash_begin(&mut self, header: &Block, allow_older: bool) -> Result<(), Refusal> {
        if header != &[7; 512] {
            return Err(Refusal::Image(Reject::WrongSignature));
        }
        self.flash.push(format!("begin {allow_older}"));
        Ok(())
    }
    fn flash_data(&mut self, data: &[u8]) -> Result<(), Refusal> {
        if data.starts_with(b"bad") {
            return Err(Refusal::Image(Reject::WrongPayload));
        }
        self.flash.push(format!("data {}", data.len()));
        Ok(())
    }
    fn flash_finish(&mut self) -> Result<(), Refusal> {
        self.flash.push("finish".into());
        Ok(())
    }
    fn flash_confirm(&mut self) -> Result<(), Refusal> {
        self.flash.push("confirm".into());
        Ok(())
    }
    fn flash_discard(&mut self) -> Result<bool, Refusal> {
        self.flash.push("discard".into());
        Ok(true)
    }
    fn lists(&mut self) -> Lists {
        self.lists.clone()
    }
    /// Everything is in both categories, and the first is blocked.
    fn listed(&mut self, _: &Subject) -> (u8, u8) {
        (3, 1)
    }
    fn longest_off(&mut self) -> u32 {
        7 * 86_400
    }

    fn switch_lists(&mut self, category: Option<u8>, seconds: u32) -> Result<(), Refusal> {
        for (n, c) in (0..).zip(&mut self.lists.categories) {
            if category.is_none_or(|wanted| wanted == n) {
                c.off_seconds = seconds;
            }
        }
        Ok(())
    }
    fn lists_begin(&mut self, header: &Block, sender: Sender) -> Result<(), Refusal> {
        if header != &[7; 512] {
            return Err(Refusal::Lists(ListsRefusal::NotLists));
        }
        self.pushes.push(format!("begin {sender:?}"));
        Ok(())
    }
    fn lists_data(&mut self, data: &[u8]) -> Result<(), Refusal> {
        self.pushes.push(format!("data {}", data.len()));
        Ok(())
    }
    fn lists_finish(&mut self) -> Result<(), Refusal> {
        self.pushes.push("finish".into());
        self.lists.arrival = Arrival::Checking;
        Ok(())
    }
}
