//! Two or more routers on a simulated network, in simulated time.
#![allow(dead_code)]
use aead::Portable;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use wg::*;

pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        // SplitMix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

impl Random for Rng {
    fn fill(&mut self, out: &mut [u8]) {
        out.fill_with(|| self.next() as u8);
    }
}

pub type Data = DataPath<Portable, 2, 4>;

pub fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// An IPv4 packet from site `from` to site `to` that carries `id`.
pub fn packet(from: u8, to: u8, id: u64, len: usize) -> Vec<u8> {
    let len = len.max(28);
    let mut p = vec![0x5a; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[12..16].copy_from_slice(&[10, from, 0, 1]);
    p[16..20].copy_from_slice(&[10, to, 0, 1]);
    p[20..28].copy_from_slice(&id.to_le_bytes());
    p
}

pub fn packet_id(p: &[u8]) -> u64 {
    u64::from_le_bytes(p[20..28].try_into().unwrap())
}

pub struct Node {
    pub site: u8,
    pub address: SocketAddr,
    /// Another one, of the other kind.
    pub second: Option<SocketAddr>,
    pub clock_offset: i64,
    /// `None` while the tunnel process is dead.
    pub control: Option<Handshaker<2>>,
    pub data: Data,
    /// Persistent storage.
    pub mark: u64,
    pub got: Vec<Vec<u8>>,
    pub sent_handshakes: usize,
    pub sent_keepalives: usize,
    pub dropped: Vec<Dropped>,
    pub open_errors: Vec<OpenError>,
    secret: [u8; 32],
    peer_key: PublicKey,
    psk: [u8; 32],
}

pub struct Setup {
    pub keepalive: u16,
    pub knows_endpoint: [bool; 2],
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            keepalive: 0,
            knows_endpoint: [true; 2],
        }
    }
}

impl Node {
    /// Where a packet for `to` comes from.
    fn source(&self, to: SocketAddr) -> SocketAddr {
        let second = self.second.filter(|a| a.is_ipv4() == to.is_ipv4());
        second.unwrap_or(self.address)
    }

    fn now(&self, time: u64) -> u64 {
        time.saturating_add_signed(self.clock_offset)
    }

    /// Starts the tunnel process, as the supervisor would after a crash.
    pub fn start_control(&mut self, time: u64) {
        let now = self.now(time);
        let mut control = Handshaker::new(
            SecretKey::from_bytes(self.secret),
            Timestamps::new(now, self.mark),
            [PeerIdentity {
                public_key: self.peer_key,
                preshared_key: Some(Secret::from_bytes(self.psk)),
                endpoint: None,
            }],
        )
        .ok()
        .unwrap();
        control.report(now, &self.data.report(now, 0).unwrap());
        self.control = Some(control);
    }
}

pub struct InFlight {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub bytes: Vec<u8>,
}

pub struct Net {
    pub time: u64,
    pub rng: Rng,
    pub nodes: Vec<Node>,
    queue: BTreeMap<(u64, u64), InFlight>,
    seq: u64,
    pub loss: u64,
    /// Nothing gets from the one to the other.
    pub broken: Option<(SocketAddr, SocketAddr)>,
    pub duplicate: u64,
    pub delay: (u64, u64),
    /// Everything ever sent, for replays.
    pub log: Vec<InFlight>,
    pub keep_log: bool,
    next_id: u64,
}

impl Net {
    pub fn new(seed: u64, setup: Setup) -> Self {
        let mut rng = Rng(seed);
        let secrets: [[u8; 32]; 2] = std::array::from_fn(|_| {
            let mut k = [0; 32];
            rng.fill(&mut k);
            k
        });
        let mut psk = [0; 32];
        rng.fill(&mut psk);
        // One of each kind, so that all tests have both.
        let addresses = [addr("198.51.100.1:51820"), addr("[2001:db8::2]:51820")];
        let nodes = (0..2usize)
            .map(|i| {
                let other = 1 - i;
                let allowed = [Cidr::new(Ipv4Addr::new(10, other as u8, 0, 0), 16)];
                let endpoint = setup.knows_endpoint[i].then_some(addresses[other]);
                let routes = PeerRoutes {
                    allowed: &allowed,
                    allowed6: &[],
                    endpoint,
                    persistent_keepalive: setup.keepalive,
                };
                let mut node = Node {
                    site: i as u8,
                    address: addresses[i],
                    second: None,
                    clock_offset: 0,
                    control: None,
                    data: Data::new(Portable, 1420, &[routes]).unwrap(),
                    mark: 1_700_000_000,
                    got: vec![],
                    sent_handshakes: 0,
                    sent_keepalives: 0,
                    dropped: vec![],
                    open_errors: vec![],
                    secret: secrets[i],
                    peer_key: SecretKey::from_bytes(secrets[other]).public(),
                    psk,
                };
                node.start_control(1000);
                node
            })
            .collect();
        Self {
            time: 1000,
            rng,
            nodes,
            queue: BTreeMap::new(),
            seq: 0,
            loss: 0,
            broken: None,
            duplicate: 0,
            delay: (5, 6),
            log: vec![],
            keep_log: false,
            next_id: 1,
        }
    }

    pub fn transmit(&mut self, from: SocketAddr, to: SocketAddr, bytes: &[u8]) {
        if self.keep_log {
            self.log.push(InFlight {
                from,
                to,
                bytes: bytes.to_vec(),
            });
        }
        if self.broken == Some((from, to)) || self.rng.chance(self.loss) {
            return;
        }
        let copies = 1 + u64::from(self.rng.chance(self.duplicate));
        for _ in 0..copies {
            let (low, high) = self.delay;
            let at = self.time + low + self.rng.below(high - low);
            self.seq += 1;
            let p = InFlight {
                from,
                to,
                bytes: bytes.to_vec(),
            };
            self.queue.insert((at, self.seq), p);
        }
    }

    /// Everything crosses the boundary as bytes.
    fn apply(&mut self, i: usize, command: Command) {
        let node = &self.nodes[i];
        let command = Command::decode(&command.encode()).unwrap();
        node.data.apply(node.now(self.time), &command).unwrap();
    }

    pub fn deliver(&mut self, i: usize, from: SocketAddr, mut bytes: Vec<u8>) {
        let node = &mut self.nodes[i];
        let now = node.now(self.time);
        if bytes.first() == Some(&4) {
            match node.data.open(now, from, &mut bytes) {
                Ok(o) if o.packet.is_empty() => {}
                Ok(o) => node.got.push(bytes[o.packet].to_vec()),
                Err(e) => node.open_errors.push(e),
            }
            return;
        }
        let Some(control) = &mut node.control else {
            return;
        };
        let mut out = [0; HANDSHAKE_MAX];
        match control.receive(now, from, &bytes, &mut self.rng, &mut out) {
            Ok(reply) => {
                let source = reply.send.map(|(to, _)| node.source(to));
                if let Some(command) = reply.command {
                    self.apply(i, command);
                    self.poll_data(i);
                }
                if let Some((to, n)) = reply.send {
                    self.transmit(source.unwrap(), to, &out[..n]);
                }
            }
            Err(e) => node.dropped.push(e),
        }
    }

    fn poll_data(&mut self, i: usize) {
        let node = &mut self.nodes[i];
        let now = node.now(self.time);
        let due = node.data.poll(now, 0);
        if let (Some(report), Some(control)) = (due.report, &mut node.control) {
            control.report(now, &PeerReport::decode(&report.encode()).unwrap());
        }
        if due.keepalive {
            let mut buf = [0; DATA_OVERHEAD];
            if let Ok(s) = node.data.seal(now, 0, &mut buf, 0) {
                node.sent_keepalives += 1;
                let from = node.source(s.to);
                self.transmit(from, s.to, &buf[..s.len]);
            }
        }
    }

    fn poll_control(&mut self, i: usize) {
        for _ in 0..4 {
            let node = &mut self.nodes[i];
            let now = node.now(self.time);
            let Some(control) = &mut node.control else {
                return;
            };
            if let Some(mark) = control.timestamps().mark_due(now) {
                node.mark = mark;
                control.timestamps().mark_stored(mark);
            }
            let mut out = [0; HANDSHAKE_MAX];
            let Some((to, n)) = control.poll(now, &mut self.rng, &mut out) else {
                return;
            };
            node.sent_handshakes += 1;
            let from = node.source(to);
            self.transmit(from, to, &out[..n]);
        }
        panic!("poll never stops");
    }

    /// Sends one packet from node `i` and returns its number if it was sealed.
    pub fn send(&mut self, i: usize, len: usize) -> Option<u64> {
        let id = self.next_id;
        self.next_id += 1;
        let p = packet(i as u8, 1 - i as u8, id, len);
        let node = &self.nodes[i];
        let peer = node
            .data
            .route(Ipv4Addr::new(10, 1 - i as u8, 0, 1).into())
            .unwrap();
        let mut buf = vec![0xee; node.data.sealed_len(p.len())];
        buf[HEADER_LEN..HEADER_LEN + p.len()].copy_from_slice(&p);
        let s = node
            .data
            .seal(node.now(self.time), peer, &mut buf, p.len())
            .ok()?;
        let from = node.source(s.to);
        self.transmit(from, s.to, &buf[..s.len]);
        Some(id)
    }

    /// Runs for `ms`, in steps of `step` ms, calling `each` once per step.
    pub fn run_with(&mut self, ms: u64, step: u64, mut each: impl FnMut(&mut Self)) {
        let end = self.time + ms;
        while self.time < end {
            self.time += step;
            while let Some(entry) = self.queue.first_entry() {
                if entry.key().0 > self.time {
                    break;
                }
                let p = entry.remove();
                let target = self
                    .nodes
                    .iter()
                    .position(|n| n.address == p.to || n.second == Some(p.to));
                if let Some(i) = target {
                    self.deliver(i, p.from, p.bytes);
                }
            }
            for i in 0..self.nodes.len() {
                self.poll_data(i);
                self.poll_control(i);
            }
            each(self);
        }
    }

    pub fn run(&mut self, ms: u64) {
        self.run_with(ms, 10, |_| {});
    }

    /// Sends one packet each way after the tunnel had time to come up.
    pub fn connect(&mut self) {
        self.send(0, 100);
        self.run(1000);
        self.expect_flow();
    }

    /// Both directions work right now.
    pub fn expect_flow(&mut self) {
        for i in 0..2 {
            let id = self.send(i, 200).expect("no session");
            self.run(300);
            // Earlier packets may still arrive after this one.
            let want = packet(i as u8, 1 - i as u8, id, 200);
            let recent = self.nodes[1 - i].got.iter().rev().take(10);
            assert!(recent.into_iter().any(|p| *p == want), "nothing arrived");
        }
    }

    pub fn session_age(&self, i: usize) -> Option<u64> {
        let node = &self.nodes[i];
        node.data.report(node.now(self.time), 0)?.session_age
    }

    /// No packet arrived twice at any node.
    pub fn assert_no_repeats(&self) {
        for n in &self.nodes {
            let mut ids: Vec<u64> = n.got.iter().map(|p| packet_id(p)).collect();
            let count = ids.len();
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), count, "a packet was delivered twice");
        }
    }
}
