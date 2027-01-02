//! Samples on their way to a server that answers anything, on a line that loses, doubles
//! and delays, with somebody who sends packets in the server's name. Some of it over TLS,
//! with a server that may send damaged records.
use std::io::{Read, Write};
use std::net::SocketAddrV4;
use std::sync::{Arc, OnceLock};

use ::rustls::server::ResolvesServerCert;
use ::rustls::sign::{CertifiedKey, SingleCertAndKey};
use ::rustls::{ServerConfig, ServerConnection, version};
use ::tcp::{Id, Io, Stack};
use ::telemetry::{Event, Failure, Push, Server, Tls};
use ::webtls::Trust;
use ::webtls::testing::TestAuthority;
use ::wire::checksum;
use ::wire::ipv4::{Header, Ipv4};
use ::wire::proto;
use ::wire::tcp::{Tcp, flags};

use crate::input::{Input, random};
use crate::tcp::with_source;

const SERVER: [u8; 4] = [10, 0, 0, 1];
const ROUTER: [u8; 4] = [10, 0, 0, 2];
const PORT: u16 = 8428;
/// Few, so that they come around.
const PORTS: std::ops::RangeInclusive<u16> = 15_000..=15_099;
const PATH: &str = "/write";
const HOST: &str = "metrics.example.org";
const LOGIN: &str = "Bearer secret";
/// The time of day at the start.
const DAY: u64 = 1_797_750_000;
const GOOD: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
/// Another one that says it has no body, as VictoriaLogs does.
const EMPTY: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 0";
/// The service gives up after this time.
const PATIENCE: u64 = 10_000;

fn noise(out: &mut [u8]) {
    out.fill(7);
}

/// A server that the router trusts, and what the router has to know for that.
fn secure() -> &'static (Arc<ServerConfig>, Vec<u8>) {
    static SERVER: OnceLock<(Arc<ServerConfig>, Vec<u8>)> = OnceLock::new();
    SERVER.get_or_init(|| {
        let (secret, authority) = ([0x55; 32], TestAuthority::new(1));
        let chain = authority.chain(HOST, &secret, &(DAY - 1000..DAY + (1 << 28)));
        let key = Arc::new(::tls::PrivateKey::p256(&secret).unwrap());
        let own = SingleCertAndKey::from(CertifiedKey::new(chain, key));
        let own: Arc<dyn ResolvesServerCert> = Arc::new(own);
        let mut config = ServerConfig::builder_with_provider(::webtls::provider(noise))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(own);
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        (Arc::new(config), authority.root().to_vec())
    })
}

/// The server's side of a connection.
#[derive(Default)]
struct Session {
    tls: Option<ServerConnection>,
    /// What came in, and is not answered.
    request: Vec<u8>,
    /// What still has to go out.
    waiting: Vec<u8>,
    /// The samples that the router sends here, one after the other.
    samples: Vec<usize>,
    /// How many of them have their answer.
    answered: usize,
    /// The answer to the next one, and how much of it was said.
    answer: Option<(Vec<u8>, usize)>,
    /// The last complete answer.
    last: Vec<u8>,
}

impl Session {
    fn take(&mut self, mut bytes: &[u8]) {
        let Some(tls) = &mut self.tls else {
            self.request.extend(bytes);
            return;
        };
        while !bytes.is_empty() && tls.read_tls(&mut bytes).is_ok_and(|n| n > 0) {
            if tls.process_new_packets().is_err() {
                return;
            }
            let _ = tls.reader().read_to_end(&mut self.request);
        }
    }

    fn say(&mut self, text: &[u8]) {
        match &mut self.tls {
            // After an alert from the router the connection is closed, and that is fine.
            Some(tls) => {
                let _ = tls.writer().write_all(text);
            }
            None => self.waiting.extend(text),
        }
    }
}

struct Line {
    out: Vec<Vec<u8>>,
    random: u32,
    /// The port and number that the last connection began with, for the router's side.
    began: Option<(u16, u32)>,
    /// The next number and the one acknowledged, as last sent by the router.
    seen: (u32, u32),
    is_router: bool,
    is_secure: bool,
}

impl Io for Line {
    fn send(&mut self, packet: &[u8]) {
        let p = Ipv4::parse(packet).expect("a valid packet");
        let t = Tcp::parse(p.payload()).expect("a valid segment");
        assert!(p.checksum_ok() && packet.len() <= 1500);
        if self.is_router {
            assert_eq!((p.dst(), t.dst_port()), (SERVER.into(), PORT), "to another");
            // The kernel lets nothing in for other ports, so a reset does no harm.
            let clear = |text: &[u8]| t.payload().windows(text.len()).any(|w| w == text);
            assert!(
                !self.is_secure || !clear(b"POST") && !clear(LOGIN.as_bytes()),
                "everybody can read this"
            );
            let refuses = t.flags() & flags::RST != 0;
            assert!(refuses || PORTS.contains(&t.src_port()), "another port");
            if t.flags() & flags::SYN != 0 {
                self.began = Some((t.src_port(), t.seq()));
            }
            let more = t.payload().len() as u32 + u32::from(t.flags() & 3 != 0);
            self.seen = (t.seq().wrapping_add(more), t.ack());
        }
        self.out.push(packet.to_vec());
    }

    fn random(&mut self) -> u32 {
        self.random = self
            .random
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        self.random
    }
}

/// What one answer means, read in another way than the service does.
fn meaning(answer: &[u8]) -> Option<Event> {
    let start = b"HTTP/1.";
    let begin = &answer[..answer.len().min(start.len())];
    if !start.starts_with(begin) {
        return Some(Err(Failure::NotHttp));
    }
    let line = answer.get(..13)?;
    let good = line[7].is_ascii_digit() && line[8] == b' ' && b" \r".contains(&line[12]);
    let code = std::str::from_utf8(&line[9..12]).ok();
    let code = code.filter(|c| good && c.bytes().all(|b| b.is_ascii_digit()));
    Some(match code.map(|c| c.parse::<u16>().unwrap()) {
        Some(200..300) => Ok(()),
        Some(n @ 100..) => Err(Failure::Refused(n)),
        _ => Err(Failure::NotHttp),
    })
}

fn content(sample: usize, len: usize) -> impl Iterator<Item = u8> {
    (0..len).map(move |i| (i % 251) as u8 ^ sample as u8)
}

struct Bench<'a> {
    push: Box<Push<'a>>,
    other: Box<Stack<8, 60_000, 1000>>,
    /// The router's side and the server's.
    io: [Line; 2],
    /// Whether it is for the server.
    line: Vec<(bool, Vec<u8>)>,
    now: u64,
    /// The length of each sample so far, and when it was made.
    made: Vec<(usize, u64)>,
    events: usize,
    last: Option<Event>,
    /// One for each connection of the router. It uses the last one.
    sessions: Vec<Session>,
    /// Which session a port and first number stand for.
    began: Vec<(u16, u32, usize)>,
    /// Whose connections the server has. It can still have one when, a hundred connections
    /// later, another uses its port.
    owners: Vec<(Id, usize)>,
    /// Somebody has sent packets in the server's name, or the server damaged ones.
    forged: bool,
    /// The server leaves it to the router to end a connection.
    stays: bool,
    /// Samples are so rare that the router says that it will end it.
    closes: bool,
}

impl Bench<'_> {
    fn collect(&mut self) {
        for (n, io) in self.io.iter_mut().enumerate() {
            let packets = io.out.drain(..).map(|p| (n == 0, with_source(p, ROUTER)));
            self.line.extend(packets);
        }
    }

    fn deliver(&mut self, (to_server, p): (bool, Vec<u8>)) {
        if to_server {
            self.other.receive(self.now, &p, Some(1), &mut self.io[1]);
            let open = self.connections();
            self.owners.retain(|(id, _)| open.contains(id));
            for id in open {
                if !self.owners.iter().any(|(known, _)| *known == id) {
                    // It can have waited for this packet since the port was used before.
                    let port = self.other.remote(id).unwrap().port();
                    let seq = Tcp::parse(Ipv4::parse(&p).unwrap().payload())
                        .unwrap()
                        .seq();
                    let same = self.began.iter().filter(|b| b.0 == port);
                    let owner = same.min_by_key(|b| seq.wrapping_sub(b.1)).unwrap();
                    self.owners.push((id, owner.2));
                }
            }
        } else {
            self.push.receive(self.now, &p, &mut self.io[0]);
        }
        self.collect();
    }

    fn poll(&mut self, len: usize) {
        for round in 0.. {
            assert!(round < 4, "it does not settle");
            let before = self.made.len();
            let (made, now) = (&mut self.made, self.now);
            let make = |out: &mut [u8]| {
                if len == 0 {
                    return 0; // then nothing is sent
                }
                made.push((len, now));
                let to = out.iter_mut().zip(content(made.len() - 1, len));
                to.for_each(|(o, b)| *o = b);
                len
            };
            self.io[0].began = None;
            let time_s = Some(DAY + self.now / 1000);
            let event = self.push.poll(self.now, time_s, make, &mut self.io[0]);
            assert!(self.made.len() <= before + 1);
            if let Some(event) = event {
                self.events += 1;
                self.last = Some(event);
                self.check(event);
            }
            // Not if it only repeats its first packet.
            let last = self.began.last().map(|b| (b.0, b.1));
            let new = self.io[0].began.filter(|b| Some(*b) != last);
            if self.made.len() > before || new.is_some() {
                self.assign(new);
            }
            // One end for each sample, except for the one on its way.
            let open = self.made.len() - self.events;
            assert!(open <= 1, "a sample has no end");
            if open == 1 {
                let age = self.now - self.made.last().unwrap().1;
                assert!(age < PATIENCE, "an old one is still on its way");
            }
            self.collect();
            if self.push.deadline() > self.now {
                return;
            }
        }
    }

    /// The last sample goes over the last connection, which may have carried others.
    fn assign(&mut self, new: Option<(u16, u32)>) {
        if let Some((port, seq)) = new {
            self.began.push((port, seq, self.sessions.len()));
            let tls = self.io[0].is_secure;
            self.sessions.push(Session {
                tls: tls.then(|| ServerConnection::new(secure().0.clone()).unwrap()),
                ..Session::default()
            });
        }
        let Some(session) = self.sessions.last_mut() else {
            return;
        };
        if new.is_none() && !self.forged {
            // The server may have answered before it had all of the sample.
            let early = session
                .answer
                .as_ref()
                .filter(|(text, sent)| *sent == text.len());
            let last = early.map_or(&session.last, |(text, _)| text);
            assert!(
                (last.starts_with(b"HTTP/1.1 204") || last.starts_with(EMPTY))
                    && last.ends_with(b"\r\n\r\n"),
                "nobody knows where the next answer begins"
            );
        }
        session.samples.push(self.made.len() - 1);
    }

    fn check(&self, event: Event) {
        if self.forged || matches!(event, Err(Failure::Closed | Failure::Silent)) {
            return;
        }
        let session = self.sessions.last().unwrap();
        // It may be complete, and was then put away.
        let answer = match &session.answer {
            Some((text, sent)) => {
                assert!(*sent > 0, "nobody has said that");
                text
            }
            None => &session.last,
        };
        assert_eq!(Some(event), meaning(answer));
    }

    /// The server reads what is there, and says some more of its answer. If `early`, it does
    /// so before it has the whole request.
    fn serve(
        &mut self,
        id: Id,
        answer: impl FnOnce() -> Vec<u8>,
        early: bool,
        most: usize,
        damage: impl FnOnce(&mut Vec<u8>),
    ) {
        let owner = self.owners.iter().find(|(known, _)| *known == id);
        let session = &mut self.sessions[owner.unwrap().1];
        let io = &mut self.io[1];
        session.take(self.other.received(id));
        self.other.consume(id, usize::MAX, io);
        let head = |len: usize| match &session.tls {
            None => format!(
                "POST {PATH} HTTP/1.1\r\nHost: 10.0.0.1:{PORT}\r\n\
                 Content-Type: text/plain; charset=utf-8\r\nContent-Length: {len}\r\n"
            ),
            Some(_) => format!(
                "POST {PATH} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\nAuthorization: {LOGIN}\r\n\
                 Content-Type: text/plain; charset=utf-8\r\nContent-Length: {len}\r\n"
            ),
        };
        let end = match self.closes {
            true => "Connection: close\r\n\r\n",
            false => "\r\n",
        };
        let mut stream = vec![];
        let mut first = usize::MAX;
        for sample in &session.samples[session.answered..] {
            let len = self.made[*sample].0;
            stream.extend((head(len) + end).into_bytes());
            stream.extend(content(*sample, len));
            first = first.min(stream.len());
        }
        let got = &session.request;
        assert!(self.forged || stream.starts_with(got), "not what was made");
        let whole = got.len() >= first;
        let mut close = false;
        // A server with TLS cannot say anything before the handshake.
        let ready = session.tls.as_ref().is_none_or(|t| !t.is_handshaking());
        if ready && (whole || early && first != usize::MAX) {
            let (text, sent) = session.answer.get_or_insert_with(|| (answer(), 0));
            let part = text[*sent..]
                .iter()
                .take(most)
                .copied()
                .collect::<Vec<u8>>();
            *sent += part.len();
            let ended = *sent == text.len();
            session.say(&part);
            close = ended && !self.stays;
            if ended && whole {
                session.request.drain(..first);
                session.answered += 1;
                session.last = session.answer.take().unwrap().0;
            }
        }
        while let Some(tls) = session.tls.as_mut().filter(|t| t.wants_write()) {
            let mut records = vec![];
            tls.write_tls(&mut records).unwrap();
            session.waiting.extend(records);
        }
        damage(&mut session.waiting);
        let part = session.waiting.len().min(self.other.room(id));
        if part > 0 && self.other.send(id, self.now, &session.waiting[..part], io) {
            session.waiting.drain(..part);
        }
        if close && session.waiting.is_empty() {
            self.other.close(id, self.now, io);
        }
        self.collect();
    }

    fn connections(&self) -> Vec<Id> {
        (0..8).filter_map(|n| self.other.at(n)).collect()
    }

    /// A packet that the server has not sent.
    fn forge(&mut self, i: &mut Input) {
        self.forged = true;
        let (theirs, ours) = self.io[0].seen;
        let near = [0i32, 0, 0, 0, 1, -1, 511, 513, 5000];
        let kind = i.pick(&[
            flags::ACK,
            flags::ACK,
            flags::ACK | flags::FIN,
            flags::SYN | flags::ACK,
            flags::RST,
            flags::RST | flags::ACK,
            flags::SYN,
        ]);
        let port = self.began.iter().map(|b| b.0).max().unwrap_or(15_000);
        let mut t = vec![0; 20];
        t[..2].copy_from_slice(&PORT.to_be_bytes());
        t[2..4].copy_from_slice(&port.wrapping_sub(u16::from(i.u8() / 100)).to_be_bytes());
        t[4..8].copy_from_slice(&ours.wrapping_add_signed(i.pick(&near)).to_be_bytes());
        t[8..12].copy_from_slice(&theirs.wrapping_add_signed(i.pick(&near)).to_be_bytes());
        (t[12], t[13]) = (5 << 4, kind);
        t[14..16].copy_from_slice(&i.pick(&[65535u16, 1000, 1, 0]).to_be_bytes());
        t.extend(i.pick(&[&b""[..], GOOD, b"HTTP/1.1 ", b"x", &[7; 600]]));
        i.damage(&mut t);
        if t.len() >= 20 {
            // The kernel passes on only what is from the server's port.
            t[..2].copy_from_slice(&PORT.to_be_bytes());
            t[16..18].fill(0);
            let sum = checksum::transport(SERVER.into(), ROUTER.into(), proto::TCP, &t);
            t[16..18].copy_from_slice(&sum.to_be_bytes());
        }
        let mut p = vec![0; 20];
        p.extend(&t);
        let header = Header::new(SERVER.into(), ROUTER.into(), proto::TCP);
        header.write(&mut p, t.len()).unwrap();
        self.deliver((false, p));
    }
}

fn answer(i: &mut Input) -> Vec<u8> {
    let mut text = i
        .pick(&[
            GOOD,
            GOOD,
            GOOD,
            b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\ncontent-length: 05\r\n\r\nhello",
            b"HTTP/1.1 401 Unauthorized\r\n\r\n",
            b"HTTP/1.1 302\r\n",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
            b"HTTP/2 204 ............",
            b"220 mail ESMTP\r\n",
            b"HTTP/1.1 20",
            b"HTTP/1.1 020 OK\r\n\r\n",
            b"HTTP/1.x 204 No Content\r\n\r\n",
            b"HTTP/1.1 2040 No Content\r\n\r\n",
            b"",
        ])
        .to_vec();
    if i.u8() < 60 {
        let at = i.below(16);
        let new = i.pick(b" \r\n09a/:.\xff\0-");
        if let Some(b) = text.get_mut(at) {
            *b = new;
        }
    }
    i.damage(&mut text);
    text
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let line = |is_router, random| Line {
        out: vec![],
        random,
        began: None,
        seen: (0, 0),
        is_router,
        is_secure: false,
    };
    let mut io = [line(true, i.u32() | 1), line(false, 77)];
    let mode = i.u8();
    let (stays, is_secure) = (mode & 1 != 0, mode & 6 == 6);
    io[0].is_secure = is_secure;
    let interval = i.pick(&[5_000, 15_000, 7_001, 3_600_000]);
    let server = Server {
        address: SocketAddrV4::new(SERVER.into(), PORT),
        path: PATH,
        interval_ms: interval,
        content: "text/plain; charset=utf-8",
        patient: mode & 24 == 24,
        tls: is_secure.then(|| Tls {
            provider: ::webtls::provider(noise),
            name: HOST,
            trust: Trust::Root(secure().1.clone()),
            login: LOGIN,
        }),
    };
    let mut memory = vec![0; 40_000];
    let start = 1000;
    let push = Push::new(server, PORTS, &mut memory, start, &mut io[0]);
    assert!(push.deadline() <= start + interval);
    let mut b = Bench {
        push: Box::new(push),
        other: Box::new(Stack::new()),
        io,
        line: vec![],
        now: start,
        made: vec![],
        events: 0,
        last: None,
        sessions: vec![],
        began: vec![],
        owners: vec![],
        forged: false,
        stays,
        closes: interval > 60_000,
    };
    while !i.is_empty() {
        let op = i.u8();
        let which = usize::from(op >> 5);
        match op % 32 {
            0..12 if !b.line.is_empty() => {
                let at = if op % 32 < 9 { 0 } else { which % b.line.len() };
                let packet = b.line.remove(at);
                b.deliver(packet);
            }
            12 | 13 if !b.line.is_empty() => _ = b.line.remove(which % b.line.len()),
            14 if !b.line.is_empty() => {
                let packet = b.line[which % b.line.len()].clone();
                b.deliver(packet);
            }
            15..18 => b.now += u64::from(i.u8()) * 8,
            18 => b.now += u64::from(i.u16()),
            19..23 => {
                // On time.
                b.now = b.push.deadline().max(b.now);
                let len = usize::from(i.u8()) * 150;
                b.poll(len);
            }
            23 | 24 => b.poll(usize::from(i.u8())),
            25..29 => {
                let all = b.connections();
                if let Some(id) = all.get(which % all.len().max(1)) {
                    let (early, most) = (i.u8() < 40, usize::from(i.u8()));
                    let damaged = i.u8() > 230 && b.io[0].is_secure;
                    b.forged |= damaged;
                    let mut other = Input(&data[data.len() / 2..]);
                    let damage = |bytes: &mut Vec<u8>| {
                        if damaged {
                            other.damage(bytes);
                        }
                    };
                    b.serve(*id, || answer(&mut i), early, most, damage);
                }
            }
            29 => {
                let all = b.connections();
                if let Some(id) = all.get(which % all.len().max(1)) {
                    b.other.abort(*id, &mut b.io[1]);
                    b.collect();
                }
            }
            30 => {
                b.other.poll(b.now, &mut b.io[1]);
                b.collect();
            }
            _ if op > 128 => b.forge(&mut i),
            _ => b.line.clear(),
        }
        b.line.truncate(300);
    }
    // The line is good now, and so is the server. After some time all samples arrive.
    let end = b.now + 8 * interval.max(PATIENCE);
    let mut good = 0;
    while b.now < end {
        let events = b.events;
        // Ends that were lost would otherwise use up the places for one address.
        for id in b.connections() {
            let last = b.other.last_receive_ms(id).unwrap();
            if b.now - last > 15_000 {
                b.other.abort(id, &mut b.io[1]);
                b.collect();
            }
        }
        b.other.poll(b.now, &mut b.io[1]);
        b.poll(5000);
        for _ in 0..1000 {
            b.collect();
            if b.line.is_empty() {
                break;
            }
            let packet = b.line.remove(0);
            b.deliver(packet);
            for id in b.connections() {
                b.serve(id, || GOOD.to_vec(), false, 1000, |_| ());
            }
        }
        b.poll(5000);
        if b.events > events {
            good = if b.last == Some(Ok(())) { good + 1 } else { 0 };
        }
        let next = b.other.deadline().unwrap_or(end).min(b.push.deadline());
        b.now = next.max(b.now + 1);
    }
    assert!(good >= 2, "it does not recover: {:?}", b.last);
    let open = b.connections().len();
    assert!(open <= 3, "{open} connections were not closed");
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = random(100, 300);
    // Without anything to disturb them.
    for n in 0..56 {
        let mode = n / 14 * 2 + (n & 1);
        let mut s = vec![1, 2, 3, 4, mode, 0, 19, 0, 19, 40];
        for _ in 0..8 {
            s.extend([
                0,
                0,
                0,
                0,
                0,
                0,
                25,
                100,
                200,
                0,
                n % 14,
                100,
                0,
                0,
                0,
                0,
                24,
                0,
            ]);
        }
        all.push(s);
    }
    all
}
