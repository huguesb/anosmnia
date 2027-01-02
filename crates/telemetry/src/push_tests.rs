//! Samples on their way to servers of all kinds, over a line that may lose packets.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::SocketAddrV4;
use std::sync::Arc;

use rustls::server::ResolvesServerCert;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ServerConfig, ServerConnection, version};
use tcp::{Io, Stack};
use webtls::testing::TestAuthority;
use webtls::{Trust, Untrusted};

use super::*;
use crate::push::{NotHttp, status};

#[test]
fn only_the_status_of_an_answer_counts() {
    let good: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
    for len in 0..good.len() {
        let wanted = if len < 13 { Ok(None) } else { Ok(Some(204)) };
        assert_eq!(status(&good[..len]), wanted, "{len}");
    }
    assert_eq!(status(b"HTTP/1.0 400\r\n"), Ok(Some(400)));
    for bad in [
        &b"SSH-2.0-OpenSSH"[..],
        b"H\0",
        b"HTTP/2 204 ..........",
        b"HTTP/1.1 2040 ......",
        b"HTTP/1.1 0204 ......",
        b"HTTP/1.1 -04 ......",
        b"HTTP/1.1  204 .....",
        b"HTTP/1.1 \xff\xff\xff ....",
    ] {
        assert_eq!(status(bad), Err(NotHttp), "{bad:?}");
    }
    let mut random = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..20_000 {
        let mut bytes = good.to_vec();
        for _ in 0..3 {
            random = random.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            let at = (random >> 40) as usize % bytes.len();
            bytes[at] = (random >> 56) as u8;
        }
        if let Ok(Some(status)) = status(&bytes) {
            assert!((100..1000).contains(&status));
        }
    }
}

struct Wire {
    out: Vec<Vec<u8>>,
    random: u64,
}

impl Io for Wire {
    fn send(&mut self, packet: &[u8]) {
        self.out.push(packet.to_vec());
    }
    fn random(&mut self) -> u32 {
        self.random = self
            .random
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(11);
        (self.random >> 32) as u32
    }
}

/// What the router does: replaces the source 0.0.0.0.
fn with_source(mut p: Vec<u8>) -> Vec<u8> {
    use wire::checksum::Delta;
    let mut ip = wire::ipv4::Ipv4Mut::parse(&mut p).unwrap();
    let (src, dst) = (ip.view().src(), ip.view().dst());
    if src.is_unspecified() {
        let own = u32::from_be_bytes([10, 0, 0, 2]);
        let delta = Delta::NONE.long(src.to_bits(), own);
        ip.set_addrs(own.into(), dst, delta);
        let field = ip.payload_mut()[16..].first_chunk_mut::<2>().unwrap();
        *field = delta.apply(u16::from_be_bytes(*field)).to_be_bytes();
    }
    p
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Behaviour {
    /// Answers and ends the connection.
    Answer(&'static str),
    /// Answers and waits for more.
    AnswerAndStay(&'static str),
    /// The same with an answer that never ends.
    Endless(&'static str),
    /// The same with one byte in each second.
    Slow(&'static str),
    /// Takes the request, and then nothing.
    Silent,
    /// Ends the connection instead of an answer.
    HangUp,
    /// Nobody listens.
    Refuse,
    /// Nobody is there.
    Gone,
}
use Behaviour::*;

const INTERVAL: u64 = 15_000;
const LOGIN: &str = "Basic cm91dGVyOnBhc3N3b3Jk";
const GOOD: Behaviour = Answer("HTTP/1.1 204 No Content\r\nDate: today\r\n\r\n");
const STAY: Behaviour = AnswerAndStay("HTTP/1.1 204 No Content\r\nDate: today\r\n\r\n");

/// 2026-12-20.
const NOW: u64 = 1_797_750_000;
const HOST: &str = "metrics.example.org";

fn random(out: &mut [u8]) {
    thread_local!(static STATE: Cell<u64> = const { Cell::new(3) });
    for b in out {
        let next = |s: u64| s.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        STATE.set(next(STATE.get()));
        *b = (STATE.get() >> 56) as u8;
    }
}

/// How the server proves itself, and what the router wants.
#[derive(Clone)]
struct Secure {
    config: Arc<ServerConfig>,
    trust: Trust,
    /// What the router's clock says at the start.
    time_s: Option<u64>,
}

/// A server with a certificate for this name, by the authority that the router trusts.
fn secure(name: &str) -> Secure {
    let valid = NOW - 1000..NOW + 86_400;
    let (key, authority) = ([0x55; 32], TestAuthority::new(1));
    let chain = authority.chain(name, &key, &valid);
    let key = tls::PrivateKey::p256(&key).unwrap();
    let own = Arc::new(SingleCertAndKey::from(CertifiedKey::new(
        chain,
        Arc::new(key),
    )));
    let own: Arc<dyn ResolvesServerCert> = own;
    let mut config = ServerConfig::builder_with_provider(webtls::provider(random))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(own);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Secure {
        config: Arc::new(config),
        trust: Trust::Root(authority.root().to_vec()),
        time_s: Some(NOW),
    }
}

/// How a run differs from the usual one.
#[derive(Clone)]
struct Setup {
    interval_ms: u64,
    loss: u32,
    secure: Option<Secure>,
    patient: bool,
}

const PLAIN: Setup = Setup {
    interval_ms: INTERVAL,
    loss: 0,
    secure: None,
    patient: false,
};

#[derive(Default)]
struct Seen {
    events: Vec<(u64, Event)>,
    /// What arrived, each time as a whole.
    bodies: Vec<Vec<u8>>,
    /// Connections that carried a sample or a part of one.
    connections: usize,
    /// Bytes of requests that the server could read.
    read: usize,
}

impl Seen {
    fn all_good(&self, least: usize) -> bool {
        self.events.len() >= least && self.events.iter().all(|(_, e)| e.is_ok())
    }

    fn all_fail(&self, why: Failure) -> bool {
        self.events.len() >= 3 && self.events.iter().all(|(_, e)| *e == Err(why))
    }
}

/// The server's side of one connection.
struct Session {
    tls: Option<ServerConnection>,
    /// Of the request, what is not answered.
    request: Vec<u8>,
    /// What it still wants to say.
    answer: Vec<u8>,
}

impl Session {
    fn take(&mut self, mut bytes: &[u8]) {
        let Some(tls) = &mut self.tls else {
            self.request.extend(bytes);
            return;
        };
        while !bytes.is_empty() {
            if tls.read_tls(&mut bytes).is_err() || tls.process_new_packets().is_err() {
                return;
            }
            let _ = tls.reader().read_to_end(&mut self.request);
        }
    }

    fn say(&mut self, text: &[u8]) {
        match &mut self.tls {
            Some(tls) => tls.writer().write_all(text).unwrap(),
            None => self.answer.extend(text),
        }
    }

    fn waiting(&mut self) -> &mut Vec<u8> {
        while let Some(tls) = self.tls.as_mut().filter(|t| t.wants_write()) {
            tls.write_tls(&mut self.answer).unwrap();
        }
        &mut self.answer
    }
}

/// Runs for some time against a server that behaves like this at each time.
fn run(until: u64, setup: &Setup, behave: impl Fn(u64) -> Behaviour) -> Seen {
    let address: SocketAddrV4 = "10.0.0.1:8428".parse().unwrap();
    let secure = setup.secure.as_ref();
    let server = Server {
        address,
        path: "/write",
        interval_ms: setup.interval_ms,
        content: "text/plain; charset=utf-8",
        patient: setup.patient,
        tls: secure.map(|s| Tls {
            provider: webtls::provider(random),
            name: HOST,
            trust: s.trust.clone(),
            login: LOGIN,
        }),
    };
    assert!(!format!("{server:?}").contains(LOGIN));
    let mut io = Wire {
        out: vec![],
        random: 5,
    };
    let mut memory = vec![0; 40_000];
    let ports = abi::telemetry::PORTS;
    let mut push = Box::new(Push::new(server, ports.clone(), &mut memory, 0, &mut io));
    let mut other = Box::new(Stack::<8, 60_000, 4000>::new());
    let mut line: Vec<(u64, bool, Vec<u8>)> = vec![];
    let mut sessions: HashMap<String, Session> = HashMap::new();
    let (mut seen, mut made) = (Seen::default(), 0u32);
    let start = match secure {
        None => "POST /write HTTP/1.1\r\nHost: 10.0.0.1:8428\r\nContent-Type".into(),
        Some(_) => format!(
            "POST /write HTTP/1.1\r\nHost: {HOST}:8428\r\nAuthorization: {LOGIN}\r\nContent-Type"
        ),
    };
    for now in 0..until {
        let behaviour = behave(now);
        let (due, later) = line.into_iter().partition(|(at, ..)| *at <= now);
        line = later;
        for (_, to_server, p) in due {
            if io.random() % 100 < setup.loss || behaviour == Gone {
                continue;
            }
            match to_server {
                true => {
                    let p = with_source(p);
                    let has = |text: &[u8]| p.windows(text.len()).any(|w| w == text);
                    let clear = has(LOGIN.as_bytes()) || has(b"sample") || has(b"POST");
                    assert!(secure.is_none() || !clear, "everybody can read this");
                    let tcp = wire::ipv4::Ipv4::parse(&p).unwrap();
                    let from = u16::from_be_bytes(tcp.payload()[..2].try_into().unwrap());
                    assert!(ports.contains(&from) && tcp.dst() == *address.ip());
                    other.receive(now, &p, (behaviour != Refuse).then_some(1), &mut io);
                    line.extend(io.out.drain(..).map(|p| (now + 3, false, p)));
                }
                false => {
                    push.receive(now, &p, &mut io);
                    line.extend(io.out.drain(..).map(|p| (now + 3, true, p)));
                }
            }
        }
        let open: Vec<_> = (0..8).filter_map(|i| other.at(i)).collect();
        assert!(
            setup.loss > 0 || open.len() <= 2,
            "{} connections",
            open.len()
        );
        for id in open {
            let session = sessions
                .entry(format!("{id:?}"))
                .or_insert_with(|| Session {
                    tls: secure.map(|s| ServerConnection::new(s.config.clone()).unwrap()),
                    request: vec![],
                    answer: vec![],
                });
            let had = session.request.len();
            session.take(other.received(id));
            other.consume(id, usize::MAX, &mut io);
            seen.read += session.request.len() - had;
            let got = &session.request;
            let head = got.windows(4).position(|w| w == b"\r\n\r\n");
            let mut close = false;
            if let Some(head) = head.map(|at| at + 4) {
                let text = std::str::from_utf8(&got[..head]).unwrap();
                assert!(text.starts_with(&start), "{text}");
                let rare = setup.interval_ms > 60_000;
                assert_eq!(text.contains("Connection: close"), rare);
                let len = text.split("Content-Length: ").nth(1).unwrap();
                let len: usize = len.split_once('\r').unwrap().0.parse().unwrap();
                assert!(got.len() <= head + len, "more than one sample");
                if got.len() == head + len {
                    let body = got[head..].to_vec();
                    let text = match behaviour {
                        Answer(text) | AnswerAndStay(text) | Endless(text) | Slow(text) => text,
                        _ => "",
                    };
                    match behaviour {
                        Slow(_) if now % 1000 != 0 => {}
                        Slow(_) => {
                            let at = (now / 1000) as usize % text.len();
                            session.say(&text.as_bytes()[at..=at]);
                        }
                        Endless(_) => session.say(text.as_bytes()),
                        Answer(_) | AnswerAndStay(_) => {
                            seen.bodies.push(body);
                            session.request.clear();
                            session.say(text.as_bytes());
                            close = matches!(behaviour, Answer(_));
                        }
                        HangUp => close = true,
                        _ => {}
                    }
                }
            }
            let waiting = session.waiting();
            let part = waiting.len().min(other.room(id));
            if part > 0 && other.send(id, now, &waiting[..part], &mut io) {
                waiting.drain(..part);
            }
            waiting.truncate(100_000);
            if close {
                other.close(id, now, &mut io);
            }
        }
        other.poll(now, &mut io);
        line.extend(io.out.drain(..).map(|p| (now + 3, false, p)));
        if push.deadline() <= now || now % 5 == 0 {
            let time_s = secure.and_then(|s| Some(s.time_s? + now / 1000));
            let event = push.poll(
                now,
                time_s,
                |out| {
                    made += 1;
                    let body = format!("sample {made}\n").repeat(1500);
                    out[..body.len()].copy_from_slice(body.as_bytes());
                    body.len()
                },
                &mut io,
            );
            seen.events.extend(event.map(|e| (now, e)));
        }
        line.extend(io.out.drain(..).map(|p| (now + 3, true, p)));
        assert!(line.len() < 200, "too much on its way");
    }
    // One for each interval, whatever happens.
    assert!(
        setup.patient || u64::from(made).abs_diff(until / setup.interval_ms) <= 1,
        "{made}"
    );
    seen.connections = sessions.len();
    seen
}

/// Without TLS and with it.
fn both() -> [Setup; 2] {
    let secure = Some(secure(HOST));
    [PLAIN, Setup { secure, ..PLAIN }]
}

#[test]
fn samples_arrive_whole_and_on_time() {
    for setup in both() {
        for (how, connections) in [(GOOD, 10), (STAY, 1)] {
            let seen = run(10 * INTERVAL, &setup, |_| how);
            assert!(seen.all_good(9), "{:?}", seen.events);
            for (i, body) in seen.bodies.iter().enumerate() {
                let wanted = format!("sample {}\n", i + 1).repeat(1500);
                assert!(body == wanted.as_bytes());
            }
            for pair in seen.events.windows(2) {
                assert!((pair[1].0 - pair[0].0).abs_diff(INTERVAL) < 200);
            }
            assert!(seen.connections <= connections, "{}", seen.connections);
        }
    }
}

#[test]
fn a_bad_line_loses_few() {
    for setup in both() {
        let setup = Setup { loss: 5, ..setup };
        for how in [GOOD, STAY] {
            let seen = run(40 * INTERVAL, &setup, |_| how);
            let good = seen.events.iter().filter(|(_, e)| e.is_ok()).count();
            assert!(good >= 34 && seen.bodies.len() >= good, "{good}");
        }
    }
}

/// It may have little room for connections, and some may be left from a bad line.
#[test]
fn a_server_that_never_closes_has_two_connections_at_most() {
    // This one could have a body, so its connection is not used again.
    let how = AnswerAndStay("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let setup = Setup {
        interval_ms: 5_000,
        ..PLAIN
    };
    let seen = run(100_000, &setup, |_| how);
    assert!(seen.all_good(19) && seen.connections >= 19);
}

/// The log must not be lost: a part that takes long is not given up for the next one, and its
/// end is always told.
#[test]
fn a_patient_sender_waits_for_the_answer() {
    for setup in both() {
        let setup = Setup {
            interval_ms: 50,
            patient: true,
            loss: 2,
            ..setup
        };
        let seen = run(60_000, &setup, |_| STAY);
        let good = seen.events.iter().filter(|(_, e)| e.is_ok()).count();
        assert!(good >= 50 && seen.bodies.len() >= good, "{good}");
        // What counts as taken has arrived.
        let whole: HashSet<_> = seen.bodies.iter().collect();
        assert!(whole.len() >= good);
        let silent = run(60_000, &setup, |_| Silent);
        assert!(silent.all_fail(Failure::Silent));
    }
}

/// VictoriaLogs answers with 200 and no body.
#[test]
fn an_answer_without_a_body_keeps_the_connection() {
    for setup in both() {
        for (text, connections) in [
            ("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", 1),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789",
                10,
            ),
            ("HTTP/1.1 200 OK\r\nX-Content-Length: 0\r\n\r\n", 10),
        ] {
            let seen = run(10 * INTERVAL, &setup, |_| AnswerAndStay(text));
            assert!(seen.all_good(9), "{:?}", seen.events);
            assert!(
                seen.connections.abs_diff(connections) <= 1,
                "{text}: {}",
                seen.connections
            );
        }
    }
}

/// A server ends a connection that is not used for a while, or restarts. That must not
/// cost a sample.
#[test]
fn a_connection_that_ends_between_samples_costs_none() {
    for setup in both() {
        let away = |now: u64| now % (3 * INTERVAL) / 100 == 0;
        let seen = run(
            20 * INTERVAL,
            &setup,
            |now| {
                if away(now) { Refuse } else { STAY }
            },
        );
        assert!(seen.all_good(18), "{:?}", seen.events);
        let whole: HashSet<_> = seen.bodies.iter().collect();
        assert_eq!(whole.len(), seen.bodies.len(), "one came twice");
    }
}

#[test]
fn rare_samples_do_not_hold_a_connection() {
    for setup in both() {
        let setup = Setup {
            interval_ms: 90_000,
            ..setup
        };
        let seen = run(400_000, &setup, |_| STAY);
        assert!(seen.all_good(3) && seen.connections >= 3);
    }
}

#[test]
fn each_failure_has_its_reason() {
    for setup in both() {
        for (behaviour, failure) in [
            (
                Answer("HTTP/1.1 401 Unauthorized\r\n\r\n"),
                Failure::Refused(401),
            ),
            (
                Endless("HTTP/1.1 404 Not Found\r\n\r\n"),
                Failure::Refused(404),
            ),
            (Answer("HTTP/1.1 302 Found\r\n\r\n"), Failure::Refused(302)),
            (Answer("220 mail ESMTP\r\n"), Failure::NotHttp),
            (Endless("\0\u{7f}"), Failure::NotHttp),
            (Slow("HTTP/1.1 204 No Content"), Failure::Silent),
            (HangUp, Failure::Closed),
            (Refuse, Failure::Closed),
            (Silent, Failure::Silent),
        ] {
            let seen = run(4 * INTERVAL, &setup, |_| behaviour);
            let events = &seen.events;
            // Bytes from the middle of the slow answer may come first.
            let slow = matches!(behaviour, Slow(_));
            let fits = |e: &Event| *e == Err(failure) || slow && *e == Err(Failure::NotHttp);
            assert!(
                events.len() >= 3 && events.iter().all(|(_, e)| fits(e)),
                "{behaviour:?}: {events:?}"
            );
        }
    }
}

/// What was made while the server was away is lost, and nothing is sent twice.
#[test]
fn after_an_outage_only_new_samples_come() {
    let away = 3 * INTERVAL..9 * INTERVAL;
    for setup in both() {
        for good in [GOOD, STAY] {
            for how in [Gone, Silent, Refuse] {
                let seen = run(14 * INTERVAL, &setup, |now| {
                    if away.contains(&now) { how } else { good }
                });
                let (events, bodies) = (seen.events, seen.bodies);
                let lost = events.iter().filter(|(_, e)| e.is_err()).count();
                assert!((5..=7).contains(&lost), "{how:?}: {lost}");
                assert!(events.last().unwrap().1.is_ok());
                assert_eq!(bodies.iter().collect::<HashSet<_>>().len(), bodies.len());
                assert!((7..=9).contains(&bodies.len()), "{how:?}: {}", bodies.len());
                let first = events.iter().find(|(at, e)| *at >= away.end && e.is_ok());
                assert!(first.unwrap().0 < away.end + INTERVAL + 1000, "{how:?}");
            }
        }
    }
}

/// Neither the login nor a sample goes to somebody who has not proven who he is.
#[test]
fn a_server_without_proof_learns_nothing() {
    let good = secure(HOST);
    let day = 86_400;
    let at = |time_s| Secure {
        time_s,
        ..good.clone()
    };
    let trusts = |trust| Secure {
        trust,
        ..good.clone()
    };
    let other = Trust::Root(TestAuthority::new(2).root().to_vec());
    let untrusted = |why| Failure::Untrusted(why);
    for (secure, why) in [
        (secure("other.example.org"), untrusted(Untrusted::OtherName)),
        // It has the same name as the right one, but another key.
        (trusts(other), untrusted(Untrusted::Bad)),
        (
            trusts(Trust::Authority(webtls::Authority::Isrg)),
            untrusted(Untrusted::OtherAuthority),
        ),
        (trusts(Trust::Key([1; 32])), untrusted(Untrusted::OtherKey)),
        (at(Some(NOW + 2 * day)), untrusted(Untrusted::Expired)),
        (at(Some(NOW - 2 * day)), untrusted(Untrusted::NotValidYet)),
        (at(None), Failure::NoTime),
    ] {
        let setup = Setup {
            secure: Some(secure),
            ..PLAIN
        };
        let seen = run(4 * INTERVAL, &setup, |_| STAY);
        assert!(seen.all_fail(why), "{why:?}: {:?}", seen.events);
        assert_eq!(seen.read, 0, "{why:?}");
        assert_eq!(seen.connections == 0, why == Failure::NoTime);
    }
}

/// A known key needs neither a name nor the time.
#[test]
fn a_known_key_is_enough() {
    use sha2::Digest;
    let point = p256::ecdsa::SigningKey::from_slice(&[0x55; 32]).unwrap();
    let point = point.verifying_key().to_sec1_point(false);
    // The usual start of such a key in a certificate.
    let mut key = vec![
        0x30, 0x59, 0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1,
    ];
    key.extend([6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7, 3, 0x42, 0]);
    key.extend(point.as_bytes());
    let secure = Secure {
        trust: Trust::Key(sha2::Sha256::digest(key).into()),
        time_s: None,
        ..secure("other.example.org")
    };
    let setup = Setup {
        secure: Some(secure),
        ..PLAIN
    };
    assert!(run(4 * INTERVAL, &setup, |_| STAY).all_good(3));
}

/// Or it would outlive the certificate, which was only checked when it began.
#[test]
fn no_connection_is_kept_for_days() {
    let hour = 3_600_000;
    let secure = Secure {
        time_s: Some(NOW - 900),
        ..secure(HOST)
    };
    let setup = Setup {
        interval_ms: 60_000,
        secure: Some(secure),
        ..PLAIN
    };
    let seen = run(13 * hour, &setup, |_| STAY);
    assert!(
        seen.connections == 2 && seen.all_good(770),
        "{}",
        seen.connections
    );
}
