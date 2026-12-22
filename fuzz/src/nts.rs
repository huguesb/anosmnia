//! A client for the time from the first byte. What it believes is what the server said,
//! whatever happens on the way, and its keys are those of the server.
use std::sync::LazyLock;

use ::nts::server::{Connection, Manners, Server, TestAuthority};
use ::nts::{Authority, Client, Exchange, Io, Provider, Sample, Session, agree, provider};
use std::net::SocketAddrV4;

use crate::input::{Input, random as seeds_of};

fn random(out: &mut [u8]) {
    std::thread_local!(static STATE: std::cell::Cell<u64> = const { std::cell::Cell::new(1) });
    for byte in out {
        let next = STATE
            .get()
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(11);
        STATE.set(next);
        *byte = (next >> 56) as u8;
    }
}

const HOST: &str = "time.example";
const BUILT: u64 = 1_790_000_000;
const FIRST: u64 = 1_795_000_000;
const LAST: u64 = 1_800_000_000;

struct Fixed {
    provider: Provider,
    authority: Authority,
    server: Server,
    chain: Vec<Vec<u8>>,
}

static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
    let authority = TestAuthority::new(1);
    let manners = Manners {
        classical: true,
        ..Manners::default()
    };
    let valid = FIRST..LAST;
    let chain = authority.chain(HOST, &[0x55; 32], &valid);
    Fixed {
        provider: provider(random),
        authority: authority.authority(),
        server: Server::new(&authority, HOST, &valid, random, manners),
        chain: chain.iter().map(|c| c.to_vec()).collect(),
    }
});

/// Connects both, with changes on the way.
fn exchange(i: &mut Input, damaged: bool) -> Option<(Session, Connection)> {
    let mut there = FIXED.server.accept();
    let mut sent = vec![];
    let client = Exchange::new(&FIXED.provider, HOST, FIXED.authority.into(), &mut sent);
    let mut client = client.unwrap();
    for _ in 0..8 {
        if damaged {
            i.damage(&mut sent);
        }
        let (_, mut answer) = there.receive(&std::mem::take(&mut sent));
        if damaged {
            i.damage(&mut answer);
        }
        let result = client.receive(&answer, &mut sent);
        assert!(sent.len() < 10_000);
        match result {
            Ok(Some(session)) => return Some((session, there)),
            Ok(None) => {}
            Err(_) => {
                assert!(damaged, "a good server was refused");
                // It stays refused.
                assert!(client.receive(&answer, &mut sent).is_err());
                return None;
            }
        }
    }
    assert!(damaged, "it does not end");
    None
}

/// Bytes instead of a server.
fn anything(i: &mut Input) {
    let mut sent = vec![];
    let client = Exchange::new(&FIXED.provider, HOST, FIXED.authority.into(), &mut sent);
    let mut client = client.unwrap();
    while !i.is_empty() {
        let len = usize::from(i.u16()) % 6000;
        let mut record = vec![
            i.pick(&[22, 22, 20, 21, 23]),
            3,
            3,
            (len >> 8) as u8,
            len as u8,
        ];
        record.extend(i.bytes(len));
        i.damage(&mut record);
        match client.receive(&record, &mut sent) {
            Ok(session) => assert!(session.is_none(), "a session with nobody"),
            Err(_) => break,
        }
    }
}

/// Questions and answers, of which some are lost, changed or old.
fn questions(i: &mut Input) {
    let Some((mut session, _)) = exchange(i, false) else {
        return;
    };
    let mut old: Vec<Vec<u8>> = vec![];
    while !i.is_empty() {
        let Some((mut question, mark)) = session.ask(random) else {
            return;
        };
        assert!(question.len() < 1280);
        i.damage(&mut question);
        let time_s = FIRST - 100 + u64::from(i.u32()) % (LAST - FIRST + 200);
        let Some(good) = FIXED.server.answer(&question, time_s as f64) else {
            continue;
        };
        assert!(good.len() <= question.len());
        let mut answer = good.clone();
        i.damage(&mut answer);
        if let Some(before) = old.last() {
            let read = session.answer(&mark, before, BUILT);
            assert_eq!(read, Ok(None), "an old answer");
        }
        let valid = (FIRST..=LAST).contains(&time_s);
        match session.answer(&mark, &answer, BUILT) {
            Ok(Some(reading)) => {
                // What follows the proof is of no interest, and has no meaning.
                assert!(answer.starts_with(&good) || answer == good);
                assert_eq!(reading.sent_us, time_s * 1_000_000);
                assert_eq!(reading.received_us, time_s * 1_000_000);
            }
            Ok(None) => assert_ne!(answer, good),
            Err(_) => assert!(!valid || answer != good),
        }
        if !valid {
            return;
        }
        old.push(good);
    }
}

/// Changed certificates do not count, and nothing that is made up.
fn certificates(i: &mut Input) {
    let mut chain = FIXED.chain.clone();
    for certificate in &mut chain {
        i.damage(certificate);
    }
    match i.u8() {
        0..20 => chain.reverse(),
        20..40 => chain.push(i.bytes(2000).to_vec()),
        40..60 => chain = vec![i.bytes(2000).to_vec(), i.bytes(2000).to_vec()],
        _ => {}
    }
    let all: Vec<_> = chain.iter().map(|c| c[..].into()).collect();
    let time_s = FIRST - 100 + u64::from(i.u32()) % (LAST - FIRST + 200);
    let good = FIXED.authority.check(HOST, &all, time_s).is_ok();
    let valid = (FIRST..=LAST).contains(&time_s);
    if chain.starts_with(&FIXED.chain) {
        assert_eq!(good, valid);
    } else if good {
        // The parts that nobody signs are the last ones.
        let content = |c: &[u8]| c[..c.len() - 90].to_vec();
        assert!(valid && content(&chain[0]) == content(&FIXED.chain[0]));
    }
    for authority in Authority::ALL {
        assert!(authority.check(HOST, &all, time_s).is_err());
    }
}

/// Remembers what the client has sent.
#[derive(Default)]
struct Sent {
    segments: Vec<Vec<u8>>,
    questions: Vec<(u16, SocketAddrV4)>,
}

impl tcp::Io for Sent {
    fn send(&mut self, packet: &[u8]) {
        assert!(packet.len() <= 1500);
        self.segments.push(packet.to_vec());
    }
    fn random(&mut self) -> u32 {
        7
    }
}

impl Io for Sent {
    fn look_for(&mut self, name: &str) {
        assert_eq!(name, HOST);
    }
    fn ask(&mut self, port: u16, to: SocketAddrV4, _: &[u8]) {
        self.questions.push((port, to));
    }
}

/// The client that visits servers, with packets from nobody. It never gets a time.
fn visits(i: &mut Input) {
    let ports = 16_000..=16_003;
    let servers = [(HOST, FIXED.authority); 3]
        .map(|(host, a)| (host, a.into()))
        .into_iter();
    // What it makes stays for ever, so there is one for all.
    let provider = FIXED.provider.clone();
    let mut client = Client::new(servers, ports.clone(), BUILT, 0, provider, random);
    let mut io = Sent::default();
    let mut now = 0;
    while !i.is_empty() {
        match i.u8() % 6 {
            0 | 1 => now = client.deadline().max(now),
            2 => now += u64::from(i.u16()),
            3 => client.found(Some(i.array::<4>().into()), now, &mut io),
            4 => {
                // From where it has sent something, so that it can belong to it.
                let mut packet = match io.segments.last() {
                    Some(last) => last.clone(),
                    None => i.bytes(60).to_vec(),
                };
                if packet.len() >= 40 {
                    for n in 0..4 {
                        packet.swap(12 + n, 16 + n);
                    }
                    packet.swap(20, 22);
                    packet.swap(21, 23);
                }
                i.damage(&mut packet);
                client.segment(&packet, now, &mut io);
            }
            _ => {
                if let Some((port, from)) = io.questions.last().copied() {
                    let packet = i.bytes(200);
                    client.answer(from, port, packet, now, &mut io);
                }
            }
        }
        client.poll(now, &mut io);
        assert!(client.servers().time().is_none(), "a time from nobody");
    }
    // Whatever else somebody sends to us is reset. The kernel would not even let it in.
    let is_reset = |p: &Vec<u8>| p.len() == 40 && p[33] & 4 != 0;
    let of_ours = |p: &Vec<u8>| ports.contains(&u16::from_be_bytes([p[20], p[21]])) || is_reset(p);
    assert!(io.segments.iter().all(of_ours));
}

/// If most are right, the result is.
fn agreement(i: &mut Input) {
    let count = 1 + i.below(9);
    let liars = i.below(count.div_ceil(2));
    let now = u64::from(i.u32());
    let truth = i64::from(i.u32());
    let samples: Vec<_> = (0..count)
        .map(|n| {
            let error_us = u64::from(i.u16());
            let ahead_us = match n < liars {
                true => i64::from_le_bytes(i.array()),
                false => truth + i64::from(i.u16()) % (error_us as i64 + 1),
            };
            let at_us = now.saturating_sub(u64::from(i.u32()));
            Sample {
                ahead_us,
                error_us,
                at_us,
            }
        })
        .collect();
    let needed = count / 2 + 1;
    let found = agree(samples.iter().copied(), count, now).expect("most are right");
    assert!(found.first_us <= found.last_us);
    let allowing = samples.iter().filter(|s| found.allows(s, now)).count();
    assert!(allowing >= needed);
    // At least one honest server allows all of it.
    let error = |s: &Sample| s.error_us + (now - s.at_us) / 10_000 + 10_000;
    let near = samples[liars..].iter().any(|s| {
        found.first_us >= s.ahead_us - error(s) as i64
            && found.last_us <= s.ahead_us + error(s) as i64
    });
    assert!(near, "liars have moved the time");
    let result = found.sample(now);
    let honest = truth.abs_diff(result.ahead_us);
    assert!(honest <= result.error_us, "the error is too small");
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    match i.u8() % 7 {
        0 => anything(&mut i),
        6 => visits(&mut i),
        1 => {
            if let Some((_, there)) = exchange(&mut i, true) {
                assert!(there.keys.is_some());
            }
        }
        2 | 3 => questions(&mut i),
        4 => certificates(&mut i),
        _ => agreement(&mut i),
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = seeds_of(60, 120);
    for (n, s) in all.iter_mut().enumerate() {
        s[0] = (n % 7) as u8;
    }
    all
}
