//! Fuzzing on stable Rust. `fuzz` takes arbitrary bytes, so a coverage-guided fuzzer can
//! call it too. Run longer with, for example,
//! `FUZZ_ITERATIONS=50000000 cargo test --release -p dhcp6 --test fuzz`.

use dhcp6::advert::{self, Advert, Finder, Network};
use dhcp6::client::{Action, Client, Delegation};
use dhcp6::frame::{self, Content, Ends};
use dhcp6::server::{self, Grant};
use dhcp6::{ALL_NODES, CLIENT_PORT, HwAddr, MAX_MESSAGE, SERVER_PORT, SERVERS};
use std::net::Ipv6Addr;

const MAC: HwAddr = [2, 0, 0, 0, 0, 1];
const PEER: HwAddr = [2, 0, 0, 0, 0, 2];

/// What inputs have reached.
#[derive(Default, Debug)]
pub struct Reached {
    networks: u32,
    routers: u32,
    answers: u32,
}

/// The data is cut into steps: what to do, the time that passes, and a message with its
/// length in front. Most messages get a valid header, without which nothing random would
/// get far.
pub fn fuzz(data: &[u8]) -> Reached {
    let mut reached = Reached::default();
    let mut now = 0;
    let mut client = Client::restore(MAC, data.get(..Delegation::LEN).unwrap_or_default(), now);
    let mut finder = Finder::new(now);
    let mut out = [0; MAX_MESSAGE];
    let mut sent = [0; 4];
    let mut rest = data;
    while let Some((&[op, time, len, more], after)) = rest.split_first_chunk() {
        let len = usize::from(u16::from_le_bytes([len, more]) % 512);
        let (payload, after) = after.split_at(len.min(after.len()));
        rest = after;
        now += 1u64 << (time % 26);
        let ends = Ends::to_group(PEER, SERVERS);
        match op % 8 {
            0 => client.hurry(now),
            1 => finder.link_up(now),
            2 => {
                // Nothing here may be more than the frame has.
                if let Some((_, content)) = frame::read(payload) {
                    let (Content::Udp(_, m) | Content::Icmp(m)) = content;
                    assert!(m.len() < payload.len());
                }
            }
            3 => {
                let mut b = [0; 1514];
                if let Some(len) = frame::icmp(&mut b, &ends, payload) {
                    // Written and read again, it is the same but for the checksum.
                    if let Some((e, Content::Icmp(m))) = frame::read(&b[..len]) {
                        assert_eq!((e, m.len()), (ends, payload.len()));
                        finder.receive(now, e.from.1, m);
                        advert::is_solicitation(m);
                    }
                }
            }
            4 => {
                let address = "fd00::a01:63".parse().unwrap();
                let grant = (op & 8 != 0).then_some(Grant { address, secs: 77 });
                let lan = "fd00::".parse().unwrap();
                if let Some(a) = server::answer(MAC, lan, grant, payload, &mut out) {
                    reached.answers += 1;
                    assert!(a.len <= out.len() && a.len >= 4);
                    let mut b = [0; frame::MAX_FRAME];
                    let ports = (SERVER_PORT, CLIENT_PORT);
                    let len = frame::udp(&mut b, &ends, ports, &out[..a.len]);
                    let read = len.and_then(|len| frame::read(&b[..len]));
                    let Some((_, Content::Udp(CLIENT_PORT, m))) = read else {
                        panic!("our own frame cannot be read");
                    };
                    assert_eq!(m, &out[..a.len]);
                    // It must not break the other side either.
                    client.receive(now, m);
                }
            }
            _ => {
                // Let it past the check of the transaction and the client's name.
                let mut m = vec![payload.first().map_or(0, |k| [2, 7][usize::from(k % 2)])];
                m.extend(&sent[1..]);
                m.extend([0, 1, 0, 10, 0, 3, 0, 1]);
                m.extend(MAC);
                m.extend(payload.get(1..).unwrap_or_default());
                client.receive(now, &m);
            }
        }
        for round in 0.. {
            assert!(round < 6, "the client does not settle");
            match client.poll(now, now as u32, &mut out) {
                Some(Action::Send(len)) => sent.copy_from_slice(&out[..len][..4]),
                Some(Action::Use(d)) => {
                    reached.networks += 1;
                    assert!(d.valid_until > now && d.network.octets()[0] >> 5 == 1);
                    assert!((16..=64).contains(&d.len));
                }
                Some(Action::Lost) => assert!(client.delegation().is_none()),
                None => break,
            }
        }
        assert!(client.deadline() > now);
        finder.poll(now, now as u32);
        assert!(finder.deadline() > now);
        reached.routers += u32::from(finder.router().is_some());
        if let Some(saved) = client.save() {
            let again = Client::restore(MAC, &saved, now);
            assert_eq!(again.delegation(), client.delegation());
        }
    }
    reached
}

/// Options one after the other.
fn options(all: &[(u16, &[u8])]) -> Vec<u8> {
    let one = |(code, data): &(u16, &[u8])| {
        let len = u16::try_from(data.len()).unwrap();
        [&code.to_be_bytes()[..], &len.to_be_bytes(), data].concat()
    };
    all.iter().flat_map(one).collect()
}

/// Whole conversations, for a start.
pub fn seeds() -> Vec<Vec<u8>> {
    let step = |op: u8, time: u8, message: &[u8]| {
        let len = u16::try_from(message.len()).unwrap().to_le_bytes();
        [&[op, time], &len, message].concat()
    };
    let duid = [0, 3, 0, 1, 2, 0, 0, 0, 0, 2];
    let network = |secs: u32| {
        let net: Ipv6Addr = "2001:db8:a00::".parse().unwrap();
        let times = [secs.to_be_bytes(), (secs * 2).to_be_bytes()].concat();
        [&times[..], &[56], &net.octets()].concat()
    };
    let association = |secs: u32| {
        let head = [[0, 0, 0, 1], [0; 4], [0; 4]].concat();
        [head, options(&[(26, &network(secs))])].concat()
    };
    let reply = |kind: u8, secs| {
        let body = options(&[(2, &duid), (25, &association(secs)), (82, &[0, 0, 14, 16])]);
        [&[kind][..], &body].concat()
    };
    let refusal = [&[1][..], &options(&[(2, &duid), (13, &[0, 6])])].concat();
    let wan = [
        step(0, 0, &[]),
        step(5, 0, &reply(0, 3600)),
        step(5, 1, &reply(1, 3600)),
        step(0, 21, &[]),
        step(5, 1, &reply(1, 7200)),
        step(5, 25, &refusal),
        step(0, 25, &[]),
    ];

    let mut advertisement = [0; MAX_MESSAGE];
    let advert = Advert {
        mac: PEER,
        mtu: 1500,
        internet: 1800,
        networks: &[Network {
            network: "2001:db8::".parse().unwrap(),
            own_addresses: true,
            preferred: 1,
            valid: 2,
        }],
        routes: &[],
        routes_for: 0,
    };
    let len = advert.write(&mut advertisement).unwrap();
    let mut solicitation = [0; 16];
    advert::solicit(PEER, &mut solicitation).unwrap();
    let mut whole = [0; frame::MAX_FRAME];
    let to = Ends::to_group(PEER, ALL_NODES);
    let whole_len = frame::icmp(&mut whole, &to, &advertisement[..len]).unwrap();
    let routers = [
        step(3, 0, &advertisement[..len]),
        step(3, 3, &solicitation),
        step(2, 0, &whole[..whole_len]),
        step(1, 25, &[]),
    ];

    let us = [0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
    let mut address = [0; 24];
    address[..16].copy_from_slice(&"fd00::a01:63".parse::<Ipv6Addr>().unwrap().octets());
    let ours = [vec![0, 0, 0, 9], vec![0; 8], options(&[(5, &address)])].concat();
    let ask = |kind: u8, server: bool| {
        let mut all: Vec<(u16, &[u8])> = vec![(1, &duid), (3, &ours), (6, &[0, 23])];
        if server {
            all.insert(1, (2, &us));
        }
        [&[kind, 1, 2, 3][..], &options(&all)].concat()
    };
    let kinds = [
        (1, false),
        (3, true),
        (4, false),
        (5, true),
        (6, false),
        (8, true),
        (9, true),
        (11, false),
    ];
    let lan: Vec<_> = kinds
        .map(|(kind, server)| step(12, 0, &ask(kind, server)))
        .concat();
    let refused = kinds
        .map(|(kind, server)| step(4, 0, &ask(kind, server)))
        .concat();
    vec![wan.concat(), routers.concat(), lan, refused]
}

#[test]
fn the_first_inputs_get_far() {
    let reached: Vec<_> = seeds().iter().map(|s| fuzz(s)).collect();
    assert!(reached[0].networks >= 2, "{reached:?}");
    assert!(reached[1].routers >= 2, "{reached:?}");
    assert!(
        reached[2].answers >= 7 && reached[3].answers >= 2,
        "{reached:?}"
    );
}

/// Changes a few bytes of the inputs above.
#[test]
fn random_inputs() {
    let n = std::env::var("FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok());
    let seeds = seeds();
    let mut state = 1u64;
    let mut random = |below: usize| {
        // SplitMix64.
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ z >> 31) % below as u64) as usize
    };
    for _ in 0..n.unwrap_or(50_000) {
        let mut input = seeds[random(seeds.len())].clone();
        for _ in 0..random(12) {
            let at = random(input.len());
            input[at] = [random(256), 0, 255, 1][random(4)] as u8;
        }
        fuzz(&input);
    }
}
