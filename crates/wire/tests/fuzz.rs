//! Mutation fuzzing on stable Rust. Runs briefly with the other tests; set
//! `FUZZ_ITERS` for a longer run and `FUZZ_SEED` for a different one.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use wire::arp::{Arp, Op};
use wire::checksum::Delta;
use wire::icmp::{Error, Icmp};
use wire::icmpv6::{self, Icmpv6, Neighbour};
use wire::ipv4::{Fragments, Ipv4, Ipv4Mut};
use wire::ipv6::{self, Ipv6};
use wire::tcp::Tcp;
use wire::udp::Udp;
use wire::{Mac, eth, icmp, proto, tcp, udp};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 16) as usize % n
    }
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

/// What must hold for any bytes taken as IPv6.
fn exercise_v6(data: &[u8]) {
    let _ = Ipv6::parse_quoted(data).map(|p| p.upper());
    let Some(ip) = Ipv6::parse(data) else {
        assert!(Neighbour::parse(data).is_none());
        return;
    };
    let whole = &data[..ip.total_len()];
    if let Some(upper) = ip.upper() {
        assert_eq!(&whole[upper.at..], upper.payload);
    }
    let mut passed = data.to_vec();
    ipv6::decrement_hop_limit(&mut passed).unwrap();
    let left = Ipv6::parse(&passed).unwrap();
    assert_eq!(left.hop_limit(), ip.hop_limit().saturating_sub(1));
    assert_eq!((left.src(), left.dst()), (ip.src(), ip.dst()));

    if let Some(n) = Neighbour::parse(data) {
        // Written again and read again it is the same, whatever options it had.
        let mut buf = [0; icmpv6::NEIGHBOUR_PACKET_LEN];
        let len = n.write(&mut buf, ip.src(), ip.dst()).unwrap();
        assert_eq!(Neighbour::parse(&buf[..len]), Some(n));
        // No router lets it through.
        assert!(Neighbour::parse(&passed).is_none());
    }
    let mut buf = data.to_vec();
    buf.resize(data.len() + 48, 0);
    let router = Ipv6Addr::LOCALHOST;
    if let Some(len) = icmpv6::make_error(&mut buf, icmpv6::Error::TooBig(1400), router) {
        assert!(len <= ipv6::MIN_MTU);
        let p = Ipv6::parse(&buf[..len]).unwrap();
        let m = Icmpv6::parse(p.payload()).unwrap();
        assert!(m.checksum_ok(p.src(), p.dst()) && p.dst() == ip.src());
        assert!(whole.starts_with(m.payload()));
        let error = icmpv6::Error::NoRoute;
        assert!(icmpv6::make_error(&mut buf, error, router).is_none());
    }
}

/// Runs every parser and editor over one input, checking what must hold for
/// any bytes at all.
pub fn exercise(data: &[u8]) {
    if let Some(f) = eth::Frame::parse(data) {
        assert!(f.payload.len() < data.len());
    }
    let _ = Arp::parse(data);
    exercise_v6(data);
    let mut buf = data.to_vec();
    let _ = eth::tag(&mut buf, 5);
    if let Some((frame, _)) = eth::untag(&mut buf) {
        assert_eq!(frame.len() + 4, data.len());
    }

    let _ = tcp::clamp_mss(&mut data.to_vec(), 1200);
    let _ = udp::set_ports(&mut data.to_vec(), 1, 2, Delta::NONE);
    let _ = tcp::set_ports(&mut data.to_vec(), 1, 2, Delta::NONE);
    let _ = Ipv4::parse_quoted(data).map(|p| p.options().count());
    let _ = Ipv4Mut::parse_quoted(&mut data.to_vec());

    let mut errors = data.to_vec();
    if let Some(len) = icmp::make_error(&mut errors, Error::TooBig(1400), Ipv4Addr::LOCALHOST) {
        let p = Ipv4::parse(&errors[..len]).unwrap();
        assert!(p.checksum_ok() && Icmp::parse(p.payload()).unwrap().checksum_ok());
    }
    let mut reset = data.to_vec();
    if let Some(len) = tcp::make_reset(&mut reset) {
        let p = Ipv4::parse(&reset[..len]).unwrap();
        assert!(p.checksum_ok() && Tcp::parse(p.payload()).is_some());
    }

    let Some(ip) = Ipv4::parse(data) else { return };
    assert!(ip.options().count() <= 40);
    let _ = Udp::parse(ip.payload()).map(|u| (u.payload(), u.checksum_ok(ip.src(), ip.dst())));
    let _ = Tcp::parse(ip.payload()).map(|t| (t.mss(), t.window(), t.payload()));

    // Editing keeps the header checksum exactly as right or wrong as it was.
    let mut edited = data.to_vec();
    let mut p = Ipv4Mut::parse(&mut edited).unwrap();
    let new = Ipv4Addr::new(1, 2, 3, 4);
    p.set_addrs(
        new,
        ip.dst(),
        Delta::NONE.long(ip.src().to_bits(), new.to_bits()),
    );
    p.decrement_ttl();
    assert_eq!(p.view().checksum_ok(), ip.checksum_ok());

    if let Some(mut frags) = Fragments::new(ip, 68) {
        let mut out = [0u8; 68];
        let mut total = 0;
        while let Some(len) = frags.write_next(&mut out) {
            let f = Ipv4::parse(&out[..len]).unwrap();
            assert!(f.checksum_ok());
            total += f.payload().len();
        }
        // Offsets past the 16-bit limit end the series early.
        assert!(total == ip.payload().len() || ip.fragment_offset() + total >= 65528);
    }
}

pub fn corpus() -> Vec<Vec<u8>> {
    let a = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 1111);
    let b = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 53);
    let mut buf = vec![0u8; 2000];
    let len = udp::write(&mut buf, a, b, &[0x5a; 100]).unwrap();
    let datagram = buf[..len].to_vec();

    let mut error = datagram.clone();
    error.resize(len + 28, 0);
    icmp::make_error(&mut error, Error::PortUnreachable, *b.ip()).unwrap();

    let mut segment = vec![0u8; 20];
    segment.extend([
        0, 80, 0, 81, 0, 0, 0, 1, 0, 0, 0, 2, 0xa0, 2, 1, 0, 0, 0, 0, 0,
    ]);
    segment.extend([
        2, 4, 5, 0xb4, 1, 3, 3, 7, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0,
    ]);
    wire::ipv4::Header::new(*a.ip(), *b.ip(), proto::TCP)
        .write(&mut segment, 40)
        .unwrap();

    let mut with_options = vec![
        0x47, 0, 0, 40, 0, 1, 0, 0, 9, 17, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    ];
    with_options.extend([
        0x82, 4, 1, 2, 7, 3, 9, 0, 0, 1, 0, 2, 0, 12, 0, 0, 1, 2, 3, 4,
    ]);

    let mut frame = vec![0u8; 60];
    Arp {
        op: Op::Request,
        sender_mac: Mac([2; 6]),
        sender: *a.ip(),
        target_mac: Mac([0; 6]),
        target: *b.ip(),
    }
    .write_frame(&mut frame, Mac::BROADCAST)
    .unwrap();
    let mut tagged = vec![0u8; 4];
    tagged.extend(&frame);
    eth::tag(&mut tagged, 100).unwrap();

    let (c, d): (Ipv6Addr, _) = ("fd00::a:0:0:1".parse().unwrap(), Ipv6Addr::UNSPECIFIED);
    let target = "fd00::a:0:ac10:28".parse().unwrap();
    let group = ipv6::solicited_node(target);
    let mac = Some(Mac([2, 0, 0, 0, 0, 7]));
    let advertisement = Neighbour::Advertisement {
        target,
        mac,
        router: true,
        solicited: true,
        replaces: true,
    };
    let neighbour = |n: Neighbour, src, dst| {
        let mut buf = vec![0; icmpv6::NEIGHBOUR_PACKET_LEN];
        let len = n.write(&mut buf, src, dst).unwrap();
        buf.truncate(len);
        buf
    };
    // Options, routing, a first fragment, then an echo request.
    let mut extended = vec![0; ipv6::HEADER_LEN];
    extended.extend([43, 0, 1, 4, 0, 0, 0, 0, 44, 0, 4, 0, 0, 0, 0, 0]);
    extended.extend([58, 0, 0, 1, 0, 0, 0, 9, 128, 0, 0, 0, 0, 1, 0, 1]);
    ipv6::Header::new(c, target, 0)
        .write(&mut extended, 32)
        .unwrap();
    vec![
        neighbour(Neighbour::Solicitation { target, mac }, c, group),
        neighbour(Neighbour::Solicitation { target, mac: None }, d, group),
        neighbour(advertisement, target, c),
        extended,
        datagram,
        error,
        segment,
        with_options,
        frame[14..].to_vec(),
        frame,
        tagged,
    ]
}

#[test]
fn mutated_packets() {
    let mut rng = Rng(env("FUZZ_SEED", 0x9e37_79b9_7f4a_7c15) | 1);
    let corpus = corpus();
    for sample in &corpus {
        for len in 0..=sample.len() {
            exercise(&sample[..len]);
        }
    }
    for _ in 0..env("FUZZ_ITERS", 200_000) {
        let mut data = corpus[rng.below(corpus.len())].clone();
        for _ in 0..rng.below(6) {
            // Headers are the interesting part.
            let at = rng.below(data.len().min(64));
            data[at] = match rng.below(4) {
                0 => [0, 1, 0x7f, 0x80, 0xff][rng.below(5)],
                1 => data[at] ^ (1 << rng.below(8)),
                2 => data[at].wrapping_add(1),
                _ => rng.next() as u8,
            };
        }
        if rng.below(4) == 0 {
            data.truncate(rng.below(data.len() + 1));
        }
        exercise(&data);
    }
}
