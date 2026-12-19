//! Mutation fuzzing on stable Rust. Runs briefly with the other tests; set
//! `FUZZ_ITERS` for a longer run and `FUZZ_SEED` for a different one.

use std::net::{Ipv4Addr, SocketAddrV4};
use wire::arp::{Arp, Op};
use wire::checksum::Delta;
use wire::icmp::{Error, Icmp};
use wire::ipv4::{Fragments, Ipv4, Ipv4Mut};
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

/// Runs every parser and editor over one input, checking what must hold for
/// any bytes at all.
pub fn exercise(data: &[u8]) {
    if let Some(f) = eth::Frame::parse(data) {
        assert!(f.payload.len() < data.len());
    }
    let _ = Arp::parse(data);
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
    vec![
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
