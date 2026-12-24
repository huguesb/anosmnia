//! What a login costs the router, for "qemu-arm": medians of the time on the router's side.
//! Only relations count there. For the real router see tools/measure-router, --admin. P-384
//! takes twice as long here, as the table that the service has for it is missing.
use std::time::{Duration, Instant};
use tls::client::{HostKey, connect_to};
use tls::{HostKeys, PrivateKey, Server, provider};

fn main() {
    let random: fn(&mut [u8]) = |out| {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(out)
            .unwrap();
    };
    let provider = provider(random);
    let start = Instant::now();
    let keys = HostKeys::derive(&[9; 32]);
    println!("making the host keys: {:?}", start.elapsed());
    let hybrid = PrivateKey::hybrid(&[1; 64]);
    let old = PrivateKey::ed25519(&[2; 32]);
    let known = [hybrid.public().id(), old.public().id()];
    let start = Instant::now();
    let server = Server::new(&provider, &keys, &[], &["router"], &known).unwrap();
    println!("a new config: {:?}", start.elapsed());
    let pins = keys.pins();
    for (what, key, pin, kind) in [
        ("omniactl, hybrid", &hybrid, pins.hybrid, HostKey::Hybrid),
        ("omniactl, Ed25519", &old, pins.hybrid, HostKey::Hybrid),
        ("curl, Ed25519", &old, pins.curl, HostKey::P384),
    ] {
        let (mut first, mut all) = (vec![], vec![]);
        for _ in 0..41 {
            let mut client = connect_to(&provider, key, pin, kind).unwrap();
            let mut connection = server.accept().unwrap();
            let mut times = vec![];
            while connection.client().is_none() {
                let mut sent = vec![];
                while client.wants_write() {
                    client.write_tls(&mut sent).unwrap();
                }
                let (mut out, mut data) = (vec![], vec![]);
                let start = Instant::now();
                assert_eq!(connection.receive(&sent, &mut out, &mut data).0, sent.len());
                times.push(start.elapsed());
                let mut answer = &out[..];
                while !answer.is_empty() {
                    client.read_tls(&mut answer).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
            first.push(times[0]);
            all.push(times.iter().sum::<Duration>());
        }
        first.sort();
        all.sort();
        println!(
            "{what}: first message {:?}, at most {:?}; login {:?}, at most {:?}",
            first[20], first[40], all[20], all[40]
        );
    }
}
