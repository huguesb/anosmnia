//! Times what the router does for a login, as seen from a host on the LAN:
//!
//!   logins ROUTER PIN KEY hybrid|p384
//!
//! KEY is an SSH key, PIN the hash of the router's key of that kind. Prints two medians and
//! maxima in ms, each without the time of a ping. The first is the answer to a stranger's
//! first message. The second is all that follows once the client has proven its key, with the
//! answer to a request.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use tls::client::{HostKey, connect_to};

const COUNT: usize = 40;
/// The router lets one address begin twice a second.
const PAUSE: Duration = Duration::from_millis(550);
const REQUEST: &[u8] = b"GET /keys HTTP/1.1\r\nHost: omnia.internal\r\nConnection: close\r\n\r\n";
/// TCP sends again after 200 ms.
const AGAIN: f64 = 150.0;

fn ms(time: Duration) -> f64 {
    time.as_secs_f64() * 1000.0
}

/// Sends this and takes what comes until nothing does for 20 ms. Returns it with the time
/// until its last part.
fn exchange(socket: &mut TcpStream, data: &[u8]) -> (Vec<u8>, f64) {
    let start = Instant::now();
    let mut last = start;
    socket.write_all(data).expect("send");
    let (mut got, mut part) = (vec![], vec![0; 65536]);
    loop {
        let wait = if got.is_empty() { 5000 } else { 20 };
        let wait = Some(Duration::from_millis(wait));
        socket.set_read_timeout(wait).expect("a time limit");
        match socket.read(&mut part) {
            Ok(0) | Err(_) => break,
            Ok(len) => got.extend_from_slice(&part[..len]),
        }
        last = Instant::now();
    }
    assert!(!got.is_empty(), "no answer");
    (got, ms(last - start))
}

/// How long the router takes to answer when there is nothing to do: a SYN is a ping. Not more
/// than it accepts at once, or their repeated ends would take the place of logins.
fn round_trip(router: &str) -> f64 {
    let mut times: Vec<f64> = (0..8)
        .map(|_| {
            let start = Instant::now();
            drop(TcpStream::connect((router, 443)).expect("connect"));
            let time = ms(start.elapsed());
            sleep(Duration::from_millis(10));
            time
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[times.len() / 2]
}

fn show(times: impl Iterator<Item = f64>) -> String {
    let mut times: Vec<f64> = times.collect();
    times.sort_by(f64::total_cmp);
    let most = times.iter().rfind(|t| **t < AGAIN).copied();
    let median = times[times.len() / 2];
    format!("{median:.1} ms, {:.1} at most", most.unwrap_or(0.0))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [router, pin, key, kind] = &args[..] else {
        panic!("usage: logins ROUTER PIN KEY hybrid|p384");
    };
    let kind = match kind.as_str() {
        "hybrid" => HostKey::Hybrid,
        "p384" => HostKey::P384,
        _ => panic!("hybrid or p384"),
    };
    let pin = pin.parse().expect("a pin");
    let key = keys::Identity::read(Path::new(key)).and_then(|k| k.key());
    let key = key.expect("an SSH key");
    let provider = tls::provider(keys::random);
    let wire = round_trip(router);
    sleep(Duration::from_secs(5)); // those counted, too
    let mut times = vec![];
    for _ in 0..COUNT {
        let mut client = connect_to(&provider, &key, pin, kind).expect("a client");
        let mut socket = TcpStream::connect((router.as_str(), 443)).expect("connect");
        socket.set_nodelay(true).expect("no delay");
        let mut step = |client: &mut rustls::ClientConnection| {
            let mut out = vec![];
            while client.wants_write() {
                client.write_tls(&mut out).expect("write");
            }
            let (answer, time) = exchange(&mut socket, &out);
            let mut answer = &answer[..];
            while !answer.is_empty() {
                client.read_tls(&mut answer).expect("read");
                client.process_new_packets().expect("a right answer");
            }
            time
        };
        let first = step(&mut client);
        assert!(!client.is_handshaking(), "the first answer is not complete");
        client.writer().write_all(REQUEST).expect("a request");
        let second = step(&mut client);
        let mut answer = [0; 13];
        client.reader().read_exact(&mut answer).expect("an answer");
        assert_eq!(&answer, b"HTTP/1.1 200 ", "refused");
        times.push((first - wire, second - wire));
        sleep(PAUSE);
    }
    let late = times.iter().filter(|(a, b)| a + b > AGAIN).count();
    println!(
        "a stranger's first message: {}; the rest of a login: {}; without {wire:.2} ms for the way; {late} of {COUNT} had to send again",
        show(times.iter().map(|t| t.0)),
        show(times.iter().map(|t| t.1)),
    );
}
