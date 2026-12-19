use std::io::{Read, Write};

use config::SshKey;
use rustls::ClientConnection;

use crate::client::connect;
use crate::*;

fn random(out: &mut [u8]) {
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

fn router() -> PrivateKey {
    PrivateKey::ed25519(&[9; 32])
}

fn ed25519() -> PrivateKey {
    PrivateKey::ed25519(&[1; 32])
}

fn p256() -> PrivateKey {
    PrivateKey::p256(&[2; 32]).unwrap()
}

fn server(provider: &Provider, clients: &[SshKey]) -> Server {
    let address = "10.1.0.1".parse().unwrap();
    Server::new(provider, &router(), &[address], &["router"], clients).unwrap()
}

struct Pair {
    client: ClientConnection,
    server: Connection,
    /// What the router was told.
    data: Vec<u8>,
}

impl Pair {
    fn new(key: &PrivateKey, pin: Pin) -> Self {
        let provider = provider(random);
        let known = [ed25519().public().id(), p256().public().id()];
        Self {
            client: connect(&provider, key, pin).unwrap(),
            server: server(&provider, &known).accept().unwrap(),
            data: vec![],
        }
    }

    /// Passes on what both sides want to say, in pieces, until they are silent.
    /// `change` may damage what the client sends.
    fn run(&mut self, piece: usize, mut change: impl FnMut(&mut Vec<u8>)) -> bool {
        loop {
            let mut sent = vec![];
            while self.client.wants_write() {
                self.client.write_tls(&mut sent).unwrap();
            }
            change(&mut sent);
            let mut out = vec![];
            let mut good = true;
            for part in sent.chunks(piece) {
                let mut rest = part;
                while good && !rest.is_empty() {
                    let (used, result) = self.server.receive(rest, &mut out, &mut self.data);
                    rest = &rest[used..];
                    good = result.is_ok();
                }
            }
            let mut answer = &out[..];
            while !answer.is_empty() {
                self.client.read_tls(&mut answer).unwrap();
                good &= self.client.process_new_packets().is_ok();
            }
            if !good || (out.is_empty() && !self.client.wants_write()) {
                return good;
            }
        }
    }
}

#[test]
fn both_sides_prove_their_keys() {
    for (key, piece) in [(ed25519(), 1), (ed25519(), 5000), (p256(), 700)] {
        let mut p = Pair::new(&key, router().pin());
        assert!(p.server.client().is_none());
        assert!(p.run(piece, |_| ()));
        assert_eq!(p.server.client(), Some(&key.public().id()));
        assert!(!p.client.is_handshaking());

        let long = vec![7; 40_000];
        p.client.writer().write_all(&long).unwrap();
        assert!(p.run(piece.max(100), |_| ()));
        assert_eq!(p.data, long);
        let mut out = [0; 5000];
        let len = p.server.send(&[5; 4096], &mut out).unwrap();
        assert!(len < 4096 + 64);
        let mut sent = &out[..len];
        while !sent.is_empty() {
            p.client.read_tls(&mut sent).unwrap();
        }
        p.client.process_new_packets().unwrap();
        let mut answer = [0; 4096];
        p.client.reader().read_exact(&mut answer).unwrap();
        assert_eq!(answer, [5; 4096]);

        p.client.send_close_notify();
        assert!(p.run(piece, |_| ()) && p.server.has_ended());
        assert!(p.server.close(&mut out).unwrap() > 0);
    }
}

#[test]
fn others_are_refused_and_told() {
    let stranger = PrivateKey::ed25519(&[3; 32]);
    let mut p = Pair::new(&stranger, router().pin());
    assert!(!p.run(5000, |_| ()));
    assert!(p.server.client().is_none());
    // An alert has arrived, not just the end.
    let why = p.client.process_new_packets().unwrap_err().to_string();
    assert!(
        why.contains("AccessDenied") || why.contains("Certificate"),
        "{why}"
    );

    let mut p = Pair::new(&ed25519(), stranger.pin());
    assert!(!p.run(5000, |_| ()));
    assert!(p.server.client().is_none() && p.data.is_empty());
}

/// He has the certificate of an administrator, but not the key.
#[test]
fn a_known_certificate_is_not_enough() {
    for scheme in keys::SCHEMES {
        for key in [ed25519(), p256()] {
            assert!(!keys::verify(&key.public(), scheme, b"message", &[1; 64]));
            assert!(!keys::verify(&key.public(), scheme, b"message", b""));
        }
    }
}

#[test]
fn damage_ends_the_handshake_and_never_panics() {
    let clean = {
        let mut lengths = vec![];
        let mut p = Pair::new(&p256(), router().pin());
        p.run(5000, |sent| lengths.push(sent.len()));
        lengths
    };
    let mut damaged = 0;
    for (flight, len) in clean.iter().take(2).enumerate() {
        for at in (0..*len).step_by(if flight == 0 { 13 } else { 3 }) {
            let mut n = 0;
            let mut p = Pair::new(&p256(), router().pin());
            let good = p.run(5000, |sent| {
                if n == flight {
                    let at = at % sent.len();
                    sent[at] ^= 1 << (at % 8);
                }
                n += 1;
            });
            // Only the message that changes nothing may be damaged: the outer version
            // of a record, and the change of the cipher that is there for old devices.
            damaged += u32::from(!good || p.server.client().is_none());
        }
    }
    assert!(damaged > 100, "{damaged}");
}

#[test]
fn junk_never_panics() {
    let provider = provider(random);
    let server = server(&provider, &[ed25519().public().id()]);
    let (mut out, mut data) = (vec![], vec![]);
    for len in 0..300 {
        let mut junk = vec![0; len * 20];
        random(&mut junk);
        if len % 2 == 0 {
            // At least the header of a record.
            for (byte, header) in junk.iter_mut().zip([22, 3, 1, 0, 200, 1, 0, 0, 196]) {
                *byte = header;
            }
        }
        let mut connection = server.accept().unwrap();
        let mut rest = &junk[..];
        while !rest.is_empty() {
            let (used, result) = connection.receive(rest, &mut out, &mut data);
            rest = &rest[used..];
            if result.is_err() {
                break;
            }
        }
        assert!(connection.client().is_none() && data.is_empty());
    }
}

#[test]
fn pins_have_the_form_of_curl() {
    let pin = router().pin();
    let text = pin.to_string();
    assert!(
        text.starts_with("sha256//") && text.len() == 8 + 44,
        "{text}"
    );
    assert_eq!(text.parse(), Ok(pin));
    let certificate = router().certificate("router", &[], &[]);
    assert_eq!(Pin::of(&certificate), Ok(pin));
    for wrong in ["", "sha256//", &text[8..], &text[..50], &format!("{text}=")] {
        assert!(wrong.parse::<Pin>().is_err(), "{wrong}");
    }
}

#[test]
fn damaged_certificates_never_panic() {
    let good = p256().certificate("me", &["10.1.0.1".parse().unwrap()], &["router"]);
    let known = keys::Known::new(&[p256().public().id()]);
    assert_eq!(known.find(&good), Some(p256().public()));
    for at in 0..good.len() {
        for bit in [1, 0x10, 0x80] {
            let mut bytes = good.to_vec();
            bytes[at] ^= bit;
            known.find(&bytes.clone().into());
            bytes.truncate(at);
            assert_eq!(known.find(&bytes.into()), None);
        }
    }
}

/// Cuts what is inside plain records into other records.
fn split(records: &[u8], size: usize) -> Vec<u8> {
    let (mut out, mut rest) = (vec![], records);
    while let [kind, a, b, high, low, more @ ..] = rest {
        let (body, next) = more.split_at(usize::from(u16::from_be_bytes([*high, *low])));
        for part in body.chunks(if *kind == 22 { size } else { body.len() }) {
            out.extend([*kind, *a, *b, 0, 0]);
            let at = out.len() - 2;
            out[at..].copy_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend(part);
        }
        rest = next;
    }
    out
}

/// rustls keeps places in our memory. Whatever a stranger sends, they must fit.
#[test]
fn messages_in_pieces_never_panic() {
    let mut hello = vec![];
    Pair::new(&ed25519(), router().pin()).run(5000, |sent| {
        if hello.is_empty() {
            hello.clone_from(sent);
        }
    });
    let mut answered = 0;
    for size in [1, 2, 3, 5, 100, 700, 1500] {
        for step in 0..400 {
            let mut first = true;
            let mut p = Pair::new(&ed25519(), router().pin());
            p.run(1 + step * 11, |sent| {
                if std::mem::take(&mut first) {
                    *sent = split(sent, size);
                    if step > 1 {
                        let mut at = [0; 8];
                        random(&mut at);
                        let at = u64::from_le_bytes(at) as usize % sent.len();
                        sent[at] ^= 1 << (step % 8);
                    }
                }
            });
            answered += u32::from(p.server.client().is_some());
        }
    }
    println!("{answered} answered");
    assert!(answered >= 8, "{answered}");
}

/// An answer while the client has sent only the first part of a message.
#[test]
fn an_unfinished_record_does_not_matter_to_our_answer() {
    let mut p = Pair::new(&ed25519(), router().pin());
    assert!(p.run(5000, |_| ()));
    p.client.refresh_traffic_keys().unwrap();
    p.client.writer().write_all(b"hello").unwrap();
    let mut sent = vec![];
    while p.client.wants_write() {
        p.client.write_tls(&mut sent).unwrap();
    }
    let (mut out, mut data, mut answer) = (vec![], vec![], [0; 100]);
    for byte in &sent {
        let (used, result) = p.server.receive(&[*byte], &mut out, &mut data);
        assert_eq!((used, result), (1, Ok(())));
        let len = p.server.send(b"x", &mut answer).unwrap();
        out.extend(&answer[..len]);
    }
    assert_eq!(data, b"hello");
    let mut rest = &out[..];
    while !rest.is_empty() {
        p.client.read_tls(&mut rest).unwrap();
        p.client.process_new_packets().unwrap();
    }
    let mut got = vec![0; sent.len()];
    p.client.reader().read_exact(&mut got).unwrap();
    assert!(got.iter().all(|b| *b == b'x'));
}
