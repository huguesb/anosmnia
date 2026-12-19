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

/// A key is looked up twice: with the client's signature, and again after the handshake.
/// Each of the two refuses a stranger when the other one would let him in.
#[test]
fn each_check_alone_refuses_a_stranger() {
    let stranger = PrivateKey::ed25519(&[3; 32]);
    let known = [ed25519().public().id()];
    let all = [known[0], stranger.public().id()];
    for (during, after) in [(&known[..], &all[..]), (&all[..], &known[..])] {
        for (key, welcome) in [(ed25519(), true), (stranger.clone(), false)] {
            let mut p = Pair::new(&key, router().pin());
            let server = server(&provider(random), during);
            p.server = server.accept_with(after).unwrap();
            p.client.writer().write_all(b"hello").unwrap();
            assert_eq!(p.run(5000, |_| ()), welcome);
            assert_eq!(p.server.client().is_some(), welcome);
            // Nor does he get an answer later.
            assert_eq!(p.server.send(b"x", &mut [0; 100]).is_ok(), welcome);
        }
    }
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
    assert_eq!(keys::public_of(&good), Some(p256().public()));
    for at in 0..good.len() {
        for bit in [1, 0x10, 0x80] {
            let mut bytes = good.to_vec();
            bytes[at] ^= bit;
            keys::public_of(&bytes.clone().into());
            bytes.truncate(at);
            assert_eq!(keys::public_of(&bytes.into()), None);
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

/// Someone who has only the public key of an administrator, which is no secret, must not
/// learn from the answer whether the router knows it.
#[test]
fn a_stranger_does_not_learn_whose_keys_are_known() {
    use rustls::client::ResolvesClientCert;
    use rustls::sign::CertifiedKey;
    use std::sync::Arc;

    #[derive(Debug)]
    struct Borrowed(Arc<CertifiedKey>);
    impl ResolvesClientCert for Borrowed {
        fn resolve(&self, _: &[&[u8]], _: &[rustls::SignatureScheme]) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
        fn has_certs(&self) -> bool {
            true
        }
    }

    let own = PrivateKey::ed25519(&[3; 32]);
    let answer_to = |whose: PrivateKey| {
        let certificate = whose.certificate("me", &[], &[]);
        let key = CertifiedKey::new(vec![certificate], Arc::new(own.clone()));
        let mut p = Pair::new(&own, router().pin());
        let config = crate::client::config(&provider(random), &own, router().pin()).unwrap();
        let mut config = config;
        config.client_auth_cert_resolver = Arc::new(Borrowed(Arc::new(key)));
        p.client = ClientConnection::new(Arc::new(config), "router".try_into().unwrap()).unwrap();
        assert!(!p.run(5000, |_| ()) && p.server.client().is_none());
        p.client.process_new_packets().unwrap_err().to_string()
    };
    let unknown = answer_to(PrivateKey::ed25519(&[4; 32]));
    assert_eq!(answer_to(ed25519()), unknown);
}

/// The halves of a share that a stranger can choose badly.
#[test]
fn weak_and_damaged_shares_are_refused() {
    let provider = provider(random);
    let group = provider.kx_groups[0];
    let client = group.start().unwrap();
    let good = client.pub_key().to_vec();
    assert_eq!(good.len(), 1184 + 32);
    let answer = group.start_and_complete(&good).unwrap();
    assert_eq!(answer.pub_key.len(), 1088 + 32);
    let secret = client.complete(&answer.pub_key).unwrap();
    assert_eq!(secret.secret_bytes(), answer.secret.secret_bytes());
    assert_eq!(secret.secret_bytes().len(), 64);

    let refused = |share: &[u8]| group.start_and_complete(share).is_err();
    for len in [0, 32, 1183, 1184, 1215] {
        assert!(refused(&good[..len]), "{len}");
    }
    assert!(refused(&[&good[..], &[0]].concat()));
    // A coefficient of 3329 or more.
    for (at, value) in [(0, [0x01, 0x0d]), (0, [0xff, 0xff]), (1150, [0xff, 0xff])] {
        let mut bad = good.clone();
        bad[at..at + 2].copy_from_slice(&value);
        assert!(refused(&bad), "{at} {value:x?}");
    }
    // Points of low order, also in other forms.
    let low = [
        [0; 32],
        std::array::from_fn(|i| u8::from(i == 0)),
        std::array::from_fn(|i| match i {
            0 => 0xec,
            31 => 0x7f,
            _ => 0xff,
        }),
        std::array::from_fn(|i| match i {
            0 => 0xed,
            31 => 0x7f,
            _ => 0xff,
        }),
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
    ];
    for point in low {
        for high in [0, 0x80] {
            let mut bad = good.clone();
            bad[1184..].copy_from_slice(&point);
            bad[1184 + 31] |= high;
            assert!(refused(&bad), "{point:x?}");
        }
    }
    // A wrong ciphertext gives a different secret, not an error.
    let client = group.start().unwrap();
    let answer = group.start_and_complete(client.pub_key()).unwrap();
    let mut other = answer.pub_key.clone();
    other[5] ^= 1;
    let secret = client.complete(&other).unwrap();
    let (a, b) = (secret.secret_bytes(), answer.secret.secret_bytes());
    assert!(a[..32] != b[..32] && a[32..] == b[32..]);
}
