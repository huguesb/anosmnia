//! The published "cacophony" Noise vectors, then misuse and damage.
use aead::{Aead, Portable, counter_nonce};
use noise::{Error, Incoming, Initiator, Protocol, PublicKey, Secret, SecretKey, Transport};

struct Vector {
    psk: Option<&'static str>,
    handshake_hash: &'static str,
    messages: &'static [(&'static str, &'static str)],
}

const PROLOGUE: &str = "4a6f686e2047616c74";
const INIT_STATIC: &str = "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1";
const INIT_EPHEMERAL: &str = "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a";
const RESP_PUBLIC: &str = "31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62";
const RESP_STATIC: &str = "4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893";
const RESP_EPHEMERAL: &str = "bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b";

const VECTORS: &[Vector] = &[
    Vector {
        psk: None,
        handshake_hash: "48f3cb8bc9319da4ba1e9933991b1c4ed4034f1f126a76d3a1fbcfd7f94248d4",
        messages: &[
            (
                "4c756477696720766f6e204d69736573",
                "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79440b03ddc7aac5123d06a1b23b71670e32e76c28239a7ca4ac8f784de7e44c1adbfc6e83fef7352a58d9d56157400c0a737b1d171ce368229c7b752ac25b8faf4eca690f6d896f543be02c996ab2b86b76",
            ),
            (
                "4d757272617920526f746862617264",
                "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843d9b5a8927f0ac9655ef76833bc7e5561f42e691ac8404efd6fbd6308b6a27c",
            ),
            (
                "462e20412e20486179656b",
                "2c256ed08fcd08c2980f954ee4beaccb61c9581340f5dd2fd1cf3b",
            ),
            (
                "4361726c204d656e676572",
                "d6033f70eee20945c7c9dba304e397ee3b284ff5e00fd9efb095d3",
            ),
            (
                "4a65616e2d426170746973746520536179",
                "a9c068ca5d8babf72560652d8e851adbfac35c8a66e810d560863173e96adf4cfe",
            ),
            (
                "457567656e2042f6686d20766f6e2042617765726b",
                "2a09d8f459e5927e40fdd2eddc99bdafb04e13a26f145cb5cfe9e6ba34c94331ebc17d5156",
            ),
        ],
    },
    Vector {
        psk: Some("54686973206973206d7920417573747269616e20706572737065637469766521"),
        handshake_hash: "f5191b875290abcd41347ac3622d9679688a7e980229cb937ef748336cfde0e5",
        messages: &[
            (
                "4c756477696720766f6e204d69736573",
                "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944001e21de9f98ddd8e2ad57527207feb56253c9c94a9e496782ecfcb2a75fbcaf1b52948cc48daefe660c62119ab5000980c84831215f2441eba616548e832985464cf17e51ee93109008399a21f7e13f",
            ),
            (
                "4d757272617920526f746862617264",
                "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843cb765f2caef0751b8f007572dab0322217755c0632f365717edbf34d33e87a",
            ),
            (
                "462e20412e20486179656b",
                "8153ca9833bc3c1b91a7e66e5f4d4f5b59bf9e64c2f20d15f0bba7",
            ),
            (
                "4361726c204d656e676572",
                "07af0c9c86e1b4e80f36b04ff7688d51141af3debd0332f0a705ef",
            ),
            (
                "4a65616e2d426170746973746520536179",
                "6ab1467c0448cc78394494abaaf23afce0e234315d6e2624dcbfa8a21c1c4d073d",
            ),
            (
                "457567656e2042f6686d20766f6e2042617765726b",
                "dfc346c0d2296ae6cf1acf6f12b8456a1dba228cf8d8b774aacf1c47fc53aa80ebc7a4c292",
            ),
        ],
    },
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn key(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

fn fixed(s: &str) -> impl FnMut(&mut [u8]) {
    let bytes = hex(s);
    move |out: &mut [u8]| out.copy_from_slice(&bytes)
}

#[test]
fn vectors() {
    let prologue = hex(PROLOGUE);
    let (init, resp) = (
        SecretKey::from_bytes(key(INIT_STATIC)),
        SecretKey::from_bytes(key(RESP_STATIC)),
    );
    let (init_pub, resp_pub) = (init.public(), resp.public());
    assert_eq!(resp_pub.0, key(RESP_PUBLIC));
    let ss = init.agree(&resp_pub).ok().unwrap();
    for v in VECTORS {
        let protocol = match v.psk {
            Some(_) => Protocol::ik_psk2(&prologue),
            None => Protocol::ik(&prologue),
        };
        let psk = Secret::from_bytes(v.psk.map_or([0; 32], key));
        let [(p1, c1), (p2, c2), rest @ ..] = v.messages else {
            unreachable!()
        };
        let mut out = [0; 256];
        let (state, n) = Initiator::start(
            protocol,
            &init_pub,
            &resp_pub,
            &ss,
            &mut fixed(INIT_EPHEMERAL),
            &hex(p1),
            &mut out,
        )
        .ok()
        .unwrap();
        let m1 = out[..n].to_vec();
        assert_eq!(m1, hex(c1));

        let incoming = Incoming::read(protocol, &resp, &resp_pub, &m1)
            .ok()
            .unwrap();
        assert_eq!(incoming.remote(), &init_pub);
        let (responder, n) = incoming.accept(&ss, &mut out).ok().unwrap();
        assert_eq!(out[..n], hex(p1));
        let (b, n) = responder
            .reply(&mut fixed(RESP_EPHEMERAL), &psk, &hex(p2), &mut out)
            .ok()
            .unwrap();
        let m2 = out[..n].to_vec();
        assert_eq!(m2, hex(c2));

        let (a, n) = state.finish(&init, &psk, &m2, &mut out).ok().unwrap();
        assert_eq!(out[..n], hex(p2));
        assert_eq!(a.handshake_hash, key(v.handshake_hash));
        assert_eq!(b.handshake_hash, a.handshake_hash);

        for (i, (plain, cipher)) in rest.iter().enumerate() {
            let (from, to): (&Transport, &Transport) = if i % 2 == 0 { (&a, &b) } else { (&b, &a) };
            assert!(from.send == to.receive);
            let mut buf = hex(plain);
            let nonce = counter_nonce(i as u64 / 2);
            let tag = Portable.seal(from.send.as_bytes(), &nonce, &[], &mut buf);
            buf.extend(tag);
            assert_eq!(buf, hex(cipher));
        }
    }
}

struct Pair {
    a: SecretKey,
    b: SecretKey,
    a_pub: PublicKey,
    b_pub: PublicKey,
    ss: Secret,
}

fn pair() -> Pair {
    let (a, b) = (
        SecretKey::from_bytes([1; 32]),
        SecretKey::from_bytes([2; 32]),
    );
    let (a_pub, b_pub) = (a.public(), b.public());
    let ss = a.agree(&b_pub).ok().unwrap();
    assert!(ss == b.agree(&a_pub).ok().unwrap());
    Pair {
        a,
        b,
        a_pub,
        b_pub,
        ss,
    }
}

const P: Protocol = Protocol::ik(b"test");

#[test]
fn every_damaged_byte_is_refused() {
    let k = pair();
    let psk = Secret::from_bytes([0; 32]);
    let mut out = [0; 200];
    let (state, n) = Initiator::start(
        P,
        &k.a_pub,
        &k.b_pub,
        &k.ss,
        &mut |o: &mut [u8]| o.fill(7),
        b"hello",
        &mut out,
    )
    .ok()
    .unwrap();
    let m1 = out[..n].to_vec();
    let accept = |m: &[u8]| -> Result<Vec<u8>, Error> {
        let mut p = [0; 200];
        let (_, n) = Incoming::read(P, &k.b, &k.b_pub, m)?.accept(&k.ss, &mut p)?;
        Ok(p[..n].to_vec())
    };
    assert_eq!(accept(&m1).unwrap(), b"hello");
    for i in 0..m1.len() {
        let mut bad = m1.clone();
        // Not the top bit of the ephemeral key: X25519 ignores it, though the
        // hash does not.
        bad[i] ^= 0x40;
        assert!(accept(&bad).is_err(), "byte {i}");
        assert!(accept(&m1[..i]).is_err(), "length {i}");
    }
    let (responder, _) = Incoming::read(P, &k.b, &k.b_pub, &m1)
        .ok()
        .unwrap()
        .accept(&k.ss, &mut out)
        .ok()
        .unwrap();
    let (_, n) = responder
        .reply(&mut |o: &mut [u8]| o.fill(9), &psk, b"yes", &mut out)
        .ok()
        .unwrap();
    let m2 = out[..n].to_vec();
    let mut p = [0; 64];
    for i in 0..m2.len() {
        let mut bad = m2.clone();
        bad[i] ^= 1;
        assert!(state.finish(&k.a, &psk, &bad, &mut p).is_err());
        assert!(state.finish(&k.a, &psk, &m2[..i], &mut p).is_err());
    }
    // None of that spoiled the state.
    let (_, n) = state.finish(&k.a, &psk, &m2, &mut p).ok().unwrap();
    assert_eq!(&p[..n], b"yes");
}

#[test]
fn weak_keys_are_refused() {
    let k = pair();
    // Points of small order: zero, one, and p - 1, p, p + 1.
    let mut points = [[0u8; 32], [0; 32], [0xff; 32], [0xff; 32], [0xff; 32]];
    points[1][0] = 1;
    for (p, low) in points[2..].iter_mut().zip([0xec, 0xed, 0xee]) {
        p[0] = low;
        p[31] = 0x7f;
    }
    for p in points {
        assert_eq!(k.a.agree(&PublicKey(p)).err(), Some(Error::WeakKey));
    }
}

#[test]
fn short_buffers_are_an_error() {
    let k = pair();
    for len in 0..noise::MESSAGE1_OVERHEAD + 5 {
        let mut out = vec![0; len];
        let r = Initiator::start(
            P,
            &k.a_pub,
            &k.b_pub,
            &k.ss,
            &mut |o: &mut [u8]| o.fill(7),
            b"hello",
            &mut out,
        );
        assert_eq!(r.err(), Some(Error::Length));
    }
}
