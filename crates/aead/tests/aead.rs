//! RFC 8439 vector, and the NEON version against the portable one. The NEON
//! tests only exist on ARM; crates/aead/test-arm runs them under qemu-arm.
use aead::{Aead, Forged, Key, Portable, counter_nonce};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // SplitMix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next() as u8;
        }
    }
    fn key(&mut self) -> Key {
        let mut k = [0; 32];
        self.fill(&mut k);
        k
    }
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 8439 section 2.8.2 (seal) and appendix A.5 (open).
fn rfc8439(aead: &impl Aead) {
    let key: Key = std::array::from_fn(|i| 0x80 + i as u8);
    let nonce = hex("070000004041424344454647").try_into().unwrap();
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you \
        only one tip for the future, sunscreen would be it.";
    let mut buf = plain.to_vec();
    let tag = aead.seal(&key, &nonce, &aad, &mut buf);
    assert_eq!(
        buf,
        hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
             3ff4def08e4b7a9de576d26586cec64b6116"
        )
    );
    assert_eq!(tag[..], hex("1ae10b594f09e26a7e902ecbd0600691"));
    assert_eq!(aead.open(&key, &nonce, &aad, &mut buf, &tag), Ok(()));
    assert_eq!(buf, plain);

    let key = hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0");
    let nonce = hex("000000000102030405060708").try_into().unwrap();
    let aad = hex("f33388860000000000004e91");
    let mut buf = hex(
        "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2
         4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf
         332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855
         9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4
         b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e
         af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a
         0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10
         49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29
         a6ad5cb4022b02709b",
    );
    let tag = hex("eead9d67890cbb22392336fea1851f38").try_into().unwrap();
    let key = key.try_into().unwrap();
    assert_eq!(aead.open(&key, &nonce, &aad, &mut buf, &tag), Ok(()));
    assert!(buf.starts_with(b"Internet-Drafts are draft documents"));
}

fn rejects_damage(aead: &impl Aead) {
    let mut rng = Rng(3);
    for len in [0usize, 1, 16, 64, 191, 192, 193, 448, 700, 1420] {
        let key = rng.key();
        let nonce = counter_nonce(rng.next());
        let mut sealed = vec![0; len];
        rng.fill(&mut sealed);
        let tag = aead.seal(&key, &nonce, b"aad", &mut sealed);
        for _ in 0..40 {
            let (mut buf, mut bad) = (sealed.clone(), tag);
            let bit = rng.next() as usize % ((len + 16) * 8);
            match buf.get_mut(bit / 8) {
                Some(b) => *b ^= 1 << (bit % 8),
                None => bad[bit / 8 - len] ^= 1 << (bit % 8),
            }
            assert_eq!(aead.open(&key, &nonce, b"aad", &mut buf, &bad), Err(Forged));
            assert!(buf.iter().all(|&b| b == 0), "plaintext left behind");
        }
        let mut buf = sealed.clone();
        assert_eq!(aead.open(&key, &nonce, b"aae", &mut buf, &tag), Err(Forged));
        assert_eq!(aead.open(&key, &nonce, b"aad", &mut sealed, &tag), Ok(()));
    }
}

#[test]
fn portable() {
    rfc8439(&Portable);
    rejects_damage(&Portable);
}

#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
mod neon {
    use super::*;
    use aead::Neon;

    // SAFETY: a Linux process on an ARMv7 CPU with NEON; the kernel preserves
    // the registers.
    const NEON: Neon = unsafe { Neon::new() };

    #[test]
    fn vectors() {
        rfc8439(&NEON);
        rejects_damage(&NEON);
    }

    fn compare(rng: &mut Rng, key: &Key, plain: &[u8], aad: &[u8], align: usize) {
        let nonce = counter_nonce(rng.next());
        let len = plain.len();
        let mut want = plain.to_vec();
        let want_tag = Portable.seal(key, &nonce, aad, &mut want);
        // Guard bytes on both sides catch writes outside the message.
        let mut store = vec![0xa5u8; len + 96];
        let start = store.as_ptr().align_offset(32) + align;
        store[start..start + len].copy_from_slice(plain);
        let tag = NEON.seal(key, &nonce, aad, &mut store[start..start + len]);
        assert_eq!(
            &store[start..start + len],
            &want[..],
            "len {len} align {align}"
        );
        assert_eq!(tag, want_tag, "len {len} align {align}");
        let opened = NEON.open(key, &nonce, aad, &mut store[start..start + len], &tag);
        assert_eq!(opened, Ok(()), "len {len} align {align}");
        assert_eq!(&store[start..start + len], plain);
        assert!(
            store[..start]
                .iter()
                .chain(&store[start + len..])
                .all(|&b| b == 0xa5)
        );
    }

    #[test]
    fn every_length() {
        let mut rng = Rng(1);
        for len in 0..=2100 {
            let mut plain = vec![0; len];
            rng.fill(&mut plain);
            let key = rng.key();
            compare(&mut rng, &key, &plain, &[], len % 32);
        }
    }

    #[test]
    fn every_alignment() {
        let mut rng = Rng(2);
        for len in [
            0, 1, 15, 16, 17, 64, 191, 192, 193, 447, 448, 449, 512, 704, 1420, 1424,
        ] {
            for align in 0..32 {
                let mut plain = vec![0; len];
                rng.fill(&mut plain);
                let key = rng.key();
                let mut aad = vec![0; rng.next() as usize % 70];
                rng.fill(&mut aad);
                compare(&mut rng, &key, &plain, &aad, align);
            }
        }
    }

    /// Ciphertext near all ones or all zeros drives the carries in Poly1305.
    #[test]
    fn extreme_mac_input() {
        let mut rng = Rng(4);
        for round in 0..3000 {
            let len = rng.next() as usize % 1500;
            let key = rng.key();
            let nonce = counter_nonce(round);
            let mut cipher: Vec<u8> = (0..len)
                .map(|_| match rng.next() % 16 {
                    0 => 0,
                    1 => 0xfb,
                    2 => 1,
                    _ => 0xff,
                })
                .collect();
            // Opening with a wrong tag erases the buffer, so get the plaintext
            // by sealing: the keystream XOR is its own inverse.
            Portable.seal(&key, &nonce, &[], &mut cipher);
            let mut other = cipher.clone();
            let a = Portable.seal(&key, &nonce, &[], &mut cipher);
            let b = NEON.seal(&key, &nonce, &[], &mut other);
            assert_eq!((a, &cipher), (b, &other));
            assert_eq!(NEON.open(&key, &nonce, &[], &mut other, &b), Ok(()));
        }
    }

    /// Memory between two pages that nobody may touch, not even to read.
    struct Fenced(*mut u8);

    const PAGE: usize = 4096;
    const ROOM: usize = 4 * PAGE;

    impl Fenced {
        fn new() -> Self {
            use std::ffi::{c_int, c_void};
            unsafe extern "C" {
                fn mmap(
                    at: *mut c_void,
                    len: usize,
                    rights: c_int,
                    flags: c_int,
                    file: c_int,
                    // In musl it has 64 bits everywhere.
                    offset: i64,
                ) -> *mut c_void;
                fn mprotect(at: *mut c_void, len: usize, rights: c_int) -> c_int;
            }
            const READ_WRITE: c_int = 3;
            const PRIVATE_ANONYMOUS: c_int = 0x22;
            let len = ROOM + 2 * PAGE;
            // SAFETY: new memory, whose first and last page nobody uses.
            unsafe {
                let null = std::ptr::null_mut();
                let start = mmap(null, len, 0, PRIVATE_ANONYMOUS, -1, 0);
                let error = std::io::Error::last_os_error();
                assert!(start.addr() as isize != -1, "{error}");
                let inner = start.byte_add(PAGE);
                assert_eq!(mprotect(inner, ROOM, READ_WRITE), 0);
                Self(inner.cast())
            }
        }

        /// A part that touches the end, or else the start.
        fn part(&mut self, len: usize, end: bool) -> &mut [u8] {
            assert!(len <= ROOM);
            let at = if end { ROOM - len } else { 0 };
            // SAFETY: inside the memory, which starts as zeros and is borrowed.
            unsafe { std::slice::from_raw_parts_mut(self.0.add(at), len) }
        }
    }

    /// Both versions do the same with whatever they get, and the fast one does not even
    /// read outside of it. Run longer with FUZZ_ITERATIONS, and others with FUZZ_SEED.
    #[test]
    fn random_messages() {
        let setting = |name, default| {
            let value = std::env::var(name).ok().and_then(|v| v.parse().ok());
            value.unwrap_or(default)
        };
        let mut rng = Rng(setting("FUZZ_SEED", 6));
        let (mut message, mut extra) = (Fenced::new(), Fenced::new());
        for round in 0..setting("FUZZ_ITERATIONS", 20_000) {
            // Mostly near the end of a block, a batch or both.
            let len = match rng.next() % 4 {
                0 => rng.next() as usize % 2000,
                1 => (rng.next() as usize % 100 * 16 + 1).saturating_sub(rng.next() as usize % 3),
                2 => (rng.next() as usize % 30 * 64 + 1).saturating_sub(rng.next() as usize % 3),
                _ => (rng.next() as usize % 60 * 256 + 193).saturating_sub(rng.next() as usize % 3),
            };
            let aad = extra.part(rng.next() as usize % 80, rng.next() & 1 == 0);
            let buf = message.part(len, rng.next() & 3 != 0);
            rng.fill(aad);
            match rng.next() % 4 {
                0 => buf.fill(rng.next() as u8),
                _ => rng.fill(buf),
            }
            let plain = buf.to_vec();
            let (key, nonce) = (rng.key(), counter_nonce(rng.next()));
            let mut want = plain.clone();
            let tag = Portable.seal(&key, &nonce, aad, &mut want);
            let what = format!("round {round}, length {len}, {} before", aad.len());
            assert_eq!(NEON.seal(&key, &nonce, aad, buf), tag, "{what}");
            assert!(*buf == want, "{what}");

            // Sometimes it is damaged on the way.
            let mut bad = tag;
            let hurt = rng.next() % 3;
            let at = rng.next() as usize;
            match hurt {
                0 => bad[at % 16] ^= 1 << (at >> 8 & 7),
                1 if len > 0 => {
                    buf[at % len] ^= 1 << (at >> 24 & 7);
                    want.copy_from_slice(buf);
                }
                _ => {}
            }
            let result = NEON.open(&key, &nonce, aad, buf, &bad);
            assert_eq!(
                result,
                Portable.open(&key, &nonce, aad, &mut want, &bad),
                "{what}"
            );
            assert!(*buf == want, "{what}");
            let good = hurt == 2 || hurt == 1 && len == 0;
            assert_eq!(result.is_ok(), good, "{what}");
            assert!(!good || *buf == plain, "{what}");
        }
    }

    /// Many batches in one message.
    #[test]
    fn long_message() {
        let mut rng = Rng(5);
        let mut plain = vec![0; 300_001];
        rng.fill(&mut plain);
        let key = rng.key();
        compare(&mut rng, &key, &plain, b"x", 3);
    }
}
