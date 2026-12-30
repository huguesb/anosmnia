//! The two message authentication codes at the end of each handshake message,
//! and the cookies behind the second one.
//!
//! mac1 proves the sender knows our public key; anything without it is dropped
//! before any costly work. mac2 is asked for only under load and proves the
//! sender receives packets at the address it uses.
use crate::message::{COOKIE, COOKIE_LEN, header};
use crate::time;
use blake2::Blake2sMac;
use blake2::digest::{KeyInit, Mac, consts::U16};
use chacha20poly1305::{AeadInOut, XChaCha20Poly1305};
use core::net::{IpAddr, SocketAddr};
use noise::hash::hash;
use noise::{PublicKey, Random};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type Code = [u8; 16];
/// Both codes.
const TAIL: usize = 32;

fn mac(key: &[u8], parts: &[&[u8]]) -> Code {
    // Keys are 16 or 32 bytes, which is always valid.
    let Ok(mut m) = Blake2sMac::<U16>::new_from_slice(key) else {
        return [0; 16];
    };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn mac1_key(owner: &PublicKey) -> [u8; 32] {
    hash(&[b"mac1----", &owner.0])
}

fn cookie_key(owner: &PublicKey) -> [u8; 32] {
    hash(&[b"cookie--", &owner.0])
}

/// The message without its codes, mac1, mac2.
fn split(message: &[u8]) -> Option<(&[u8], &Code, &Code)> {
    let (body, codes) = message.split_last_chunk::<TAIL>()?;
    let (mac1, mac2) = codes.split_first_chunk::<16>()?;
    Some((body, mac1, mac2.try_into().ok()?))
}

/// Checks messages sent to us.
pub(crate) struct Checker {
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    /// Random, renewed every two minutes; cookies are derived from it.
    secret: Zeroizing<[u8; 32]>,
    renewed: Option<u64>,
}

impl Checker {
    pub fn new(ours: &PublicKey) -> Self {
        Self {
            mac1_key: mac1_key(ours),
            cookie_key: cookie_key(ours),
            secret: Zeroizing::new([0; 32]),
            renewed: None,
        }
    }

    pub fn mac1_ok(&self, message: &[u8]) -> bool {
        split(message)
            .is_some_and(|(body, mac1, _)| mac(&self.mac1_key, &[body]).ct_eq(mac1).into())
    }

    fn cookie(&mut self, now: u64, from: SocketAddr, rng: &mut impl Random) -> Zeroizing<Code> {
        let fresh = |t: u64| t <= now && now.saturating_sub(t) < time::COOKIE_LIFETIME;
        if !self.renewed.is_some_and(fresh) {
            rng.fill(self.secret.as_mut_slice());
            self.renewed = Some(now);
        }
        let port = from.port().to_be_bytes();
        // Of different lengths, so that no two addresses look the same.
        let secret = self.secret.as_slice();
        Zeroizing::new(match from.ip() {
            IpAddr::V4(ip) => mac(secret, &[&ip.octets(), &port]),
            IpAddr::V6(ip) => mac(secret, &[&ip.octets(), &port]),
        })
    }

    pub fn mac2_ok(
        &mut self,
        now: u64,
        from: SocketAddr,
        message: &[u8],
        rng: &mut impl Random,
    ) -> bool {
        let cookie = self.cookie(now, from, rng);
        split(message).is_some_and(|(body, mac1, mac2)| {
            mac(cookie.as_slice(), &[body, mac1]).ct_eq(mac2).into()
        })
    }

    /// Answers `message`, sent by the holder of index `sender`, with a cookie.
    /// The reply is smaller than either message it answers.
    pub fn reply(
        &mut self,
        now: u64,
        from: SocketAddr,
        message: &[u8],
        sender: u32,
        rng: &mut impl Random,
        out: &mut [u8],
    ) -> Option<usize> {
        let (_, mac1, _) = split(message)?;
        let cookie = self.cookie(now, from, rng);
        let rest = header(out.get_mut(..COOKIE_LEN)?, [COOKIE, sender]);
        let (nonce, sealed) = rest.split_first_chunk_mut::<24>()?;
        rng.fill(nonce);
        let (body, tag) = sealed.split_first_chunk_mut::<16>()?;
        *body = *cookie;
        let code = XChaCha20Poly1305::new((&self.cookie_key).into())
            .encrypt_inout_detached((&*nonce).into(), mac1, body.as_mut_slice().into())
            .ok()?;
        tag.copy_from_slice(&code);
        Some(COOKIE_LEN)
    }
}

/// Signs messages we send to one peer.
pub(crate) struct Signer {
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    cookie: Option<(Zeroizing<Code>, u64)>,
    /// Our index and mac1 in the last message, until a cookie answers it.
    sent: Option<(u32, Code)>,
}

impl Signer {
    pub fn new(theirs: &PublicKey) -> Self {
        Self {
            mac1_key: mac1_key(theirs),
            cookie_key: cookie_key(theirs),
            cookie: None,
            sent: None,
        }
    }

    /// Fills in the last 32 bytes of `message`.
    pub fn sign(&mut self, now: u64, index: u32, message: &mut [u8]) {
        let Some((body, codes)) = message.split_last_chunk_mut::<TAIL>() else {
            return;
        };
        let mac1 = mac(&self.mac1_key, &[body]);
        let mac2 = match &self.cookie {
            Some((cookie, at)) if now.saturating_sub(*at) < time::COOKIE_LIFETIME => {
                mac(cookie.as_slice(), &[body, &mac1])
            }
            _ => [0; 16],
        };
        for (d, s) in codes.as_chunks_mut::<16>().0.iter_mut().zip([mac1, mac2]) {
            *d = s;
        }
        self.sent = Some((index, mac1));
    }

    /// Takes a cookie reply. True if it answers our last message.
    pub fn receive(&mut self, now: u64, index: u32, nonce: &[u8; 24], sealed: &[u8]) -> bool {
        let Some((_, mac1)) = self.sent.filter(|(i, _)| *i == index) else {
            return false;
        };
        let Some((body, tag)) = sealed.split_first_chunk::<16>() else {
            return false;
        };
        let Ok(tag) = <&[u8; 16]>::try_from(tag) else {
            return false;
        };
        let mut cookie = Zeroizing::new(*body);
        let opened = XChaCha20Poly1305::new((&self.cookie_key).into()).decrypt_inout_detached(
            nonce.into(),
            &mac1,
            cookie.as_mut_slice().into(),
            tag.into(),
        );
        if opened.is_err() {
            return false;
        }
        self.cookie = Some((cookie, now));
        self.sent = None;
        true
    }
}
