//! Certificates for tests, from an authority whose key everybody knows.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rustls::pki_types::CertificateDer;

use crate::authority::Authority;

const SEQUENCE: u8 = 0x30;
const ECDSA_SHA256: &[u8] = &[0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];

/// One element of DER, made from its parts.
fn der(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = match body.len() {
        len @ 0..128 => vec![kind, len as u8],
        len @ 128..256 => vec![kind, 0x81, len as u8],
        len => vec![kind, 0x82, (len >> 8) as u8, len as u8],
    };
    out.extend(body);
    out
}

fn name(text: &str) -> Vec<u8> {
    let common = der(
        SEQUENCE,
        &[&[6, 3, 0x55, 4, 3], &der(0x0c, &[text.as_bytes()])],
    );
    der(SEQUENCE, &[&der(0x31, &[&common])])
}

/// A time in the years from 2000 to 2049, from seconds since 1970.
fn date(time_s: u64) -> Vec<u8> {
    let (mut days, rest) = (time_s / 86_400 - 10_957, time_s % 86_400);
    let mut year = 0;
    let leap = |year: u64| u64::from(year.is_multiple_of(4));
    while days >= 365 + leap(year) {
        days -= 365 + leap(year);
        year += 1;
    }
    let mut month = 0;
    let lengths = [31, 28 + leap(year), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    while days >= lengths[month] {
        days -= lengths[month];
        month += 1;
    }
    let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
    let text = format!(
        "{year:02}{:02}{:02}{hour:02}{minute:02}{second:02}Z",
        month + 1,
        days + 1
    );
    der(0x17, &[text.as_bytes()])
}

/// When a certificate is valid, in seconds since 1970.
pub type Valid = core::ops::Range<u64>;

fn certificate(
    signer: &[u8; 32],
    issuer: &str,
    subject: &str,
    key: &[u8; 32],
    authority: bool,
    valid: &Valid,
) -> Vec<u8> {
    let algorithm = ECDSA_SHA256;
    let point = SigningKey::from_slice(key).unwrap();
    let point = point.verifying_key().to_sec1_point(false);
    let kind = der(
        SEQUENCE,
        &[
            &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1],
            &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7],
        ],
    );
    let key = der(SEQUENCE, &[&kind, &der(3, &[&[0], point.as_bytes()])]);
    let extension = if authority {
        let is_authority = der(4, &[&der(SEQUENCE, &[&[1, 1, 0xff]])]);
        der(
            SEQUENCE,
            &[&[6, 3, 0x55, 0x1d, 0x13, 1, 1, 0xff], &is_authority],
        )
    } else {
        let names = der(4, &[&der(SEQUENCE, &[&der(0x82, &[subject.as_bytes()])])]);
        der(SEQUENCE, &[&[6, 3, 0x55, 0x1d, 0x11], &names])
    };
    let content = der(
        SEQUENCE,
        &[
            &[0xa0, 3, 2, 1, 2, 2, 1, 1],
            algorithm,
            &name(issuer),
            &der(SEQUENCE, &[&date(valid.start), &date(valid.end)]),
            &name(subject),
            &key,
            &der(0xa3, &[&der(SEQUENCE, &[&extension])]),
        ],
    );
    let signature: Signature = SigningKey::from_slice(signer).unwrap().sign(&content);
    let signature = der(3, &[&[0], signature.to_der().as_bytes()]);
    der(SEQUENCE, &[&content, algorithm, &signature])
}

/// What clients must trust for the servers of this module, and what they show.
pub struct TestAuthority {
    key: [u8; 32],
    root: &'static [u8],
}

impl TestAuthority {
    /// Its key is made from the number.
    pub fn new(number: u8) -> Self {
        let key = [number; 32];
        let root = certificate(
            &key,
            "root",
            "root",
            &key,
            true,
            &(0x5000_0000..0x9000_0000),
        );
        Self {
            key,
            root: root.leak(),
        }
    }

    /// The certificate of its root.
    pub fn root(&self) -> &'static [u8] {
        self.root
    }

    /// A chain by somebody who has none of our keys, but gives all certificates the name of
    /// the root, so that each could be the issuer of each.
    pub fn imitated(&self, host: &str, others: usize) -> Vec<CertificateDer<'static>> {
        let valid = 0x5000_0000..0x9000_0000;
        let false_root = [99; 32];
        let mut chain = vec![certificate(
            &false_root,
            "root",
            host,
            &[98; 32],
            false,
            &valid,
        )];
        for n in 0..others {
            let key = [100 + n as u8; 32];
            chain.push(certificate(&false_root, "root", "root", &key, true, &valid));
        }
        chain.into_iter().map(CertificateDer::from).collect()
    }

    pub fn authority(&self) -> Authority {
        Authority::Test(self.root)
    }

    /// The certificates of a server with this key: its own and one in between.
    pub fn chain(&self, host: &str, key: &[u8; 32], valid: &Valid) -> Vec<CertificateDer<'static>> {
        let between = [0x77; 32];
        let own = certificate(&between, "between", host, key, false, valid);
        let long = 0x5000_0000..0x9000_0000;
        let other = certificate(&self.key, "root", "between", &between, true, &long);
        vec![own.into(), other.into()]
    }
}
