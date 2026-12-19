//! Keys and self-signed certificates.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::net::Ipv4Addr;
use core::str::FromStr;

use base64ct::{Base64, Encoding};
use config::{SshKey, public_key};
use ed25519_dalek::Signer as _;
use p256::ecdsa::signature::Verifier as _;
use rustls::pki_types::CertificateDer;
use rustls::server::ParsedCertificate;
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

/// Object identifiers with their type and length.
const ID_ED25519: &[u8] = &[6, 3, 0x2b, 0x65, 0x70];
#[cfg(feature = "client")]
const ID_ECDSA_SHA256: &[u8] = &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
const ID_COMMON_NAME: &[u8] = &[6, 3, 0x55, 4, 3];
const ID_ALTERNATIVE_NAMES: &[u8] = &[6, 3, 0x55, 0x1d, 0x11];
const ID_BASIC_CONSTRAINTS: &[u8] = &[6, 3, 0x55, 0x1d, 0x13];

/// Types in DER.
const BITS: u8 = 3;
const BYTES: u8 = 4;
const TEXT: u8 = 0x0c;
const SHORT_TIME: u8 = 0x17;
const TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const DNS_NAME: u8 = 0x82;
const IP_ADDRESS: u8 = 0x87;
const EXTENSIONS: u8 = 0xa3;

/// One element of DER, made from its parts.
fn der(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let len = u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes();
    let mut out = match len {
        [0, 0, 0, a @ 0..128] => vec![kind, a],
        [0, 0, 0, a] => vec![kind, 0x81, a],
        [0, 0, a, b] => vec![kind, 0x82, a, b],
        [a, b, c, d] => vec![kind, 0x84, a, b, c, d],
    };
    out.extend_from_slice(&body);
    out
}

/// A key of a kind that we can check. Another kind needs a place here and in
/// [`SCHEMES`], and a line in `config::SshKey`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PublicKey {
    Ed25519([u8; 32]),
    /// ECDSA with P-256: the point, not compressed.
    P256([u8; 65]),
}

impl PublicKey {
    /// From the form that certificates have (SubjectPublicKeyInfo).
    fn read(info: &[u8]) -> Option<Self> {
        if let Some(key) = info.strip_prefix(&public_key::ED25519) {
            return Some(Self::Ed25519(key.try_into().ok()?));
        }
        let point = info.strip_prefix(&public_key::P256)?;
        Some(Self::P256(point.try_into().ok()?))
    }

    fn parts(&self) -> [&[u8]; 2] {
        match self {
            Self::Ed25519(key) => [&public_key::ED25519, key],
            Self::P256(point) => [&public_key::P256, point],
        }
    }

    /// What the config has for this key.
    pub fn id(&self) -> SshKey {
        SshKey::of(&self.parts())
    }
}

/// The key in a certificate, as it is there. Nothing else in it counts.
fn key_of(certificate: &CertificateDer) -> Result<Vec<u8>, Error> {
    let parsed = ParsedCertificate::try_from(certificate)?;
    Ok(parsed.subject_public_key_info().to_vec())
}

/// The key in a certificate, if it is of a kind that we can check.
pub fn public_of(certificate: &CertificateDer) -> Option<PublicKey> {
    PublicKey::read(&key_of(certificate).ok()?)
}

/// The key of a router, which has this kind only.
#[cfg(feature = "client")]
pub fn ed25519_of(certificate: &CertificateDer) -> Result<PublicKey, Error> {
    let key = PublicKey::read(&key_of(certificate)?);
    key.filter(|key| matches!(key, PublicKey::Ed25519(_)))
        .ok_or(Error::General("the router has another kind of key".into()))
}

/// Keys that may connect.
#[derive(Debug)]
pub struct Known(Vec<SshKey>);

impl Known {
    pub fn new(keys: &[SshKey]) -> Self {
        Self(keys.to_vec())
    }

    /// Whether this one is among them. It takes the same time for every key.
    pub fn has(&self, key: &PublicKey) -> bool {
        let id = key.id();
        self.0.iter().fold(false, |found, k| found | (*k == id))
    }
}

pub const SCHEMES: [SignatureScheme; 2] = [
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

/// Whether this key has signed the message.
pub fn verify(key: &PublicKey, scheme: SignatureScheme, message: &[u8], signature: &[u8]) -> bool {
    match (key, scheme) {
        (PublicKey::Ed25519(key), SignatureScheme::ED25519) => {
            let key = ed25519_dalek::VerifyingKey::from_bytes(key);
            let signature = ed25519_dalek::Signature::from_slice(signature);
            let both = key.ok().zip(signature.ok());
            both.is_some_and(|(key, signature)| key.verify_strict(message, &signature).is_ok())
        }
        (PublicKey::P256(point), SignatureScheme::ECDSA_NISTP256_SHA256) => {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(point);
            let signature = p256::ecdsa::DerSignature::from_bytes(signature);
            let both = key.ok().zip(signature.ok());
            both.is_some_and(|(key, signature)| key.verify(message, &signature).is_ok())
        }
        _ => false,
    }
}

/// Identifies the router: SHA-256 of its public key, in the form that curl takes for
/// `--pinnedpubkey`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pin([u8; 32]);

const PIN: &str = "sha256//";

impl Pin {
    pub fn of(certificate: &CertificateDer) -> Result<Self, Error> {
        Ok(Self(SshKey::of(&[&key_of(certificate)?]).0))
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = [0; 44];
        let text = Base64::encode(&self.0, &mut text).map_err(|_| fmt::Error)?;
        write!(f, "{PIN}{text}")
    }
}

impl FromStr for Pin {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut pin = [0; 32];
        let base64 = text.strip_prefix(PIN).unwrap_or_default();
        match Base64::decode(base64, &mut pin) {
            Ok(bytes) if bytes.len() == 32 => Ok(Self(pin)),
            _ => Err("expected the router's key as on its console: sha256//... in base64"),
        }
    }
}

/// Who we are.
#[derive(Clone, Debug)]
pub struct PrivateKey(Secret);

#[derive(Clone)]
enum Secret {
    Ed25519(ed25519_dalek::SigningKey),
    #[cfg(feature = "client")]
    P256(p256::ecdsa::SigningKey),
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a private key")
    }
}

impl PrivateKey {
    pub fn ed25519(secret: &[u8; 32]) -> Self {
        Self(Secret::Ed25519(ed25519_dalek::SigningKey::from_bytes(
            secret,
        )))
    }

    /// `None` if these bytes are not a key.
    #[cfg(feature = "client")]
    pub fn p256(secret: &[u8]) -> Option<Self> {
        let key = p256::ecdsa::SigningKey::from_slice(secret).ok()?;
        Some(Self(Secret::P256(key)))
    }

    pub fn public(&self) -> PublicKey {
        match &self.0 {
            Secret::Ed25519(key) => PublicKey::Ed25519(key.verifying_key().to_bytes()),
            #[cfg(feature = "client")]
            Secret::P256(key) => {
                let mut point = [0; 65];
                let bytes = key.verifying_key().to_sec1_point(false);
                point
                    .iter_mut()
                    .zip(bytes.as_bytes())
                    .for_each(|(o, b)| *o = *b);
                PublicKey::P256(point)
            }
        }
    }

    pub fn pin(&self) -> Pin {
        Pin(self.public().id().0)
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.0 {
            Secret::Ed25519(key) => key.sign(message).to_bytes().to_vec(),
            #[cfg(feature = "client")]
            Secret::P256(key) => {
                let signature: p256::ecdsa::DerSignature = key.sign(message);
                signature.as_bytes().to_vec()
            }
        }
    }

    /// A certificate signed with the same key. It never expires, as the router may not
    /// know the time.
    pub fn certificate(
        &self,
        name: &str,
        addresses: &[Ipv4Addr],
        names: &[&str],
    ) -> CertificateDer<'static> {
        let algorithm = match &self.0 {
            Secret::Ed25519(_) => der(SEQUENCE, &[ID_ED25519]),
            #[cfg(feature = "client")]
            Secret::P256(_) => der(SEQUENCE, &[ID_ECDSA_SHA256]),
        };
        let name = der(SEQUENCE, &[ID_COMMON_NAME, &der(TEXT, &[name.as_bytes()])]);
        let name = der(SEQUENCE, &[&der(SET, &[&name])]);
        let validity = der(
            SEQUENCE,
            &[
                &der(SHORT_TIME, &[b"000101000000Z"]),
                &der(TIME, &[b"99991231235959Z"]),
            ],
        );
        let names = names.iter().map(|n| der(DNS_NAME, &[n.as_bytes()]));
        let addresses = addresses.iter().map(|a| der(IP_ADDRESS, &[&a.octets()]));
        let others = names.chain(addresses).collect::<Vec<_>>().concat();
        let extension = |id, critical: &[u8], value: &[u8]| {
            let value = der(BYTES, &[&der(SEQUENCE, &[value])]);
            der(SEQUENCE, &[id, critical, &value])
        };
        // It is its own authority, or curl would not take it with --cacert.
        const TRUE: &[u8] = &[1, 1, 0xff];
        let mut extensions = extension(ID_BASIC_CONSTRAINTS, TRUE, TRUE);
        if !others.is_empty() {
            extensions.extend(extension(ID_ALTERNATIVE_NAMES, &[], &others));
        }
        let contents = der(
            SEQUENCE,
            &[
                &[0xa0, 3, 2, 1, 2], // version 3
                &[2, 1, 1],          // serial number
                &algorithm,
                &name,
                &validity,
                &name,
                &self.public().parts().concat(),
                &der(EXTENSIONS, &[&der(SEQUENCE, &[&extensions])]),
            ],
        );
        let signature = der(BITS, &[&[0], &self.sign(&contents)]);
        der(SEQUENCE, &[&contents, &algorithm, &signature]).into()
    }

    fn scheme(&self) -> SignatureScheme {
        match &self.0 {
            Secret::Ed25519(_) => SignatureScheme::ED25519,
            #[cfg(feature = "client")]
            Secret::P256(_) => SignatureScheme::ECDSA_NISTP256_SHA256,
        }
    }
}

impl SigningKey for PrivateKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let ours = offered.contains(&self.scheme());
        ours.then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        match &self.0 {
            Secret::Ed25519(_) => SignatureAlgorithm::ED25519,
            #[cfg(feature = "client")]
            Secret::P256(_) => SignatureAlgorithm::ECDSA,
        }
    }
}

impl Signer for PrivateKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(Self::sign(self, message))
    }
    fn scheme(&self) -> SignatureScheme {
        Self::scheme(self)
    }
}
