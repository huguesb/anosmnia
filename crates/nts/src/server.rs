//! The other side, for tests: an authority and servers, which can also misbehave.

use std::io::{Read, Write};
use std::sync::Arc;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    DigitallySignedStruct, DistinguishedName, NamedGroup, ServerConfig, ServerConnection,
    SignatureScheme, version,
};
use tls::{PrivateKey, Provider, Random};

use crate::authority::Authority;
use crate::exchange::{Keys, PROTOCOL};
use crate::session::TO_1970;
use crate::{packet, provider, record, siv};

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
pub type Valid = std::ops::Range<u64>;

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

/// How a server behaves. Everything is as it should be by default.
#[derive(Clone, Default)]
pub struct Manners {
    /// It has no X25519MLKEM768, like most public servers.
    pub classical: bool,
    /// Its answers have this kiss code and no proof.
    pub kiss: Option<[u8; 4]>,
    /// It does not know the time.
    pub lost: bool,
    /// Another place to ask for the time.
    pub host: Option<(String, u16)>,
    /// More certificates after its own.
    pub more: Vec<Vec<u8>>,
    /// It wants a certificate from us, by one of so many authorities.
    pub authorities: usize,
}

/// Asks for a certificate, and does without.
#[derive(Debug)]
struct Asks(Vec<DistinguishedName>);

impl ClientCertVerifier for Asks {
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.0
    }

    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        unreachable!("we have none")
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        unreachable!("we have none")
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        unreachable!("we have none")
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

pub struct Server {
    config: Arc<ServerConfig>,
    random: Random,
    pub manners: Manners,
}

impl Server {
    pub fn new(
        authority: &TestAuthority,
        host: &str,
        valid: &Valid,
        random: Random,
        manners: Manners,
    ) -> Self {
        let key = [0x55; 32];
        let mut chain = authority.chain(host, &key, valid);
        chain.extend(manners.more.iter().map(|c| c.clone().into()));
        let own = CertifiedKey::new(chain, Arc::new(PrivateKey::p256(&key).unwrap()));
        let mut provider = Provider::unwrap_or_clone(provider(random));
        if manners.classical {
            provider
                .kx_groups
                .retain(|g| g.name() == NamedGroup::X25519);
        }
        let builder = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap();
        let builder = match manners.authorities {
            0 => builder.with_no_client_auth(),
            n => builder.with_client_cert_verifier(Arc::new(Asks(vec![vec![7].into(); n]))),
        };
        let mut config = builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(own)));
        config.alpn_protocols = vec![PROTOCOL.to_vec()];
        Self {
            config: Arc::new(config),
            random,
            manners,
        }
    }

    pub fn accept(&self) -> Connection {
        Connection {
            tls: ServerConnection::new(self.config.clone()).unwrap(),
            request: vec![],
            random: self.random,
            host: self.manners.host.clone(),
            keys: None,
        }
    }

    /// Answers a packet at a time in seconds since 1970, with a fraction.
    pub fn answer(&self, question: &[u8], time_s: f64) -> Option<Vec<u8>> {
        let (header, fields) = question.split_first_chunk::<48>()?;
        (header[0] & 7 == 3).then_some(())?;
        let (mut rest, mut id, mut cookie, mut wanted) = (fields, None, None, 0);
        let mut good = None;
        while let Some((kind, body, after)) = packet::next(rest) {
            match kind {
                packet::ID => id = Some(body),
                packet::COOKIE => {
                    cookie = Some(body);
                    wanted += 1;
                }
                packet::PLACEHOLDER => wanted += 1,
                packet::PROOF => {
                    let keys = open_cookie(cookie?)?;
                    let (nonce, sealed) = packet::proof(body)?;
                    let before = &question[..question.len() - rest.len()];
                    siv::open(&keys[0], before, nonce, sealed)?;
                    good = Some(keys);
                }
                _ => {}
            }
            rest = after;
        }
        let keys = good?;

        let time = ((time_s + f64::from(TO_1970)) * 4_294_967_296.0) as u128 as u64;
        let mut out = vec![0x24, 1, 0, 0xec];
        out.extend([0, 0, 0, 0, 0, 0, 1, 0]); // sure to 4 ms
        out.extend(b"TEST");
        out.extend(time.to_be_bytes());
        out.extend(&header[40..48]);
        out.extend(time.to_be_bytes());
        out.extend(time.to_be_bytes());
        if self.manners.lost {
            (out[0], out[1]) = (0xe4, 0);
        }
        if let Some(code) = self.manners.kiss {
            out[1] = 0;
            out[12..16].copy_from_slice(&code);
        }
        packet::field(&mut out, packet::ID, &[id?]);
        if self.manners.kiss != Some(*b"NTSN") {
            let mut text = vec![];
            for _ in 0..wanted.min(packet::COOKIES) {
                packet::field(
                    &mut text,
                    packet::COOKIE,
                    &[&seal_cookie(&keys, self.random)],
                );
            }
            let mut nonce = [0; packet::NONCE];
            (self.random)(&mut nonce);
            packet::prove(&mut out, &keys[1], &nonce, &text)?;
        }
        Some(out)
    }
}

/// A key that only the servers have.
const OWN: siv::Key = [0x33; 32];

/// The keys of a session, for the client to bring them again.
fn seal_cookie(keys: &Keys, random: Random) -> Vec<u8> {
    let mut nonce = [0; packet::NONCE];
    random(&mut nonce);
    let sealed = siv::seal(&OWN, &[], &nonce, &[keys[0].as_slice(), &*keys[1]].concat());
    [nonce.to_vec(), sealed.unwrap()].concat()
}

fn open_cookie(cookie: &[u8]) -> Option<Keys> {
    let (nonce, sealed) = cookie.split_first_chunk::<{ packet::NONCE }>()?;
    let keys = siv::open(&OWN, &[], nonce, sealed)?;
    let [a, b] = [keys.first_chunk()?, keys.last_chunk()?];
    Some([(*a).into(), (*b).into()])
}

/// One connection.
pub struct Connection {
    tls: ServerConnection,
    request: Vec<u8>,
    random: Random,
    host: Option<(String, u16)>,
    /// What the client must have too.
    pub keys: Option<Keys>,
}

impl Connection {
    /// Which key exchange was used.
    pub fn group(&self) -> Option<NamedGroup> {
        self.tls.negotiated_key_exchange_group().map(|g| g.name())
    }

    /// Takes bytes and returns the answer. The flag says whether the connection can go on.
    pub fn receive(&mut self, mut bytes: &[u8]) -> (bool, Vec<u8>) {
        let mut good = true;
        while good && !bytes.is_empty() {
            good = self.tls.read_tls(&mut bytes).is_ok() && self.tls.process_new_packets().is_ok();
            let _ = self.tls.reader().read_to_end(&mut self.request);
        }
        if good && self.keys.is_none() && self.request == record::request() {
            // As rustls makes them. The client has its own way to them.
            let keys = [0, 1].map(|direction| {
                let context = [0, 0, 0, 15, direction];
                let label = b"EXPORTER-network-time-security";
                let made = self
                    .tls
                    .export_keying_material([0; 32], label, Some(&context));
                made.unwrap().into()
            });
            let answer = self.answer(&keys);
            self.tls.writer().write_all(&answer).unwrap();
            self.tls.send_close_notify();
            self.keys = Some(keys);
        }
        let mut out = vec![];
        while self.tls.wants_write() {
            self.tls.write_tls(&mut out).unwrap();
        }
        (good, out)
    }

    fn answer(&self, keys: &Keys) -> Vec<u8> {
        let mut out = vec![];
        record::add(&mut out, record::CRITICAL | record::PROTOCOL, &record::NTP);
        record::add(&mut out, record::CIPHER, &siv::ID);
        for _ in 0..packet::COOKIES {
            record::add(&mut out, record::COOKIE, &seal_cookie(keys, self.random));
        }
        if let Some((host, port)) = &self.host {
            record::add(&mut out, record::SERVER, host.as_bytes());
            record::add(&mut out, record::SERVER_PORT, &port.to_be_bytes());
        }
        record::add(&mut out, record::CRITICAL | record::END, &[]);
        out
    }
}
