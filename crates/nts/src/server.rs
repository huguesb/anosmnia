//! The other side, for tests: an authority and servers, which can also misbehave.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    DigitallySignedStruct, DistinguishedName, NamedGroup, ServerConfig, ServerConnection,
    SignatureScheme, version,
};
use tls::{PrivateKey, Provider, Random};

use crate::exchange::{Keys, PROTOCOL};
use crate::session::TO_1970;
use crate::{packet, provider, record, siv};
pub use webtls::testing::{TestAuthority, Valid};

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
        if manners.authorities > 0 {
            // Each message in records of its own, so that no limit for one covers all.
            config.max_fragment_size = Some(1000);
        }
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
