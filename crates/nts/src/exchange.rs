//! The first part, over TCP: TLS, and the keys and cookies for the second part.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use hmac::{Hmac, KeyInit, Mac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, KeyLog, SignatureScheme};
use sha2::{Digest, Sha256};
use webtls::{ALGORITHMS, Authority, Connection, Limits, MAX_OTHERS, Provider};
use zeroize::Zeroizing;

use crate::problem::Problem;
use crate::session::Session;
use crate::{record, siv};

pub const PROTOCOL: &[u8] = b"ntske/1";
const LIMITS: Limits = Limits {
    // The longest chain of certificates from the servers in the defaults has 5.3 KB.
    input: 8_000,
    total: 60_000,
    // Eight cookies have less than 1 KB.
    data: 4096,
};

/// One connection.
pub struct Exchange {
    connection: Connection,
    name: String,
    authority: Authority,
    secret: Arc<Secret>,
    asked: bool,
    /// The connection may not be used again.
    failed: bool,
}

impl Exchange {
    /// Begins one with the server of this name. What to send is added to `out`.
    pub fn new(
        provider: &Provider,
        name: &str,
        authority: Authority,
        out: &mut Vec<u8>,
    ) -> Result<Self, Problem> {
        let host = ServerName::try_from(name).map_err(|_| Problem::NoName)?;
        let secret = Arc::new(Secret::default());
        let connection = Connection::new(
            provider,
            host.to_owned(),
            PROTOCOL,
            Arc::new(Later),
            Some(secret.clone()),
            LIMITS,
            out,
        )?;
        Ok(Self {
            connection,
            name: name.into(),
            authority,
            secret,
            asked: false,
            failed: false,
        })
    }

    /// Takes bytes from the server. What to answer is added to `out`, also after a
    /// failure. The session is there when the server has said everything; then this
    /// connection has no more use.
    pub fn receive(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> Result<Option<Session>, Problem> {
        if self.failed {
            return Err(Problem::NoHandshake);
        }
        let Self {
            connection,
            name,
            authority,
            secret,
            asked,
            ..
        } = self;
        let done = connection.receive(bytes, out, |connection, out| {
            if connection.is_ready() && !*asked {
                *asked = true;
                if let Err(e) = connection.send(&record::request(), out) {
                    return Some(Err(e.into()));
                }
            }
            let answer = record::answer(connection.data()).transpose()?;
            let session = answer.and_then(|answer| {
                if connection.protocol() != Some(PROTOCOL) {
                    return Err(Problem::BadExchange);
                }
                connection.close(out);
                Ok(Session::new(
                    name.clone(),
                    *authority,
                    connection.certificates().to_vec(),
                    keys(&secret.get()),
                    answer,
                ))
            });
            Some(session)
        });
        let result = done.map_err(Problem::from).and_then(Option::transpose);
        self.failed = result.is_err();
        result
    }
}

/// Keys of the session, for what the server gets and for what it sends.
pub type Keys = [Zeroizing<siv::Key>; 2];

/// Section 5.1 of RFC 8915. The secret is that of this connection (RFC 8446, 7.5).
pub fn keys(exporter: &[u8; 32]) -> Keys {
    const LABEL: &[u8] = b"EXPORTER-network-time-security";
    let secret = expand(exporter, LABEL, &Sha256::digest([]).into());
    [0, 1].map(|direction| {
        let [a, b] = record::NTP;
        let [c, d] = siv::ID;
        let context = Sha256::digest([a, b, c, d, direction]).into();
        expand(&secret, b"exporter", &context)
    })
}

/// HKDF-Expand-Label of TLS 1.3, for 32 bytes.
#[allow(clippy::expect_used)]
fn expand(secret: &[u8; 32], label: &[u8], context: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    const PREFIX: &[u8] = b"tls13 ";
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes keys of any length");
    let len = PREFIX.len().saturating_add(label.len());
    mac.update(&[0, 32, u8::try_from(len).unwrap_or(u8::MAX)]);
    mac.update(PREFIX);
    mac.update(label);
    mac.update(&[32]);
    mac.update(context);
    mac.update(&[1]);
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// Where rustls writes the secret from which the keys are made. Its own function for
/// that needs std.
#[derive(Debug, Default)]
struct Secret([AtomicU32; 8]);

impl Secret {
    fn get(&self) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0; 32]);
        let words = out.as_chunks_mut::<4>().0;
        for (to, from) in words.iter_mut().zip(&self.0) {
            *to = from.load(Ordering::Relaxed).to_ne_bytes();
        }
        out
    }
}

impl KeyLog for Secret {
    fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
        if label == "EXPORTER_SECRET" {
            for (to, from) in self.0.iter().zip(secret.as_chunks::<4>().0) {
                to.store(u32::from_ne_bytes(*from), Ordering::Relaxed);
            }
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0
            .iter()
            .for_each(|word| word.store(0, Ordering::Relaxed));
    }
}

/// Checks that the server has the key in its certificate. [`Session::answer`] checks
/// the certificate itself, before anything that the server says is used.
#[derive(Debug)]
struct Later;

impl ServerCertVerifier for Later {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if others.len() > MAX_OTHERS {
            return Err(Error::General("too many certificates".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("only TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signed, &ALGORITHMS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ALGORITHMS.supported_schemes()
    }
}
