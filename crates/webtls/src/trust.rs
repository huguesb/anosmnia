//! Whom we believe to be a server, for connections that say secrets right away.

use alloc::string::String;
use alloc::vec::Vec;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use webpki::EndEntityCert;

use crate::authority::{Authority, Untrusted, check};
use crate::connection::MAX_OTHERS;
use crate::provider::ALGORITHMS;

/// What a server must prove.
#[derive(Clone, Debug)]
pub enum Trust {
    /// One of the public authorities vouches for its name now.
    Authority(Authority),
    /// The same for this one, a certificate in DER.
    Root(Vec<u8>),
    /// It has the key with this SHA-256, whatever its certificate says otherwise.
    Key([u8; 32]),
}

impl From<Authority> for Trust {
    fn from(authority: Authority) -> Self {
        Self::Authority(authority)
    }
}

/// Checks a certificate during the handshake, so nothing is said to anybody who has not
/// proven himself.
#[derive(Debug)]
pub struct Check {
    trust: Trust,
    name: String,
    time_s: u64,
}

impl Check {
    /// The time is in seconds since 1970. Without one, there is only a check for a key.
    pub fn new(trust: &Trust, name: &str, time_s: Option<u64>) -> Option<Self> {
        let time_s = match trust {
            Trust::Key(_) => 0,
            _ => time_s?,
        };
        Some(Self {
            trust: trust.clone(),
            name: name.into(),
            time_s,
        })
    }

    fn check(&self, chain: &[CertificateDer<'_>]) -> Result<(), Untrusted> {
        self.trust.check(&self.name, chain, self.time_s)
    }
}

impl Trust {
    /// Checks that this vouches for a server at a time, in seconds since 1970. The server's
    /// own certificate comes first. A key needs no time.
    pub fn check(
        &self,
        name: &str,
        chain: &[CertificateDer<'_>],
        time_s: u64,
    ) -> Result<(), Untrusted> {
        match self {
            Trust::Authority(authority) => authority.check(name, chain, time_s),
            Trust::Root(root) => check(&[root], name, chain, time_s),
            Trust::Key(hash) => {
                let own = EndEntityCert::try_from(chain.first().ok_or(Untrusted::Bad)?)?;
                let key = Sha256::digest(own.subject_public_key_info());
                (key[..] == hash[..])
                    .then_some(())
                    .ok_or(Untrusted::OtherKey)
            }
        }
    }
}

impl ServerCertVerifier for Check {
    fn verify_server_cert(
        &self,
        own: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if others.len() > MAX_OTHERS {
            return Err(CertificateError::from(Untrusted::Bad).into());
        }
        let mut chain = Vec::with_capacity(others.len().saturating_add(1));
        chain.push(own.clone());
        chain.extend_from_slice(others);
        self.check(&chain).map_err(CertificateError::from)?;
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
