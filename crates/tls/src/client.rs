//! The other side, for `omniactl` and tests: rustls with our rules.

use std::sync::Arc;

use rustls::client::ResolvesClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error,
    SignatureScheme, version,
};

use crate::keys::{Pin, PrivateKey, verify};
use crate::provider::Provider;

pub use rustls;

/// Begins a connection to the router with this pin. Whatever its certificate says
/// about names and addresses does not matter.
pub fn connect(
    provider: &Provider,
    key: &PrivateKey,
    router: Pin,
) -> Result<ClientConnection, Error> {
    let config = config(provider, key, router)?;
    let name = ServerName::try_from("router").map_err(|_| Error::General("name".into()))?;
    ClientConnection::new(Arc::new(config), name)
}

pub(crate) fn config(
    provider: &Provider,
    key: &PrivateKey,
    router: Pin,
) -> Result<ClientConfig, Error> {
    let certificate = key.certificate("omniactl", &[], &[]);
    let own = CertifiedKey::new(vec![certificate], Arc::new(key.clone()));
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Router(router)))
        .with_client_cert_resolver(Arc::new(Own(Arc::new(own))));
    config.alpn_protocols = vec![crate::HTTP.to_vec()];
    config.enable_sni = false;
    Ok(config)
}

#[derive(Debug)]
struct Own(Arc<CertifiedKey>);

impl ResolvesClientCert for Own {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct Router(Pin);

impl ServerCertVerifier for Router {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if Pin::of(certificate)? != self.0 {
            return Err(CertificateError::ApplicationVerificationFailure.into());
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
        let key = crate::keys::ed25519_of(certificate)?;
        if !verify(&key, signed.scheme, message, signed.signature()) {
            return Err(CertificateError::BadSignature.into());
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}
