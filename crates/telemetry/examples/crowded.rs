//! A server for tools/test-telemetry that nobody trusts. Before the router can know that, it
//! has to read a message with very many tiny things in it, which take much more memory than
//! they have bytes. Each connection gets other ones.
//!
//!     cargo run -p telemetry --example crowded ADDRESS:PORT HOST
use std::io::Read;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, ServerConfig, ServerConnection,
    SignatureScheme, version,
};
use webtls::testing::TestAuthority;

/// How many authorities it names, and how many certificates it adds to its own. More do not
/// fit into what the router reads.
const CROWDS: [(usize, usize); 5] = [(0, 1150), (1100, 0), (2100, 0), (2400, 0), (2600, 0)];

/// Asks for a certificate by one of these authorities.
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
    ) -> Result<ClientCertVerified, Error> {
        unreachable!("the router has none")
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!("the router has none")
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!("the router has none")
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn random(out: &mut [u8]) {
    let mut file = std::fs::File::open("/dev/urandom").unwrap();
    file.read_exact(out).unwrap();
}

fn config(host: &str, authorities: usize, certificates: usize) -> ServerConfig {
    let key = [0x55; 32];
    let mut chain = TestAuthority::new(1).chain(host, &key, &(0x6000_0000..0x9000_0000));
    chain.extend(vec![CertificateDer::from(vec![7]); certificates]);
    let key = tls::PrivateKey::p256(&key).unwrap();
    let own = SingleCertAndKey::from(CertifiedKey::new(chain, Arc::new(key)));
    let builder = ServerConfig::builder_with_provider(webtls::provider(random))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap();
    let builder = match authorities {
        0 => builder.with_no_client_auth(),
        n => builder.with_client_cert_verifier(Arc::new(Asks(vec![vec![7].into(); n]))),
    };
    let mut config = builder.with_cert_resolver(Arc::new(own));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [address, host] = &arguments[..] else {
        panic!("which address and name?");
    };
    let configs = CROWDS.map(|(a, c)| Arc::new(config(host, a, c)));
    let listener = TcpListener::bind(address).unwrap();
    println!("listening");
    for config in configs.iter().cycle() {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut session = ServerConnection::new(config.clone()).unwrap();
        // The router ends this.
        while session.complete_io(&mut stream).is_ok_and(|n| n != (0, 0)) {}
    }
}
