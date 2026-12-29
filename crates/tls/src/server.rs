//! The router's side of a connection.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use core::time::Duration;

use config::SshKey;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ResolvesServerCert, ServerConnectionData,
    UnbufferedServerConnection,
};
use rustls::sign::CertifiedKey;
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, EncodeError, EncodeTlsData, UnbufferedStatus};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme, version,
};

use zeroize::Zeroize;

use crate::keys::{HYBRID, HostKeys, Known, SCHEMES, public_of, verify};
use crate::provider::Provider;

/// Memory for what a stranger sends. The largest message before he has proven who he
/// is, a hybrid key with two signatures, has less than this. One certificate needs few bytes
/// here and many in the memory of rustls, so more would let a few strangers fill it.
pub const FIRST_INPUT: usize = 8 << 10;
/// The same afterwards: the largest record that TLS allows.
pub const MAX_INPUT: usize = 5 + 16384 + 256;
/// Data in one record from us. More would need more memory.
const FRAGMENT: usize = 4096;

/// Accepts connections from those who have one of the known keys.
pub struct Server {
    config: Arc<ServerConfig>,
    known: Arc<Known>,
}

impl Server {
    /// The certificate says that these are the router's names and addresses. `None` if
    /// rustls does not like what we give it, which would be a mistake here.
    pub fn new(
        provider: &Provider,
        keys: &HostKeys,
        addresses: &[Ipv4Addr],
        names: &[&str],
        clients: &[SshKey],
    ) -> Option<Self> {
        let known = Arc::new(Known::new(clients));
        let name = names.first().unwrap_or(&"router");
        let [hybrid, curl] = [&keys.hybrid, &keys.curl].map(|key| {
            let certificate = key.certificate(name, addresses, names);
            let key = Arc::new(key.clone());
            Arc::new(CertifiedKey::new(vec![certificate], key))
        });
        let config = ServerConfig::builder_with_details(provider.clone(), Arc::new(NoClock))
            .with_protocol_versions(&[&version::TLS13])
            .ok()?;
        let mut config = config
            .with_client_cert_verifier(Arc::new(Clients(known.clone())))
            .with_cert_resolver(Arc::new(Own { hybrid, curl }));
        // Every connection proves the key again.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.alpn_protocols = vec![crate::HTTP.to_vec()];
        config.max_fragment_size = Some(FRAGMENT);
        Some(Self {
            config: Arc::new(config),
            known,
        })
    }

    pub fn accept(&self) -> Option<Connection> {
        Some(Connection {
            tls: UnbufferedServerConnection::new(self.config.clone()).ok()?,
            known: self.known.clone(),
            client: None,
            input: Vec::new(),
            ended: false,
            failed: false,
        })
    }

    /// With another list for the check after the handshake than for the one in it.
    #[cfg(test)]
    pub fn accept_with(&self, known: &[SshKey]) -> Option<Connection> {
        let known = Arc::new(Known::new(known));
        Some(Connection {
            known,
            ..self.accept()?
        })
    }
}

/// The connection is of no use any more.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Failed;

/// One connection. It needs most memory during the handshake.
pub struct Connection {
    tls: UnbufferedServerConnection,
    known: Arc<Known>,
    client: Option<SshKey>,
    /// Records that are not complete yet.
    input: Vec<u8>,
    ended: bool,
    /// rustls may not be asked again.
    failed: bool,
}

impl Connection {
    /// Who the client is, once he has proven it.
    pub fn client(&self) -> Option<&SshKey> {
        self.client.as_ref()
    }

    /// Whether the client has said that he will send nothing more.
    pub fn has_ended(&self) -> bool {
        self.ended
    }

    /// Takes bytes from the network and does what is possible with them: at most the
    /// work of one handshake. Returns how many it took. What to answer is added to
    /// `out`, also after a failure, and what the client says to `data`.
    pub fn receive(
        &mut self,
        bytes: &[u8],
        out: &mut Vec<u8>,
        data: &mut Vec<u8>,
    ) -> (usize, Result<(), Failed>) {
        let limit = match self.client {
            Some(_) => MAX_INPUT,
            None => FIRST_INPUT,
        };
        let room = limit.saturating_sub(self.input.len());
        let taken = bytes
            .split_at_checked(room)
            .map_or(bytes, |(first, _)| first);
        // There is no room if a record is longer than it may be.
        if taken.is_empty() && !bytes.is_empty() {
            return (0, Err(Failed));
        }
        self.input
            .reserve_exact(limit.saturating_sub(self.input.len()));
        self.input.extend_from_slice(taken);
        (taken.len(), self.work(out, data))
    }

    fn work(&mut self, out: &mut Vec<u8>, data: &mut Vec<u8>) -> Result<(), Failed> {
        let mut used = 0usize;
        // At once, so that no copy is left behind.
        data.reserve(self.input.len());
        while !self.failed {
            let input = self.input.get_mut(used..).unwrap_or_default();
            let UnbufferedStatus { discard, state } = self.tls.process_tls_records(input);
            used = used.saturating_add(discard);
            match state {
                Ok(ConnectionState::EncodeTlsData(mut message)) => encode(&mut message, out)?,
                Ok(ConnectionState::TransmitTlsData(message)) => message.done(),
                Ok(ConnectionState::ReadTraffic(mut records)) => {
                    while let Some(Ok(record)) = records.next_record() {
                        data.extend_from_slice(record.payload);
                    }
                }
                Ok(ConnectionState::PeerClosed) => self.ended = true,
                Ok(
                    ConnectionState::BlockedHandshake
                    | ConnectionState::WriteTraffic(_)
                    | ConnectionState::Closed,
                ) => break,
                Ok(_) => self.failed = true,
                Err(_) => {
                    self.failed = true;
                    // The message that says why comes before the input is read again,
                    // which must not happen.
                    let input = self.input.get_mut(used..).unwrap_or_default();
                    let state = self.tls.process_tls_records(input).state;
                    if let Ok(ConnectionState::EncodeTlsData(mut message)) = state {
                        encode(&mut message, out)?;
                    }
                }
            }
        }
        // What was decrypted is still there.
        self.input.get_mut(..used).unwrap_or_default().zeroize();
        self.input.drain(..used.min(self.input.len()));
        if self.input.is_empty() {
            // Most connections are idle most of the time.
            self.input = Vec::new();
        }
        if self.client.is_none() && !self.failed && !self.tls.is_handshaking() {
            let certificate = self.tls.peer_certificates().and_then(<[_]>::first);
            let key = certificate.and_then(public_of);
            self.client = key.filter(|k| self.known.has(k)).map(|k| k.id());
            self.failed = self.client.is_none();
        }
        match self.failed {
            true => Err(Failed),
            false => Ok(()),
        }
    }

    /// Encrypts data into `out`. Returns the length.
    ///
    /// rustls wants to see what has not been used yet, even here. It remembers where in
    /// that memory the parts of a message are.
    pub fn send(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Failed> {
        if self.failed {
            return Err(Failed);
        }
        match self.tls.process_tls_records(&mut self.input).state {
            Ok(ConnectionState::WriteTraffic(mut traffic)) => {
                traffic.encrypt(data, out).map_err(|_| Failed)
            }
            _ => Err(Failed),
        }
    }

    /// Writes the message that nothing more follows.
    pub fn close(&mut self, out: &mut [u8]) -> Result<usize, Failed> {
        if self.failed {
            return Err(Failed);
        }
        match self.tls.process_tls_records(&mut self.input).state {
            Ok(ConnectionState::WriteTraffic(mut traffic)) => {
                traffic.queue_close_notify(out).map_err(|_| Failed)
            }
            _ => Err(Failed),
        }
    }
}

fn encode(
    message: &mut EncodeTlsData<ServerConnectionData>,
    out: &mut Vec<u8>,
) -> Result<(), Failed> {
    // The first attempt only asks for the length.
    if let Err(EncodeError::InsufficientSize(e)) = message.encode(&mut []) {
        let start = out.len();
        out.reserve_exact(e.required_size);
        out.resize(start.saturating_add(e.required_size), 0);
        let place = out.get_mut(start..).unwrap_or_default();
        message.encode(place).map_err(|_| Failed)?;
    }
    Ok(())
}

/// Nothing here depends on the time.
#[derive(Debug)]
struct NoClock;

impl TimeProvider for NoClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::ZERO))
    }
}

#[derive(Debug)]
struct Own {
    hybrid: Arc<CertifiedKey>,
    curl: Arc<CertifiedKey>,
}

impl ResolvesServerCert for Own {
    fn resolve(&self, client: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let knows = |scheme| client.signature_schemes().contains(&scheme);
        if knows(HYBRID) {
            return Some(self.hybrid.clone());
        }
        knows(SignatureScheme::ECDSA_NISTP384_SHA384).then(|| self.curl.clone())
    }
}

/// Public keys of administrators are no secret, but that they are in our list may be. So
/// whoever cannot sign for a key gets the same answer after the same work, whether we
/// know the key or not.
#[derive(Debug)]
struct Clients(Arc<Known>);

impl ClientCertVerifier for Clients {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        // Says nothing yet about who may connect.
        public_of(certificate).ok_or(CertificateError::ApplicationVerificationFailure)?;
        Ok(ClientCertVerified::assertion())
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
        let key = public_of(certificate)
            .filter(|key| verify(key, signed.scheme, message, signed.signature()))
            .ok_or(CertificateError::BadSignature)?;
        if !self.0.has(&key) {
            // The key is his own.
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SCHEMES.to_vec()
    }
}
