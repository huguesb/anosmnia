//! The first part, over TCP: TLS, and the keys and cookies for the second part.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConnectionData, Resumption, UnbufferedClientConnection};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{
    ConnectionState, EncodeError, EncodeTlsData, EncryptError, UnbufferedStatus, WriteTraffic,
};
use rustls::{ClientConfig, DigitallySignedStruct, Error, KeyLog, SignatureScheme, version};
use sha2::{Digest, Sha256};
use tls::Provider;
use zeroize::Zeroizing;

use crate::authority::Authority;
use crate::problem::Problem;
use crate::provider::ALGORITHMS;
use crate::session::Session;
use crate::{record, siv};

pub const PROTOCOL: &[u8] = b"ntske/1";
/// Memory for what has arrived and cannot be used yet. The longest chain of certificates
/// from the servers in the defaults has 5.3 KB.
const MAX_INPUT: usize = 8_000;
const PIECE: usize = 1024;
/// Certificates besides the server's own. Real servers have up to three, and each takes
/// memory, however short it is.
const MAX_OTHERS: usize = 9;
/// All that a server may send in one connection.
const MAX_TOTAL: usize = 60_000;
/// All that it may say. Eight cookies have less than 1 KB.
const MAX_DATA: usize = 4096;

/// One connection.
pub struct Exchange {
    tls: UnbufferedClientConnection,
    name: String,
    authority: Authority,
    secret: Arc<Secret>,
    input: Vec<u8>,
    data: Vec<u8>,
    total: usize,
    asked: bool,
    /// rustls may not be asked again.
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
        let config = ClientConfig::builder_with_details(provider.clone(), Arc::new(NoClock))
            .with_protocol_versions(&[&version::TLS13])
            .map_err(|_| Problem::NoHandshake)?;
        let mut config = config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Later))
            .with_no_client_auth();
        config.alpn_protocols = [PROTOCOL.to_vec()].to_vec();
        config.resumption = Resumption::disabled();
        config.key_log = secret.clone();
        let tls = UnbufferedClientConnection::new(Arc::new(config), host.to_owned());
        let mut exchange = Self {
            tls: tls.map_err(|_| Problem::NoHandshake)?,
            name: name.into(),
            authority,
            secret,
            input: Vec::new(),
            data: Vec::new(),
            total: 0,
            asked: false,
            failed: false,
        };
        exchange.work(out)?;
        Ok(exchange)
    }

    /// Takes bytes from the server. What to answer is added to `out`, also after a
    /// failure. The session is there when the server has said everything; then this
    /// connection has no more use.
    pub fn receive(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> Result<Option<Session>, Problem> {
        // In pieces, so that the limit is for one unfinished message, however much arrives
        // at once.
        for piece in bytes.chunks(PIECE) {
            let done = self.receive_piece(piece, out);
            self.failed |= done.is_err();
            if let Some(session) = done? {
                return Ok(Some(session));
            }
        }
        Ok(None)
    }

    fn receive_piece(
        &mut self,
        bytes: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<Option<Session>, Problem> {
        self.total = self.total.saturating_add(bytes.len());
        let waiting = self.input.len().saturating_add(bytes.len());
        if self.failed || waiting > MAX_INPUT || self.total > MAX_TOTAL {
            return Err(Problem::NoHandshake);
        }
        self.input.extend_from_slice(bytes);
        self.work(out)?;
        self.finish(out)
    }

    fn work(&mut self, out: &mut Vec<u8>) -> Result<(), Problem> {
        let mut used = 0usize;
        let mut result = Ok(());
        while result.is_ok() {
            let input = self.input.get_mut(used..).unwrap_or_default();
            let UnbufferedStatus { discard, state } = self.tls.process_tls_records(input);
            used = used.saturating_add(discard);
            match state {
                Ok(ConnectionState::EncodeTlsData(mut message)) => {
                    result = encode(&mut message, out)
                }
                Ok(ConnectionState::TransmitTlsData(message)) => message.done(),
                Ok(ConnectionState::ReadTraffic(mut records)) => {
                    while let Some(Ok(record)) = records.next_record() {
                        if self.data.len().saturating_add(record.payload.len()) > MAX_DATA {
                            result = Err(Problem::BadExchange);
                            break;
                        }
                        self.data.extend_from_slice(record.payload);
                    }
                }
                Ok(ConnectionState::WriteTraffic(mut traffic)) if !self.asked => {
                    self.asked = true;
                    result = encrypt(&mut traffic, &record::request(), out);
                }
                Ok(
                    ConnectionState::PeerClosed
                    | ConnectionState::BlockedHandshake
                    | ConnectionState::WriteTraffic(_)
                    | ConnectionState::Closed,
                ) => break,
                Ok(_) => result = Err(Problem::NoHandshake),
                Err(e) => {
                    result = Err(match e {
                        Error::InvalidCertificate(_) => Problem::BadCertificate,
                        _ => Problem::NoHandshake,
                    });
                    // The message that says why.
                    let input = self.input.get_mut(used..).unwrap_or_default();
                    let state = self.tls.process_tls_records(input).state;
                    if let Ok(ConnectionState::EncodeTlsData(mut message)) = state {
                        let _ = encode(&mut message, out);
                    }
                }
            }
        }
        self.input.drain(..used.min(self.input.len()));
        result
    }

    fn finish(&mut self, out: &mut Vec<u8>) -> Result<Option<Session>, Problem> {
        let Some(answer) = record::answer(&self.data)? else {
            return Ok(None);
        };
        if self.tls.alpn_protocol() != Some(PROTOCOL) {
            return Err(Problem::BadExchange);
        }
        if let Ok(ConnectionState::WriteTraffic(mut traffic)) =
            self.tls.process_tls_records(&mut self.input).state
        {
            // Polite, but not needed.
            let mut end = [0; 64];
            let len = traffic.queue_close_notify(&mut end).unwrap_or(0);
            out.extend_from_slice(end.get(..len).unwrap_or_default());
        }
        let chain = self.tls.peer_certificates().unwrap_or_default();
        let exporter = self.secret.get();
        Ok(Some(Session::new(
            self.name.clone(),
            self.authority,
            chain.iter().map(|c| c.clone().into_owned()).collect(),
            keys(&exporter),
            answer,
        )))
    }
}

/// The first attempt only asks for the length.
fn encode(
    message: &mut EncodeTlsData<ClientConnectionData>,
    out: &mut Vec<u8>,
) -> Result<(), Problem> {
    if let Err(EncodeError::InsufficientSize(e)) = message.encode(&mut []) {
        let place = more(out, e.required_size);
        message.encode(place).map_err(|_| Problem::NoHandshake)?;
    }
    Ok(())
}

fn encrypt(
    traffic: &mut WriteTraffic<ClientConnectionData>,
    data: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Problem> {
    if let Err(EncryptError::InsufficientSize(e)) = traffic.encrypt(data, &mut []) {
        let place = more(out, e.required_size);
        traffic
            .encrypt(data, place)
            .map_err(|_| Problem::NoHandshake)?;
    }
    Ok(())
}

fn more(out: &mut Vec<u8>, len: usize) -> &mut [u8] {
    let start = out.len();
    out.resize(start.saturating_add(len), 0);
    out.get_mut(start..).unwrap_or_default()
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

/// The certificates are checked when there is a time to check them with.
#[derive(Debug)]
struct NoClock;

impl TimeProvider for NoClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::ZERO))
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
