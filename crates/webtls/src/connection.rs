//! One connection to a server.

use alloc::sync::Arc;
use alloc::vec::Vec;

use core::time::Duration;

use rustls::client::danger::ServerCertVerifier;
use rustls::client::{ClientConnectionData, Resumption, UnbufferedClientConnection};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{
    ConnectionState, EncodeError, EncodeTlsData, EncryptError, UnbufferedStatus,
};
use rustls::{ClientConfig, Error, KeyLog, version};
use tls::Provider;

use crate::authority::Untrusted;

/// Certificates besides the server's own. Ours have one or two, and each takes memory and
/// gives more ways to look for a root.
pub const MAX_OTHERS: usize = 4;
const PIECE: usize = 1024;

/// How much a server can make us keep or read, in bytes.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Of one message that is not finished.
    pub input: usize,
    /// All that arrives, until [`Connection::expect`].
    pub total: usize,
    /// All that it says, until [`Connection::expect`].
    pub data: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    /// It did not keep to TLS as we want it.
    Handshake,
    Untrusted(Untrusted),
    /// It says more than it should.
    TooMuch,
}

/// Nothing may be done with one that has failed.
pub struct Connection {
    tls: UnbufferedClientConnection,
    limits: Limits,
    input: Vec<u8>,
    data: Vec<u8>,
    total: usize,
    ready: bool,
    ended: bool,
    failed: bool,
}

impl Connection {
    /// Begins one with the server of this name. The first message is added to `out`.
    /// Whoever checks the certificate has to look at the number of certificates too.
    pub fn new(
        provider: &Provider,
        name: ServerName<'static>,
        protocol: &[u8],
        check: Arc<dyn ServerCertVerifier>,
        secrets: Option<Arc<dyn KeyLog>>,
        limits: Limits,
        out: &mut Vec<u8>,
    ) -> Result<Self, Failure> {
        let config = ClientConfig::builder_with_details(provider.clone(), Arc::new(NoClock))
            .with_protocol_versions(&[&version::TLS13])
            .map_err(|_| Failure::Handshake)?;
        let mut config = config
            .dangerous()
            .with_custom_certificate_verifier(check)
            .with_no_client_auth();
        config.alpn_protocols = [protocol.to_vec()].to_vec();
        config.resumption = Resumption::disabled();
        if let Some(secrets) = secrets {
            config.key_log = secrets;
        }
        let tls = UnbufferedClientConnection::new(Arc::new(config), name);
        let mut connection = Self {
            tls: tls.map_err(|_| Failure::Handshake)?,
            limits,
            input: Vec::new(),
            data: Vec::new(),
            total: 0,
            ready: false,
            ended: false,
            failed: false,
        };
        connection.work(out)?;
        Ok(connection)
    }

    /// Takes bytes from the server. What to answer is added to `out`, also after a
    /// failure. After each piece, `look` can stop it.
    pub fn receive<T>(
        &mut self,
        bytes: &[u8],
        out: &mut Vec<u8>,
        mut look: impl FnMut(&mut Self, &mut Vec<u8>) -> Option<T>,
    ) -> Result<Option<T>, Failure> {
        // In pieces, so that the limit is for one unfinished message, however much arrives
        // at once.
        for piece in bytes.chunks(PIECE) {
            let done = self.receive_piece(piece, out);
            self.failed |= done.is_err();
            done?;
            if let Some(found) = look(self, out) {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn receive_piece(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> Result<(), Failure> {
        self.total = self.total.saturating_add(bytes.len());
        let waiting = self.input.len().saturating_add(bytes.len());
        if self.failed || waiting > self.limits.input || self.total > self.limits.total {
            return Err(Failure::Handshake);
        }
        self.input.extend_from_slice(bytes);
        self.work(out)
    }

    fn work(&mut self, out: &mut Vec<u8>) -> Result<(), Failure> {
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
                        let room = self.limits.data.saturating_sub(self.data.len());
                        let part = record.payload.get(..room);
                        self.data.extend_from_slice(part.unwrap_or(record.payload));
                        if part.is_some_and(|p| p.len() < record.payload.len()) {
                            result = Err(Failure::TooMuch);
                            break;
                        }
                    }
                }
                Ok(ConnectionState::WriteTraffic(_)) => {
                    self.ready = true;
                    break;
                }
                Ok(ConnectionState::BlockedHandshake) => break,
                Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                    self.ended = true;
                    break;
                }
                Ok(_) => result = Err(Failure::Handshake),
                Err(e) => {
                    result = Err(match e {
                        Error::InvalidCertificate(why) => Failure::Untrusted(why.into()),
                        _ => Failure::Handshake,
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

    /// Whether the handshake is done, so that the server has proven itself to whoever
    /// checks its certificate, and [`Connection::send`] works.
    pub fn is_ready(&self) -> bool {
        self.ready && !self.failed && !self.ended
    }

    /// Whether the server has said that nothing more will come.
    pub fn has_ended(&self) -> bool {
        self.ended
    }

    /// All that the server has said since [`Connection::expect`].
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Forgets what the server has said. It may now say as much again.
    pub fn expect(&mut self) {
        self.data.clear();
        self.total = self.input.len();
    }

    /// Adds this to `out` in a form that only the server can read.
    pub fn send(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Failure> {
        let state = self.tls.process_tls_records(&mut self.input).state;
        let Ok(ConnectionState::WriteTraffic(mut traffic)) = state else {
            return Err(Failure::Handshake);
        };
        // The first attempt only asks for the length.
        if let Err(EncryptError::InsufficientSize(e)) = traffic.encrypt(data, &mut []) {
            let place = more(out, e.required_size);
            traffic
                .encrypt(data, place)
                .map_err(|_| Failure::Handshake)?;
        }
        Ok(())
    }

    /// Says that nothing more comes from us. Polite, but not needed.
    pub fn close(&mut self, out: &mut Vec<u8>) {
        let state = self.tls.process_tls_records(&mut self.input).state;
        if let Ok(ConnectionState::WriteTraffic(mut traffic)) = state {
            let mut end = [0; 64];
            let len = traffic.queue_close_notify(&mut end).unwrap_or(0);
            out.extend_from_slice(end.get(..len).unwrap_or_default());
        }
    }

    pub fn protocol(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    /// The server's own comes first.
    pub fn certificates(&self) -> &[CertificateDer<'static>] {
        self.tls.peer_certificates().unwrap_or_default()
    }
}

/// The first attempt only asks for the length.
fn encode(
    message: &mut EncodeTlsData<ClientConnectionData>,
    out: &mut Vec<u8>,
) -> Result<(), Failure> {
    if let Err(EncodeError::InsufficientSize(e)) = message.encode(&mut []) {
        let place = more(out, e.required_size);
        message.encode(place).map_err(|_| Failure::Handshake)?;
    }
    Ok(())
}

fn more(out: &mut Vec<u8>, len: usize) -> &mut [u8] {
    let start = out.len();
    out.resize(start.saturating_add(len), 0);
    out.get_mut(start..).unwrap_or_default()
}

/// Whoever checks certificates knows the time in another way.
#[derive(Debug)]
struct NoClock;

impl TimeProvider for NoClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::ZERO))
    }
}
