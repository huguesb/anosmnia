//! The client's side of the admin interface: HTTP over TLS, one request after the other.

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use admin::{Applied, HOST, HashText, Problem, Status};
use serde_json::from_slice;
use tls::client::HostKey;
use tls::client::rustls::{ClientConnection, Error as TlsError, StreamOwned};
use tls::{Pin, PrivateKey};

use crate::Result;
use crate::failure::{Kind, failure};

const CONNECT: Duration = Duration::from_secs(3);
/// Long enough for the router to read back and check a complete image.
const ANSWER: Duration = Duration::from_secs(60);
/// Data that is sent before looking for an answer.
const PIECE: usize = 16 << 10;
/// More than any answer has.
const LONGEST: usize = 4 << 20;

/// The router understood the request and said no. Any other error means that
/// the outcome is unknown.
#[derive(Debug)]
pub struct Refused {
    pub code: u16,
    why: String,
}

impl Refused {
    /// Whether the same request may succeed later.
    pub fn is_final(&self) -> bool {
        !matches!(self.code, 412 | 503)
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused: {}", self.why)
    }
}

impl std::error::Error for Refused {}

/// Where a router is and how to prove who both sides are.
#[derive(Clone)]
pub struct Target {
    pub address: String,
    pub router_key: Pin,
    pub key: PrivateKey,
}

pub struct Client {
    stream: StreamOwned<ClientConnection, TcpStream>,
    /// What came after the last answer.
    rest: Vec<u8>,
    /// How long to wait for an answer.
    patience: Duration,
    /// Whether all of the last request is on its way.
    sent: bool,
}

/// An answer with a good status code.
pub struct Answer {
    head: String,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.head, name)
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let mut fields = head.lines().filter_map(|line| line.split_once(':'));
    let found = fields.find(|(n, _)| n.eq_ignore_ascii_case(name));
    found.map(|(_, value)| value.trim())
}

/// Says what the reasons that matter mean.
fn explain(e: std::io::Error) -> crate::Error {
    let inner = e.get_ref().and_then(|e| e.downcast_ref::<TlsError>());
    match inner {
        Some(TlsError::InvalidCertificate(_)) => failure(
            Kind::Unreachable,
            "the router does not have the expected key",
        ),
        Some(TlsError::AlertReceived(_)) => {
            failure(Kind::Refused, "the router does not know your key")
        }
        _ => failure(Kind::Unreachable, e.to_string()),
    }
}

impl Client {
    pub fn connect(target: &Target) -> Result<Self> {
        Self::connect_to(target, HostKey::Hybrid)
    }

    /// Whether the router lets this key in. Only an answer shows it: the router has the last
    /// word in the handshake.
    pub fn is_welcome(target: &Target) -> Result<bool> {
        let answer = Self::connect(target).and_then(|mut client| client.status());
        match answer {
            Err(e) if e.is::<Refused>() => Ok(true),
            Err(e) if crate::failure::kind(&e) == Kind::Refused => Ok(false),
            Err(e) => Err(e),
            Ok(_) => Ok(true),
        }
    }

    /// The router's certificate for curl, whose key is not the one that we use.
    pub fn curl_certificate(target: &Target) -> Result<Vec<u8>> {
        // Whoever has the key that we know says which one is for curl.
        let curl = Self::connect(target)?.status()?.keys.curl;
        let curl = curl.ok_or("the router does not say which key is for curl")?;
        let target = Target {
            router_key: curl.parse()?,
            ..target.clone()
        };
        let client = Self::connect_to(&target, HostKey::P384)?;
        Ok(client.certificate().ok_or("the router has none")?.to_vec())
    }

    fn connect_to(target: &Target, kind: HostKey) -> Result<Self> {
        let fail =
            |e: std::io::Error| failure(Kind::Unreachable, format!("{}: {e}", target.address));
        let mut stream = Err(std::io::Error::other("no IPv4 or IPv6 address found"));
        for address in target.address.to_socket_addrs().map_err(fail)? {
            stream = TcpStream::connect_timeout(&address, CONNECT);
            if stream.is_ok() {
                break;
            }
        }
        let mut stream = stream.map_err(fail)?;
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(CONNECT))?;
        stream.set_read_timeout(Some(CONNECT))?;

        let provider = tls::provider(keys::random);
        let mut tls = tls::client::connect_to(&provider, &target.key, target.router_key, kind)?;
        while tls.is_handshaking() {
            tls.complete_io(&mut stream).map_err(|e| {
                let e = explain(e);
                failure(crate::failure::kind(&e), format!("{}: {e}", target.address))
            })?;
        }
        Ok(Self {
            stream: StreamOwned::new(tls, stream),
            rest: Vec::new(),
            patience: ANSWER,
            sent: false,
        })
    }

    /// The router's certificate, whose key is the expected one.
    fn certificate(&self) -> Option<&[u8]> {
        Some(self.stream.conn.peer_certificates()?.first()?)
    }

    /// Reads the head of an answer. Returns it with the status code.
    fn head(&mut self) -> Result<(u16, String)> {
        let end = loop {
            if let Some(end) = self.rest.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            if self.rest.len() > 8192 {
                return Err("the answer makes no sense".into());
            }
            self.more()?;
        };
        let head = String::from_utf8(self.rest.drain(..end).collect())?;
        let code = head.strip_prefix("HTTP/1.1 ").and_then(|h| h.get(..3));
        let code = code.ok_or("the answer is not HTTP/1.1")?.parse()?;
        Ok((code, head))
    }

    fn more(&mut self) -> Result<()> {
        let mut part = [0; 16384];
        let count = self.stream.read(&mut part).map_err(explain)?;
        if count == 0 {
            return Err(explain(ErrorKind::UnexpectedEof.into()));
        }
        self.rest.extend(&part[..count]);
        Ok(())
    }

    /// Takes what has arrived, without sending anything, as that is not possible any more.
    fn last_words(&mut self) {
        let StreamOwned { conn, sock } = &mut self.stream;
        while conn.read_tls(sock).is_ok_and(|n| n > 0) && conn.process_new_packets().is_ok() {
            // It ends with an error, as more may come. What was there is kept.
            let _ = conn.reader().read_to_end(&mut self.rest);
        }
    }

    /// Whether something has arrived that was not read yet.
    fn has_answer(&self) -> Result<bool> {
        let socket = &self.stream.sock;
        socket.set_nonblocking(true)?;
        let arrived = socket.peek(&mut [0]);
        socket.set_nonblocking(false)?;
        match arrived {
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
            Err(e) => Err(explain(e)),
            Ok(_) => Ok(true),
        }
    }

    /// Sends a request and waits for the answer. What is not a success is an error.
    pub fn ask(&mut self, method: &str, target: &str, body: &[u8]) -> Result<Answer> {
        // Wait for the router to agree before sending what is long.
        let waits = !body.is_empty();
        let expect = if waits {
            "Expect: 100-continue\r\n"
        } else {
            ""
        };
        let len = body.len();
        self.sent = false;
        let request = format!(
            "{method} {target} HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {len}\r\n{expect}\r\n"
        );
        self.stream.write_all(request.as_bytes()).map_err(explain)?;
        self.sent = !waits;
        let (mut code, mut head) = self.head()?;
        if code == 100 {
            self.stream.sock.set_read_timeout(Some(self.patience))?;
            let pieces = body.len().div_ceil(PIECE);
            for (n, part) in body.chunks(PIECE).enumerate() {
                // The router may refuse the rest at any time, and says why.
                if self.has_answer()? {
                    break;
                }
                // Only a flush says whether the last bytes could be sent.
                let done = self.stream.write_all(part);
                let done = done.and_then(|()| self.stream.flush());
                self.sent = done.is_ok() && n + 1 == pieces;
                if let Err(e) = done {
                    // It may have refused and hung up just now. Its reason has arrived then.
                    self.last_words();
                    if self.rest.is_empty() {
                        return Err(explain(e));
                    }
                    break;
                }
            }
            (code, head) = self.head()?;
        }
        let len: usize = header(&head, "Content-Length").unwrap_or("0").parse()?;
        if len > LONGEST {
            return Err("the answer is too long".into());
        }
        while self.rest.len() < len {
            self.more()?;
        }
        let body: Vec<u8> = self.rest.drain(..len).collect();
        if code == 200 {
            return Ok(Answer { head, body });
        }
        let why = from_slice(&body).map_or_else(|_| format!("code {code}"), |p: Problem| p.error);
        Err(Refused { code, why }.into())
    }

    /// Whether the router can have all of the last request, also if its answer is missing.
    pub fn has_sent(&self) -> bool {
        self.sent
    }

    pub fn get(&mut self, target: &str) -> Result<Answer> {
        self.ask("GET", target, &[])
    }

    pub fn post(&mut self, target: &str) -> Result<()> {
        self.stream.sock.set_read_timeout(Some(self.patience))?;
        self.ask("POST", target, &[]).map(|_| ())
    }

    pub fn status(&mut self) -> Result<Status> {
        parse(&self.get("/status")?.body)
    }

    /// Runs a config on trial. Returns for how long. `without_me` is needed if our key
    /// cannot confirm it.
    pub fn apply(
        &mut self,
        document: &[u8],
        seconds: Option<u16>,
        without_me: bool,
    ) -> Result<Applied> {
        // The change may cut this connection, and the trial's time is running.
        self.patience = CONNECT;
        let seconds = seconds.map(|s| format!("seconds={s}"));
        let without_me = without_me.then(|| "without_me=1".into());
        let fields: Vec<String> = seconds.into_iter().chain(without_me).collect();
        let query = if fields.is_empty() { "" } else { "?" };
        let target = format!("/config{query}{}", fields.join("&"));
        parse(&self.ask("PUT", &target, document)?.body)
    }

    pub fn confirm(&mut self, hash: HashText, force: bool) -> Result<()> {
        let force = if force { "&force=1" } else { "" };
        self.post(&format!("/config/confirm?hash={hash}{force}"))
    }

    /// Ends the trial of this config, but not of another.
    pub fn revert(&mut self, hash: HashText) -> Result<()> {
        self.post(&format!("/config/revert?hash={hash}"))
    }
}

pub fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
    from_slice(body)
        .map_err(|e| format!("the answer makes no sense (different version?): {e}").into())
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    /// A router that refuses an upload says why and hangs up, maybe between two looks.
    #[test]
    fn a_refusal_is_read_even_if_nothing_can_be_sent_any_more() {
        let key = PrivateKey::ed25519(&[1; 32]);
        let router_keys = tls::HostKeys::derive(&[2; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = Target {
            address: listener.local_addr().unwrap().to_string(),
            router_key: router_keys.pins().hybrid,
            key: key.clone(),
        };
        let router = std::thread::spawn(move || {
            let provider = tls::provider(keys::random);
            let clients = [key.public().id()];
            let server =
                tls::Server::new(&provider, &router_keys, &[], &["router"], &clients).unwrap();
            let (mut socket, _) = listener.accept().unwrap();
            let mut connection = server.accept().unwrap();
            while connection.client().is_none() {
                let (mut bytes, mut out) = ([0; 1024], vec![]);
                let count = socket.read(&mut bytes).unwrap();
                connection
                    .receive(&bytes[..count], &mut out, &mut vec![])
                    .1
                    .unwrap();
                socket.write_all(&out).unwrap();
            }
            let mut out = [0; 256];
            let len = connection
                .send(b"HTTP/1.1 409 Conflict\r\n\r\n", &mut out)
                .unwrap();
            socket.write_all(&out[..len]).unwrap();
        });
        let mut client = Client::connect(&target).unwrap();
        router.join().unwrap();
        let sent = (0..1000).try_for_each(|_| client.stream.write_all(&[0; PIECE]));
        assert!(sent.is_err());
        client.last_words();
        assert_eq!(client.head().unwrap().0, 409);
    }
}
