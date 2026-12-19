//! The client's side of the admin protocol over TCP.

use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use admin::secure::{MESSAGE2, NoiseCaller, NoiseChannel};
use admin::{Channel, MAX_DATA, MAX_FRAME, Refusal, Reply, Request, Status};
use config::Key;
use noise::SecretKey;

use crate::{Result, keys};

const CONNECT: Duration = Duration::from_secs(3);
/// Long enough for the router to read back and check a complete image.
const ANSWER: Duration = Duration::from_secs(60);

/// The router understood the request and said no. Any other error means that
/// the outcome is unknown.
#[derive(Debug)]
pub struct Refused(pub Refusal);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused: {}", self.0)
    }
}

impl std::error::Error for Refused {}

/// Where a router is and how to prove who both sides are.
pub struct Target {
    pub address: String,
    pub router_key: Key,
    pub secret: SecretKey,
}

pub struct Client {
    stream: TcpStream,
    channel: NoiseChannel,
    buffer: Box<[u8; MAX_FRAME]>,
}

impl Client {
    pub fn connect(target: &Target) -> Result<Self> {
        let fail = |e: std::io::Error| format!("{}: {e}", target.address);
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

        let random = &mut keys::random;
        let (caller, message) = NoiseCaller::start(&target.secret, &target.router_key.0, random)
            .ok_or("the router key is not a usable key")?;
        send(&mut stream, &message)?;
        let mut reply = [0; 2 + MESSAGE2];
        stream.read_exact(&mut reply).map_err(|e| {
            format!(
                "{}: no answer; the router may not know this key ({e})",
                target.address
            )
        })?;
        let (length, reply) = reply.split_at(2);
        let channel = (length == (MESSAGE2 as u16).to_le_bytes())
            .then(|| caller.finish(reply))
            .flatten()
            .ok_or("the router does not have the expected key")?;
        stream.set_read_timeout(Some(ANSWER))?;
        Ok(Self {
            stream,
            channel,
            buffer: Box::new([0; MAX_FRAME]),
        })
    }

    fn ask(&mut self, request: &Request) -> Result<Reply<'_>> {
        let buffer = &mut self.buffer[..];
        let len = postcard::to_slice(request, buffer)?.len();
        let len = self.channel.seal(buffer, len).ok_or("request too long")?;
        send(&mut self.stream, &buffer[..len])?;

        let mut length = [0; 2];
        self.stream.read_exact(&mut length)?;
        let len = usize::from(u16::from_le_bytes(length));
        let frame = buffer.get_mut(..len).ok_or("the answer is too long")?;
        self.stream.read_exact(frame)?;
        let plain = self.channel.open(frame).ok_or("the answer is damaged")?;
        match postcard::from_bytes(plain) {
            Ok(Reply::Refused(refusal)) => Err(Refused(refusal).into()),
            Ok(reply) => Ok(reply),
            Err(_) => Err("the answer makes no sense (different version?)".into()),
        }
    }

    /// Sends a request that is answered without data.
    pub fn done(&mut self, request: &Request) -> Result<()> {
        match self.ask(request)? {
            Reply::Done => Ok(()),
            _ => Err(UNEXPECTED.into()),
        }
    }

    pub fn status(&mut self) -> Result<Status> {
        match self.ask(&Request::Status)? {
            Reply::Status(status) => Ok(status),
            _ => Err(UNEXPECTED.into()),
        }
    }

    /// Runs the config that was sent. Returns how long it may run.
    pub fn apply(&mut self, seconds: Option<u16>) -> Result<Duration> {
        // The change may cut this connection, and the trial's time is running.
        self.stream.set_read_timeout(Some(CONNECT))?;
        match self.ask(&Request::ConfigApply { seconds })? {
            Reply::Applied { seconds } => Ok(Duration::from_secs(seconds.into())),
            _ => Err(UNEXPECTED.into()),
        }
    }

    /// Reads something that arrives in parts.
    pub fn read(&mut self, request: impl Fn(u32) -> Request<'static>) -> Result<Vec<u8>> {
        let mut all = Vec::new();
        loop {
            let request = request(u32::try_from(all.len())?);
            let Reply::Data { total, bytes } = self.ask(&request)? else {
                return Err(UNEXPECTED.into());
            };
            all.extend(bytes);
            if bytes.is_empty() || all.len() >= usize::try_from(total)? {
                return Ok(all);
            }
        }
    }

    pub fn send_config(&mut self, base: u32, document: &[u8]) -> Result<()> {
        let len = u32::try_from(document.len())?;
        self.done(&Request::ConfigBegin { base, len })?;
        for part in document.chunks(MAX_DATA) {
            self.done(&Request::ConfigData(part))?;
        }
        Ok(())
    }
}

const UNEXPECTED: &str = "the router gave an unexpected answer";

fn send(stream: &mut TcpStream, message: &[u8]) -> Result<()> {
    let length = u16::try_from(message.len())?.to_le_bytes();
    Ok(stream.write_all(&[&length, message].concat())?)
}
