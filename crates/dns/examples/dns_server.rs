//! Runs the DNS server on real sockets. For test networks.
//!
//! ```text
//! dns_server --listen ADDRESS --suffix NAME --network A/LEN --hub ADDRESS
//!     [--host NAME=ADDRESS]... [--peer SUFFIX,A/LEN,SERVER] [--hub-only NAME]...
//!     [--hub-name NAME] [--names FILE]
//! ```
//!
//! Clients outside `--network` are treated as the other site. `--hub-name`
//! looks up that name at start. `--names` is the file written by the
//! `dhcp_server` example, and is read again when it changes.

use dns::{
    Client, Config, Destination, Host, Io, MAX_MESSAGE, Network, Origin, Peer, Server, Stream,
};
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

/// Longer than the server waits, so that late answers show up as such.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

enum Event {
    Query {
        from: SocketAddrV4,
        tcp: bool,
        message: Vec<u8>,
    },
    Answer {
        server: Ipv4Addr,
        local_port: u16,
        tcp: bool,
        message: Vec<u8>,
    },
}

type Connections = Arc<Mutex<HashMap<SocketAddrV4, TcpStream>>>;

struct Sockets {
    udp: UdpSocket,
    connections: Connections,
    events: Sender<Event>,
}

fn v4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(a) => a,
        SocketAddr::V6(_) => unreachable!("only IPv4 sockets are opened"),
    }
}

/// Reads messages until the connection ends or `handle` returns false.
fn read_messages(mut from: TcpStream, mut handle: impl FnMut(&[u8]) -> bool) -> io::Result<()> {
    let mut stream = Stream::<MAX_MESSAGE>::new();
    let mut buffer = [0; 2048];
    loop {
        let len = from.read(&mut buffer)?;
        if len == 0 {
            return Ok(());
        }
        let mut data = &buffer[..len];
        while !data.is_empty() {
            match stream.receive(&mut data) {
                Ok(Some(message)) if !handle(message) => return Ok(()),
                Ok(_) => {}
                Err(_) => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}

fn send_with_length(to: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    let len = u16::try_from(message.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    to.write_all(&[&len.to_be_bytes(), message].concat())
}

impl Sockets {
    /// Sends a query in its own thread, which waits for answers.
    fn ask(&self, server: Ipv4Addr, local_port: u16, tcp: bool, message: Vec<u8>) {
        let events = self.events.clone();
        let deliver = move |from, message: &[u8]| {
            let _ = events.send(Event::Answer {
                server: from,
                local_port,
                tcp,
                message: message.to_vec(),
            });
        };
        thread::spawn(move || -> io::Result<()> {
            if tcp {
                let to = SocketAddr::from((server, 53));
                let mut stream = TcpStream::connect_timeout(&to, UPSTREAM_TIMEOUT)?;
                stream.set_read_timeout(Some(UPSTREAM_TIMEOUT))?;
                send_with_length(&mut stream, &message)?;
                return read_messages(stream, |m| {
                    deliver(server, m);
                    false
                });
            }
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, local_port))?;
            socket.send_to(&message, (server, 53))?;
            let end = Instant::now() + UPSTREAM_TIMEOUT;
            let mut buffer = [0; MAX_MESSAGE];
            while let Some(left) = end.checked_duration_since(Instant::now()) {
                socket.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
                let (len, from) = socket.recv_from(&mut buffer)?;
                // From another port it cannot be an answer.
                if from.port() == 53 {
                    deliver(*v4(from).ip(), &buffer[..len]);
                }
            }
            Ok(())
        });
    }
}

impl Io for Sockets {
    fn send(&mut self, to: Destination, message: &[u8]) {
        match to {
            Destination::Client(c) => {
                let address = SocketAddrV4::new(c.address, c.port);
                if !c.tcp {
                    let _ = self.udp.send_to(message, address);
                } else if let Some(stream) = self.connections.lock().unwrap().get_mut(&address) {
                    let _ = send_with_length(stream, message);
                }
            }
            Destination::Upstream {
                server,
                local_port,
                tcp,
            } => self.ask(server, local_port, tcp, message.to_vec()),
        }
    }

    fn random(&mut self) -> u32 {
        RandomState::new().hash_one(0) as u32
    }

    fn hub_address(&mut self, address: Option<Ipv4Addr>) {
        println!("hub address: {address:?}");
    }

    fn is_blocked(&mut self, _: &Client, _: &[u8]) -> bool {
        false
    }
}

fn serve_tcp(listener: TcpListener, connections: Connections, events: Sender<Event>) {
    for stream in listener.incoming().flatten() {
        let (connections, events) = (connections.clone(), events.clone());
        thread::spawn(move || -> io::Result<()> {
            let from = v4(stream.peer_addr()?);
            stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
            connections
                .lock()
                .unwrap()
                .insert(from, stream.try_clone()?);
            let result = read_messages(stream, |m| {
                let message = m.to_vec();
                let tcp = true;
                events.send(Event::Query { from, tcp, message }).is_ok()
            });
            connections.lock().unwrap().remove(&from);
            result
        });
    }
}

fn network(s: &str) -> Network {
    let (address, len) = s.split_once('/').expect("ADDRESS/LENGTH");
    Network::new(
        address.parse().expect("address"),
        len.parse().expect("length"),
    )
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let options = |name: &str| -> Vec<&str> {
        let given = args.windows(2).filter(|w| w[0] == name);
        given.map(|w| &w[1][..]).collect()
    };
    let option = |name: &str| options(name).first().copied();
    let needed = |name: &str| option(name).unwrap_or_else(|| panic!("{name} is needed"));
    let hosts: Vec<_> = options("--host")
        .iter()
        .map(|h| {
            let (name, address) = h.split_once('=').expect("NAME=ADDRESS");
            Host {
                name,
                address: address.parse().expect("address"),
                ipv6: false,
            }
        })
        .collect();
    let config = Config {
        suffix: needed("--suffix"),
        network: network(needed("--network")),
        network6: None,
        hosts: &hosts,
        peer: option("--peer").map(|p| {
            let parts: Vec<_> = p.split(',').collect();
            Peer {
                suffix: parts[0],
                network: network(parts[1]),
                networks6: &[],
                server: parts[2].parse().expect("address"),
            }
        }),
        hub: Some(needed("--hub").parse().expect("address")),
        public: &[[1, 1, 1, 1], [8, 8, 8, 8], [9, 9, 9, 9]].map(Ipv4Addr::from),
        upstream_public: false,
        public_fallback: true,
        hub_name: option("--hub-name").unwrap_or(""),
        hub_only: &options("--hub-only"),
        private_names: &options("--private-name"),
        allowed: &[],
        overrides: &[],
    };

    let listen = (needed("--listen").parse::<Ipv4Addr>().expect("address"), 53);
    let udp = UdpSocket::bind(listen)?;
    let (events, queue) = channel();
    let connections = Connections::default();
    {
        let (listener, connections, events) = (
            TcpListener::bind(listen)?,
            connections.clone(),
            events.clone(),
        );
        thread::spawn(move || serve_tcp(listener, connections, events));
    }
    {
        let (udp, events) = (udp.try_clone()?, events.clone());
        thread::spawn(move || {
            let mut buffer = [0; MAX_MESSAGE];
            // An error here only reports that an earlier answer was refused.
            loop {
                if let Ok((len, from)) = udp.recv_from(&mut buffer) {
                    let message = buffer[..len].to_vec();
                    let (from, tcp) = (v4(from), false);
                    let _ = events.send(Event::Query { from, tcp, message });
                }
            }
        });
    }
    let mut io = Sockets {
        udp,
        connections,
        events,
    };

    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut cache = vec![0; 256 * 1024];
    let mut server = Server::new(&config, &mut cache, now());
    println!("serving {} on {}", config.suffix, listen.0);
    if !config.hub_name.is_empty() {
        server.resolve_hub(now(), &mut io);
    }
    let mut up = true;
    let mut names = String::new();
    loop {
        server.poll(now(), &mut io);
        if server.hub_is_up() != up {
            up = !up;
            println!("hub is {}", if up { "up" } else { "down" });
        }
        let current = option("--names").and_then(|f| fs::read_to_string(f).ok());
        if let Some(current) = current.filter(|c| *c != names) {
            server.clear_names();
            for (address, name) in current.lines().filter_map(|l| l.split_once(' ')) {
                server.set_name(address.parse().expect("address"), name);
            }
            names = current;
        }
        let wait = server.deadline().saturating_sub(now()).clamp(1, 200);
        match queue.recv_timeout(Duration::from_millis(wait)) {
            Ok(Event::Query { from, tcp, message }) => {
                let local = config.network.contains(*from.ip());
                let client = Client {
                    address: *from.ip(),
                    port: from.port(),
                    asked: listen.0,
                    tcp,
                    origin: if local { Origin::Lan } else { Origin::Peer },
                };
                server.receive_query(now(), client, &message, &mut io);
            }
            Ok(Event::Answer {
                server: from,
                local_port,
                tcp,
                message,
            }) => server.receive_answer(now(), from, local_port, tcp, &message, &mut io),
            Err(_) => {}
        }
    }
}
