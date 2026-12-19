//! Tells each router where the other one is (docs/architecture.md, section 6.4).
//!
//! `hubd CONFIG.toml` listens on the hub's tunnel address only and needs no
//! privileges. Its state is in memory and refills within one interval.
#![forbid(unsafe_code)]

use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Instant;

use peerlookup::{Entry, MESSAGE_LEN, Name};
use serde::Deserialize;
use socket2::{Domain, Socket, Type};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddrV4,
    /// The WireGuard interface. Requests from any other one are not seen, so
    /// that a neighbour of the hub cannot pretend to be a router.
    interface: String,
    router: Vec<Router>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Router {
    name: String,
    tunnel: Ipv4Addr,
    lookup: Vec<String>,
}

fn name(text: &str) -> Result<Name, String> {
    Name::new(text).ok_or(format!("'{text}' is not a valid router name"))
}

fn open(config: &Config) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    socket.bind_device(Some(config.interface.as_bytes()))?;
    socket.bind(&config.listen.into())?;
    Ok(socket.into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args().nth(1).ok_or("usage: hubd CONFIG.toml")?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let config: Config = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;

    let lookups = config
        .router
        .iter()
        .map(|r| r.lookup.iter().map(|n| name(n)).collect())
        .collect::<Result<Vec<Vec<_>>, _>>()?;
    let mut routers = Vec::new();
    for (router, lookup) in config.router.iter().zip(&lookups) {
        routers.push(Entry {
            name: name(&router.name)?,
            tunnel: router.tunnel,
            lookup,
            seen: None,
        });
    }

    let socket =
        open(&config).map_err(|e| format!("{} on {}: {e}", config.listen, config.interface))?;
    println!("listening on {} ({})", config.listen, config.interface);
    let start = Instant::now();
    // One byte more than a message, so that longer ones are recognised.
    let mut buffer = [0; MESSAGE_LEN + 1];
    loop {
        let (len, from) = match socket.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(e) => {
                eprintln!("receive: {e}");
                continue;
            }
        };
        let SocketAddr::V4(source) = from else {
            continue;
        };
        let now = u64::try_from(start.elapsed().as_millis())?;
        if let Some(reply) = peerlookup::answer(&mut routers, now, *source.ip(), &buffer[..len])
            && let Err(e) = socket.send_to(&reply, from)
        {
            eprintln!("reply to {from}: {e}");
        }
    }
}
