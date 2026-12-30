//! Tells each router where the other one is (docs/architecture.md, section 6.4).
//!
//! `hubd CONFIG.toml` listens on the hub's tunnel address only and needs no
//! privileges. Its state is in memory and refills within one interval.
#![forbid(unsafe_code)]

use std::error::Error;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use peerlookup::{Endpoints, Entry, MESSAGE_LEN, Name};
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
    /// Where it is on the internet, if it does not say so itself because it runs another
    /// system. What a router has said in the last minutes counts more than this.
    address: Option<SocketAddrV4>,
    /// The same with IPv6. Either or both.
    address6: Option<SocketAddrV6>,
}

impl Router {
    fn fixed(&self) -> Option<Endpoints> {
        let (v4, v6) = (self.address, self.address6);
        Some(Endpoints { v4, v6 }).filter(|e| !e.is_empty())
    }
}

fn name(text: &str) -> Result<Name, String> {
    Name::new(text).ok_or(format!("'{text}' is not a valid router name"))
}

/// How often to look whether the interface is still the same one.
const LOOK: Duration = Duration::from_secs(10);

fn open(config: &Config) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    socket.bind_device(Some(config.interface.as_bytes()))?;
    socket.bind(&config.listen.into())?;
    socket.set_read_timeout(Some(LOOK))?;
    Ok(socket.into())
}

/// The number of an interface. One that is made again gets another, and a socket stays with
/// the one that is gone, without an error.
fn index(interface: &str) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex")).ok()?;
    text.trim().parse().ok()
}

/// Routers register every 30 seconds. One that has been silent for this long and has an address
/// in the config may run another system again.
const SILENT_MS: u64 = 5 * 60_000;

/// An address from the config is as good as one that was just seen, as long as the router does
/// not say another one.
fn keep_fixed(seen: &mut Option<(Endpoints, u64)>, fixed: Option<Endpoints>, now: u64) {
    if let Some(fixed) = fixed
        && seen.is_none_or(|(at, when)| at == fixed || now.saturating_sub(when) > SILENT_MS)
    {
        *seen = Some((fixed, now));
    }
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
    // The routers would ignore it without a word.
    for router in &config.router {
        let v4 = router.address.map(SocketAddr::V4);
        for address in [v4, router.address6.map(SocketAddr::V6)] {
            if let Some(address) = address.filter(|a| !peerlookup::plausible(a)) {
                let name = &router.name;
                return Err(format!("{path}: router '{name}' cannot be at {address}").into());
            }
        }
    }
    let mut routers = Vec::new();
    for (router, lookup) in config.router.iter().zip(&lookups) {
        routers.push(Entry {
            name: name(&router.name)?,
            tunnel: router.tunnel,
            lookup,
            seen: None,
        });
    }

    let mut bound = index(&config.interface);
    let mut socket =
        open(&config).map_err(|e| format!("{} on {}: {e}", config.listen, config.interface))?;
    println!("listening on {} ({})", config.listen, config.interface);
    let start = Instant::now();
    let mut looked = start;
    // One byte more than a message, so that longer ones are recognised.
    let mut buffer = [0; MESSAGE_LEN + 1];
    loop {
        let received = socket.recv_from(&mut buffer);
        if looked.elapsed() >= LOOK {
            looked = Instant::now();
            let now = index(&config.interface);
            if now.is_some() && now != bound {
                // It may not have its address yet. Then this is tried again.
                match open(&config) {
                    Ok(new) => {
                        (socket, bound) = (new, now);
                        println!("{} was made again: listening there", config.interface);
                    }
                    Err(e) => eprintln!("{} was made again: {e}", config.interface),
                }
            }
        }
        let (len, from) = match received {
            Ok(received) => received,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => {
                eprintln!("receive: {e}");
                continue;
            }
        };
        let SocketAddr::V4(source) = from else {
            continue;
        };
        let now = u64::try_from(start.elapsed().as_millis())?;
        for (entry, router) in routers.iter_mut().zip(&config.router) {
            keep_fixed(&mut entry.seen, router.fixed(), now);
        }
        if let Some(reply) = peerlookup::answer(&mut routers, now, *source.ip(), &buffer[..len])
            && let Err(e) = socket.send_to(&reply, from)
        {
            eprintln!("reply to {from}: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fixed_address_holds_while_the_router_says_no_other() {
        let at = |n| Endpoints {
            v4: Some(SocketAddrV4::new([192, 0, 2, n].into(), 51820)),
            v6: None,
        };
        let mut seen = None;
        keep_fixed(&mut seen, None, 5);
        assert_eq!(seen, None);
        keep_fixed(&mut seen, Some(at(1)), 5);
        keep_fixed(&mut seen, Some(at(1)), 7);
        assert_eq!(seen, Some((at(1), 7)));
        seen = Some((at(2), 8));
        for now in [9, 8 + SILENT_MS] {
            keep_fixed(&mut seen, Some(at(1)), now);
            assert_eq!(seen, Some((at(2), 8)));
        }
        // Without an address in the config, the last one is the best guess for ever.
        keep_fixed(&mut seen, None, u64::MAX);
        assert_eq!(seen, Some((at(2), 8)));
        // It went back to the other system.
        let now = 9 + SILENT_MS;
        keep_fixed(&mut seen, Some(at(1)), now);
        assert_eq!(seen, Some((at(1), now)));
    }
}
