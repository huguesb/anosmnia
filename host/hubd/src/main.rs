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
    /// Where it is on the internet, if it does not say so itself because it runs another
    /// system. What a router has said in the last minutes counts more than this.
    address: Option<SocketAddrV4>,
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

/// Routers register every 30 seconds. One that has been silent for this long and has an address
/// in the config may run another system again.
const SILENT_MS: u64 = 5 * 60_000;

/// An address from the config is as good as one that was just seen, as long as the router does
/// not say another one.
fn keep_fixed(seen: &mut Option<(SocketAddrV4, u64)>, fixed: Option<SocketAddrV4>, now: u64) {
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
        if let Some(address) = router.address.filter(|a| !peerlookup::plausible(a)) {
            let name = &router.name;
            return Err(format!("{path}: router '{name}' cannot be at {address}").into());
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
        for (entry, router) in routers.iter_mut().zip(&config.router) {
            keep_fixed(&mut entry.seen, router.address, now);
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
        let at = |n| SocketAddrV4::new([192, 0, 2, n].into(), 51820);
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
