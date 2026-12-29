//! DNS for the LAN; crate `dns` describes who is asked for what.
//!
//! The other site and the hub are only told our own names. The kernel does not
//! pass on queries from the WAN.
#![no_std]
#![no_main]

mod net;

use abi::{Env, Interface, Port};
use common::Datagram;
use common::lease::Lease;
use config::Config;
use core::net::Ipv4Addr;
use dns::{Client, Host, Network, Network6, Origin, Peer, Server, own};
use heapless::Vec;
use net::Net;

abi::entry!(main);

const QUERIES: Port = Port(0);
const TCP_QUERIES: Port = Port(1);
const ANSWERS: Port = Port(2);
/// Leases from the DHCP service.
const NAMES: Port = Port(3);
/// The tunnel service wants to know the address of the hub (0) or of the other site (1).
const HUB_WANTED: Port = Port(4);
/// The time service wants to know the address of a name, see `abi::time`.
const TIME_NAMES: Port = Port(5);
const REPLIES: Port = Port(6);
const TCP_REPLIES: Port = Port(7);
const UPSTREAM: Port = Port(8);
/// To the DHCP service: send all names.
const NAMES_WANTED: Port = Port(9);
/// Who it is (0 or 1, as asked), then the address, or nothing if nobody knows it.
const HUB_ADDRESS: Port = Port(10);
const TIME_ADDRESSES: Port = Port(11);
const INPUTS: u32 = QUERIES.mask()
    | TCP_QUERIES.mask()
    | ANSWERS.mask()
    | NAMES.mask()
    | HUB_WANTED.mask()
    | TIME_NAMES.mask();

/// Stands for our own time service. As if over TCP, so that no answer is cut.
const OURSELVES: Client = Client {
    address: Ipv4Addr::UNSPECIFIED,
    port: 0,
    asked: Ipv4Addr::UNSPECIFIED,
    tcp: true,
    origin: Origin::Lan,
};

/// Messages taken per round, so that a flood does not hold up the rest.
const BATCH: usize = 16;

fn main(mut env: Env) -> ! {
    let Some(document) = common::config(&mut env.heap) else {
        common::idle("no config");
    };
    let c = &document.config;
    // Query numbers and ports must be unpredictable.
    common::random(&mut [0]);

    let hosts = hosts(c);
    let hub_only: Vec<&str, 8> = c.dns.hub_only.iter().map(|s| &**s).collect();
    let time = config::Time::default();
    let allowed: Vec<&str, { 16 + 1 + 8 }> = c.never_blocked(&time).collect();
    let private: Vec<&str, 16> = c.private.names.iter().map(|s| &**s).collect();
    let overrides = c.dns.overrides.iter().map(|o| (&*o.name, o.address));
    let overrides: Vec<(&str, Ipv4Addr), 16> = overrides.collect();
    let tunnel = c.tunnel.as_ref();
    let hub = tunnel.and_then(|t| t.hub.as_ref());
    // A name, not an address.
    let site = tunnel.and_then(|t| t.site.as_ref()?.endpoint.as_ref());
    let site_name = site
        .filter(|e| e.address().is_none())
        .map(|e| e.host.as_str());
    let v6 = c.ipv6.as_ref();
    let site6 = v6.map_or(&[][..], |v6| &v6.site_networks);
    let site6: Vec<Network6, 8> = site6.iter().map(network6).collect();
    let config = dns::Config {
        suffix: &c.dns.suffix,
        network: network(&c.lan.address),
        network6: v6.map(|v6| network6(&v6.lan)),
        hosts: &hosts,
        peer: tunnel.and_then(|t| peer(t, &site6)),
        hub: hub.map(|h| *h.dns.ip()),
        public: &c.dns.public,
        upstream_public: c.upstream() == config::Upstream::Public,
        public_fallback: c.dns.public_fallback,
        hub_name: hub.map_or("", |h| &h.host),
        hub_only: &hub_only,
        private_names: &private,
        allowed: &allowed,
        overrides: &overrides,
    };
    let mut server = Server::new(&config, env.heap, abi::now_ms());
    let site = config.peer.as_ref().map(|p| p.server);
    let mut net = Net::new(hub.map(|h| h.dns), site, c.dns_from_hub());
    let _ = abi::send(NAMES_WANTED, &[1]);
    let mut was_up = None;
    loop {
        let now = abi::now_ms();
        server.set_public6(abi::network().uplink.network.map(|d| Network6 {
            address: d.lan(),
            prefix_len: 64,
        }));
        server.poll(now, &mut net);
        net.poll(now);
        let up = server.hub_is_up();
        if was_up.replace(up) != Some(up) {
            abi::log!("the hub's DNS is {}", if up { "used" } else { "not used" });
            abi::publish(up.into());
        }
        net.publish();
        abi::wait(INPUTS, server.deadline().min(net.deadline()));
        receive(&mut server, &mut net, site_name);
    }
}

fn network(net: &config::Net) -> Network {
    Network::new(net.address(), net.prefix())
}

fn network6(net: &config::Net6) -> Network6 {
    Network6 {
        address: net.network(),
        prefix_len: net.prefix(),
    }
}

/// All names from the config: the router, fixed leases and other records.
fn hosts(c: &Config) -> Vec<Host<'_>, 129> {
    let own = Host {
        name: &c.hostname,
        address: c.lan.address.address(),
        // Its services are at the IPv4 address alone.
        ipv6: false,
    };
    let by_hand = |name| c.ipv6.as_ref().is_some_and(|v6| v6.names.contains(name));
    let fixed = c.dhcp.fixed.iter().map(|f| (&f.name, f.address));
    let records = c.dns.record.iter().map(|r| (&r.name, r.address));
    let others = fixed.chain(records);
    let others = others.map(|(name, address)| Host {
        name,
        address,
        ipv6: by_hand(name),
    });
    core::iter::once(own).chain(others).collect()
}

/// The other site, if its DNS server is in one of its networks.
fn peer<'a>(tunnel: &'a config::Tunnel, networks6: &'a [Network6]) -> Option<Peer<'a>> {
    let site = tunnel.site.as_ref()?;
    let mut networks = site.networks.iter().map(network);
    Some(Peer {
        suffix: &site.suffix,
        network: networks.find(|n| n.contains(site.dns))?,
        networks6,
        server: site.dns,
    })
}

fn origin(from: Interface) -> Origin {
    match from {
        Interface::Lan => Origin::Lan,
        _ => Origin::Peer,
    }
}

fn receive(server: &mut Server, net: &mut Net, site_name: Option<&str>) {
    let now = abi::now_ms();
    let mut buffer = [0; abi::PACKET_HEADER + common::MAX_PACKET];
    for _ in 0..BATCH {
        let Ok(message) = abi::recv(QUERIES, &mut buffer) else {
            break;
        };
        if let Some(d) = Datagram::parse(message)
            && net.answers(d.interface)
        {
            let client = Client {
                address: *d.from.ip(),
                port: d.from.port(),
                asked: *d.to.ip(),
                tcp: false,
                origin: origin(d.interface),
            };
            server.receive_query(now, client, d.payload, net);
        }
    }
    for _ in 0..BATCH {
        let Ok(message) = abi::recv(ANSWERS, &mut buffer) else {
            break;
        };
        match Datagram::parse(message) {
            Some(d) => {
                server.receive_answer(now, *d.from.ip(), d.to.port(), false, d.payload, net);
            }
            None => net.receive(now, message),
        }
    }
    for _ in 0..BATCH {
        let Ok(message) = abi::recv(TCP_QUERIES, &mut buffer) else {
            break;
        };
        net.receive(now, message);
    }
    net.handle(now, server);
    for _ in 0..2 * BATCH {
        let Ok(message) = abi::recv(NAMES, &mut buffer) else {
            break;
        };
        if let Some(lease) = Lease::decode(message) {
            server.set_name(lease.address, lease.owner.map_or("", |o| o.name));
            server.set_ipv6(lease.address, lease.ipv6);
        }
    }
    let mut wanted = [0];
    for _ in 0..2 {
        match (
            abi::recv(HUB_WANTED, &mut wanted).map(|w| w.first().copied()),
            site_name,
        ) {
            (Ok(Some(1)), Some(name)) => server.resolve_site(now, name, net),
            // The tunnel service only asks if the config names it.
            (Ok(Some(1)), None) => {}
            (Ok(_), _) => server.resolve_hub(now, net),
            (Err(_), _) => break,
        }
    }
    for _ in 0..BATCH {
        let Ok(message) = abi::recv(TIME_NAMES, &mut buffer) else {
            break;
        };
        if let Some((number, name)) = message.split_first_chunk()
            && let Ok(name) = str::from_utf8(name)
        {
            let mut question = [0; own::QUESTION_LEN];
            let number = u16::from_be_bytes(*number);
            // Without an answer, the service gives up after a while.
            if let Some(len) = own::question(number, name, &mut question) {
                server.receive_query(now, OURSELVES, &question[..len], net);
            }
        }
    }
}
