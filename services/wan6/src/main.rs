//! IPv6 from the provider: a network for the LAN, by DHCPv6, and the way to the internet,
//! from router advertisements. The kernel gets both and keeps using them if this service
//! fails. The router has no address of its own on the WAN, and asks for none.
#![no_std]
#![no_main]

use abi::{Delegated, Env, Port, Uplink};
use common::random_u32;
use dhcp6::advert::{self, Finder};
use dhcp6::client::{Action, Client, Delegation};
use dhcp6::frame::{self, Content, Ends};
use dhcp6::{ALL_ROUTERS, CLIENT_PORT, HwAddr, MAX_MESSAGE, SERVER_PORT, SERVERS};

abi::entry!(main);

const FRAMES_IN: Port = Port(0);
const FRAMES_OUT: Port = Port(1);
/// From the DHCP service, which has a place on the disk: the network of last time.
const LAST_NETWORK: Port = Port(2);

/// The state of the link is looked at this often.
const CHECK_MS: u64 = 500;
/// Messages taken per round.
const BATCH: usize = 8;

fn main(_env: Env) -> ! {
    let network = abi::network();
    let own = network.wan_mac;
    if own == [0; 6] || !network.wants_uplink {
        // Both may be there from an earlier config.
        tell(&Uplink::default());
        abi::save(&[]);
        // The kernel starts this service again with every new config.
        common::idle("no IPv6 on the WAN");
    }
    let mut saved = [0; Delegation::LEN];
    let now = abi::now_ms();
    let mut client = Client::restore(own, abi::saved(&mut saved), now);
    if client.delegation().is_none() {
        // It comes soon after the start, before a real port has a link. A change of the link
        // ends the wait early.
        while abi::wait(LAST_NETWORK.mask(), now + 1000) == 0 && abi::now_ms() < now + 1000 {}
        let mut last = [0; 17];
        if let Ok(last) = abi::recv(LAST_NETWORK, &mut last)
            && let Some((network, len)) = last.split_first_chunk::<16>()
            && let Some(len) = len.first()
        {
            client.prefer((*network).into(), *len);
        }
    }
    let mut finder = Finder::new(now);
    // The router that is in use stays until there is another, for a short while.
    let mut former = network.uplink.gateway.map(|g| (g, now + 60_000));
    let mut link = false;
    let mut out = [0; MAX_MESSAGE];
    loop {
        let now = abi::now_ms();
        let was = core::mem::replace(&mut link, abi::network().wan_link);
        if link && !was {
            client.hurry(now);
            finder.link_up(now);
        }
        while let Some(action) = client.poll(now, random_u32(), &mut out) {
            match action {
                Action::Send(len) if link => {
                    let to = Ends::to_group(own, SERVERS);
                    let mut frame = [0; frame::MAX_FRAME];
                    let ports = (CLIENT_PORT, SERVER_PORT);
                    if let Some(len) = frame::udp(&mut frame, &to, ports, &out[..len]) {
                        let _ = abi::send(FRAMES_OUT, &frame[..len]);
                    }
                }
                Action::Send(_) => {}
                Action::Use(d) => abi::log!("network: {}/{}", d.network, d.len),
                Action::Lost => abi::warn!("no network any more"),
            }
            match client.save() {
                Some(bytes) => abi::save(&bytes),
                None => abi::save(&[]),
            };
        }
        if link && finder.poll(now, random_u32()) {
            solicit(own);
        }
        let gateway = finder.router();
        if gateway.is_some() || former.is_some_and(|(_, until)| until <= now) {
            former = None;
        }
        tell(&Uplink {
            network: client.delegation().map(delegated),
            gateway: gateway.or(former.map(|f| f.0)),
        });
        let next = client.deadline().min(finder.deadline());
        abi::wait(FRAMES_IN.mask(), next.clamp(now + 1, now + CHECK_MS));
        receive(network.lan_mac, &mut client, &mut finder);
    }
}

/// `lan` is our own port there, which somebody may have connected to the WAN. It says that it
/// leads to the internet, too.
fn receive(lan: HwAddr, client: &mut Client, finder: &mut Finder) {
    let mut frame = [0; 1514];
    for _ in 0..BATCH {
        let Ok(frame) = abi::recv(FRAMES_IN, &mut frame) else {
            break;
        };
        let now = abi::now_ms();
        match frame::read(frame).filter(|(ends, _)| ends.from.0 != lan) {
            Some((_, Content::Udp(CLIENT_PORT, message))) => client.receive(now, message),
            Some((ends, Content::Icmp(message))) => {
                // Perhaps the provider is back, and there is an answer now.
                if finder.receive(now, ends.from.1, message) && client.delegation().is_none() {
                    client.hurry(now);
                }
            }
            _ => {}
        }
    }
}

/// Ask who leads to the internet.
fn solicit(own: HwAddr) {
    let (mut message, mut frame) = ([0; 16], [0; 80]);
    let to = Ends::to_group(own, ALL_ROUTERS);
    let len = advert::solicit(own, &mut message)
        .and_then(|len| frame::icmp(&mut frame, &to, message.get(..len)?));
    if let Some(len) = len {
        let _ = abi::send(FRAMES_OUT, &frame[..len]);
    }
}

fn delegated(d: Delegation) -> Delegated {
    let secs = |ms: u64| u32::try_from(ms / 1000).unwrap_or(u32::MAX);
    Delegated {
        network: d.network,
        len: d.len,
        preferred_until: secs(d.preferred_until),
        valid_until: secs(d.valid_until),
    }
}

/// Tell the kernel, if there is news.
fn tell(new: &Uplink) {
    let old = abi::network().uplink;
    if *new == old {
        return;
    }
    if new.gateway != old.gateway {
        match new.gateway {
            Some(g) => abi::log!("the way to the internet: {g}"),
            None => abi::warn!("no way to the internet"),
        }
    }
    if let Err(e) = abi::set_uplink(new) {
        abi::warn!("the kernel cannot use this: {e:?}");
    }
}
