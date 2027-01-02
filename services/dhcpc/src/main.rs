//! The WAN address, by DHCP. The kernel gets it as a lease and keeps using it if
//! this service fails. DNS servers are neither asked for nor looked at.
#![no_std]
#![no_main]

use abi::{Env, Port};
use common::{ethernet, random_u32};
use core::net::SocketAddrV4;
use dhcp::client::{Action, Client, Lease, SAVED_LEN};
use dhcp::{CLIENT_PORT, HwAddr, MAX_MESSAGE, SERVER_PORT, Transmit};

abi::entry!(main);

const FRAMES_IN: Port = Port(0);
const PROBE_ANSWERS: Port = Port(1);
const FRAMES_OUT: Port = Port(2);
const PACKETS_OUT: Port = Port(3);

/// The state of the link is looked at this often.
const CHECK_MS: u64 = 500;
/// Messages taken per round.
const BATCH: usize = 8;

fn main(_env: Env) -> ! {
    let own = abi::network().wan_mac;
    if own == [0; 6] {
        common::idle("no WAN device");
    }
    let mut saved = [0; SAVED_LEN];
    // The clock continues when only this service was restarted. If nothing was
    // saved, the kernel keeps the lease it has until there is a new one.
    let mut client = Client::restore(own, abi::saved(&mut saved), abi::now_ms(), true);
    let mut link = false;
    let mut out = [0; MAX_MESSAGE];
    loop {
        let now = abi::now_ms();
        let was = core::mem::replace(&mut link, abi::network().wan_link);
        if link && !was {
            client.link_up(now);
        }
        // Without a link, only the end of the lease matters.
        let expired = client.lease().is_some_and(|l| l.expiry_ms <= now);
        while (link || expired)
            && let Some(action) = client.poll(now, random_u32(), &mut out)
        {
            match action {
                Action::Send(to) => send(own, &to, &out),
                Action::Configure(lease) => {
                    if !configure(Some(&lease)) {
                        // For another one, perhaps from another server.
                        client.conflict(now);
                        continue;
                    }
                    abi::save(&lease.to_bytes());
                    // Another host with this address would answer.
                    ethernet::probe(FRAMES_OUT, own, lease.address);
                }
                Action::Deconfigure => {
                    abi::warn!("no lease any more");
                    configure(None);
                    abi::save(&[]);
                }
            }
        }
        let next = if link { client.deadline() } else { u64::MAX };
        abi::wait(
            FRAMES_IN.mask() | PROBE_ANSWERS.mask(),
            next.min(now + CHECK_MS),
        );
        receive(&mut client);
    }
}

fn receive(client: &mut Client) {
    let mut frame = [0; 1514];
    for _ in 0..BATCH {
        let Ok(frame) = abi::recv(FRAMES_IN, &mut frame) else {
            break;
        };
        if let Some(d) = ethernet::datagram(frame)
            && d.from.port() == SERVER_PORT
        {
            client.receive(abi::now_ms(), d.payload);
        }
    }
    for _ in 0..BATCH {
        let Ok(frame) = abi::recv(PROBE_ANSWERS, &mut frame) else {
            break;
        };
        if let Some(address) = ethernet::probe_answer(frame)
            && client.lease().is_some_and(|l| l.address == address)
        {
            abi::warn!("{address} is in use by another host");
            client.conflict(abi::now_ms());
        }
    }
}

/// Tell the kernel. Returns whether it uses the lease.
fn configure(lease: Option<&Lease>) -> bool {
    let current = abi::network().lease;
    let new = lease.map(|l| abi::Lease {
        address: l.address,
        prefix: l.prefix_len,
        gateway: l.router.unwrap_or(l.server),
    });
    // When the lease ends, in seconds since boot.
    let end = lease.map_or(0, |l| l.expiry_ms / 1000);
    abi::publish(u32::try_from(end).unwrap_or(u32::MAX));
    if new == current {
        return true;
    }
    if let Some(l) = &new {
        abi::log!("lease: {}/{} via {}", l.address, l.prefix, l.gateway);
    }
    let result = abi::set_lease(new.as_ref());
    if let Err(e) = result {
        abi::warn!("the kernel cannot use this lease: {e:?}");
    }
    result.is_ok()
}

fn send(own: HwAddr, to: &Transmit, message: &[u8]) {
    match to.hwaddr {
        Some(_) => {
            let ports = (CLIENT_PORT, SERVER_PORT);
            ethernet::send(FRAMES_OUT, own, ports, to, message);
        }
        // To renew a lease, like any other traffic.
        None => common::send(
            PACKETS_OUT,
            SocketAddrV4::new(to.src, CLIENT_PORT),
            SocketAddrV4::new(to.dst, SERVER_PORT),
            &message[..to.len],
        ),
    }
}
