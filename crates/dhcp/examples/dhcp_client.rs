//! Runs the DHCP client on an interface, and sets its address and default
//! route with `ip`. For test networks, inside a network namespace.
//!
//! Usage: `dhcp_client INTERFACE [--state FILE] [--rebooted]`
//!
//! With `--state`, the lease is stored in the file and used again after a
//! restart. `--rebooted` treats it as stored before a reboot.

mod common;

use common::{Frame, Link, now_ms};
use dhcp::client::{Action, Client, Lease};
use dhcp::{CLIENT_PORT, MAX_MESSAGE, SERVER_PORT};
use std::hash::{BuildHasher, RandomState};
use std::process::Command;
use std::time::Duration;
use std::{env, fs, io};

fn random() -> u32 {
    RandomState::new().hash_one(0) as u32
}

fn ip(args: &str) {
    println!("ip {args}");
    let _ = Command::new("ip").args(args.split(' ')).status();
}

fn configure(interface: &str, old: Option<Lease>, new: Option<Lease>) {
    let settings = |l: Lease| (l.address, l.prefix_len, l.router);
    if old.map(settings) == new.map(settings) {
        return;
    }
    if let Some(l) = old {
        ip(&format!(
            "addr del {}/{} dev {interface}",
            l.address, l.prefix_len
        ));
    }
    if let Some(l) = new {
        ip(&format!(
            "addr replace {}/{} dev {interface}",
            l.address, l.prefix_len
        ));
        if let Some(router) = l.router {
            // The router may be outside the network given by the mask.
            ip(&format!(
                "route replace default via {router} dev {interface} onlink"
            ));
        }
    }
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let interface = args.first().expect("an interface is needed");
    let state = args
        .iter()
        .position(|a| a == "--state")
        .map(|i| &args[i + 1]);
    let same_clock = !args.iter().any(|a| a == "--rebooted");

    let link = Link::open(interface, CLIENT_PORT, SERVER_PORT)?;
    let saved = state.and_then(|f| fs::read(f).ok()).unwrap_or_default();
    let mut client = Client::restore(link.hwaddr, &saved, now_ms(), same_clock);
    let mut current = None;
    let mut buffer = [0; MAX_MESSAGE];
    loop {
        while let Some(action) = client.poll(now_ms(), random(), &mut buffer) {
            match action {
                Action::Send(to) => {
                    println!("send to {}", to.dst);
                    if let Err(e) = link.send(&to, &buffer) {
                        println!("not sent: {e}");
                    }
                }
                Action::Configure(lease) => {
                    let secs = lease.expiry_ms.saturating_sub(now_ms()) / 1000;
                    println!("lease {}/{} for {secs} s", lease.address, lease.prefix_len);
                    if current.is_none_or(|l: Lease| l.address != lease.address) {
                        link.send_arp_probe(lease.address)?;
                    }
                    configure(interface, current.replace(lease), Some(lease));
                    if let Some(file) = state {
                        fs::write(file, lease.to_bytes())?;
                    }
                }
                Action::Deconfigure => {
                    println!("lease lost");
                    configure(interface, current.take(), None);
                }
            }
        }
        let wait = client.deadline().saturating_sub(now_ms()).max(1);
        match link.receive(Duration::from_millis(wait))? {
            Some(Frame::Udp(payload)) => client.receive(now_ms(), &payload),
            Some(Frame::ArpReply(address))
                if client.lease().is_some_and(|l| l.address == address) =>
            {
                println!("{address} is in use by another host");
                client.conflict(now_ms());
            }
            Some(Frame::ArpReply(_)) | None => {}
        }
    }
}
