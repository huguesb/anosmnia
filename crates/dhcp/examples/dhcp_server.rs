//! Runs the DHCP server on an interface. For test networks, inside a network
//! namespace. The interface must already have the address.
//!
//! ```text
//! dhcp_server INTERFACE --address A/LEN --pool FIRST-LAST [--lease SECONDS]
//!     [--domain NAME] [--fixed MAC=ADDRESS=NAME]... [--route NETWORK/LEN]...
//!     [--state FILE] [--names FILE]
//! ```
//!
//! `--state` keeps leases across restarts. `--names` writes the names of
//! clients to a file that the `dns_server` example reads.

mod common;

use common::{Frame, Link, now_ms, parse_mac};
use dhcp::server::{Action, Config, Fixed, SAVED_LEASE_MAX, Server};
use dhcp::{CLIENT_PORT, MAX_MESSAGE, SERVER_PORT};
use std::fmt::Write;
use std::time::Duration;
use std::{env, fs, io};

const MAX_POOL: usize = 256;

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let options = |name: &str| -> Vec<&str> {
        let given = args.windows(2).filter(|w| w[0] == name);
        given.map(|w| &w[1][..]).collect()
    };
    let option = |name: &str| options(name).first().copied();
    let interface = args.first().expect("an interface is needed");
    let address = option("--address").expect("--address is needed");
    let (address, prefix_len) = address.split_once('/').expect("ADDRESS/LENGTH");
    let pool = option("--pool").expect("--pool is needed");
    let (first, last) = pool.split_once('-').expect("FIRST-LAST");
    let fixed: Vec<_> = options("--fixed")
        .iter()
        .map(|f| {
            let parts: Vec<_> = f.split('=').collect();
            Fixed {
                hwaddr: parse_mac(parts[0]).expect("hardware address"),
                address: parts[1].parse().expect("address"),
                name: parts[2],
            }
        })
        .collect();
    let routes: Vec<_> = options("--route")
        .iter()
        .map(|r| {
            let (network, prefix_len) = r.split_once('/').expect("ADDRESS/LENGTH");
            (
                network.parse().expect("address"),
                prefix_len.parse().expect("prefix length"),
            )
        })
        .collect();
    let config = Config {
        address: address.parse().expect("address"),
        prefix_len: prefix_len.parse().expect("prefix length"),
        pool_first: first.parse().expect("address"),
        pool_last: last.parse().expect("address"),
        lease_secs: option("--lease").map_or(3600, |s| s.parse().expect("seconds")),
        domain: option("--domain").unwrap_or(""),
        fixed: &fixed,
        reserved_names: &["router"],
        time_servers: &[],
        dns_servers: &[],
        mtu: 1500,
        routes: &routes,
    };

    let link = Link::open(interface, SERVER_PORT, CLIENT_PORT)?;
    let mut server = Server::<MAX_POOL>::new(&config).expect("usable pool");
    if let Some(saved) = option("--state").and_then(|f| fs::read(f).ok()) {
        server.restore(now_ms(), &saved);
    }
    println!("serving on {interface}");
    let mut buffer = [0; MAX_MESSAGE];
    let mut stored = None;
    loop {
        let wait = server.deadline().saturating_sub(now_ms()).max(1);
        let mut action = match link.receive(Duration::from_millis(wait))? {
            Some(Frame::Udp(payload)) => server.receive(now_ms(), &payload, &mut buffer),
            Some(Frame::ArpReply(address)) => server.address_in_use(now_ms(), address),
            None => None,
        };
        loop {
            match action {
                Some(Action::Send(to)) => {
                    println!("send to {}", to.dst);
                    link.send(&to, &buffer)?;
                }
                Some(Action::Probe(address)) => {
                    println!("probe {address}");
                    link.send_arp_probe(address)?;
                }
                None => {}
            }
            action = server.poll(now_ms(), &mut buffer);
            if action.is_none() {
                break;
            }
        }
        if stored != Some(server.revision()) {
            stored = Some(server.revision());
            let mut names = String::new();
            for l in server.leases() {
                println!("lease {} {:02x?} {:?}", l.address, l.hwaddr, l.name);
                if !l.name.is_empty() {
                    let _ = writeln!(names, "{} {}", l.address, l.name);
                }
            }
            if let Some(file) = option("--names") {
                fs::write(file, names)?;
            }
            if let Some(file) = option("--state") {
                let mut saved = vec![0; 1 + MAX_POOL * SAVED_LEASE_MAX];
                let len = server.save(now_ms(), &mut saved).expect("large enough");
                fs::write(file, &saved[..len])?;
            }
        }
    }
}
