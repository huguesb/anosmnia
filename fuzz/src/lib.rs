//! What the fuzzer runs, one module for each target. Every target is a function
//! over bytes that panics when something is wrong, and every module makes inputs
//! to start from. The tests run what the fuzzer has found so far.
#![allow(clippy::missing_panics_doc, clippy::needless_range_loop)]

mod admin;
mod config;
mod content;
mod dhcp;
mod dhcp6;
mod disk;
mod dns;
mod emmc;
mod firewall;
mod hosts;
mod input;
mod lists;
mod lookup;
mod ntp;
mod nts;
mod packets;
mod router;
mod router6;
mod rules;
mod shape;
mod shelf;
mod tcp;
mod telemetry;
mod tls;
mod virtio;
mod wg;
mod wire;

/// Where the drivers for QEMU look for the rest of the kernel.
use virtio::{barrier, mem, net, sync, timer};

pub struct Target {
    pub name: &'static str,
    pub run: fn(&[u8]),
    pub seeds: fn() -> Vec<Vec<u8>>,
}

macro_rules! targets {
    ($($name:literal $run:path, $seeds:path;)*) => {
        &[$(Target { name: $name, run: $run, seeds: $seeds }),*]
    };
}

/// All of them, the most exposed code first.
pub const TARGETS: &[Target] = targets! {
    "wire" wire::run, wire::seeds;
    "firewall" firewall::run, firewall::seeds;
    "router" router::run, router::seeds;
    "router6" router6::run, router6::seeds;
    "hosts" hosts::run, hosts::seeds;
    "rules" rules::run, rules::seeds;
    "shape" shape::run, shape::seeds;
    "wg" wg::run, wg::seeds;
    "dhcp6" dhcp6::run, dhcp6::seeds;
    "dhcp_client" dhcp::client, dhcp::client_seeds;
    "dhcp_server" dhcp::server, dhcp::server_seeds;
    "dns" dns::run, dns::seeds;
    "ntp" ntp::run, ntp::seeds;
    "tcp" tcp::run, tcp::seeds;
    "telemetry" telemetry::run, telemetry::seeds;
    "lookup" lookup::run, lookup::seeds;
    "tls" tls::run, tls::seeds;
    "nts" nts::run, nts::seeds;
    "admin" admin::run, admin::seeds;
    "config" config::run, config::seeds;
    "disk" disk::run, disk::seeds;
    "lists" lists::run, lists::seeds;
    "shelf" shelf::run, shelf::seeds;
    "emmc" emmc::run, emmc::seeds;
    "virtio" virtio::run, virtio::seeds;
    "content" content::run, content::seeds;
};

/// Before the fuzzer starts. Writes the first inputs of a target into a folder if
/// tools/fuzz asks for that.
pub fn init(name: &str) -> &'static Target {
    let target = TARGETS.iter().find(|t| t.name == name);
    let target = target.expect("no such target");
    if let Some(folder) = std::env::var_os("OMNIA_FUZZ_SEEDS") {
        let folder = std::path::Path::new(&folder);
        for (i, input) in (target.seeds)().iter().enumerate() {
            std::fs::write(folder.join(format!("first-{i}")), input).unwrap();
        }
    }
    target
}
