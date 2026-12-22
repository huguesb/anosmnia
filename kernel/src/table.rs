//! The services of the router.

use super::{Endpoint, Filter, Net, Port, QueueSpec, Service, service_image};
use crate::storage::Key;
use abi::Interface;
use storage::Area;

const TUNNEL_REPORTS: usize = 0;
const HANDSHAKES_IN: usize = 1;
const HANDSHAKES_OUT: usize = 2;
const LOOKUP_IN: usize = 3;
const LOOKUP_OUT: usize = 4;
const WAN_DHCP_IN: usize = 5;
const WAN_PROBE_ANSWERS: usize = 6;
const WAN_DHCP_OUT: usize = 7;
const WAN_RENEW_OUT: usize = 8;
const LAN_DHCP_IN: usize = 9;
const LAN_PROBE_ANSWERS: usize = 10;
const LAN_DHCP_OUT: usize = 11;
const DNS_IN: usize = 12;
const DNS_TCP_IN: usize = 13;
const DNS_ANSWERS: usize = 14;
const DNS_OUT: usize = 15;
const DNS_TCP_OUT: usize = 16;
const DNS_QUERIES: usize = 17;
const NAMES: usize = 18;
const NAMES_WANTED: usize = 19;
const HUB_WANTED: usize = 20;
const HUB_ADDRESS: usize = 21;
const LEASES: usize = 22;
const LEASES_WANTED: usize = 23;
/// For each direction, so that a flood from the LAN does not stop an administrator
/// who comes through the hub.
const ADMIN_FROM_LAN: usize = 24;
const ADMIN_FROM_HUB: usize = 25;
const ADMIN_FROM_SITE: usize = 26;
const ADMIN_TO_LAN: usize = 27;
const ADMIN_TO_HUB: usize = 28;
const ADMIN_TO_SITE: usize = 29;
const BLOCKED: usize = 30;
const TELEMETRY_IN: usize = 31;
const TELEMETRY_OUT: usize = 32;
const TIME_IN: usize = 33;
const TIME_OUT: usize = 34;
const TIME_NAMES: usize = 35;
const TIME_ADDRESSES: usize = 36;
const NTP_IN: usize = 37;
const NTP_OUT: usize = 38;

/// In seconds since 1970.
const BUILD_TIME: u32 = match u32::from_str_radix(env!("BUILD_TIME"), 10) {
    Ok(seconds) => seconds,
    Err(_) => panic!("BUILD_TIME is not a number"),
};

const WAN: usize = 0;
const LAN: usize = 1;

const FROM_WAN: u8 = 1 << Interface::Wan as u8;
const FROM_LAN: u8 = 1 << Interface::Lan as u8;
const FROM_HUB: u8 = 1 << Interface::Hub as u8;
const FROM_SITE: u8 = 1 << Interface::Site as u8;
/// What is meant for the router's users is never reachable from the WAN,
/// whatever the firewall rules say.
const FROM_INSIDE: u8 = FROM_LAN | FROM_HUB | FROM_SITE;

/// Where answers to peer lookups arrive.
const LOOKUP: Endpoint = Endpoint::Udp(5454);
/// Room for handshake and lookup messages, with their headers.
const SMALL: usize = 256;
/// Room for the longest packet, received or sent.
const PACKET: usize = abi::PACKET_HEADER + 1500;
/// Room for what the DHCP service says about a lease.
const LEASE: usize = 14 + 63;
/// Room for the longest DHCP message we send.
const DHCP_FRAME: usize = 14 + 20 + 8 + dhcp::MAX_MESSAGE;

const fn queue(slots: usize, size: usize, net: Net) -> QueueSpec {
    let net = Some(net);
    QueueSpec { slots, size, net }
}

/// From one service to another.
const fn between(slots: usize, size: usize) -> QueueSpec {
    let net = None;
    QueueSpec { slots, size, net }
}

const fn receive(slots: usize, size: usize, at: Endpoint, from: u8) -> QueueSpec {
    queue(slots, size, Net::Receive { at, from })
}

const fn send(slots: usize, size: usize, from: Endpoint, per_second: u32) -> QueueSpec {
    queue(slots, size, Net::Send { from, per_second })
}

const fn frames_from(dev: usize, port: u16) -> QueueSpec {
    let filter = Filter::UdpPort(port);
    queue(16, 1514, Net::From { dev, filter })
}

const fn probe_answers(dev: usize) -> QueueSpec {
    let filter = Filter::ProbeAnswers;
    queue(4, 64, Net::From { dev, filter })
}

const fn frames_to(dev: usize) -> QueueSpec {
    let per_second = 100;
    queue(8, DHCP_FRAME, Net::To { dev, per_second })
}

pub const QUEUES: &[QueueSpec] = &[
    queue(8, wg::REPORT_LEN, Net::Reports),
    receive(64, SMALL, Endpoint::Tunnel, FROM_WAN),
    send(16, SMALL, Endpoint::Tunnel, 1_000),
    receive(4, SMALL, LOOKUP, FROM_HUB),
    send(4, SMALL, LOOKUP, 10),
    frames_from(WAN, dhcp::CLIENT_PORT),
    probe_answers(WAN),
    frames_to(WAN),
    send(2, DHCP_FRAME, Endpoint::Udp(dhcp::CLIENT_PORT), 10),
    frames_from(LAN, dhcp::SERVER_PORT),
    probe_answers(LAN),
    frames_to(LAN),
    receive(32, 600, Endpoint::Udp(53), FROM_INSIDE),
    receive(32, PACKET, Endpoint::Tcp(53), FROM_INSIDE),
    receive(
        32,
        PACKET,
        Endpoint::DnsClient,
        FROM_WAN | FROM_HUB | FROM_SITE,
    ),
    send(32, PACKET, Endpoint::Udp(53), 10_000),
    send(32, PACKET, Endpoint::Tcp(53), 5_000),
    send(32, PACKET, Endpoint::DnsClient, 2_000),
    between(32, LEASE),
    between(1, 1),
    between(1, 1),
    between(1, 4),
    between(32, LEASE),
    between(1, 1),
    receive(32, PACKET, Endpoint::Tcp(abi::admin::PORT), FROM_LAN),
    receive(32, PACKET, Endpoint::Tcp(abi::admin::PORT), FROM_HUB),
    receive(32, PACKET, Endpoint::Tcp(abi::admin::PORT), FROM_SITE),
    send(32, PACKET, Endpoint::Tcp(abi::admin::PORT), 5_000),
    send(32, PACKET, Endpoint::Tcp(abi::admin::PORT), 5_000),
    send(32, PACKET, Endpoint::Tcp(abi::admin::PORT), 5_000),
    queue(2, size_of::<hosts::Mac>() * hosts::BLOCKED, Net::Blocked),
    receive(16, PACKET, Endpoint::Telemetry, FROM_INSIDE),
    send(16, PACKET, Endpoint::Telemetry, 1_000),
    receive(16, PACKET, Endpoint::Time, FROM_WAN),
    send(16, PACKET, Endpoint::Time, 100),
    between(4, abi::time::NAME_LEN),
    between(4, abi::time::ADDRESS_LEN),
    // Never from the WAN. The service answers only where the config says.
    receive(32, 600, Endpoint::Udp(abi::time::TIME_PORT), FROM_INSIDE),
    send(32, SMALL, Endpoint::Udp(abi::time::TIME_PORT), 1_000),
];

pub const SERVICES: &[Service] = &[
    Service {
        name: "dhcpc",
        image: service_image!("dhcpc"),
        arg: 0,
        ram: 16 << 10,
        stack: 16 << 10,
        cpu_us: 5_000,
        reboot: false,
        lease: true,
        tunnel: false,
        admin: false,
        watch: false,
        clock: false,
        names: false,
        login: false,
        key: None,
        configured: false,
        saved: dhcp::client::SAVED_LEN,
        stored: None,
        ports: &[
            Port::Recv(WAN_DHCP_IN),
            Port::Recv(WAN_PROBE_ANSWERS),
            Port::Send(WAN_DHCP_OUT),
            Port::Send(WAN_RENEW_OUT),
        ],
    },
    Service {
        name: "dhcpd",
        image: service_image!("dhcpd"),
        arg: 0,
        ram: 192 << 10,
        stack: 512 << 10,
        cpu_us: 10_000,
        reboot: false,
        lease: false,
        tunnel: false,
        admin: false,
        watch: false,
        clock: false,
        names: false,
        login: false,
        key: None,
        configured: true,
        saved: SAVED_LEASES,
        stored: Some(Area::Leases),
        ports: &[
            Port::Recv(LAN_DHCP_IN),
            Port::Recv(LAN_PROBE_ANSWERS),
            Port::Send(LAN_DHCP_OUT),
            Port::Recv(NAMES_WANTED),
            Port::Send(NAMES),
            Port::Recv(LEASES_WANTED),
            Port::Send(LEASES),
            Port::Recv(BLOCKED),
        ],
    },
    Service {
        name: "dns",
        image: service_image!("dnsd"),
        arg: 0,
        // The cache gets what is left of this.
        ram: 640 << 10,
        stack: 1 << 20,
        cpu_us: 25_000,
        reboot: false,
        lease: false,
        tunnel: false,
        admin: false,
        watch: false,
        clock: false,
        names: true,
        login: false,
        key: None,
        configured: true,
        saved: 0,
        stored: None,
        ports: &[
            Port::Recv(DNS_IN),
            Port::Recv(DNS_TCP_IN),
            Port::Recv(DNS_ANSWERS),
            Port::Recv(NAMES),
            Port::Recv(HUB_WANTED),
            Port::Recv(TIME_NAMES),
            Port::Send(DNS_OUT),
            Port::Send(DNS_TCP_OUT),
            Port::Send(DNS_QUERIES),
            Port::Send(NAMES_WANTED),
            Port::Send(HUB_ADDRESS),
            Port::Send(TIME_ADDRESSES),
        ],
    },
    Service {
        name: "tunnel",
        image: service_image!("tunnel"),
        arg: 0,
        ram: 128 << 10,
        stack: 512 << 10,
        cpu_us: 30_000,
        reboot: false,
        lease: false,
        tunnel: true,
        admin: false,
        watch: false,
        clock: false,
        names: false,
        login: false,
        key: Some(Key::Tunnel),
        configured: true,
        saved: 8,
        stored: Some(Area::TimeMark),
        ports: &[
            Port::Recv(TUNNEL_REPORTS),
            Port::Recv(HANDSHAKES_IN),
            Port::Recv(LOOKUP_IN),
            Port::Recv(HUB_ADDRESS),
            Port::Send(HANDSHAKES_OUT),
            Port::Send(LOOKUP_OUT),
            Port::Send(HUB_WANTED),
        ],
    },
    Service {
        name: "admin",
        image: service_image!("admind"),
        arg: 0,
        // What the connections need, a document, and the log.
        ram: abi::admin::HEAP + (128 << 10),
        stack: 1 << 20,
        cpu_us: 15_000,
        reboot: true,
        lease: false,
        tunnel: false,
        admin: true,
        watch: false,
        clock: false,
        names: false,
        login: false,
        key: Some(Key::Admin),
        configured: false,
        saved: abi::admin::SAVED,
        stored: None,
        ports: &[
            Port::Recv(ADMIN_FROM_LAN),
            Port::Recv(ADMIN_FROM_HUB),
            Port::Recv(ADMIN_FROM_SITE),
            Port::Send(ADMIN_TO_LAN),
            Port::Send(ADMIN_TO_HUB),
            Port::Send(ADMIN_TO_SITE),
            Port::Recv(LEASES),
            Port::Send(LEASES_WANTED),
        ],
    },
    Service {
        name: "telemetry",
        image: service_image!("telemetryd"),
        arg: 0,
        // The config, the text of one sample, and a heap for TLS.
        ram: 336 << 10,
        stack: 512 << 10,
        cpu_us: 2_000,
        reboot: false,
        lease: false,
        tunnel: false,
        admin: false,
        watch: true,
        clock: false,
        names: false,
        login: true,
        key: None,
        configured: true,
        saved: 0,
        stored: None,
        ports: &[Port::Recv(TELEMETRY_IN), Port::Send(TELEMETRY_OUT)],
    },
    Service {
        name: "time",
        image: service_image!("timed"),
        arg: BUILD_TIME,
        // The config, and a heap for the connection and the cookies.
        ram: 256 << 10,
        stack: 512 << 10,
        cpu_us: 2_000,
        reboot: false,
        lease: false,
        tunnel: false,
        admin: false,
        watch: false,
        clock: true,
        names: false,
        login: false,
        key: None,
        configured: true,
        saved: 0,
        stored: None,
        ports: &[
            Port::Recv(TIME_IN),
            Port::Recv(TIME_ADDRESSES),
            Port::Send(TIME_OUT),
            Port::Send(TIME_NAMES),
        ],
    },
    Service {
        name: "ntp",
        image: service_image!("ntpd"),
        arg: 0,
        // The config, and the places of the limits.
        ram: 80 << 10,
        // Reading the config takes most of it: 128 KiB are too little. The others have
        // 512 KiB, but then the memory of all services reaches the next 16 MiB, where the
        // buffers for packets begin (kernel/link.ld).
        stack: 256 << 10,
        // An answer takes a few microseconds.
        cpu_us: 1_000,
        reboot: false,
        lease: false,
        tunnel: false,
        admin: false,
        watch: false,
        clock: false,
        names: false,
        login: false,
        key: None,
        configured: true,
        saved: 0,
        stored: None,
        ports: &[Port::Recv(NTP_IN), Port::Send(NTP_OUT)],
    },
];

const SAVED_LEASES: usize = 1 + config::MAX_POOL * dhcp::server::SAVED_LEASE_MAX;
const _: () = assert!(SAVED_LEASES <= storage::LEASES_SIZE);
const _: () = assert!(config::MAX_POOL <= hosts::LEASES);
