//! The services of the router.

use super::{Endpoint, Net, Port, QueueSpec, Service, service_image};

const TUNNEL_REPORTS: usize = 0;
const HANDSHAKES_IN: usize = 1;
const HANDSHAKES_OUT: usize = 2;
const LOOKUP_IN: usize = 3;
const LOOKUP_OUT: usize = 4;
const DNS_IN: usize = 5;
const DNS_OUT: usize = 6;

/// Where answers to peer lookups arrive.
const LOOKUP: Endpoint = Endpoint::Udp(5454);
/// Room for handshake and lookup messages, with their headers.
const SMALL: usize = 256;

const fn queue(slots: usize, size: usize, net: Net) -> QueueSpec {
    QueueSpec {
        slots,
        size,
        net: Some(net),
    }
}

pub const QUEUES: &[QueueSpec] = &[
    queue(8, wg::REPORT_LEN, Net::Reports),
    queue(64, SMALL, Net::Receive(Endpoint::Tunnel)),
    queue(
        16,
        SMALL,
        Net::Send {
            from: Endpoint::Tunnel,
            per_second: 1_000,
        },
    ),
    queue(4, SMALL, Net::Receive(LOOKUP)),
    queue(
        4,
        SMALL,
        Net::Send {
            from: LOOKUP,
            per_second: 10,
        },
    ),
    queue(16, 600, Net::Receive(Endpoint::Udp(53))),
    queue(
        16,
        600,
        Net::Send {
            from: Endpoint::Udp(53),
            per_second: 1_000,
        },
    ),
];

pub const SERVICES: &[Service] = &[
    // Stands in for the DHCP client and the DNS server.
    Service {
        name: "standin",
        image: service_image!("standin"),
        arg: 0,
        ram: 16 << 10,
        stack: 16 << 10,
        cpu_us: 5_000,
        reboot: false,
        lease: true,
        tunnel: false,
        ports: &[Port::Recv(DNS_IN), Port::Send(DNS_OUT)],
    },
    Service {
        name: "tunnel",
        image: service_image!("tunnel"),
        arg: 0,
        ram: 128 << 10,
        stack: 256 << 10,
        cpu_us: 30_000,
        reboot: false,
        lease: false,
        tunnel: true,
        ports: &[
            Port::Recv(TUNNEL_REPORTS),
            Port::Recv(HANDSHAKES_IN),
            Port::Send(HANDSHAKES_OUT),
            Port::Recv(LOOKUP_IN),
            Port::Send(LOOKUP_OUT),
        ],
    },
];
