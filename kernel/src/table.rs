//! The services of the router.

use super::{Endpoint, Filter, Net, Port, QueueSpec, Service, service_image};

const TUNNEL_REPORTS: usize = 0;
const HANDSHAKES_IN: usize = 1;
const HANDSHAKES_OUT: usize = 2;
const LOOKUP_IN: usize = 3;
const LOOKUP_OUT: usize = 4;
const DNS_IN: usize = 5;
const DNS_OUT: usize = 6;
const WAN_DHCP_IN: usize = 7;
const WAN_PROBE_ANSWERS: usize = 8;
const WAN_DHCP_OUT: usize = 9;
const WAN_RENEW_OUT: usize = 10;

const WAN: usize = 0;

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

const fn from(dev: usize, filter: Filter) -> Net {
    Net::From { dev, filter }
}

const fn frames_from(dev: usize, filter: Filter) -> QueueSpec {
    queue(8, 1514, from(dev, filter))
}

/// Room for the longest DHCP message we send.
const DHCP_FRAME: usize = 14 + 20 + 8 + dhcp::MAX_MESSAGE;

const fn frames_to(dev: usize) -> QueueSpec {
    let per_second = 100;
    queue(8, DHCP_FRAME, Net::To { dev, per_second })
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
    frames_from(WAN, Filter::UdpPort(68)),
    queue(4, 64, from(WAN, Filter::ProbeAnswers)),
    frames_to(WAN),
    queue(
        2,
        DHCP_FRAME,
        Net::Send {
            from: Endpoint::Udp(68),
            per_second: 10,
        },
    ),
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
        saved: dhcp::client::SAVED_LEN,
        ports: &[
            Port::Recv(WAN_DHCP_IN),
            Port::Recv(WAN_PROBE_ANSWERS),
            Port::Send(WAN_DHCP_OUT),
            Port::Send(WAN_RENEW_OUT),
        ],
    },
    // Stands in for the DNS server.
    Service {
        name: "standin",
        image: service_image!("standin"),
        arg: 0,
        ram: 16 << 10,
        stack: 16 << 10,
        cpu_us: 5_000,
        reboot: false,
        lease: false,
        tunnel: false,
        saved: 0,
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
        saved: 0,
        ports: &[
            Port::Recv(TUNNEL_REPORTS),
            Port::Recv(HANDSHAKES_IN),
            Port::Send(HANDSHAKES_OUT),
            Port::Recv(LOOKUP_IN),
            Port::Send(LOOKUP_OUT),
        ],
    },
];
