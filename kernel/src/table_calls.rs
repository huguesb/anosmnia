//! For random system calls: services with every right, beside two that must not notice.
//! tools/test-kernel checks the log.

use super::{Endpoint, Filter, Net, Port, QueueSpec, Service, service_image};
use crate::storage::Key;
use storage::Area;

const fn queue(net: Net) -> QueueSpec {
    QueueSpec {
        slots: 8,
        size: 1514,
        net: Some(net),
    }
}

/// From one caller to the other and back.
const LOOP: usize = 10;

pub const QUEUES: &[QueueSpec] = &[
    queue(Net::From {
        dev: 0,
        filter: Filter::EtherType(0x88b5),
    }),
    queue(Net::To {
        dev: 0,
        per_second: 10_000,
    }),
    queue(Net::Reports),
    queue(Net::Receive {
        at: Endpoint::Tunnel,
        from: u8::MAX,
    }),
    queue(Net::Receive {
        at: Endpoint::Tcp(53),
        from: u8::MAX,
    }),
    queue(Net::Send {
        from: Endpoint::Udp(dhcp::CLIENT_PORT),
        to: u8::MAX,
        per_second: 10_000,
    }),
    queue(Net::Send {
        from: Endpoint::Tunnel,
        to: u8::MAX,
        per_second: 10_000,
    }),
    queue(Net::To {
        dev: 1,
        per_second: 1_000,
    }),
    queue(Net::Receive {
        at: Endpoint::DnsClient,
        from: u8::MAX,
    }),
    queue(Net::Send {
        from: Endpoint::DnsClient,
        to: u8::MAX,
        per_second: 1_000,
    }),
    QueueSpec {
        slots: 1,
        size: 64,
        net: None,
    },
    QueueSpec {
        slots: 3,
        size: 1,
        net: None,
    },
    QueueSpec {
        slots: 2,
        size: 200,
        net: None,
    },
    QueueSpec {
        slots: 30,
        size: 1514,
        net: None,
    },
];

const PLAIN: Service = Service {
    name: "ticker",
    image: service_image!("ticker"),
    arg: 0,
    ram: 16 << 10,
    stack: 16 << 10,
    cpu_us: 5_000,
    reboot: false,
    lease: false,
    uplink: false,
    tunnel: false,
    admin: false,
    watch: false,
    clock: false,
    names: false,
    login: false,
    follows: false,
    key: None,
    configured: false,
    saved: 0,
    stored: None,
    ports: &[],
};

const CALLER: Service = Service {
    name: "caller",
    image: service_image!("caller"),
    ram: 128 << 10,
    stack: 32 << 10,
    cpu_us: 30_000,
    tunnel: true,
    admin: true,
    clock: true,
    names: true,
    login: true,
    follows: false,
    key: Some(Key::Tunnel),
    saved: 256,
    ..PLAIN
};

pub const SERVICES: &[Service] = &[
    PLAIN,
    Service {
        name: "echo",
        image: service_image!("echo"),
        ram: 64 << 10,
        cpu_us: 10_000,
        ports: &[Port::Recv(0), Port::Send(1)],
        ..PLAIN
    },
    Service {
        stored: Some(Area::Leases),
        ports: &[
            Port::Recv(2),
            Port::Recv(3),
            Port::Recv(4),
            Port::Recv(LOOP),
            Port::Send(5),
            Port::Send(6),
            Port::Send(7),
            Port::Send(LOOP + 1),
        ],
        ..CALLER
    },
    Service {
        name: "wild-caller",
        arg: 1,
        lease: true,
        uplink: true,
        admin: false,
        clock: false,
        saved: 200,
        key: None,
        ports: &[
            Port::Recv(8),
            Port::Recv(LOOP + 1),
            Port::Recv(LOOP + 2),
            Port::Recv(LOOP + 3),
            Port::Send(9),
            Port::Send(LOOP),
            Port::Send(LOOP + 2),
            Port::Send(LOOP + 3),
        ],
        ..CALLER
    },
];
