//! The services of the router. (For now only the two demonstration services.)

use super::{Filter, Net, Port, QueueSpec, Service, service_image};

const DEMO_IN: usize = 0;
const DEMO_OUT: usize = 1;

pub const QUEUES: &[QueueSpec] = &[
    QueueSpec {
        slots: 32,
        size: 1514,
        net: Some(Net::From {
            dev: 0,
            filter: Filter::EtherType(0x88b5), // reserved for local experiments
        }),
    },
    QueueSpec {
        slots: 32,
        size: 1514,
        net: Some(Net::To {
            dev: 0,
            per_second: 10_000,
        }),
    },
];

pub const SERVICES: &[Service] = &[
    Service {
        name: "ticker",
        image: service_image!("ticker"),
        arg: 0,
        ram: 16 << 10,
        stack: 16 << 10,
        cpu_us: 5_000,
        reboot: false,
        ports: &[],
    },
    Service {
        name: "echo",
        image: service_image!("echo"),
        arg: 0,
        ram: 64 << 10,
        stack: 16 << 10,
        cpu_us: 20_000,
        reboot: false,
        ports: &[Port::Recv(DEMO_IN), Port::Send(DEMO_OUT)],
    },
];
