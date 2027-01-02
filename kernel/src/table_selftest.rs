//! The isolation test set: two well-behaved services, and one for each way of
//! misbehaving. tools/test-kernel checks the log this produces.

use super::{Filter, Net, Port, QueueSpec, Service, service_image};

const NET_IN: usize = 0;
const NET_OUT: usize = 1;
/// Filled by `flood`. Its receiver, `bad-buffer`, never empties it.
const FLOODED: usize = 2;
/// From `call-spam` to itself.
const LOOPED: usize = 3;
/// Frames that nobody reads. They must not displace those of NET_IN.
const NET_UNREAD: usize = 4;
/// Filled with frames as fast as possible, like the one after it, which is for
/// the other device.
const NET_FLOOD: usize = 5;
/// Gets frames that are too short to send.
const NET_SHORT: usize = 7;

const fn to(dev: usize) -> QueueSpec {
    QueueSpec {
        slots: 32,
        size: 1514,
        net: Some(Net::To {
            dev,
            per_second: 1_000,
        }),
    }
}

pub const QUEUES: &[QueueSpec] = &[
    QueueSpec {
        slots: 32,
        size: 1514,
        net: Some(Net::From {
            dev: 0,
            filter: Filter::EtherType(0x88b5),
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
    QueueSpec {
        slots: 16,
        size: 64,
        net: None,
    },
    QueueSpec {
        slots: 1,
        size: 4,
        net: None,
    },
    QueueSpec {
        slots: 4,
        size: 1514,
        net: Some(Net::From {
            dev: 0,
            filter: Filter::EtherType(0x88b6),
        }),
    },
    to(0),
    // On hardware, the LAN ports may lead to a real network.
    to(cfg!(feature = "virt") as usize),
    to(0),
];

/// `mode` is the argument that services/selftest/src/bin/faulty.rs acts on.
const fn faulty(name: &'static str, mode: u32, ports: &'static [Port]) -> Service {
    Service {
        name,
        image: service_image!("faulty"),
        arg: mode,
        // Little, as most of them restart at the same moment, and clearing the
        // memory of all then delays the others.
        ram: 16 << 10,
        stack: 8 << 10,
        cpu_us: 1_500,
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
        ports,
    }
}

pub const SERVICES: &[Service] = &[
    Service {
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
    },
    Service {
        name: "echo",
        image: service_image!("echo"),
        arg: 0,
        ram: 64 << 10,
        stack: 16 << 10,
        cpu_us: 10_000,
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
        ports: &[Port::Recv(NET_IN), Port::Send(NET_OUT)],
    },
    faulty("panic", 0, &[]),
    faulty("spin", 1, &[]),
    faulty("null", 2, &[]),
    faulty("write-text", 3, &[]),
    faulty("exec-data", 4, &[]),
    faulty("stack", 5, &[]),
    Service {
        ram: 64 << 10,
        ..faulty("heap", 6, &[])
    },
    faulty("flood", 7, &[Port::Send(FLOODED)]),
    faulty("reboot", 8, &[]),
    faulty("bad-call", 9, &[]),
    faulty("bad-port", 10, &[]),
    faulty("bad-pointer", 11, &[]),
    faulty("bad-buffer", 12, &[Port::Recv(FLOODED)]),
    faulty("write-kernel", 13, &[]),
    faulty("neon", 14, &[]),
    faulty("privileged", 15, &[]),
    faulty("exit", 16, &[]),
    faulty("noise", 17, &[]),
    faulty("write-const", 18, &[]),
    faulty(
        "call-spam",
        19,
        &[
            Port::Send(LOOPED),
            Port::Recv(LOOPED),
            Port::Recv(NET_UNREAD),
        ],
    ),
    faulty("thumbee", 20, &[]),
    faulty("debug-channel", 21, &[]),
    Service {
        cpu_us: 15_000,
        ..faulty("burst", 22, &[])
    },
    Service {
        cpu_us: 15_000,
        ..faulty("rival", 23, &[])
    },
    faulty("short-frames", 24, &[Port::Send(NET_SHORT)]),
    faulty(
        "net-flood",
        25,
        &[Port::Send(NET_FLOOD), Port::Send(NET_FLOOD + 1)],
    ),
    faulty("intruder", 26, &[]),
    Service {
        image: service_image!("filler"),
        ram: 64 << 10,
        ..faulty("full-heap", 0, &[])
    },
];
