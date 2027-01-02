//! What each service is and what it may do. All of it is fixed at build time and
//! checked by the compiler.

use crate::queue;
use crate::storage::Key;
use arch::mmu::SECTION;
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use router::Settings;
use storage::Area;

#[cfg(not(feature = "selftest"))]
#[path = "table.rs"]
mod table;
#[cfg(all(feature = "selftest", not(feature = "calls")))]
#[path = "table_selftest.rs"]
mod table;
#[cfg(feature = "calls")]
#[path = "table_calls.rs"]
mod table;

pub use table::{QUEUES, SERVICES};

pub struct Service {
    pub name: &'static str,
    /// The linked program; see `service_image!`.
    pub image: &'static [u8],
    /// Handed to the program at start.
    pub arg: u32,
    /// Bytes for static data and heap, in whole pages.
    pub ram: usize,
    /// Bytes of stack, in whole pages.
    pub stack: usize,
    /// CPU time per 100 ms that is always available, in microseconds.
    pub cpu_us: u32,
    /// Whether it may restart the router.
    pub reboot: bool,
    /// Whether it may set the WAN address. It wakes up when the WAN link comes up or goes
    /// down.
    pub lease: bool,
    /// The same for IPv6: the network from the provider and the way to the internet.
    pub uplink: bool,
    /// Whether it runs the WireGuard handshakes. It wakes up when the WAN address or the time
    /// of day is set.
    pub tunnel: bool,
    /// Whether it may change the configuration and look at everything else.
    pub admin: bool,
    /// Whether it may look at numbers about everything.
    pub watch: bool,
    /// Whether it may set the time of day.
    pub clock: bool,
    /// Whether it may ask about names on the blocklists.
    pub names: bool,
    /// May fetch the login that the config names.
    pub login: bool,
    /// It may read the whole log, from any place on.
    pub follows: bool,
    /// The private key of the router that it may read.
    pub key: Option<Key>,
    /// Whether it starts again when the configuration changes.
    pub configured: bool,
    /// Most bytes it may have the kernel keep across its own restarts.
    pub saved: usize,
    /// Where that is stored on the disk, if it should outlive the router's
    /// restarts too.
    pub stored: Option<Area>,
    /// Queue ends it may use. It refers to them by position in this list.
    pub ports: &'static [Port],
}

/// One end of a queue, by its index in `QUEUES`.
#[derive(Clone, Copy)]
pub enum Port {
    Send(usize),
    Recv(usize),
}

pub struct QueueSpec {
    pub slots: usize,
    /// Largest message in bytes.
    pub size: usize,
    /// Set if one end is the network instead of a service.
    pub net: Option<Net>,
}

#[derive(Clone, Copy)]
#[allow(dead_code)] // each table uses some of them
pub enum Net {
    /// Receives the frames from device `dev` that match the filter.
    From { dev: usize, filter: Filter },
    /// Frames put in here are transmitted by device `dev`, at most
    /// `per_second` of them. More have to wait, but short bursts pass at once.
    To { dev: usize, per_second: u32 },
    /// Receives packets for the router that come from one of the interfaces in
    /// the mask `from`, behind a header of `abi::PACKET_HEADER` bytes. For the
    /// others, nobody is there.
    Receive { at: Endpoint, from: u8 },
    /// Packets put in here are sent by the router, if they come from the given
    /// endpoint, and leave towards an `abi::Interface` in this mask: whoever has taken over
    /// a service cannot use it to send elsewhere. The rate is limited as for frames.
    Send {
        from: Endpoint,
        to: u8,
        per_second: u32,
    },
    /// Receives `wg::PeerReport`s.
    Reports,
    /// Receives the MAC addresses of all blocked hosts, one after the other, when that
    /// changes and now and then.
    Blocked,
}

/// A port of the router, for all of its addresses.
#[derive(Clone, Copy)]
#[allow(dead_code)] // each table uses some of them
pub enum Endpoint {
    Udp(u16),
    Tcp(u16),
    /// The UDP port that the configuration gives to WireGuard.
    Tunnel,
    /// The same, for what comes from where a peer is, and for answers to our own messages.
    /// See `Io::knock`.
    TunnelPeers,
    TunnelAnswers,
    /// Where this router asks DNS servers from, over UDP and TCP.
    DnsClient,
    /// Where the telemetry service connects from. It only gets to the server that the
    /// configuration names.
    Telemetry,
    /// The same for the log.
    Log,
    /// Where the time service asks from. It only gets to servers for the time.
    Time,
    /// The TCP port that the configuration gives to the admin service.
    Admin,
}

// `admin.port` must not be where the router's own services connect from.
const _: () = {
    let end = *config::ADMIN_PORTS.end();
    assert!(end < *abi::telemetry::PORTS.start());
    assert!(end < *abi::time::PORTS.start());
    assert!(end < *dns::UPSTREAM_PORTS.start());
};

/// What the configuration says about endpoints.
#[derive(Clone, Copy)]
pub struct Configured {
    tunnel_port: u16,
    admin_port: u16,
    telemetry: SocketAddrV4,
    log: SocketAddrV4,
}

impl Configured {
    pub fn new(settings: Option<&Settings>) -> Self {
        // Nobody has this one.
        let nobody = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        Self {
            tunnel_port: settings
                .and_then(|s| s.tunnel.as_ref())
                .map_or(0, |t| t.port),
            admin_port: settings.map_or(config::ADMIN_PORT, |s| s.admin_port),
            telemetry: settings.and_then(|s| s.telemetry).unwrap_or(nobody),
            log: settings.and_then(|s| s.log).unwrap_or(nobody),
        }
    }
}

impl Endpoint {
    /// Whether a packet between our `port` and the other side belongs here.
    pub fn is(self, proto: u8, port: u16, other: SocketAddr, configured: &Configured) -> bool {
        // The tunnel is the only service that knows IPv6.
        if other.is_ipv6() && !matches!(self, Endpoint::Tunnel) {
            return false;
        }
        match self {
            Endpoint::Telemetry => {
                proto == wire::proto::TCP
                    && other == configured.telemetry.into()
                    && abi::telemetry::PORTS.contains(&port)
            }
            Endpoint::Log => {
                proto == wire::proto::TCP
                    && other == configured.log.into()
                    && abi::telemetry::LOG_PORTS.contains(&port)
            }
            Endpoint::Time => {
                let server = (proto, other.port());
                (server == (wire::proto::TCP, abi::time::TLS_PORT)
                    || server == (wire::proto::UDP, abi::time::TIME_PORT))
                    && abi::time::PORTS.contains(&port)
            }
            Endpoint::DnsClient => {
                matches!(proto, wire::proto::UDP | wire::proto::TCP)
                    && other.port() == 53
                    && dns::UPSTREAM_PORTS.contains(&port)
            }
            // Nothing gets there by its port alone.
            Endpoint::TunnelPeers | Endpoint::TunnelAnswers => false,
            Endpoint::Udp(p) => proto == wire::proto::UDP && port == p,
            Endpoint::Tcp(p) => proto == wire::proto::TCP && port == p,
            Endpoint::Tunnel => proto == wire::proto::UDP && port == configured.tunnel_port,
            Endpoint::Admin => proto == wire::proto::TCP && port == configured.admin_port,
        }
    }
}

/// Selects the frames a service gets to see.
#[derive(Clone, Copy)]
#[allow(dead_code)] // each table uses some of them
pub enum Filter {
    /// Frames of this Ethernet type.
    EtherType(u16),
    /// Unfragmented IPv4 UDP packets to this port.
    UdpPort(u16),
    /// What sets up addresses for IPv6: datagrams to this port, and messages of this kind
    /// between neighbours.
    Setup6(u16, u8),
    /// Answers to ARP probes (RFC 5227), which are sent from address 0.0.0.0.
    /// The router has no use for them.
    ProbeAnswers,
}

/// What the filters look at, read from a frame once.
#[derive(Clone, Copy)]
pub struct Kind {
    ether_type: u16,
    /// Destination port of an unfragmented UDP packet, else 0.
    udp_port: u16,
    /// The protocol of an IPv6 packet to a group or an address of this link, and its
    /// destination port or kind of message, else 0.
    upper6: u32,
}

impl Kind {
    #[inline]
    pub fn of(frame: &[u8]) -> Self {
        let Some(head) = frame.first_chunk::<38>() else {
            return Self {
                ether_type: 0,
                udp_port: 0,
                upper6: 0,
            };
        };
        let be16 = |at: usize| u16::from_be_bytes([head[at], head[at + 1]]);
        const IP: usize = 14;
        let plain = be16(12) == 0x0800 && head[IP + 9] == 17 && be16(IP + 6) & 0x3fff == 0;
        let udp_port = match head[IP] {
            0x45 if plain => be16(IP + 22),
            // With options, which nobody uses.
            v @ 0x46..=0x4f if plain => {
                let at = IP + usize::from(v & 0xf) * 4 + 2;
                let port = frame.get(at..at + 2);
                port.map_or(0, |p| u16::from_be_bytes([p[0], p[1]]))
            }
            _ => 0,
        };
        // Everything that sets up addresses goes to a group or to an address of this link. With
        // others, somebody on the internet could fill the queue that the provider needs.
        let is_near = || {
            let to = frame.get(IP + 24..IP + 26);
            to.is_some_and(|to| to[0] == 0xff || to[0] == 0xfe && to[1] & 0xc0 == 0x80)
        };
        let upper6 = match (be16(12), head[IP + 6], frame.get(IP + 40..IP + 44)) {
            (0x86dd, 17, Some(&[_, _, a, b])) if is_near() => {
                upper6(17, u16::from_be_bytes([a, b]))
            }
            (0x86dd, 58, Some(&[kind, ..])) if is_near() => upper6(58, kind.into()),
            _ => 0,
        };
        Self {
            ether_type: be16(12),
            udp_port,
            upper6,
        }
    }
}

const fn upper6(proto: u8, what: u16) -> u32 {
    (proto as u32) << 16 | what as u32
}

impl Filter {
    #[inline]
    pub fn matches(self, kind: Kind, frame: &[u8]) -> bool {
        match self {
            Filter::EtherType(t) => kind.ether_type == t,
            Filter::UdpPort(port) => kind.udp_port == port,
            Filter::Setup6(port, message) => {
                kind.upper6 == upper6(17, port) || kind.upper6 == upper6(58, message.into())
            }
            Filter::ProbeAnswers => {
                kind.ether_type == 0x0806
                    && frame.get(20..22) == Some(&[0, 2])
                    && frame.get(38..42) == Some(&[0; 4])
            }
        }
    }
}

/// The program `$name` as built by tools/build, page aligned and padded.
macro_rules! service_image {
    ($name:literal) => {{
        #[repr(C, align(4096))]
        struct Aligned<T: ?Sized>(T);
        static IMAGE: &Aligned<[u8]> = &Aligned(*include_bytes!(concat!(
            env!("SERVICE_DIR"),
            "/",
            $name,
            ".bin"
        )));
        &IMAGE.0
    }};
}
pub(crate) use service_image;

/// Memory of all processes together.
pub const RAM: usize = {
    let (mut sum, mut i) = (0, 0);
    while i < SERVICES.len() {
        sum += SERVICES[i].ram + SERVICES[i].stack;
        i += 1;
    }
    sum
};

/// State kept for all processes together.
pub const SAVED: usize = {
    let (mut sum, mut i) = (0, 0);
    while i < SERVICES.len() {
        sum += SERVICES[i].saved;
        i += 1;
    }
    sum
};

/// Second-level page tables needed by all processes together: for each, the
/// memory in whole sections, plus one for each place that can straddle a boundary.
pub const TABLES: usize = {
    let (mut sum, mut i) = (0, 0);
    while i < SERVICES.len() {
        sum += SERVICES[i].ram / SECTION + SERVICES[i].stack / SECTION + 5;
        i += 1;
    }
    sum
};

/// Memory of all queues together.
pub const QUEUE_STORAGE: usize = {
    let (mut sum, mut i) = (0, 0);
    while i < QUEUES.len() {
        sum += queue::storage(QUEUES[i].slots, QUEUES[i].size);
        i += 1;
    }
    sum
};

/// CPU time a process gets before it is the turn of the next, in microseconds.
/// Short enough for everyone to have a turn within `abi::MAX_DELAY_MS`.
pub const TURN_US: u32 = 120;

const _: () = check();

const fn check() {
    let mut cpu = 0;
    let mut i = 0;
    while i < SERVICES.len() {
        let s = &SERVICES[i];
        assert!(s.ram > 0 && s.ram.is_multiple_of(4096), "ram: whole pages");
        assert!(
            s.stack > 0 && s.stack.is_multiple_of(4096),
            "stack: whole pages"
        );
        assert!(s.ports.len() <= 32, "too many ports");
        assert!(s.cpu_us >= TURN_US, "CPU budget below one turn");
        cpu += s.cpu_us;
        i += 1;
    }
    // Leaves time for the kernel's own work, so every budget can be honoured.
    assert!(cpu <= 90_000, "CPU budgets exceed 90%");
    assert!(
        (SERVICES.len() as u32 - 1) * TURN_US <= abi::MAX_DELAY_MS * 1000,
        "too many services to run each in time"
    );

    let mut q = 0;
    while q < QUEUES.len() {
        let (mut senders, mut receivers) = match QUEUES[q].net {
            Some(Net::From { .. } | Net::Receive { .. } | Net::Reports | Net::Blocked) => (1, 0),
            Some(Net::To { .. } | Net::Send { .. }) => (0, 1),
            None => (0, 0),
        };
        let mut i = 0;
        while i < SERVICES.len() {
            let mut p = 0;
            while p < SERVICES[i].ports.len() {
                match SERVICES[i].ports[p] {
                    Port::Send(n) if n == q => senders += 1,
                    Port::Recv(n) if n == q => receivers += 1,
                    Port::Send(n) | Port::Recv(n) => assert!(n < QUEUES.len(), "no such queue"),
                }
                p += 1;
            }
            i += 1;
        }
        assert!(QUEUES[q].slots > 0, "empty queue");
        if let Some(Net::To { per_second, .. } | Net::Send { per_second, .. }) = QUEUES[q].net {
            assert!(per_second > 0 && per_second <= 1_000_000, "frame rate");
        }
        assert!(
            senders == 1 && receivers == 1,
            "a queue has one sender and one receiver"
        );
        q += 1;
    }
}
