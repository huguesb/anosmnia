//! What the kernel and services tell each other about the network and about
//! services, as bytes.

use crate::COUNTS;
use core::net::{Ipv4Addr, Ipv6Addr};

/// Where a packet came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
#[allow(missing_docs)]
pub enum Interface {
    Wan = 0,
    Lan = 1,
    /// The tunnel to the hub.
    Hub = 2,
    /// The tunnel to the other site.
    Site = 3,
}

impl Interface {
    /// From the first byte of a received message.
    pub fn from_number(n: u8) -> Option<Self> {
        [Self::Wan, Self::Lan, Self::Hub, Self::Site]
            .into_iter()
            .find(|i| *i as u8 == n)
    }
}

/// The WAN address, as assigned by the ISP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Lease {
    pub address: Ipv4Addr,
    /// Length of the subnet's prefix.
    pub prefix: u8,
    pub gateway: Ipv4Addr,
}

impl Lease {
    /// Length of the encoded form.
    pub const LEN: usize = 9;

    /// Address, gateway, prefix length.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[..4].copy_from_slice(&self.address.octets());
        out[4..8].copy_from_slice(&self.gateway.octets());
        out[8] = self.prefix;
        out
    }

    /// The reverse. It does not check whether the values make sense.
    pub fn decode(b: &[u8; Self::LEN]) -> Self {
        Self {
            address: Ipv4Addr::new(b[0], b[1], b[2], b[3]),
            gateway: Ipv4Addr::new(b[4], b[5], b[6], b[7]),
            prefix: b[8],
        }
    }
}

/// What the provider has given us for IPv6.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Uplink {
    /// The network for the LAN.
    pub network: Option<Delegated>,
    /// The provider's router, by its address on the WAN link.
    pub gateway: Option<Ipv6Addr>,
}

/// A network that is ours for some time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delegated {
    /// Its first address.
    pub network: Ipv6Addr,
    /// Its length, 64 bits at most.
    pub len: u8,
    /// When new connections should no longer use it, in seconds since boot.
    pub preferred_until: u32,
    /// The same for all.
    pub valid_until: u32,
}

impl Delegated {
    /// The part that is for the LAN: its first 64 bits.
    pub fn lan(&self) -> Ipv6Addr {
        self.network
    }

    /// Our address there.
    pub fn own(&self) -> Ipv6Addr {
        Ipv6Addr::from_bits(self.network.to_bits() | 1)
    }
}

impl Uplink {
    /// Length of the encoded form.
    pub const LEN: usize = 42;

    /// Which of the two there are, network, length, both times, router.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        out[0] = u8::from(self.network.is_some()) | u8::from(self.gateway.is_some()) << 1;
        if let Some(n) = self.network {
            out[1..17].copy_from_slice(&n.network.octets());
            out[17] = n.len;
            out[18..22].copy_from_slice(&n.preferred_until.to_le_bytes());
            out[22..26].copy_from_slice(&n.valid_until.to_le_bytes());
        }
        if let Some(g) = self.gateway {
            out[26..].copy_from_slice(&g.octets());
        }
        out
    }

    /// The reverse. It does not check whether the values make sense.
    pub fn decode(b: &[u8; Self::LEN]) -> Self {
        let address = |at: usize| Ipv6Addr::from(core::array::from_fn::<u8, 16, _>(|i| b[at + i]));
        let number = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        Self {
            network: (b[0] & 1 != 0).then(|| Delegated {
                network: address(1),
                len: b[17],
                preferred_until: number(18),
                valid_until: number(22),
            }),
            gateway: (b[0] & 2 != 0).then(|| address(26)),
        }
    }
}

/// Length of an encoded [`Network`].
pub const NETWORK_LEN: usize = 24 + 2 * SOCKETS + Uplink::LEN;
/// Most network sockets of a router: the WAN and five for the LAN.
pub const SOCKETS: usize = 6;

/// State of the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    /// Whether the cable of the WAN port is connected.
    pub wan_link: bool,
    /// The same for the way to the LAN switch.
    pub lan_link: bool,
    /// The address in use, if there is one.
    pub lease: Option<Lease>,
    /// Ethernet address of the WAN port.
    pub wan_mac: [u8; 6],
    /// The same for the LAN.
    pub lan_mac: [u8; 6],
    /// Speed at each socket in Mbit/s, the WAN first. See the constants for
    /// other values.
    pub speeds: [u16; SOCKETS],
    /// Whether the config wants IPv6 from the provider.
    pub wants_uplink: bool,
    /// What there is of it.
    pub uplink: Uplink,
}

impl Network {
    /// There is no link.
    pub const DOWN: u16 = 0;
    /// There is a link, and that is all that is known.
    pub const UNKNOWN_SPEED: u16 = 1;
    /// There is no such socket.
    pub const NO_SOCKET: u16 = u16::MAX;

    /// Flags, two zero bytes, the lease, the Ethernet addresses, the speeds with
    /// the low byte first, the uplink.
    pub fn encode(&self) -> [u8; NETWORK_LEN] {
        let mut out = [0; NETWORK_LEN];
        out[0] = u8::from(self.wan_link)
            | u8::from(self.lan_link) << 1
            | u8::from(self.lease.is_some()) << 2
            | u8::from(self.wants_uplink) << 3;
        if let Some(lease) = self.lease {
            out[3..12].copy_from_slice(&lease.encode());
        }
        out[12..18].copy_from_slice(&self.wan_mac);
        out[18..24].copy_from_slice(&self.lan_mac);
        let (speeds, uplink) = out[24..].split_at_mut(2 * SOCKETS);
        uplink.copy_from_slice(&self.uplink.encode());
        for (out, speed) in speeds.as_chunks_mut().0.iter_mut().zip(self.speeds) {
            *out = speed.to_le_bytes();
        }
        out
    }

    /// The reverse.
    pub fn decode(b: &[u8; NETWORK_LEN]) -> Self {
        let mut lease = [0; Lease::LEN];
        lease.copy_from_slice(&b[3..12]);
        let mut uplink = [0; Uplink::LEN];
        uplink.copy_from_slice(&b[24 + 2 * SOCKETS..]);
        let mac = |at: usize| core::array::from_fn(|i| b[at + i]);
        Self {
            wan_link: b[0] & 1 != 0,
            lan_link: b[0] & 2 != 0,
            lease: (b[0] & 4 != 0).then(|| Lease::decode(&lease)),
            wan_mac: mac(12),
            lan_mac: mac(18),
            speeds: core::array::from_fn(|i| u16::from_le_bytes([b[24 + 2 * i], b[25 + 2 * i]])),
            wants_uplink: b[0] & 8 != 0,
            uplink: Uplink::decode(&uplink),
        }
    }
}

/// Length of an encoded [`ServiceStatus`].
pub const SERVICE_LEN: usize = 48 + REASON_LEN + 4 * COUNTS;
/// Room for why a service failed.
pub const REASON_LEN: usize = 64;

/// What a service is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ServiceState {
    /// It runs, or waits for something to do.
    Running = 0,
    /// It failed and will be started again.
    Failed = 1,
    /// Its program cannot run.
    Unusable = 2,
}

/// State of one service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceStatus {
    /// Padded with zeros; long names are cut off.
    pub name: [u8; 16],
    /// What it is doing now.
    pub state: ServiceState,
    /// Failures since boot.
    pub failures: u32,
    /// Seconds since it was last started.
    pub running_secs: u32,
    /// The number it last published, or 0. It says what the number means.
    pub published: u32,
    /// Why it failed last, as text padded with zeros. Long ones are cut off.
    pub reason: [u8; REASON_LEN],
    /// CPU time it has used since boot, in microseconds.
    pub cpu_us: u64,
    /// Bytes of memory that belong to it.
    pub memory: u32,
    /// Numbers that it counts, or zeros.
    pub counts: [u32; COUNTS],
}

impl ServiceStatus {
    /// Name, state, three zero bytes, and the numbers with the low byte first. The text
    /// is behind the first three of them, and four zero bytes behind the memory.
    pub fn encode(&self) -> [u8; SERVICE_LEN] {
        let mut out = [0; SERVICE_LEN];
        out[..16].copy_from_slice(&self.name);
        out[16] = self.state as u8;
        out[20..24].copy_from_slice(&self.failures.to_le_bytes());
        out[24..28].copy_from_slice(&self.running_secs.to_le_bytes());
        out[28..32].copy_from_slice(&self.published.to_le_bytes());
        let (reason, rest) = out[32..].split_at_mut(REASON_LEN);
        reason.copy_from_slice(&self.reason);
        rest[..8].copy_from_slice(&self.cpu_us.to_le_bytes());
        rest[8..12].copy_from_slice(&self.memory.to_le_bytes());
        for (to, n) in rest[16..].as_chunks_mut().0.iter_mut().zip(self.counts) {
            *to = n.to_le_bytes();
        }
        out
    }

    /// The reverse.
    pub fn decode(b: &[u8; SERVICE_LEN]) -> Self {
        let mut name = [0; 16];
        name.copy_from_slice(&b[..16]);
        let word = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        Self {
            name,
            state: match b[16] {
                0 => ServiceState::Running,
                1 => ServiceState::Failed,
                _ => ServiceState::Unusable,
            },
            failures: word(20),
            running_secs: word(24),
            published: word(28),
            reason: core::array::from_fn(|i| b[32 + i]),
            cpu_us: core::array::from_fn::<_, 2, _>(|i| u64::from(word(32 + REASON_LEN + 4 * i)))
                .into_iter()
                .rev()
                .fold(0, |high, low| high << 32 | low),
            memory: word(40 + REASON_LEN),
            counts: core::array::from_fn(|i| word(48 + REASON_LEN + 4 * i)),
        }
    }
}
