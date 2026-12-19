//! What the kernel and services tell each other about the network and about
//! services, as bytes.

use crate::COUNTS;
use core::net::Ipv4Addr;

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

/// Length of an encoded [`Network`].
pub const NETWORK_LEN: usize = 24 + 2 * SOCKETS;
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
}

impl Network {
    /// There is no link.
    pub const DOWN: u16 = 0;
    /// There is a link, and that is all that is known.
    pub const UNKNOWN_SPEED: u16 = 1;
    /// There is no such socket.
    pub const NO_SOCKET: u16 = u16::MAX;

    /// Flags, two zero bytes, the lease, the Ethernet addresses, the speeds with
    /// the low byte first.
    pub fn encode(&self) -> [u8; NETWORK_LEN] {
        let mut out = [0; NETWORK_LEN];
        out[0] = u8::from(self.wan_link)
            | u8::from(self.lan_link) << 1
            | u8::from(self.lease.is_some()) << 2;
        if let Some(lease) = self.lease {
            out[3..12].copy_from_slice(&lease.encode());
        }
        out[12..18].copy_from_slice(&self.wan_mac);
        out[18..24].copy_from_slice(&self.lan_mac);
        for (out, speed) in out[24..].as_chunks_mut().0.iter_mut().zip(self.speeds) {
            *out = speed.to_le_bytes();
        }
        out
    }

    /// The reverse.
    pub fn decode(b: &[u8; NETWORK_LEN]) -> Self {
        let mut lease = [0; Lease::LEN];
        lease.copy_from_slice(&b[3..12]);
        let mac = |at: usize| core::array::from_fn(|i| b[at + i]);
        Self {
            wan_link: b[0] & 1 != 0,
            lan_link: b[0] & 2 != 0,
            lease: (b[0] & 4 != 0).then(|| Lease::decode(&lease)),
            wan_mac: mac(12),
            lan_mac: mac(18),
            speeds: core::array::from_fn(|i| u16::from_le_bytes([b[24 + 2 * i], b[25 + 2 * i]])),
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
