//! What crosses between the tunnel process and the kernel, as fixed-size bytes.
use crate::MAX_PEERS;
use core::net::{Ipv6Addr, SocketAddr};
use noise::Secret;
use zeroize::Zeroizing;

/// Which side started the handshake. Only the initiator renews a session by
/// age, and a responder must hear from the peer before it may send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// An established session on its way to the data path.
pub struct NewSession {
    pub peer: u8,
    pub role: Role,
    /// Chosen by us: the peer puts it in packets it sends. The low bits are the
    /// peer number.
    pub local_index: u32,
    pub remote_index: u32,
    pub send: Secret,
    pub receive: Secret,
    /// Where the handshake message came from.
    pub endpoint: SocketAddr,
    /// Newest handshake timestamp accepted from this peer. The kernel only
    /// keeps it for `PeerReport`.
    pub timestamp: [u8; 12],
}

/// From the tunnel process to the kernel.
pub enum Command {
    Install(NewSession),
    /// Use this endpoint until the peer is heard from elsewhere.
    SetEndpoint {
        peer: u8,
        endpoint: SocketAddr,
    },
    /// Erase all sessions with this peer.
    Forget {
        peer: u8,
    },
}

pub const COMMAND_LEN: usize = 104;

/// From the kernel to the tunnel process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerReport {
    pub peer: u8,
    /// Traffic needs a new session.
    pub handshake_wanted: bool,
    pub endpoint: Option<SocketAddr>,
    /// The peer has sent an authentic data packet from there. Otherwise it is only what
    /// somebody said, or where a handshake came from.
    pub proven: bool,
    /// So it has been for some seconds, with new data in each, and the latest handshake came
    /// from there too, or there was data for a minute. Somebody who overtakes a few packets with
    /// copies does not get this.
    pub firm: bool,
    /// Age in milliseconds of the session used for sending.
    pub session_age: Option<u64>,
    pub timestamp: [u8; 12],
    /// Milliseconds since the last authenticated packet.
    pub last_receive: Option<u64>,
    /// Bytes of tunnelled packets, without padding or overhead.
    pub sent_bytes: u64,
    pub received_bytes: u64,
}

pub const REPORT_LEN: usize = 64;

fn put(out: &mut &mut [u8], bytes: &[u8]) {
    // Sizes are fixed; the tests check that everything fits.
    if let Some((head, tail)) = core::mem::take(out).split_at_mut_checked(bytes.len()) {
        head.copy_from_slice(bytes);
        *out = tail;
    }
}

fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = input.split_first_chunk::<N>()?;
    *input = tail;
    Some(*head)
}

/// Port zero stands for "none". An IPv4 address looks like the IPv6 one that maps to it.
fn endpoint_bytes(endpoint: Option<SocketAddr>) -> [u8; 18] {
    let mut out = [0; 18];
    if let Some(e) = endpoint {
        let (ip, port) = (e.ip().to_canonical(), e.port().to_be_bytes());
        let ip = match ip {
            core::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            core::net::IpAddr::V6(ip) => ip,
        };
        let bytes = ip.octets().into_iter().chain(port);
        out.iter_mut().zip(bytes).for_each(|(o, b)| *o = b);
    }
    out
}

fn endpoint_from(bytes: [u8; 18]) -> Option<SocketAddr> {
    let (ip, port) = bytes.split_first_chunk::<16>()?;
    let port = u16::from_be_bytes(*port.first_chunk()?);
    let ip = Ipv6Addr::from(*ip).to_canonical();
    (port != 0).then(|| SocketAddr::new(ip, port))
}

fn valid_peer(peer: u8) -> Option<u8> {
    (usize::from(peer) < MAX_PEERS).then_some(peer)
}

impl Command {
    pub fn peer(&self) -> u8 {
        match self {
            Self::Install(s) => s.peer,
            Self::SetEndpoint { peer, .. } | Self::Forget { peer } => *peer,
        }
    }

    /// The buffer erases itself, since it may hold session keys. The queue it
    /// is copied into should do the same.
    pub fn encode(&self) -> Zeroizing<[u8; COMMAND_LEN]> {
        let mut buf = Zeroizing::new([0; COMMAND_LEN]);
        let mut out = buf.as_mut_slice();
        match self {
            Self::Install(s) => {
                let kind = match s.role {
                    Role::Initiator => 1,
                    Role::Responder => 2,
                };
                put(&mut out, &[kind, s.peer]);
                put(&mut out, &endpoint_bytes(Some(s.endpoint)));
                put(&mut out, &s.local_index.to_le_bytes());
                put(&mut out, &s.remote_index.to_le_bytes());
                put(&mut out, s.send.as_bytes());
                put(&mut out, s.receive.as_bytes());
                put(&mut out, &s.timestamp);
            }
            Self::SetEndpoint { peer, endpoint } => {
                put(&mut out, &[3, *peer]);
                put(&mut out, &endpoint_bytes(Some(*endpoint)));
            }
            Self::Forget { peer } => put(&mut out, &[4, *peer]),
        }
        buf
    }

    pub fn decode(bytes: &[u8; COMMAND_LEN]) -> Option<Self> {
        let mut input = bytes.as_slice();
        let [kind, peer] = take(&mut input)?;
        let peer = valid_peer(peer)?;
        let endpoint = endpoint_from(take(&mut input)?);
        let role = match kind {
            1 => Role::Initiator,
            2 => Role::Responder,
            3 => {
                let endpoint = endpoint?;
                return Some(Self::SetEndpoint { peer, endpoint });
            }
            4 => return Some(Self::Forget { peer }),
            _ => return None,
        };
        let local_index = u32::from_le_bytes(take(&mut input)?);
        if local_index == 0 || local_index as usize % MAX_PEERS != usize::from(peer) {
            return None;
        }
        Some(Self::Install(NewSession {
            peer,
            role,
            local_index,
            remote_index: u32::from_le_bytes(take(&mut input)?),
            send: Secret::from_bytes(take(&mut input)?),
            receive: Secret::from_bytes(take(&mut input)?),
            endpoint: endpoint?,
            timestamp: take(&mut input)?,
        }))
    }
}

impl PeerReport {
    pub fn encode(&self) -> [u8; REPORT_LEN] {
        let mut buf = [0; REPORT_LEN];
        let mut out = buf.as_mut_slice();
        let flags = u8::from(self.handshake_wanted)
            | u8::from(self.session_age.is_some()) << 1
            | u8::from(self.last_receive.is_some()) << 2
            | u8::from(self.proven) << 3
            | u8::from(self.firm) << 4;
        put(&mut out, &[self.peer, flags]);
        put(&mut out, &endpoint_bytes(self.endpoint));
        put(&mut out, &self.timestamp);
        for v in [
            self.session_age.unwrap_or(0),
            self.last_receive.unwrap_or(0),
            self.sent_bytes,
            self.received_bytes,
        ] {
            put(&mut out, &v.to_le_bytes());
        }
        buf
    }

    pub fn decode(bytes: &[u8; REPORT_LEN]) -> Option<Self> {
        let mut input = bytes.as_slice();
        let [peer, flags] = take(&mut input)?;
        let peer = valid_peer(peer)?;
        let endpoint = endpoint_from(take(&mut input)?);
        let timestamp = take(&mut input)?;
        let mut number = || take(&mut input).map(u64::from_le_bytes);
        let (age, last) = (number()?, number()?);
        Some(Self {
            peer,
            handshake_wanted: flags & 1 != 0,
            endpoint,
            proven: flags & 8 != 0,
            firm: flags & 16 != 0,
            session_age: (flags & 2 != 0).then_some(age),
            timestamp,
            last_receive: (flags & 4 != 0).then_some(last),
            sent_bytes: number()?,
            received_bytes: number()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_round_trip() {
        let endpoint = "192.0.2.7:51820".parse().unwrap();
        let install = Command::Install(NewSession {
            peer: 3,
            role: Role::Responder,
            local_index: 0x1230_0003,
            remote_index: 77,
            send: Secret::from_bytes([5; 32]),
            receive: Secret::from_bytes([6; 32]),
            endpoint,
            timestamp: [9; 12],
        });
        let bytes = install.encode();
        let Some(Command::Install(s)) = Command::decode(&bytes) else {
            panic!()
        };
        assert_eq!((s.peer, s.role), (3, Role::Responder));
        assert_eq!((s.local_index, s.remote_index), (0x1230_0003, 77));
        assert_eq!(s.send.as_bytes(), &[5; 32]);
        assert_eq!(s.receive.as_bytes(), &[6; 32]);
        assert_eq!((s.endpoint, s.timestamp), (endpoint, [9; 12]));

        // An index that names another peer, an unknown peer, bad kinds.
        for (at, value) in [(1, 4), (1, 200), (0, 0), (0, 5)] {
            let mut bad = *bytes;
            bad[at] = value;
            assert!(Command::decode(&bad).is_none());
        }
        // No endpoint.
        let mut bad = *bytes;
        bad[18..20].fill(0);
        assert!(Command::decode(&bad).is_none());
    }

    #[test]
    fn reports_round_trip() {
        let mut report = PeerReport {
            peer: 1,
            handshake_wanted: true,
            endpoint: Some("192.0.2.7:51820".parse().unwrap()),
            proven: true,
            firm: false,
            session_age: Some(5),
            timestamp: [1; 12],
            last_receive: None,
            sent_bytes: u64::MAX,
            received_bytes: 12,
        };
        assert_eq!(PeerReport::decode(&report.encode()), Some(report));
        report.endpoint = Some("[2001:db8::7]:51820".parse().unwrap());
        assert_eq!(PeerReport::decode(&report.encode()), Some(report));
        report.endpoint = None;
        report.proven = false;
        report.firm = true;
        report.session_age = None;
        report.last_receive = Some(0);
        assert_eq!(PeerReport::decode(&report.encode()), Some(report));
    }
}
