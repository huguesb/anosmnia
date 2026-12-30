//! What several services need: packets in and out, and the configuration.
#![no_std]

pub mod ethernet;
pub mod lease;

use abi::{Interface, PACKET_HEADER, Port};
use config::{Document, MAX_DOCUMENT};
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use wire::ipv4::{self, Ipv4};
use wire::ipv6::Ipv6;
use wire::proto;
use wire::udp::{self, Udp};

/// Largest packet the router passes to a service or takes from one.
pub const MAX_PACKET: usize = 1500;

/// The configuration, or `None` if there is none yet. It takes the start of
/// `memory`, which must have room for the largest one.
pub fn config(memory: &mut &'static mut [u8]) -> Option<Document<'static>> {
    let len = abi::config(&mut memory[..MAX_DOCUMENT])?;
    let bytes = memory.split_off_mut(..len)?;
    // The kernel has checked it too.
    Some(Document::parse(bytes).expect("config"))
}

/// For a service that has nothing to do until it is started again.
pub fn idle(why: &str) -> ! {
    abi::log!("idle: {why}");
    loop {
        abi::wait(0, None);
    }
}

/// Puts the router's private key for this service into `out`, so that there is only
/// one copy to erase. Returns false if there is none. At its first start the router
/// has to make it; this waits for that.
pub fn key(out: &mut [u8; 32]) -> bool {
    loop {
        match abi::key(out) {
            Err(abi::Error::Pending) => abi::sleep_ms(100),
            result => return result.is_ok(),
        }
    }
}

/// Fill `out` with random numbers. There are none in the first seconds after
/// boot; this waits for them.
pub fn random(out: &mut [u8]) {
    while abi::random(out).is_err() {
        abi::sleep_ms(50);
    }
}

pub fn random_u32() -> u32 {
    let mut bytes = [0; 4];
    random(&mut bytes);
    u32::from_ne_bytes(bytes)
}

/// A UDP datagram that the router passed to a service.
pub struct Datagram<'a> {
    pub interface: Interface,
    pub from: SocketAddrV4,
    pub to: SocketAddrV4,
    pub payload: &'a [u8],
}

impl<'a> Datagram<'a> {
    /// Take a message from the router apart.
    pub fn parse(message: &'a [u8]) -> Option<Self> {
        let (header, packet) = message.split_first_chunk::<PACKET_HEADER>()?;
        let mut datagram = Self::from_packet(packet)?;
        datagram.interface = Interface::from_number(header[0])?;
        Some(datagram)
    }

    /// The same for a bare packet, as if from the WAN.
    fn from_packet(packet: &'a [u8]) -> Option<Self> {
        let ip = Ipv4::parse(packet).filter(|ip| !ip.is_fragment())?;
        let udp = Udp::parse(ip.payload())?;
        udp.checksum_ok(ip.src(), ip.dst()).then_some(Self {
            interface: Interface::Wan,
            from: SocketAddrV4::new(ip.src(), udp.src_port()),
            to: SocketAddrV4::new(ip.dst(), udp.dst_port()),
            payload: udp.payload(),
        })
    }
}

/// Send a datagram through the router. The source address 0.0.0.0 stands for
/// that of the interface it leaves through. If there is no room it is lost, as
/// on the way.
pub fn send(queue: Port, from: SocketAddrV4, to: SocketAddrV4, payload: &[u8]) {
    let mut packet = [0; MAX_PACKET];
    let whole = ipv4::HEADER_LEN + udp::HEADER_LEN + payload.len() <= MAX_PACKET;
    if whole && let Some(len) = udp::write(&mut packet, from, to, payload) {
        let _ = abi::send(queue, &packet[..len]);
    }
}

/// Takes a message from the router apart that may be a datagram over IPv4 or IPv6: from
/// whom it is, and what it says.
pub fn received(message: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (_, packet) = message.split_first_chunk::<PACKET_HEADER>()?;
    if packet.first()? >> 4 != 6 {
        let d = Datagram::parse(message)?;
        return Some((d.from.into(), d.payload));
    }
    let ip = Ipv6::parse(packet)?;
    let upper = ip.upper().filter(|u| u.fragment.is_none())?;
    let udp = Udp::parse(upper.payload).filter(|_| upper.proto == proto::UDP)?;
    udp.checksum_ok_v6(ip.src(), ip.dst()).then_some((
        SocketAddrV6::new(ip.src(), udp.src_port(), 0, 0).into(),
        udp.payload(),
    ))
}

/// Sends a datagram through the router from `port`, over IPv4 or IPv6. The router puts in our
/// address and the checksum.
pub fn send_to(queue: Port, port: u16, to: SocketAddr, payload: &[u8]) {
    let to = match to {
        SocketAddr::V4(to) => return send(queue, any(port), to, payload),
        SocketAddr::V6(to) => to,
    };
    let mut packet = [0; MAX_PACKET];
    let own = Ipv6Addr::UNSPECIFIED;
    if let Some(len) = udp::write_v6(&mut packet, (own, port), (*to.ip(), to.port()), payload) {
        let _ = abi::send(queue, &packet[..len]);
    }
}

/// Any of our addresses, with this port.
pub const fn any(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)
}
