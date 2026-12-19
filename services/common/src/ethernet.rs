//! DHCP and ARP straight on an Ethernet device, past the router.

use crate::Datagram;
use abi::Port;
use core::net::{Ipv4Addr, SocketAddrV4};
use dhcp::{HwAddr, MAX_MESSAGE, Transmit};
use wire::Mac;
use wire::arp::{Arp, Op};
use wire::eth::{self, Frame, ethertype};
use wire::ipv4;
use wire::udp;

const MAX_FRAME: usize = eth::HEADER_LEN + ipv4::HEADER_LEN + udp::HEADER_LEN + MAX_MESSAGE;

/// The datagram in a frame.
pub fn datagram(frame: &[u8]) -> Option<Datagram<'_>> {
    Datagram::from_packet(Frame::parse(frame)?.payload)
}

/// Send a DHCP message as a frame of its own.
pub fn send(queue: Port, own: HwAddr, ports: (u16, u16), to: &Transmit, message: &[u8]) {
    let mut frame = [0; MAX_FRAME];
    let Some((payload, hwaddr)) = message.get(..to.len).zip(to.hwaddr) else {
        return;
    };
    let from = SocketAddrV4::new(to.src, ports.0);
    let dst = SocketAddrV4::new(to.dst, ports.1);
    let written = eth::write(&mut frame, Mac(hwaddr), Mac(own), ethertype::IPV4)
        .and_then(|at| Some(at + udp::write(&mut frame[at..], from, dst, payload)?));
    if let Some(len) = written {
        let _ = abi::send(queue, &frame[..len]);
    }
}

/// Ask who else has an address (RFC 5227).
pub fn probe(queue: Port, own: HwAddr, address: Ipv4Addr) {
    let probe = Arp {
        op: Op::Request,
        sender_mac: Mac(own),
        sender: Ipv4Addr::UNSPECIFIED,
        target_mac: Mac([0; 6]),
        target: address,
    };
    let mut frame = [0; 60];
    if probe.write_frame(&mut frame, Mac::BROADCAST).is_some() {
        let _ = abi::send(queue, &frame);
    }
}

/// The address whose owner answered a probe.
pub fn probe_answer(frame: &[u8]) -> Option<Ipv4Addr> {
    let arp = Arp::parse(Frame::parse(frame)?.payload)?;
    (arp.op == Op::Reply && arp.target.is_unspecified()).then_some(arp.sender)
}
