//! Applies the stored translation of a flow to its packets.

use crate::conntrack::Dir;
use crate::packet::ECHO_REPLY;
use core::net::Ipv4Addr;
use wire::checksum::Delta;
use wire::icmp;
use wire::ipv4::Ipv4Mut;
use wire::{proto, tcp, udp};

/// Position of the identifier in an echo message.
const ECHO_ID: core::ops::Range<usize> = 4..6;

/// Rewrites a packet of the flow. A fragment other than the first has no
/// transport header; for one, `later_fragment` limits this to the addresses.
#[inline]
pub fn translate(ip: &mut Ipv4Mut, dir: &Dir, later_fragment: bool) -> Option<()> {
    if (dir.src, dir.dst, dir.ports) == (dir.new_src, dir.new_dst, dir.new_ports) {
        // As between the sites.
        return Some(());
    }
    ip.set_addrs(
        Ipv4Addr::from_bits(dir.new_src),
        Ipv4Addr::from_bits(dir.new_dst),
        dir.ip_delta,
    );
    if later_fragment {
        return Some(());
    }
    let (sport, dport) = ((dir.new_ports >> 16) as u16, dir.new_ports as u16);
    let segment = ip.payload_mut();
    match dir.proto {
        proto::TCP => tcp::set_ports(segment, sport, dport, dir.l4_delta),
        proto::UDP => udp::set_ports(segment, sport, dport, dir.l4_delta),
        proto::ICMP => set_echo_id(segment, sport, dir.l4_delta),
        ECHO_REPLY => set_echo_id(segment, dport, dir.l4_delta),
        _ => Some(()),
    }
}

fn set_echo_id(message: &mut [u8], id: u16, delta: Delta) -> Option<()> {
    let h = message.first_chunk_mut::<{ icmp::HEADER_LEN }>()?;
    [h[2], h[3]] = delta.apply(u16::from_be_bytes([h[2], h[3]])).to_be_bytes();
    h.get_mut(ECHO_ID)?.copy_from_slice(&id.to_be_bytes());
    Some(())
}

/// Rewrites an ICMP error that travels in direction `dir` of a flow. The packet
/// it quotes travelled the other way, after translation, so quoting the
/// original one means undoing that.
pub fn translate_error(ip: &mut Ipv4Mut, dir: &Dir) -> Option<()> {
    let quoted = ip.payload_mut().get_mut(icmp::HEADER_LEN..)?;
    let mut inner = Ipv4Mut::parse_quoted(quoted)?;
    let undo = undo(dir);
    // The transport header may be cut short after its ports.
    if translate(&mut inner, &undo, false).is_none() {
        let ports = inner.payload_mut().first_chunk_mut::<4>()?;
        *ports = undo.new_ports.to_be_bytes();
    }
    icmp::fill_checksum(ip.payload_mut())?;

    // The sender may be a router on the way. Its address stays, unless this
    // direction hides the addresses behind it.
    let old = (ip.view().src(), ip.view().dst());
    let src = if dir.new_src == dir.src {
        old.0
    } else {
        Ipv4Addr::from_bits(dir.new_src)
    };
    let dst = Ipv4Addr::from_bits(dir.new_dst);
    let delta = Delta::NONE
        .long(old.0.to_bits(), src.to_bits())
        .long(old.1.to_bits(), dst.to_bits());
    ip.set_addrs(src, dst, delta);
    Some(())
}

/// The reverse of the translation that quoted packets went through: they carry
/// the answer to `dir`'s old key and get the answer to its new one.
fn undo(dir: &Dir) -> Dir {
    let (old, new) = (dir.key().reversed(), dir.new_key().reversed());
    Dir::new(old, new, dir.input(), dir.output())
}
