//! Raw Ethernet access for the example programs. DHCP needs it because it
//! talks to hosts that have no address yet.

use dhcp::{HW_BROADCAST, HwAddr, Transmit};
use std::ffi::CString;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;
use std::{fs, io, mem};

const IPV4: [u8; 2] = [8, 0];
const ARP: [u8; 2] = [8, 6];
const UDP: u8 = 17;

pub enum Frame {
    /// A UDP payload sent to our port.
    Udp(Vec<u8>),
    /// The sender address of an ARP reply.
    ArpReply(Ipv4Addr),
}

pub struct Link {
    raw: OwnedFd,
    udp: UdpSocket,
    ports: (u16, u16),
    pub hwaddr: HwAddr,
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

impl Link {
    /// Opens an interface for messages between two UDP ports.
    pub fn open(name: &str, local_port: u16, remote_port: u16) -> io::Result<Self> {
        let mac = fs::read_to_string(format!("/sys/class/net/{name}/address"))?;
        let hwaddr = parse_mac(mac.trim()).ok_or(io::ErrorKind::InvalidData)?;
        let c_name = CString::new(name)?;
        // SAFETY: plain system calls on values that live long enough; the new
        // descriptor has no other owner.
        let raw = unsafe {
            let all = (libc::ETH_P_ALL as u16).to_be();
            let fd = check(libc::socket(libc::AF_PACKET, libc::SOCK_RAW, all.into()))?;
            let raw = OwnedFd::from_raw_fd(fd);
            let mut address: libc::sockaddr_ll = mem::zeroed();
            address.sll_family = libc::AF_PACKET as u16;
            address.sll_protocol = all;
            address.sll_ifindex = libc::if_nametoindex(c_name.as_ptr()) as i32;
            let len = size_of_val(&address) as u32;
            check(libc::bind(fd, (&raw const address).cast(), len))?;
            raw
        };
        // Holding the port keeps the kernel from answering "unreachable".
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, local_port))?;
        Ok(Self {
            raw,
            udp,
            ports: (local_port, remote_port),
            hwaddr,
        })
    }

    /// Waits for a frame that concerns us, at most for the given time.
    pub fn receive(&self, timeout: Duration) -> io::Result<Option<Frame>> {
        let mut poll = libc::pollfd {
            fd: self.raw.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(1000) as i32;
        // SAFETY: one valid pollfd.
        if check(unsafe { libc::poll(&mut poll, 1, ms) })? == 0 {
            return Ok(None);
        }
        let mut b = [0; 2048];
        // SAFETY: the pointer and length describe `b`.
        let len = unsafe { libc::recv(poll.fd, b.as_mut_ptr().cast(), b.len(), 0) };
        let len = usize::try_from(len).map_err(|_| io::Error::last_os_error())?;
        Ok(self.parse(&b[..len]))
    }

    fn parse(&self, frame: &[u8]) -> Option<Frame> {
        let dst = frame.get(..6)?;
        if frame.get(6..12)? == self.hwaddr || (dst != self.hwaddr && dst != HW_BROADCAST) {
            return None;
        }
        let packet = frame.get(14..)?;
        if frame[12..14] == ARP {
            let sender: [u8; 4] = packet.get(14..18)?.try_into().ok()?;
            return (packet[6..8] == [0, 2]).then(|| Frame::ArpReply(sender.into()));
        }
        if frame[12..14] != IPV4 || packet.first()? >> 4 != 4 || *packet.get(9)? != UDP {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        let udp = packet.get(usize::from(packet[0] & 15) * 4..total)?;
        let port: [u8; 2] = udp.get(2..4)?.try_into().ok()?;
        (u16::from_be_bytes(port) == self.ports.0).then(|| Frame::Udp(udp[8..].to_vec()))
    }

    /// Sends a message as the crate asked.
    pub fn send(&self, to: &Transmit, buffer: &[u8]) -> io::Result<()> {
        let payload = &buffer[..to.len];
        let Some(hwaddr) = to.hwaddr else {
            self.udp.send_to(payload, (to.dst, self.ports.1))?;
            return Ok(());
        };
        let mut ip = vec![0x45, 0];
        ip.extend((28 + payload.len() as u16).to_be_bytes());
        ip.extend([0, 0, 0, 0, 64, UDP, 0, 0]);
        ip.extend(to.src.octets());
        ip.extend(to.dst.octets());
        let sum = checksum(&ip, 0);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());

        let udp_len = 8 + payload.len() as u16;
        let mut udp = vec![];
        for v in [self.ports.0, self.ports.1, udp_len, 0] {
            udp.extend(v.to_be_bytes());
        }
        udp.extend(payload);
        // The addresses are part of the checksum, with protocol and length.
        let start = u32::from(UDP) + u32::from(udp_len);
        let sum = checksum(&[&ip[12..20], &udp].concat(), start);
        udp[6..8].copy_from_slice(&sum.to_be_bytes());
        self.send_frame(hwaddr, IPV4, &[ip, udp].concat())
    }

    /// Asks who has an address. The question comes from no address, so it does
    /// not disturb the caches of others (RFC 5227).
    pub fn send_arp_probe(&self, address: Ipv4Addr) -> io::Result<()> {
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp.extend(self.hwaddr);
        arp.extend([0; 10]);
        arp.extend(address.octets());
        self.send_frame(HW_BROADCAST, ARP, &arp)
    }

    fn send_frame(&self, dst: HwAddr, kind: [u8; 2], packet: &[u8]) -> io::Result<()> {
        let mut frame = [&dst[..], &self.hwaddr, &kind, packet].concat();
        frame.resize(frame.len().max(60), 0);
        // SAFETY: the pointer and length describe `frame`.
        let sent =
            unsafe { libc::send(self.raw.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn checksum(data: &[u8], start: u32) -> u16 {
    let words = data.chunks(2);
    let mut sum = words.fold(start, |sum, w| {
        sum + u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]))
    });
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn parse_mac(s: &str) -> Option<HwAddr> {
    let bytes: Result<Vec<u8>, _> = s.split(':').map(|p| u8::from_str_radix(p, 16)).collect();
    bytes.ok()?.try_into().ok()
}

/// Milliseconds since boot, which go on while the program is not running.
pub fn now_ms() -> u64 {
    // SAFETY: `time` is valid for writing.
    let time = unsafe {
        let mut time: libc::timespec = mem::zeroed();
        libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time);
        time
    };
    time.tv_sec as u64 * 1000 + time.tv_nsec as u64 / 1_000_000
}
