//! A router in user space for `tests/netns.py`: the firewall between open TUN
//! devices or datagram sockets, whose descriptors are inherited.
//!
//! Arguments: site number (1 or 2), then descriptors for LAN, WAN and SITE.
//! Standard input takes commands that change the configuration.

#[path = "../tests/common/mod.rs"]
mod common;

use common::{Fw, LAN, SITE, WAN, net, router};
use fw::{Egress, Verdict};
use route::{Iface, Target};
use std::fs::File;
use std::io::{BufRead, Read, Write};
use std::os::fd::FromRawFd;
use std::sync::mpsc::{RecvTimeoutError, Sender, sync_channel};
use std::time::{Duration, Instant};
use wire::icmp;
use wire::ipv4::{Fragments, Ipv4};

enum Event {
    Packet(Iface, Vec<u8>),
    Command(String),
}

struct Router {
    fw: Box<Fw>,
    ports: Vec<(Iface, File)>,
}

impl Router {
    fn transmit(&mut self, buf: &[u8], e: Egress) {
        let Some((_, out)) = self.ports.iter_mut().find(|p| p.0 == e.hop.iface) else {
            return;
        };
        let packet = &buf[..e.len];
        let Some(mtu) = e.fragment else {
            // A full queue is packet loss.
            let _ = out.write(packet);
            return;
        };
        let mut frags = Fragments::new(Ipv4::parse(packet).unwrap(), mtu.into()).unwrap();
        let mut part = vec![0; mtu.into()];
        while let Some(len) = frags.write_next(&mut part) {
            let _ = out.write(&part[..len]);
        }
    }

    fn packet(&mut self, from: Iface, buf: &mut [u8], len: usize, now: u64) {
        match self.fw.receive(from, buf, len, now) {
            Verdict::Send(e) => self.transmit(buf, e),
            Verdict::Local { len } => {
                if let Some(len) = answer_ping(&mut buf[..len])
                    && let Verdict::Send(e) = self.fw.send(buf, len, now)
                {
                    self.transmit(buf, e);
                }
            }
            Verdict::Drop(_) => {}
        }
    }

    fn command(&mut self, line: &str) {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words[..] {
            ["wan", "none"] => self.fw.set_addr(WAN, None).unwrap(),
            ["wan", a] => self
                .fw
                .set_addr(WAN, Some((a.parse().unwrap(), 24)))
                .unwrap(),
            ["peer", a] => self.fw.set_direct_peer(Some(a.parse().unwrap())),
            ["blackhole", prefix] => self
                .fw
                .update_routes(|r| r.insert(net(prefix), Target::Blackhole))
                .unwrap(),
            ["status"] => {}
            _ => panic!("unknown command: {line}"),
        }
        let [sent, received] = self.fw.direct_traffic();
        println!(
            "flows={} direct_up={} direct_sent={} direct_received={}",
            self.fw.flows(),
            self.fw.direct_up(),
            sent.packets,
            received.packets
        );
    }
}

fn answer_ping(p: &mut [u8]) -> Option<usize> {
    let ip = Ipv4::parse(p)?;
    let at = ip.header_len();
    let ping = ip.proto() == 1 && *ip.payload().first()? == icmp::kind::ECHO_REQUEST;
    if !ping || ip.is_fragment() {
        return None;
    }
    p[at] = icmp::kind::ECHO_REPLY;
    icmp::fill_checksum(&mut p[at..])?;
    p[12..20].rotate_left(4);
    Some(p.len())
}

fn read_packets(iface: Iface, mut port: File, to: impl Fn(Event)) {
    let mut buf = vec![0; 2048];
    while let Ok(n @ 1..) = port.read(&mut buf) {
        to(Event::Packet(iface, buf[..n].to_vec()));
    }
}

fn read_commands(to: Sender<String>) {
    for line in std::io::stdin().lock().lines() {
        to.send(line.unwrap()).unwrap();
    }
}

fn main() {
    let args: Vec<i32> = std::env::args()
        .skip(1)
        .map(|a| a.parse().unwrap())
        .collect();
    let (tx, rx) = sync_channel(1000);
    let mut ports = Vec::new();
    for (iface, fd) in [LAN, WAN, SITE].into_iter().zip(&args[1..]) {
        // SAFETY: the parent passes these descriptors for our use alone.
        let port = unsafe { File::from_raw_fd(*fd) };
        ports.push((iface, port.try_clone().unwrap()));
        let tx = tx.clone();
        std::thread::spawn(move || read_packets(iface, port, |e| tx.send(e).unwrap()));
    }
    let (commands, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || read_commands(commands));
    std::thread::spawn(move || {
        // Ends the process when the test closes our input.
        for line in lines {
            tx.send(Event::Command(line)).unwrap();
        }
        std::process::exit(0);
    });

    let start = Instant::now();
    let mut r = Router {
        fw: router(args[0] as u8),
        ports,
    };
    let mut next_poll = 0;
    let mut buf = vec![0; 2048];
    loop {
        let event = rx.recv_timeout(Duration::from_millis(100));
        let now = start.elapsed().as_millis() as u64;
        match event {
            Ok(Event::Packet(from, p)) => {
                buf[..p.len()].copy_from_slice(&p);
                r.packet(from, &mut buf, p.len(), now);
            }
            Ok(Event::Command(line)) => r.command(&line),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if now >= next_poll {
            next_poll = now + 100;
            if let Some(e) = r.fw.poll(&mut buf, now) {
                r.transmit(&buf, e);
            }
        }
    }
}
