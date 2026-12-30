//! WireGuard on a Linux host: connects this crate to a TUN device and a UDP
//! socket. Meant for interoperability tests (see `interop`), not for real use.
//!
//! The threads mirror the router: two "cores" per direction share one
//! `DataPath`, a timer thread plays the kernel's slow loop, and a control thread
//! plays the tunnel process. Between those, only encoded bytes are passed.
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};
use wg::*;

const USAGE: &str = "usage:
  tun run TUN PORT SECRET_HEX MARK_FILE RESTART_SECONDS PEER...
      PEER is PUBLIC_HEX,PSK_HEX,ENDPOINT|-,KEEPALIVE,RANGE[,RANGE...]
      RESTART_SECONDS: kill and restart the handshake side this often, 0 never
  tun flood TARGET PUBLIC_HEX PER_SECOND SECONDS
      sends handshakes with a valid first code from unknown keys
  tun pester TARGET PUBLIC_HEX PER_SECOND SECONDS SOURCE...
      the same from these addresses, each of which answers the cookies it gets";

const MTU: u16 = 1420;

#[cfg(target_arch = "arm")]
type Fast = aead::Neon;
#[cfg(not(target_arch = "arm"))]
type Fast = aead::Portable;

fn fast() -> Fast {
    #[cfg(target_arch = "arm")]
    // SAFETY: a Linux process on a CPU with NEON.
    return unsafe { aead::Neon::new() };
    #[cfg(not(target_arch = "arm"))]
    aead::Portable
}

fn key(hex: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("32 bytes")
}

struct OsRandom(File);

impl OsRandom {
    fn new() -> Self {
        Self(File::open("/dev/urandom").expect("/dev/urandom"))
    }
}

impl Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) {
        self.0.read_exact(out).expect("/dev/urandom");
    }
}

/// One queue of the TUN device.
fn open_tun(name: &str) -> File {
    const TUNSETIFF: u32 = 0x4004_54ca;
    const FLAGS: u16 = 0x0001 | 0x1000 | 0x0100; // TUN, no header, multi-queue
    let tun = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .expect("/dev/net/tun");
    let mut request = [0u8; 40];
    request[..name.len()].copy_from_slice(name.as_bytes());
    request[16..18].copy_from_slice(&FLAGS.to_ne_bytes());
    // SAFETY: TUNSETIFF reads and writes a `struct ifreq`, at most 40 bytes.
    let r = unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF as _, request.as_mut_ptr()) };
    assert_eq!(r, 0, "TUNSETIFF: {}", std::io::Error::last_os_error());
    tun
}

struct Peer {
    public: [u8; 32],
    psk: [u8; 32],
    endpoint: Option<SocketAddr>,
    keepalive: u16,
    allowed: Vec<Cidr>,
}

fn parse_peer(s: &str) -> Peer {
    let f: Vec<&str> = s.split(',').collect();
    Peer {
        public: key(f[0]),
        psk: key(f[1]),
        endpoint: (f[2] != "-").then(|| f[2].parse().expect("endpoint")),
        keepalive: f[3].parse().expect("keepalive"),
        allowed: f[4..]
            .iter()
            .map(|r| {
                let (a, p) = r.split_once('/').expect("range");
                Cidr::new(a.parse().expect("range"), p.parse().expect("range"))
            })
            .collect(),
    }
}

enum ToControl {
    Handshake(SocketAddr, Vec<u8>),
    Report([u8; REPORT_LEN]),
}

struct Kernel {
    start: Instant,
    data: DataPath<Fast, 4, 16>,
    udp: UdpSocket,
    /// Packets that wait for a session, a few per peer.
    waiting: Mutex<Vec<(u8, VecDeque<Vec<u8>>)>>,
}

impl Kernel {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn send(&self, peer: u8, buf: &mut [u8], len: usize) -> Result<(), SealError> {
        let sealed = self.data.seal(self.now(), peer, buf, len)?;
        let _ = self.udp.send_to(&buf[..sealed.len], sealed.to);
        Ok(())
    }

    fn poll(&self, to_control: &mpsc::SyncSender<ToControl>) {
        for (peer, queue) in self.waiting.lock().unwrap().iter_mut() {
            let due = self.data.poll(self.now(), *peer);
            if let Some(r) = due.report {
                // A full queue drops the report; the need for it comes back.
                let _ = to_control.try_send(ToControl::Report(r.encode()));
            }
            if due.keepalive {
                let _ = self.send(*peer, &mut [0; DATA_OVERHEAD], 0);
            }
            if self
                .data
                .report(self.now(), *peer)
                .unwrap()
                .session_age
                .is_some()
            {
                for p in queue.drain(..) {
                    let mut buf = vec![0; self.data.sealed_len(p.len())];
                    buf[HEADER_LEN..][..p.len()].copy_from_slice(&p);
                    let _ = self.send(*peer, &mut buf, p.len());
                }
            }
        }
    }

    fn tun_to_udp(&self, mut tun: File) {
        let mut buf = [0; 2048];
        loop {
            let Ok(n) = tun.read(&mut buf[HEADER_LEN..HEADER_LEN + usize::from(MTU)]) else {
                continue;
            };
            let packet = &buf[HEADER_LEN..HEADER_LEN + n];
            if n < 20 || packet[0] >> 4 != 4 {
                continue;
            }
            let to: [u8; 4] = packet[16..20].try_into().unwrap();
            let Some(peer) = self.data.route(Ipv4Addr::from(to).into()) else {
                continue;
            };
            let copy = packet.to_vec();
            if self.send(peer, &mut buf, n) == Err(SealError::NoSession) {
                let mut waiting = self.waiting.lock().unwrap();
                let queue = &mut waiting[usize::from(peer)].1;
                if queue.len() < 16 {
                    queue.push_back(copy);
                }
            }
        }
    }

    fn udp_to_tun(&self, mut tun: File, to_control: &mpsc::SyncSender<ToControl>) {
        let mut buf = [0; 2048];
        loop {
            let Ok((n, from)) = self.udp.recv_from(&mut buf) else {
                continue;
            };
            match buf[0] {
                4 => {
                    if let Ok(o) = self.data.open(self.now(), from, &mut buf[..n])
                        && !o.packet.is_empty()
                    {
                        let _ = tun.write(&buf[o.packet]);
                    }
                }
                1..=3 => {
                    let m = ToControl::Handshake(from, buf[..n].to_vec());
                    let _ = to_control.try_send(m);
                }
                _ => {}
            }
        }
    }
}

/// The tunnel process. Returns when `life` is over, as if it had crashed.
fn control(
    kernel: &Kernel,
    secret: [u8; 32],
    peers: &[Peer],
    mark_file: &str,
    input: &mpsc::Receiver<ToControl>,
    to_control: &mpsc::SyncSender<ToControl>,
    life: Option<Duration>,
) {
    let born = Instant::now();
    let mut rng = OsRandom::new();
    let mark = std::fs::read_to_string(mark_file)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(1_700_000_000);
    let identities = peers.iter().map(|p| PeerIdentity {
        public_key: PublicKey(p.public),
        preshared_key: Some(Secret::from_bytes(p.psk)),
        endpoint: p.endpoint,
    });
    let mut wg = Handshaker::<4>::new(
        SecretKey::from_bytes(secret),
        Timestamps::new(kernel.now(), mark),
        identities,
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    for id in 0..peers.len() {
        let report = kernel.data.report(kernel.now(), id as u8).unwrap();
        wg.report(kernel.now(), &report);
    }
    let mut out = [0; HANDSHAKE_MAX];
    while life.is_none_or(|l| born.elapsed() < l) {
        if let Some(mark) = wg.timestamps().mark_due(kernel.now()) {
            std::fs::write(mark_file, mark.to_string()).expect("mark file");
            wg.timestamps().mark_stored(mark);
        }
        while let Some((to, n)) = wg.poll(kernel.now(), &mut rng, &mut out) {
            println!("initiation to {to}");
            let _ = kernel.udp.send_to(&out[..n], to);
        }
        match input.recv_timeout(Duration::from_millis(20)) {
            Ok(ToControl::Report(bytes)) => {
                wg.report(kernel.now(), &PeerReport::decode(&bytes).unwrap());
            }
            Ok(ToControl::Handshake(from, packet)) => {
                match wg.receive(kernel.now(), from, &packet, &mut rng, &mut out) {
                    Ok(reply) => {
                        if let Some(command) = reply.command {
                            let command = Command::decode(&command.encode()).unwrap();
                            let role = match &command {
                                Command::Install(s) => Some(s.role),
                                _ => None,
                            };
                            let result = kernel.data.apply(kernel.now(), &command);
                            println!("session {role:?} with {from}: {result:?}");
                            kernel.poll(to_control);
                        }
                        if let Some((to, n)) = reply.send {
                            if out[0] == 3 {
                                println!("cookie to {to}");
                            }
                            let _ = kernel.udp.send_to(&out[..n], to);
                        }
                        if packet[0] == 3 {
                            println!("cookie from {from}");
                        }
                    }
                    Err(e) => println!("dropped type {} from {from}: {e:?}", packet[0]),
                }
            }
            Err(_) => {}
        }
    }
    println!("handshake side stopped");
}

fn run(args: &[String]) {
    let [tun, port, secret, mark_file, restart, peers @ ..] = args else {
        panic!("{USAGE}");
    };
    let peers: Vec<Peer> = peers.iter().map(|p| parse_peer(p)).collect();
    let routes: Vec<PeerRoutes> = peers
        .iter()
        .map(|p| PeerRoutes {
            allowed: &p.allowed,
            allowed6: &[],
            endpoint: p.endpoint,
            persistent_keepalive: p.keepalive,
        })
        .collect();
    let port: u16 = port.parse().expect("port");
    let kernel = Kernel {
        start: Instant::now(),
        data: DataPath::new(fast(), MTU, &routes).unwrap(),
        udp: UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).expect("bind"),
        waiting: Mutex::new(
            (0..peers.len())
                .map(|i| (i as u8, VecDeque::new()))
                .collect(),
        ),
    };
    let restart: u64 = restart.parse().expect("seconds");
    let life = (restart > 0).then(|| Duration::from_secs(restart));
    let (to_control, input) = mpsc::sync_channel(64);
    let kernel = &kernel;
    std::thread::scope(|s| {
        for _ in 0..2 {
            let queue = open_tun(tun);
            let writer = queue.try_clone().expect("dup");
            let to_control = to_control.clone();
            s.spawn(move || kernel.tun_to_udp(queue));
            s.spawn(move || kernel.udp_to_tun(writer, &to_control));
        }
        let timer = to_control.clone();
        s.spawn(move || {
            loop {
                kernel.poll(&timer);
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        println!("ready");
        loop {
            control(
                kernel,
                key(secret),
                &peers,
                mark_file,
                &input,
                &to_control,
                life,
            );
        }
    });
}

fn flood(args: &[String]) {
    let [target, public, rate, seconds] = args else {
        panic!("{USAGE}");
    };
    let target: SocketAddr = target.parse().expect("target");
    let (rate, seconds): (u64, u64) = (rate.parse().expect("rate"), seconds.parse().expect("time"));
    let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind");
    let mut rng = OsRandom::new();
    let wanted = PeerReport {
        peer: 0,
        handshake_wanted: true,
        proven: false,
        firm: false,
        endpoint: Some(target),
        session_age: None,
        timestamp: [0; 12],
        last_receive: None,
        sent_bytes: 0,
        received_bytes: 0,
    };
    for _ in 0..rate * seconds {
        let mut timestamps = Timestamps::new(0, 0);
        timestamps.mark_stored(1);
        let peer = PeerIdentity {
            public_key: PublicKey(key(public)),
            preshared_key: None,
            endpoint: Some(target),
        };
        let mut wg = Handshaker::<1>::new(SecretKey::generate(&mut rng), timestamps, [peer])
            .unwrap_or_else(|e| panic!("{e:?}"));
        wg.report(0, &wanted);
        let mut out = [0; HANDSHAKE_MAX];
        if let Some((to, n)) = wg.poll(0, &mut rng, &mut out) {
            let _ = udp.send_to(&out[..n], to);
        }
        std::thread::sleep(Duration::from_micros(1_000_000 / rate));
    }
}

/// Under load, a message counts only with the cookie for its sender. It is good for two
/// minutes, and for the same message again and again.
fn pester(args: &[String]) {
    let [target, public, rate, seconds, sources @ ..] = args else {
        panic!("{USAGE}");
    };
    let target: SocketAddr = target.parse().expect("target");
    let (rate, seconds): (u64, u64) = (rate.parse().expect("rate"), seconds.parse().expect("time"));
    let mut rng = OsRandom::new();
    let start = Instant::now();
    let mut senders: Vec<_> = (sources.iter())
        .map(|source| {
            let mut timestamps = Timestamps::new(0, 0);
            timestamps.mark_stored(1);
            let peer = PeerIdentity {
                public_key: PublicKey(key(public)),
                preshared_key: None,
                endpoint: Some(target),
            };
            let wg = Handshaker::<1>::new(SecretKey::generate(&mut rng), timestamps, [peer])
                .unwrap_or_else(|e| panic!("{e:?}"));
            let ip: std::net::IpAddr = source.parse().expect("source");
            let udp = UdpSocket::bind((ip, 0)).expect("bind");
            udp.set_nonblocking(true).expect("nonblocking");
            (udp, wg, Vec::new(), 0)
        })
        .collect();
    let (mut sent, mut cookies) = (0u64, 0u64);
    let (mut buffer, mut out) = ([0; 256], [0; HANDSHAKE_MAX]);
    while start.elapsed() < Duration::from_secs(seconds) {
        for (udp, wg, message, renewed) in &mut senders {
            let now = start.elapsed().as_millis() as u64;
            let mut news = message.is_empty() || now > *renewed + 20_000;
            while let Ok((n, from)) = udp.recv_from(&mut buffer) {
                if wg
                    .receive(now, from, &buffer[..n], &mut rng, &mut out)
                    .is_ok()
                {
                    cookies += 1;
                    news = true;
                }
            }
            if news {
                // Signed with the latest cookie.
                wg.retry(now, 0);
                if let Some((_, n)) = wg.poll(now, &mut rng, &mut out) {
                    *message = out[..n].to_vec();
                    *renewed = now;
                }
            }
            if udp.send_to(message, target).is_ok() {
                sent += 1;
            }
        }
        let due = Duration::from_micros(sent * 1_000_000 / rate);
        std::thread::sleep(due.saturating_sub(start.elapsed()));
    }
    println!("{sent} sent, {cookies} cookies");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((mode, rest)) if mode == "run" => run(rest),
        Some((mode, rest)) if mode == "flood" => flood(rest),
        Some((mode, rest)) if mode == "pester" => pester(rest),
        _ => panic!("{USAGE}"),
    }
}
