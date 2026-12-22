//! The time servers of the lab, with an authority whose key everybody knows.
//!
//!   time-servers root FILE     writes the root that clients must trust
//!   time-servers own-root FILE the same for a second authority, which only a config names
//!   time-servers serve FILE    runs the servers in FILE. Each line has a name, an address
//!                              and how the server behaves: "good", "silent", or by how
//!                              many seconds its time is ahead. That may change meanwhile.
//!                              With "own" after that, the second authority vouches for it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nts::server::{Manners, Server, TestAuthority};
use nts::{PORT, TIME_PORT};

const DAY: u64 = 86_400;

fn random(out: &mut [u8]) {
    let source = std::fs::File::open("/dev/urandom");
    source.and_then(|mut s| s.read_exact(out)).unwrap();
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

#[derive(Clone)]
struct Place {
    file: String,
    host: String,
    server: Arc<Server>,
}

impl Place {
    /// How many seconds its time is ahead now, or `None` if it says nothing.
    fn ahead(&self) -> Option<f64> {
        let text = std::fs::read_to_string(&self.file).unwrap();
        let line = text
            .lines()
            .find(|l| l.split(' ').next() == Some(&self.host));
        match line?.split(' ').nth(2)? {
            "silent" => None,
            "good" => Some(0.0),
            ahead => ahead.parse().ok(),
        }
    }

    fn talk(&self, mut stream: TcpStream) -> std::io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        let mut connection = self.server.accept();
        let mut buffer = [0; 4096];
        loop {
            let len = stream.read(&mut buffer)?;
            if len == 0 {
                return Ok(());
            }
            if self.ahead().is_none() {
                continue;
            }
            let (more, reply) = connection.receive(&buffer[..len]);
            stream.write_all(&reply)?;
            if !more {
                return Ok(());
            }
        }
    }

    fn answer(&self, socket: &UdpSocket) {
        let mut buffer = [0; 2048];
        loop {
            let (len, from) = socket.recv_from(&mut buffer).unwrap();
            if let Some(ahead) = self.ahead()
                && let Some(answer) = self
                    .server
                    .answer(&buffer[..len], now().as_secs_f64() + ahead)
            {
                let _ = socket.send_to(&answer, from);
            }
        }
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let authority = TestAuthority::new(1);
    let own = TestAuthority::new(2);
    let file = match &arguments[..] {
        [what, file] if what == "root" => {
            return std::fs::write(file, authority.root()).unwrap();
        }
        [what, file] if what == "own-root" => {
            return std::fs::write(file, own.root()).unwrap();
        }
        [what, file] if what == "serve" => file,
        _ => panic!("usage: time-servers root|own-root|serve FILE"),
    };
    let today = now().as_secs();
    let valid = today - DAY..today + 90 * DAY;
    for line in std::fs::read_to_string(file).unwrap().lines() {
        let mut words = line.split(' ');
        let (host, address) = (words.next().unwrap(), words.next().unwrap());
        let vouches = if words.nth(1) == Some("own") {
            &own
        } else {
            &authority
        };
        let server = Server::new(vouches, host, &valid, random, Manners::default());
        let place = Place {
            file: file.clone(),
            host: host.into(),
            server: Arc::new(server),
        };
        let socket = UdpSocket::bind((address, TIME_PORT)).unwrap();
        let listener = TcpListener::bind((address, PORT)).unwrap();
        let other = place.clone();
        std::thread::spawn(move || other.answer(&socket));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let place = place.clone();
                std::thread::spawn(move || place.talk(stream));
            }
        });
    }
    loop {
        std::thread::park();
    }
}
