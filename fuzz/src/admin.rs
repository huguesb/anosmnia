//! The admin service behind TLS, with several clients at a time. Readers and strangers
//! change nothing, a trial always ends, and the administrator is never kept out.
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::sync::LazyLock;

use ::admin::*;
use ::tls::client::rustls::ClientConnection;

use crate::input::{Input, random};

#[path = "../../crates/admin/tests/fake/mod.rs"]
mod fake;

use fake::*;

struct Client {
    id: u32,
    who: u8,
    tls: ClientConnection,
    text: Vec<u8>,
}

struct Bench {
    server: Box<Server<3>>,
    router: Fake,
    now: u64,
    clients: Vec<Client>,
}

/// Documents: with both keys, with both, without the reader, with another
/// administrator, and with another one while the first may only read.
static DOCUMENTS: LazyLock<[Vec<u8>; 5]> = LazyLock::new(|| {
    let [admin, reader] = KEYS;
    [
        document(1).0,
        document(2).0,
        document_with(2, &[admin]).0,
        document_with(2, &[(STRANGER, "other", "admin"), reader]).0,
        document_with(
            2,
            &[(STRANGER, "other", "admin"), (ADMIN, "laptop", "read")],
        )
        .0,
    ]
});

fn may_change(router: &mut Fake, who: u8) -> bool {
    let access = router.access();
    access
        .who(&secret(who).public().id())
        .is_some_and(|k| k.role == config::Role::Admin)
}

/// All that only an administrator may change.
fn state(r: &Fake) -> impl PartialEq + std::fmt::Debug + use<> {
    let keys = (r.tunnel_keys.len(), r.router_keys.len());
    let secrets = (r.preshared.len(), r.logins.len(), keys);
    let sizes = (r.flash.len(), secrets, r.restored);
    let lists = (r.pushes.len(), r.lists.clone());
    (sizes, lists, r.stored.clone(), r.running.clone())
}

impl Bench {
    /// Passes on what a client sends, and the answers. Returns whether he is still there.
    fn give(&mut self, n: usize, bytes: &[u8]) -> bool {
        let c = &mut self.clients[n];
        let mut bytes = bytes;
        let may = may_change(&mut self.router, c.who);
        loop {
            let before = state(&self.router);
            let mut out = [0; MAX_OUT];
            let step = self
                .server
                .step(c.id, self.now, bytes, &mut self.router, &mut out);
            assert!(may || before == state(&self.router), "changed by {}", c.who);
            assert!(may || !step.reboot);
            assert!(step.used <= bytes.len() && step.reply <= out.len());
            bytes = &bytes[step.used..];
            let mut answer = &out[..step.reply];
            while !answer.is_empty() {
                c.tls.read_tls(&mut answer).unwrap();
                if c.tls.process_new_packets().is_err() {
                    self.server.disconnect(c.id);
                    return false;
                }
                let _ = c.tls.reader().read_to_end(&mut c.text);
            }
            if step.close {
                assert!(!self.server.is_open(c.id));
                return false;
            }
            if step.used == 0 && step.reply == 0 {
                assert!(bytes.is_empty(), "it does not go on");
                return true;
            }
        }
    }

    /// Until the client has nothing more to say.
    fn exchange(&mut self, n: usize) -> bool {
        loop {
            let bytes = output(&mut self.clients[n].tls);
            if bytes.is_empty() {
                return true;
            }
            if !self.give(n, &bytes) {
                return false;
            }
        }
    }

    fn connect(&mut self, who: u8) -> bool {
        let address = Ipv4Addr::new(10, 1, 0, who);
        let Some(id) = self.server.connect(self.now, address) else {
            return false;
        };
        self.clients.push(Client {
            id,
            who,
            tls: client(who),
            text: vec![],
        });
        let n = self.clients.len() - 1;
        let good = self.exchange(n);
        assert_eq!(good, self.has(who));
        self.tidy();
        good
    }

    fn has(&mut self, who: u8) -> bool {
        self.router
            .access()
            .who(&secret(who).public().id())
            .is_some()
    }

    fn restart(&mut self) {
        let router = &mut self.router;
        *self.server = Server::new(self.now, provider(), host_keys(ROUTER), false, router);
        self.clients.clear();
    }

    fn poll(&mut self) {
        if self.server.poll(self.now, &mut self.router) {
            // Nobody has confirmed the system, so the router restarts.
            self.router.running = self.router.stored.clone();
            self.restart();
        }
        assert!(
            self.server.next_poll().is_none_or(|at| at > self.now),
            "late"
        );
        let trial = self.router.running != self.router.stored;
        assert!(
            !trial || self.server.next_poll().is_some(),
            "a trial without an end"
        );
        self.tidy();
    }

    fn tidy(&mut self) {
        let server = &self.server;
        self.clients.retain(|c| server.is_open(c.id));
        assert!(self.clients.len() <= 3);
    }

    /// Every answer is whole.
    fn check_answers(&mut self, n: usize) {
        let mut text = &std::mem::take(&mut self.clients[n].text)[..];
        while !text.is_empty() {
            let end = text
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("a head")
                + 4;
            let head = std::str::from_utf8(&text[..end]).unwrap();
            assert!(head.starts_with("HTTP/1.1 "), "{head}");
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "));
            let length = length.map_or(0, |l| l.parse().unwrap());
            assert!(
                length <= text.len() - end || head.starts_with("HTTP/1.1 100"),
                "cut off"
            );
            text = &text[end + length..];
        }
    }
}

fn request(i: &mut Input, router: &Fake) -> Vec<u8> {
    let hash = |d: &[u8]| HashText(*d.last_chunk().unwrap());
    let (mut line, body): (String, Vec<u8>) = match i.u8() % 28 {
        n @ 0..5 => {
            let what = ["status", "leases", "keys", "logs", "config"][usize::from(n)];
            (format!("GET /{what}"), vec![])
        }
        5..9 => {
            let mut body = DOCUMENTS[i.below(5)].clone();
            i.damage(&mut body);
            let query = i.pick(&[
                "",
                "?seconds=30",
                "?without_me=1",
                "?seconds=9&without_me=1",
            ]);
            (format!("PUT /config{query}"), body)
        }
        9..13 => {
            let hash = match i.u8() {
                0..200 => hash(&router.running),
                _ => hash(&DOCUMENTS[i.below(5)]),
            };
            let force = i.pick(&["", "&force=1"]);
            (format!("POST /config/confirm?hash={hash}{force}"), vec![])
        }
        13 => {
            let which = match i.u8() {
                0..100 => String::new(),
                100..200 => format!("?hash={}", hash(&router.running)),
                _ => format!("?hash={}", hash(&DOCUMENTS[i.below(5)])),
            };
            (format!("POST /config/revert{which}"), vec![])
        }
        14 | 15 => {
            let mut body = vec![7; i.pick(&[512, 511, 600, 5000, 20_000])];
            i.damage(&mut body);
            (format!("PUT /image{}", i.pick(&["", "?older=1"])), body)
        }
        16 => ("POST /image/confirm".into(), vec![]),
        17 => ("POST /reboot".into(), vec![]),
        18 | 19 => {
            let key = config::Key([i.u8(); 32]).to_string();
            (format!("PUT /psk/key-{}", i.u8() % 6), key.into())
        }
        20 => (format!("DELETE /psk/key-{}", i.u8() % 6), vec![]),
        21 => ("POST /psk/discard-damaged".into(), vec![]),
        22 | 23 => {
            let mut body = vec![7; i.pick(&[512, 511, 600, 5000, 20_000])];
            i.damage(&mut body);
            (format!("PUT /lists{}", i.pick(&["", "?force=1"])), body)
        }
        24 => {
            let what = i.pick(&[
                "GET /lists",
                "GET /lists/why?of=a.example",
                "POST /lists/off?seconds=60",
                "POST /lists/off?seconds=60&category=ads",
                "POST /lists/on",
            ]);
            (what.into(), vec![])
        }
        25 => {
            let kind = i.pick(&["tunnel", "router"]);
            let key = config::Key([i.u8(); 32]).to_string();
            (format!("PUT /{kind}-key/key-{}", i.u8() % 6), key.into())
        }
        _ => {
            let len = i.below(256);
            let raw = String::from_utf8_lossy(i.bytes(len)).into_owned();
            (raw, vec![])
        }
    };
    line.push_str(" HTTP/1.1\r\n");
    line.push_str("Host: 10.1.0.1:443\r\n");
    let length = match i.u8() {
        0..230 => body.len(),
        n => usize::from(n) * 7,
    };
    line.push_str(&format!("Content-Length: {length}\r\n"));
    line.push_str(i.pick(&[
        "",
        "",
        "",
        "",
        "",
        "Expect: 100-continue\r\n",
        "Connection: close\r\n",
    ]));
    line.push_str("\r\n");
    let mut bytes = line.into_bytes();
    i.damage(&mut bytes);
    bytes.extend(body);
    bytes
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let mode = i.u8();
    let mut router = Fake::default();
    let server = Server::new(0, provider(), host_keys(ROUTER), mode & 1 != 0, &mut router);
    let mut b = Bench {
        server: Box::new(server),
        router,
        now: 1000,
        clients: vec![],
    };
    b.connect(ADMIN);
    while !i.is_empty() {
        let op = i.u8();
        let n = usize::from(op >> 6) % b.clients.len().max(1);
        let someone = !b.clients.is_empty();
        match op & 0x3f {
            0..6 => {
                // Not too many logins at once from one address.
                b.now += 1000;
                b.connect(i.pick(&[ADMIN, READER, STRANGER, ADMIN]));
            }
            6..40 if someone => {
                let bytes = request(&mut i, &b.router);
                let whole = i.u8() < 220;
                let part = if whole {
                    bytes.len()
                } else {
                    usize::from(i.u16()) % (bytes.len() + 1)
                };
                let c = &mut b.clients[n];
                c.tls.writer().write_all(&bytes[..part]).unwrap();
                if b.exchange(n) {
                    b.check_answers(n);
                }
            }
            40..44 => b.now += u64::from(i.u16()),
            44 => b.now += 1000 * u64::from(i.u8()),
            45..48 if someone => {
                let id = b.clients[n].id;
                b.server.disconnect(id);
            }
            48 if someone => {
                b.clients[n].tls.send_close_notify();
                b.exchange(n);
            }
            49 if someone => {
                let mut bytes = output(&mut b.clients[n].tls);
                bytes.extend(i.array::<20>());
                b.give(n, &bytes);
            }
            50 => {
                let h = i.u8();
                b.router.health = Health {
                    wan: h & 1 != 0,
                    hub: h & 2 != 0,
                    site: h & 4 != 0,
                };
            }
            51 => {
                b.router.refuse_apply = i.u8() < 60;
                b.router.refuse_store = i.u8() < 60;
            }
            52 => {
                // The service fails and starts again.
                b.restart();
            }
            _ => {}
        }
        b.tidy();
        b.poll();
        b.router.lines.clear();
        b.router.flash.truncate(50);
        // The storage has a limit too.
        b.router.preshared.truncate(4);
        b.router.logins.truncate(4);
        b.router.tunnel_keys.truncate(4);
        b.router.router_keys.truncate(4);
    }
    // Later, nobody has done anything.
    b.now += 100_000_000;
    b.poll();
    assert!(b.router.running == b.router.stored, "a trial did not end");
    if b.has(ADMIN) {
        assert!(b.connect(ADMIN), "the administrator is locked out");
        let n = b.clients.len() - 1;
        let ask = b"GET /status HTTP/1.1\r\nHost: 10.1.0.1\r\n\r\n";
        b.clients[n].tls.writer().write_all(ask).unwrap();
        assert!(b.exchange(n));
        assert!(b.clients[n].text.starts_with(b"HTTP/1.1 200 "), "no status");
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    random(80, 60)
}
