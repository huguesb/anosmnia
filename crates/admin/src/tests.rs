use std::io::{Read, Write};

use tls::client::rustls::ClientConnection;

use super::*;
use crate::http::{Head, Method, Request, head_len, parse, route};

#[path = "../tests/fake/mod.rs"]
mod fake;

pub use fake::*;

struct Bench {
    server: Box<Server<3>>,
    router: Fake,
    now: u64,
}

struct Client {
    id: u32,
    tls: ClientConnection,
    text: Vec<u8>,
    reboot: bool,
}

/// Where each client is.
fn address(who: u8) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new(10, 1, 0, who)
}

/// What a request says after its first line, for our router.
const HOST: &str = "Host: 10.1.0.1:4747\r\n";

impl Bench {
    fn new() -> Self {
        Self::start(false)
    }

    fn start(system_on_trial: bool) -> Self {
        let mut router = Fake::default();
        let server = Server::new(0, provider(), secret(ROUTER), system_on_trial, &mut router);
        Self {
            server: Box::new(server),
            router,
            now: 0,
        }
    }

    /// The service fails and starts again.
    fn crash(&mut self) {
        let router = &mut self.router;
        *self.server = Server::new(self.now, provider(), secret(ROUTER), false, router);
    }

    fn poll(&mut self, now: u64) -> bool {
        self.now = now;
        self.server.poll(now, &mut self.router)
    }

    /// Passes on bytes. Returns whether the connection goes on, and the answer.
    fn send(&mut self, id: u32, mut bytes: &[u8]) -> (bool, Vec<u8>, bool) {
        let (mut all, mut reboot) = (vec![], false);
        loop {
            let mut out = [0; MAX_OUT];
            let step = self
                .server
                .step(id, self.now, bytes, &mut self.router, &mut out);
            all.extend(&out[..step.reply]);
            bytes = &bytes[step.used..];
            reboot |= step.reboot;
            if step.close || (step.used == 0 && step.reply == 0) {
                assert_eq!(step.close, !self.server.is_open(id));
                return (!step.close, all, reboot);
            }
        }
    }

    fn exchange(&mut self, c: &mut Client) -> bool {
        loop {
            let out = output(&mut c.tls);
            if out.is_empty() {
                return true;
            }
            let (open, answer, reboot) = self.send(c.id, &out);
            c.reboot |= reboot;
            let mut rest = &answer[..];
            while !rest.is_empty() {
                c.tls.read_tls(&mut rest).unwrap();
                if c.tls.process_new_packets().is_err() {
                    return false;
                }
                let _ = c.tls.reader().read_to_end(&mut c.text);
            }
            if !open {
                return false;
            }
        }
    }

    fn connect(&mut self, who: u8) -> Option<Client> {
        self.now += 1000; // stay below the handshake limit
        let id = self.server.connect(self.now, address(who))?;
        let mut c = Client {
            id,
            tls: client(who),
            text: vec![],
            reboot: false,
        };
        self.exchange(&mut c).then_some(c)
    }

    /// Sends bytes and returns the answer as text.
    fn say(&mut self, c: &mut Client, bytes: &[u8]) -> String {
        c.tls.writer().write_all(bytes).unwrap();
        self.exchange(c);
        String::from_utf8(std::mem::take(&mut c.text)).unwrap()
    }

    /// The status code and the body.
    fn ask(&mut self, c: &mut Client, what: &str, body: &[u8]) -> (u16, String) {
        let request = [
            format!(
                "{what} HTTP/1.1\r\n{HOST}Content-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
            body,
        ]
        .concat();
        let answer = self.say(c, &request);
        let (head, body) = answer.split_once("\r\n\r\n").expect(what);
        assert!(
            head.contains(&format!("Content-Length: {}\r\n", body.len())),
            "{head}"
        );
        (head[9..12].parse().unwrap(), body.trim_end().into())
    }

    /// The same for a request that is refused. Returns why.
    fn fails(&mut self, c: &mut Client, what: &str, body: &[u8]) -> (u16, String) {
        let (code, text) = self.ask(c, what, body);
        let problem: Problem = serde_json::from_str(&text).unwrap();
        (code, problem.error)
    }

    fn apply(&mut self, c: &mut Client, query: &str) -> u16 {
        let next = self.router.generation() + 1;
        let (code, text) = self.ask(c, &format!("PUT /config{query}"), &document(next).0);
        assert_eq!(code, 200, "{text}");
        let applied: Applied = serde_json::from_str(&text).unwrap();
        assert_eq!((applied.generation, applied.hash), (next, document(next).1));
        applied.seconds
    }

    fn status(&mut self, c: &mut Client) -> Status {
        let (_, text) = self.ask(c, "GET /status", b"");
        serde_json::from_str(&text).unwrap()
    }

    fn trial(&mut self, c: &mut Client) -> Option<TrialStatus> {
        self.status(c).config.trial
    }
}

fn confirm(generation: u32) -> String {
    format!("POST /config/confirm?hash={}", document(generation).1)
}

#[test]
fn roles_are_enforced_and_strangers_refused() {
    let mut b = Bench::new();
    assert!(b.connect(STRANGER).is_none());
    let mut reader = b.connect(READER).unwrap();
    let (code, text) = b.ask(&mut reader, "GET /status", b"");
    assert!(
        code == 200 && text.contains("\"version\": \"1.0.0\""),
        "{text}"
    );
    assert_eq!(
        b.ask(&mut reader, "GET /logs", b""),
        (200, "log text".into())
    );
    let (_, leases) = b.ask(&mut reader, "GET /leases", b"");
    assert_eq!(
        serde_json::from_str::<Vec<Lease>>(&leases).unwrap().len(),
        2
    );
    let (_, keys) = b.ask(&mut reader, "GET /keys", b"");
    assert!(!serde_json::from_str::<Keys>(&keys).unwrap().in_image);
    for what in [
        "PUT /config",
        &confirm(1),
        "POST /config/revert",
        "PUT /image?older=1",
        "POST /image/confirm",
        "POST /reboot",
        "PUT /psk/hub-2",
        "DELETE /psk/hub-1",
        "POST /psk/discard-damaged",
    ] {
        let mut reader = b.connect(READER).unwrap();
        let body: &[u8] = if what.starts_with("PUT") {
            &[7; 600]
        } else {
            b""
        };
        assert_eq!(
            b.fails(&mut reader, what, body),
            (403, "this key may only read".into())
        );
        assert!(!reader.reboot);
    }
    assert!(b.router.flash.is_empty() && b.router.restored == 0);
    assert_eq!(b.router.preshared.len(), 2);
}

/// Neither an answer nor the log repeats a preshared key, wherever a client puts it.
#[test]
fn a_preshared_key_is_never_repeated() {
    let mut b = Bench::new();
    let key = config::Key([7; 32]).to_string();
    let long = format!("{key}{key}");
    for (path, body) in [
        ("hub-2", &key),
        ("hub-1", &key),
        ("hub-3", &long),
        (&key[..], &key),
        (&key[..32], &key),
        (&format!("hub-3?key={key}")[..], &key),
    ] {
        let mut c = b.connect(ADMIN).unwrap();
        let (_, answer) = b.ask(&mut c, &format!("PUT /psk/{path}"), body.as_bytes());
        b.server.disconnect(c.id);
        let mut c = b.connect(ADMIN).unwrap();
        let (_, status) = b.ask(&mut c, "GET /status", b"");
        b.server.disconnect(c.id);
        let said = [&answer, &status, &b.router.lines.concat()].map(|s| s.contains(&key[..32]));
        assert_eq!(said, [false; 3], "{path}: {answer}");
    }
    assert!(
        b.router
            .lines
            .iter()
            .any(|l| l == "laptop asks to store a preshared key")
    );
}

#[test]
fn preshared_keys_are_stored_under_a_name_that_the_config_may_use() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    let key = config::Key([7; 32]).to_string();
    for (name, body) in [
        ("hub_2", &key[..]),
        ("", &key),
        ("a/b", &key),
        ("hub-2", "short"),
        ("hub-2", &"x".repeat(44)),
        ("hub-2", &format!("{key}xx")),
        ("hub-2", &"x".repeat(5000)),
    ] {
        let (code, why) = b.fails(&mut c, &format!("PUT /psk/{name}"), body.as_bytes());
        assert!(
            code == 422 && why.contains("in base64"),
            "{name}, {body}: {why}"
        );
        if !b.server.is_open(c.id) {
            c = b.connect(ADMIN).unwrap();
        }
    }
    let line = format!("{key}\n");
    assert_eq!(b.ask(&mut c, "PUT /psk/hub-2", line.as_bytes()).0, 200);
    assert_eq!(b.router.preshared[2].1, [7; 32]);
    assert_eq!(b.ask(&mut c, "DELETE /psk/hub-1", b"").0, 200);
    let (code, why) = b.fails(&mut c, "PUT /config", &document(2).0);
    assert!(
        code == 409 && why.contains("preshared key hub-1, which"),
        "{why}"
    );
    assert_eq!((b.router.runs(), b.router.restored), (1, 0));
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.fails(&mut c, "POST /psk/discard-damaged", b"").0, 409);
    assert_eq!(b.fails(&mut c, "POST /psk/hub-2", b"").0, 405);
}

#[test]
fn the_config_is_text_with_its_generation() {
    let mut b = Bench::new();
    let mut c = b.connect(READER).unwrap();
    let answer = b.say(
        &mut c,
        format!("GET /config HTTP/1.1\r\n{HOST}\r\n").as_bytes(),
    );
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert_eq!(body, example_with(&KEYS));
    assert!(head.contains("Config-Generation: 1\r\n"), "{head}");
    assert!(
        head.contains(&format!("Config-Hash: {}", document(1).1)),
        "{head}"
    );
    assert!(
        head.contains("no-store") && head.contains("nosniff"),
        "{head}"
    );
}

#[test]
fn a_config_is_stored_only_after_a_confirm_on_a_new_connection() {
    let mut b = Bench::new();
    let mut idle = b.connect(ADMIN).unwrap();
    let mut old = b.connect(ADMIN).unwrap();
    let refused = (409, "nothing is on trial".to_string());
    assert_eq!(b.fails(&mut old, &confirm(2), b""), refused);
    assert_eq!(b.apply(&mut old, ""), 120);
    assert_eq!((b.router.runs(), b.router.generation()), (2, 1));
    for c in [&mut old, &mut idle] {
        let (code, why) = b.fails(c, &confirm(2), b"");
        assert!(
            code == 409 && why.contains("connection made after"),
            "{why}"
        );
    }
    assert!(b.fails(&mut old, "PUT /config", b"x").1.contains("busy"));

    b.server.disconnect(idle.id);
    let mut new = b.connect(ADMIN).unwrap();
    assert_eq!(b.trial(&mut new).unwrap().hash, document(2).1);
    let (code, why) = b.fails(&mut new, &confirm(3), b"");
    assert!(code == 409 && why.contains("different config"), "{why}");
    assert_eq!(b.fails(&mut new, "POST /config/confirm", b"").0, 400);
    assert_eq!(b.router.generation(), 1);
    assert_eq!(b.ask(&mut new, &confirm(2), b""), (200, "{}".into()));
    assert_eq!(b.router.stored, document(2).0);
    assert!(b.router.remembered.is_empty());
    assert!(!b.poll(b.now + 50_000));
    assert_eq!(b.router.restored, 0);

    let (code, why) = b.fails(&mut new, "PUT /config", &document(2).0);
    assert!(code == 409 && why.contains("generation 2"), "{why}");
}

#[test]
fn without_a_confirm_the_old_config_returns() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.apply(&mut c, "?seconds=30"), 30);
    let start = b.now;
    b.poll(start + 29_999);
    assert_eq!(b.router.restored, 0);
    b.poll(start + 30_000);
    assert_eq!((b.router.restored, b.router.runs()), (1, 1));
    b.poll(start + 40_000);
    assert_eq!(b.router.restored, 1);
    let mut new = b.connect(ADMIN).unwrap();
    assert_eq!(b.fails(&mut new, &confirm(2), b"").0, 409);
    // The time can be neither tiny nor endless.
    assert_eq!(b.apply(&mut new, "?seconds=0"), 10);
    assert_eq!(b.ask(&mut new, "POST /config/revert", b"").0, 200);
    assert_eq!(b.apply(&mut new, "?seconds=9999"), 600);
    assert_eq!(b.router.restored, 2);
}

#[test]
fn a_trial_survives_a_failure_of_the_service_and_is_not_confirmed_by_it() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    b.apply(&mut c, "?seconds=30");
    let start = b.now;
    b.router.health.hub = false;
    b.now += 5000;
    b.crash();
    assert_eq!((b.router.runs(), b.router.generation()), (2, 1));
    let mut c = b.connect(ADMIN).unwrap();
    let trial = b.trial(&mut c).unwrap();
    assert_eq!((trial.hash, trial.seconds_left), (document(2).1, 24));
    // It still knows what worked before.
    assert!(trial.lost.hub);
    assert_eq!(b.fails(&mut c, &confirm(2), b"").0, 412);
    b.now += 5000;
    b.crash();
    b.poll(start + 29_999);
    assert_eq!(b.router.runs(), 2);
    b.poll(start + 30_000);
    assert_eq!((b.router.runs(), b.router.generation()), (1, 1));

    // Whoever gets in after the failure may confirm.
    b.router.health.hub = true;
    let mut c = b.connect(ADMIN).unwrap();
    b.apply(&mut c, "?seconds=30");
    b.crash();
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut c, &confirm(2), b"").0, 200);
    assert_eq!(b.router.generation(), 2);

    // Without what it remembered, nobody would end the trial.
    let mut c = b.connect(ADMIN).unwrap();
    b.apply(&mut c, "");
    let kept = b.router.remembered.clone();
    for remembered in [vec![], kept[..20].to_vec(), vec![0; 45]] {
        b.router.running = document(3).0;
        b.router.remembered = remembered;
        b.crash();
        assert_eq!(b.router.runs(), 2);
    }
    // What it remembers of a trial that is over does not matter.
    b.router.remembered = kept;
    b.crash();
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.trial(&mut c), None);
}

#[test]
fn a_loss_of_health_blocks_the_confirm_unless_forced() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    b.apply(&mut c, "");
    b.router.health = Health {
        wan: true,
        hub: false,
        site: true,
    };
    let mut new = b.connect(ADMIN).unwrap();
    let lost = "worked before the change but not now: hub".to_string();
    assert_eq!(b.fails(&mut new, &confirm(2), b""), (412, lost));
    let force = format!("{}&force=1", confirm(2));
    assert_eq!(b.ask(&mut new, &force, b"").0, 200);
}

#[test]
fn failures_bring_the_old_config_back() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    b.router.refuse_apply = true;
    assert_eq!(b.fails(&mut c, "PUT /config", &document(2).0).0, 500);
    assert_eq!(b.router.restored, 1);
    assert!(b.router.remembered.is_empty());
    b.router.refuse_apply = false;
    b.router.refuse_store = true;
    let mut c = b.connect(ADMIN).unwrap();
    b.apply(&mut c, "");
    let mut new = b.connect(ADMIN).unwrap();
    assert_eq!(b.fails(&mut new, &confirm(2), b"").0, 500);
    assert_eq!((b.router.restored, b.router.runs()), (2, 1));
}

#[test]
fn only_a_complete_valid_document_is_applied() {
    let mut b = Bench::new();
    let mut refused = |what: &str, body: &[u8]| {
        let mut c = b.connect(ADMIN).unwrap();
        b.fails(&mut c, what, body)
    };
    assert!(
        refused("PUT /config", b"")
            .1
            .contains("not a valid config document")
    );
    assert_eq!(refused("PUT /config", b"1234").0, 422);
    assert_eq!(
        refused("PUT /config", &vec![0; config::MAX_DOCUMENT + 1]).0,
        413
    );
    let (code, why) = refused("PUT /config", &document(5).0);
    assert!(code == 409 && why.contains("generation 1"), "{why}");
    assert_eq!(refused("PUT /config?seconds=x", &document(2).0).0, 400);
    assert_eq!(refused("PUT /config?second=9", &document(2).0).0, 400);
    assert_eq!(b.router.runs(), 1);

    // It may arrive in any pieces, but all of it has to.
    let bytes = document(2).0;
    let head = format!(
        "PUT /config HTTP/1.1\r\n{HOST}Content-Length: {}\r\n\r\n",
        bytes.len()
    );
    let mut c = b.connect(ADMIN).unwrap();
    for part in [head.as_bytes(), &bytes[..bytes.len() - 1]]
        .concat()
        .chunks(77)
    {
        assert_eq!(b.say(&mut c, part), "");
    }
    assert_eq!(b.router.runs(), 1);
    assert!(
        b.say(&mut c, &bytes[bytes.len() - 1..])
            .starts_with("HTTP/1.1 200 OK")
    );
    assert_eq!(b.router.runs(), 2);
}

#[test]
fn an_upload_belongs_to_one_connection() {
    let mut b = Bench::new();
    let mut first = b.connect(ADMIN).unwrap();
    let begin = format!("PUT /config HTTP/1.1\r\n{HOST}Content-Length: 9\r\n\r\nabc");
    assert_eq!(b.say(&mut first, begin.as_bytes()), "");
    let mut second = b.connect(ADMIN).unwrap();
    assert!(
        b.fails(&mut second, "PUT /image", &[7; 600])
            .1
            .contains("busy")
    );
    assert!(!b.server.is_open(second.id)); // the rest of the body would follow
    b.server.disconnect(first.id);
    let mut second = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut second, "PUT /image", &[7; 600]).0, 200);
}

#[test]
fn an_image_is_checked_in_order() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.fails(&mut c, "PUT /image", &[7; 512]).0, 413);
    let bad = [&[7; 512][..], b"bad", &[0; 9000]].concat();
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.fails(&mut c, "PUT /image?older=1", &bad).0, 422);
    assert!(!b.server.is_open(c.id));
    let mut c = b.connect(ADMIN).unwrap();
    let image = [&[7; 512][..], &[1; 40_000]].concat();
    assert_eq!(b.ask(&mut c, "PUT /image", &image).0, 200);
    let sent = b
        .router
        .flash
        .iter()
        .filter_map(|f| f.strip_prefix("data "));
    let sent: usize = sent.map(|n| n.parse::<usize>().unwrap()).sum();
    assert_eq!(sent, 40_000);
    b.router.flash.retain(|f| !f.starts_with("data"));
    assert_eq!(b.router.flash, ["begin true", "begin false", "finish"]);
    assert_eq!(b.fails(&mut c, "POST /image/confirm", b"").0, 409);
    assert_eq!(b.ask(&mut c, "POST /reboot", b"").0, 200);
    assert!(c.reboot);
}

#[test]
fn a_client_that_waits_is_told_to_go_on_or_why_not() {
    let mut b = Bench::new();
    let head =
        format!("PUT /image HTTP/1.1\r\n{HOST}Content-Length: 600\r\nExpect: 100-continue\r\n\r\n");
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(
        b.say(&mut c, head.as_bytes()),
        "HTTP/1.1 100 Continue\r\n\r\n"
    );
    let mut other = b.connect(ADMIN).unwrap();
    let busy = b.say(&mut other, head.as_bytes());
    assert!(
        busy.starts_with("HTTP/1.1 409 ") && busy.contains("Connection: close"),
        "{busy}"
    );
    assert!(b.say(&mut c, &[7; 600]).starts_with("HTTP/1.1 200 OK"));
}

#[test]
fn a_new_system_restarts_unless_confirmed_and_refuses_changes() {
    let mut b = Bench::start(true);
    let mut c = b.connect(ADMIN).unwrap();
    assert!(
        b.fails(&mut c, "PUT /config", b"1234")
            .1
            .contains("system is on trial")
    );
    let mut c = b.connect(ADMIN).unwrap();
    assert!(
        b.ask(&mut c, "GET /status", b"")
            .1
            .contains("\"system_on_trial\": true")
    );
    assert!(!b.poll(599_999));
    assert!(b.poll(600_000));

    let mut b = Bench::start(true);
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut c, "POST /image/confirm", b"").0, 200);
    assert!(!b.poll(700_000));
}

/// Whatever a web page can make a browser send that has the certificate.
#[test]
fn browsers_and_unknown_hosts_are_refused() {
    let mut b = Bench::new();
    for (header, code) in [
        ("Origin: https://evil.example", 403),
        ("Referer: https://10.1.0.1:4747/", 403),
        ("cookie: a=b", 403),
        ("Sec-Fetch-Site: none", 403),
        ("SEC-CH-UA: x", 403),
        ("Host: 10.1.0.1", 400),
        ("Transfer-Encoding: chunked", 501),
        ("Accept: */*", 200),
    ] {
        let mut c = b.connect(ADMIN).unwrap();
        let request = format!("GET /status HTTP/1.1\r\n{HOST}{header}\r\n\r\n");
        let answer = b.say(&mut c, request.as_bytes());
        assert_eq!(answer[9..12], code.to_string(), "{header}");
    }
    let mut c = b.connect(ADMIN).unwrap();
    for (host, code) in [
        ("10.1.0.1", 200),
        ("10.99.0.2:4747", 200),
        ("Router", 200),
        ("router.a.home.arpa:443", 200),
        ("evil.example", 421),
        ("10.1.0.10", 421),
        ("router:x", 421),
        ("router.", 421),
        ("[::1]:4747", 421),
    ] {
        let request = format!("GET /status HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let answer = b.say(&mut c, request.as_bytes());
        assert_eq!(answer[9..12], code.to_string(), "{host}");
    }
    let options = b.say(
        &mut c,
        format!("OPTIONS /status HTTP/1.1\r\n{HOST}\r\n").as_bytes(),
    );
    assert!(options.starts_with("HTTP/1.1 405"), "{options}");
}

/// Two administrators, each with a key for one computer.
#[test]
fn keys_come_and_go_while_others_are_in_use() {
    const DESKTOP: u8 = 4;
    let mut b = Bench::new();
    let mut laptop = b.connect(ADMIN).unwrap();
    let mut reader = b.connect(READER).unwrap();
    assert!(b.connect(DESKTOP).is_none());
    let both = [KEYS[0], KEYS[1], (DESKTOP, "desktop", "admin")];
    let (second, hash) = document_with(2, &both);
    assert_eq!(b.ask(&mut laptop, "PUT /config", &second).0, 200);
    let mut desktop = b.connect(DESKTOP).unwrap();
    // The new key may keep it, too.
    let trial = b.trial(&mut desktop).unwrap();
    assert_eq!(trial.applied_by, "laptop");
    let keep = format!("POST /config/confirm?hash={hash}");
    assert_eq!(b.ask(&mut desktop, &keep, b"").0, 200);
    let status = b.status(&mut laptop);
    assert_eq!(status.config.applied_by.unwrap(), "laptop");
    let clients = status.clients.iter();
    let clients: Vec<_> = clients.map(|c| (&c.name[..], c.role, c.address)).collect();
    let (admin, read) = (config::Role::Admin, config::Role::Read);
    assert_eq!(
        clients,
        [
            ("laptop", admin, address(ADMIN)),
            ("monitor", read, address(READER)),
            ("desktop", admin, address(DESKTOP)),
        ]
    );

    // The laptop is lost. Its connection ends at once, and so does the reader's.
    let (third, hash) = document_with(3, &both[2..]);
    assert_eq!(b.ask(&mut desktop, "PUT /config", &third).0, 200);
    b.poll(b.now);
    assert!(!b.server.is_open(laptop.id) && !b.server.is_open(reader.id));
    assert!(b.server.is_open(desktop.id));
    assert_eq!(b.say(&mut reader, b"GET /logs HTTP/1.1\r\n"), "");
    for gone in [ADMIN, READER] {
        assert!(b.connect(gone).is_none());
    }
    let mut new = b.connect(DESKTOP).unwrap();
    let keep = format!("POST /config/confirm?hash={hash}");
    assert_eq!(b.ask(&mut new, &keep, b"").0, 200);
    assert_eq!(
        b.router.lines,
        [
            "laptop (admin) is here, from 10.1.0.1",
            "monitor (read) is here, from 10.1.0.2",
            "laptop asks to try a config",
            "desktop (admin) is here, from 10.1.0.4",
            "desktop asks to keep the config",
            "desktop asks to try a config",
            "desktop asks to keep the config",
        ]
    );
}

/// Nobody removes the key he uses by mistake. Whoever wants that has to show that there
/// is another one that works.
#[test]
fn removing_the_own_key_needs_permission_and_another_key() {
    let mut b = Bench::new();
    let swapped = [(READER, "monitor", "admin")];
    let demoted = [(ADMIN, "laptop", "read"), (READER, "monitor", "admin")];
    for keys in [&swapped[..], &demoted[..]] {
        let mut c = b.connect(ADMIN).unwrap();
        let (document, _) = document_with(2, keys);
        let (code, why) = b.fails(&mut c, "PUT /config", &document);
        assert!(code == 409 && why.contains("--confirm-with"), "{why}");
        assert_eq!(b.router.runs(), 1);
    }
    let mut c = b.connect(ADMIN).unwrap();
    let (document, hash) = document_with(2, &swapped);
    // The answer still arrives.
    let what = "PUT /config?without_me=1&seconds=30";
    assert_eq!(b.ask(&mut c, what, &document).0, 200);
    b.poll(b.now);
    assert!(!b.server.is_open(c.id) && b.connect(ADMIN).is_none());
    b.poll(b.now + 30_000);
    assert_eq!(b.router.runs(), 1);

    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut c, what, &document).0, 200);
    let mut other = b.connect(READER).unwrap();
    let keep = format!("POST /config/confirm?hash={hash}");
    assert_eq!(b.ask(&mut other, &keep, b"").0, 200);
    assert_eq!(b.router.generation(), 2);
}

/// Whoever comes back again and again gets one line in the log.
#[test]
fn the_log_says_who_is_there_but_not_each_time() {
    let mut b = Bench::new();
    let lines = |b: &Bench| b.router.lines.len();
    for _ in 0..50 {
        let mut c = b.connect(READER).unwrap();
        b.ask(&mut c, "GET /logs", b"");
        b.server.disconnect(c.id);
    }
    assert_eq!(lines(&b), 1);
    b.connect(ADMIN).unwrap();
    assert_eq!(lines(&b), 2);
    b.now += 700_000;
    b.connect(READER).unwrap();
    assert_eq!(lines(&b), 3);
    assert!(b.connect(STRANGER).is_none());
    assert_eq!(lines(&b), 3);
}

#[test]
fn unproven_connections_make_room_and_time_out() {
    let mut b = Bench::new();
    let mut good = b.connect(ADMIN).unwrap();
    // The beginning of a handshake is answered, but proves nothing.
    let hello = output(&mut client(ADMIN));
    for _ in 0..20 {
        b.now += 1000;
        let id = b.server.connect(b.now, address(ADMIN)).unwrap();
        assert!(b.send(id, &hello).1.len() > 1000);
    }
    b.ask(&mut good, "GET /logs", b"");
    b.poll(b.now + 5_000);
    let _others = [ADMIN, READER].map(|who| b.connect(who).unwrap());
    // All three are in real use. Whoever may only read makes room.
    b.connect(ADMIN).unwrap();
    assert!(b.connect(ADMIN).is_none());
    b.poll(b.now + 60_000);
    assert!(!b.server.is_open(good.id));
}

#[test]
fn large_answers_share_their_memory() {
    let mut b = Bench::new();
    b.router.leases = 1024;
    let mut c = b.connect(READER).unwrap();
    let (code, text) = b.ask(&mut c, "GET /leases", b"");
    let all: Vec<Lease> = serde_json::from_str(&text).unwrap();
    assert!(code == 200 && all.len() == 1024, "{code}, {}", all.len());

    // One who takes nothing keeps others from having as much, but not the administrator.
    let mut slow = b.connect(ADMIN).unwrap();
    let request = format!("GET /leases HTTP/1.1\r\n{HOST}\r\n");
    slow.tls.writer().write_all(request.as_bytes()).unwrap();
    let mut out = [0; MAX_OUT];
    b.server.step(
        slow.id,
        b.now,
        &output(&mut slow.tls),
        &mut b.router,
        &mut out,
    );
    assert!(b.server.has_output(slow.id));
    assert_eq!(b.fails(&mut c, "GET /leases", b"").0, 503);
    assert_eq!(b.ask(&mut c, "GET /status", b"").0, 200);
    b.server.disconnect(c.id);
    let mut admin = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut admin, "GET /leases", b"").0, 200);
}

fn read(text: &str) -> Result<Head<'_>, Refusal> {
    assert_eq!(head_len(text.as_bytes()), Some(text.len()));
    parse(text.as_bytes())
}

#[test]
fn heads_are_read_strictly() {
    let good = "PUT /config?seconds=9 HTTP/1.1\r\nhost:  router \r\nUser-Agent: curl/8 (x; y)\r\n\
                Content-Length: 007\r\nEXPECT: 100-Continue\r\nconnection: Close\r\nEmpty:\r\n\r\n";
    let head = read(good).unwrap();
    assert_eq!(
        (head.method, head.path, head.query),
        (Method::Put, "/config", "seconds=9")
    );
    assert_eq!((head.host, head.length), ("router", Some(7)));
    assert!(head.waits && head.close);
    assert_eq!(
        route(&head),
        Ok(Request::Apply {
            seconds: Some(9),
            without_me: false
        })
    );
    let with = |line: &str| format!("GET / HTTP/1.1\r\nHost: a\r\n{line}\r\n\r\n");
    read(&with("a: b")).unwrap();
    for bad in [
        "Content-Length: 1\r\nContent-Length: 1",
        "Content-Length: +1",
        "Content-Length: 1, 1",
        "Content-Length: -1",
        "Content-Length: 9999999999",
        "Content-Length: 1 1",
        "Content-Length:",
        "Content-Length : 1",
        "Host: b",
        "a: b\r\n folded",
        " a: b",
        ": b",
        "no colon",
        "a: \tb",
        "a: b\rc: d",
        "a: b\nc: d",
        "a: \u{e9}",
        "a: \0",
        "Expect: something",
        "Content-Encoding: gzip",
        &["a: b"; 32].join("\r\n"),
    ] {
        assert!(read(&with(bad)).is_err(), "{bad:?}");
    }
    for bad in [
        "GET / HTTP/1.0\r\nHost: a\r\n\r\n",
        "GET / HTTP/1.1 \r\nHost: a\r\n\r\n",
        "GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n",
        "get / HTTP/1.1\r\nHost: a\r\n\r\n",
        " GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost:\r\n\r\n",
        "\r\n\r\n",
    ] {
        assert!(parse(bad.as_bytes()).is_err(), "{bad:?}");
    }
    let routes = |target: &str| {
        let text = format!("POST {target} HTTP/1.1\r\nHost: a\r\n\r\n");
        route(&read(&text).unwrap())
    };
    assert_eq!(routes("/reboot"), Ok(Request::Reboot));
    for (target, refusal) in [
        ("/reboot/", Refusal::NotFound),
        ("//reboot", Refusal::NotFound),
        ("/Reboot", Refusal::NotFound),
        ("/%72eboot", Refusal::NotFound),
        ("/reboot?x=1", Refusal::Malformed),
        ("/reboot?x", Refusal::Malformed),
        ("/status", Refusal::WrongMethod),
        ("/config/confirm?hash=12", Refusal::NoHash),
    ] {
        assert_eq!(routes(target), Err(refusal), "{target}");
    }
}

/// Changed requests are refused or mean the same, and never do harm.
#[test]
fn hostile_heads_never_panic() {
    let hash = document(2).1;
    let seeds = [
        format!(
            "PUT /config?seconds=9 HTTP/1.1\r\n{HOST}Content-Length: 9\r\nExpect: 100-continue\r\n\r\n"
        ),
        format!(
            "POST /config/confirm?hash={hash}&force=1 HTTP/1.1\r\n{HOST}Connection: close\r\n\r\n"
        ),
        format!("GET /status HTTP/1.1\r\n{HOST}Accept: */*\r\nOrigin: null\r\n\r\n"),
    ];
    let interesting = b"\r\n :?&=/%\0\xff,;0A-";
    let mut good = 0;
    for round in 0..200_000 {
        let mut n = [0; 8];
        random(&mut n);
        let mut bytes = seeds[round % seeds.len()].clone().into_bytes();
        let [a, b] = [n[0], n[1]].map(usize::from);
        let at = (a << 8 | b) % bytes.len();
        match n[2] % 5 {
            0 => bytes[at] = n[3],
            1 => bytes[at] = interesting[usize::from(n[3]) % interesting.len()],
            2 => drop(bytes.remove(at)),
            3 => bytes.insert(at, interesting[usize::from(n[3]) % interesting.len()]),
            _ => {
                let end = (at + usize::from(n[4] % 40)).min(bytes.len());
                let part = bytes[at..end].to_vec();
                let to = usize::from(n[5]) % bytes.len();
                bytes.splice(to..to, part);
            }
        }
        if let Some(len) = head_len(&bytes)
            && let Ok(head) = parse(&bytes[..len])
        {
            assert!(!head.host.is_empty() && !head.host.contains(['\r', '\n']));
            good += u32::from(route(&head).is_ok());
        }
    }
    println!("{good} of 200000 still made sense");
}

/// The same for a whole server, in connections that are proven.
#[test]
fn hostile_requests_never_panic() {
    let mut b = Bench::new();
    for round in 0..1500u32 {
        let mut n = [0; 8];
        random(&mut n);
        let body = [&[7; 512][..], &[1; 300]].concat();
        let mut bytes = [
            format!("PUT /image HTTP/1.1\r\n{HOST}Content-Length: 812\r\n\r\n").as_bytes(),
            &body,
        ]
        .concat();
        let at = usize::from(n[0]) % 90;
        bytes[at] = n[1];
        let len = usize::from(n[2]) * 4;
        bytes.truncate(if round % 2 == 0 { bytes.len() } else { len });
        let mut c = b.connect(ADMIN).unwrap();
        for part in bytes.chunks(1 + usize::from(n[3]) * 2) {
            c.tls.writer().write_all(part).unwrap();
            if !b.exchange(&mut c) {
                break;
            }
        }
        b.server.disconnect(c.id);
    }
    assert_eq!(b.router.restored, 0);
    // Records that make sense, with anything inside.
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.fails(&mut c, "GET /nothing", b"").0, 404);
}

/// The restored config takes the role away from someone in the middle of his request.
#[test]
fn a_body_needs_the_role_until_its_end() {
    let mut b = Bench::new();
    let new = [(ADMIN, "laptop", "admin"), (READER, "monitor", "admin")];
    let mut c = b.connect(ADMIN).unwrap();
    let applied = b.ask(&mut c, "PUT /config?seconds=10", &document_with(2, &new).0);
    assert_eq!(applied.0, 200);
    b.server.disconnect(c.id);

    let mut c = b.connect(READER).unwrap();
    let key = config::Key([7; 32]).to_string();
    let head = format!("PUT /psk/hub-2 HTTP/1.1\r\n{HOST}Content-Length: 44\r\n\r\n");
    assert_eq!(b.say(&mut c, head.as_bytes()), "");
    b.poll(b.now + 11_000);
    assert_eq!(b.router.restored, 1);
    let answer = b.say(&mut c, key.as_bytes());
    assert_eq!(b.router.preshared.len(), 2, "he may only read: {answer}");
}

/// A part of a preshared key does not stay behind, however its body ends.
#[test]
fn a_part_of_a_key_is_erased() {
    let key = config::Key([7; 32]).to_string();
    let head = format!("PUT /psk/hub-2 HTTP/1.1\r\n{HOST}Content-Length: 44\r\n\r\n");
    let begin = head + &key[..30];
    let has_part = |b: &Bench| b.server.buffer().starts_with(&key.as_bytes()[..30]);
    for end in 0..3 {
        let mut b = Bench::new();
        let mut c = b.connect(ADMIN).unwrap();
        assert_eq!(b.say(&mut c, begin.as_bytes()), "");
        assert!(has_part(&b));
        match end {
            0 => b.server.disconnect(c.id),
            1 => assert!(b.say(&mut c, &[b'x'; 15]).starts_with("HTTP/1.1 4")),
            _ => assert!(
                b.say(&mut c, &key.as_bytes()[30..])
                    .starts_with("HTTP/1.1 200")
            ),
        }
        assert!(b.server.buffer().iter().all(|byte| *byte == 0), "{end}");
    }
}

/// Whoever sends a byte now and then does not keep others from changing something.
#[test]
fn a_body_has_to_end() {
    for (what, len, seconds) in [("/psk/hub-2", 44, 60), ("/image", 1 << 20, 600)] {
        let mut b = Bench::new();
        let mut c = b.connect(ADMIN).unwrap();
        let start = b.now;
        let head = format!("PUT {what} HTTP/1.1\r\n{HOST}Content-Length: {len}\r\n\r\n");
        assert_eq!(b.say(&mut c, head.as_bytes()), "");
        while b.now + 20_000 < start + seconds * 1000 {
            b.poll(b.now + 20_000);
            assert_eq!(b.say(&mut c, b"x"), "");
            assert!(b.server.is_open(c.id), "{what} after {} ms", b.now - start);
        }
        b.poll(start + seconds * 1000);
        assert!(!b.server.is_open(c.id), "{what}");
        let mut c = b.connect(ADMIN).unwrap();
        let key = config::Key([7; 32]).to_string();
        assert_eq!(b.ask(&mut c, "PUT /psk/hub-2", key.as_bytes()).0, 200);
    }
}

/// The same for someone who takes an answer slowly, perhaps with a key that is not in
/// the config any more.
#[test]
fn an_answer_has_to_end() {
    let mut b = Bench::new();
    b.router.log = vec![b'x'; 100_000];
    let mut c = b.connect(READER).unwrap();
    let start = b.now;
    let request = format!("GET /logs HTTP/1.1\r\n{HOST}\r\n");
    c.tls.writer().write_all(request.as_bytes()).unwrap();
    let mut bytes = output(&mut c.tls);
    let mut out = [0; MAX_OUT];
    for n in 0.. {
        if !b.server.is_open(c.id) {
            break;
        }
        assert!(n < 7, "still open");
        let step = b.server.step(c.id, b.now, &bytes, &mut b.router, &mut out);
        bytes.drain(..step.used);
        assert!(step.reply > 0 && !step.close);
        b.poll(b.now + 20_000);
    }
    assert_eq!(b.now - start, 120_000);
}
