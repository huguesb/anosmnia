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
const HOST: &str = "Host: 10.1.0.1:443\r\n";

impl Bench {
    fn new() -> Self {
        Self::start(false)
    }

    fn start(system_on_trial: bool) -> Self {
        let mut router = Fake::default();
        let server = Server::new(
            0,
            provider(),
            host_keys(ROUTER),
            system_on_trial,
            &mut router,
        );
        Self {
            server: Box::new(server),
            router,
            now: 0,
        }
    }

    /// The service fails and starts again.
    fn crash(&mut self) {
        let router = &mut self.router;
        *self.server = Server::new(self.now, provider(), host_keys(ROUTER), false, router);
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
        "DELETE /image",
        "PUT /image?older=1",
        "POST /image/confirm",
        "POST /reboot",
        "PUT /psk/hub-2",
        "DELETE /psk/hub-1",
        "PUT /psk/hub-2?check=1",
        "DELETE /psk/hub-1?check=1",
        "POST /psk/discard-damaged",
        "PUT /login/metrics-2",
        "DELETE /login/metrics-1",
        "POST /login/discard-damaged",
        "PUT /lists",
        "POST /lists/off?seconds=60",
        "POST /lists/on",
    ] {
        let mut reader = b.connect(READER).unwrap();
        let body: &[u8] = if what.starts_with("PUT") {
            &[7; 600]
        } else {
            b""
        };
        assert_eq!(
            b.fails(&mut reader, what, body),
            (403, "this key does not have the role for that".into())
        );
        assert!(!reader.reboot);
    }
    assert!(b.router.flash.is_empty() && b.router.restored == 0);
    assert_eq!((b.router.preshared.len(), b.router.logins.len()), (2, 1));
}

/// With the key of a computer that only brings lists.
fn with_nightly() -> Bench {
    let mut b = Bench::new();
    let [admin, reader] = KEYS;
    let keys = [admin, reader, (STRANGER, "nightly", "lists")];
    b.router.stored = document_with(1, &keys).0;
    b.router.running = b.router.stored.clone();
    b.crash();
    b
}

fn begin_lists(len: usize) -> Vec<u8> {
    let head = format!("PUT /lists HTTP/1.1\r\n{HOST}Content-Length: {len}\r\n\r\n");
    [head.as_bytes(), &[7; 512]].concat()
}

#[test]
fn a_key_for_lists_can_do_nothing_else() {
    let mut b = with_nightly();
    let mut c = b.connect(STRANGER).unwrap();
    assert_eq!(b.ask(&mut c, "GET /lists", b"").0, 200);
    for what in [
        "GET /status",
        "GET /config",
        "GET /logs",
        "GET /hosts",
        "GET /metrics",
        "GET /lists/why?of=a.example",
        "POST /lists/off?seconds=60",
        "POST /reboot",
    ] {
        let mut c = b.connect(STRANGER).unwrap();
        assert_eq!(b.fails(&mut c, what, b"").0, 403, "{what}");
    }
    for what in [
        "PUT /lists?force=1",
        "PUT /config",
        "PUT /image",
        "PUT /psk/a",
        "PUT /login/a",
    ] {
        let mut c = b.connect(STRANGER).unwrap();
        assert_eq!(b.fails(&mut c, what, &[7; 600]).0, 403, "{what}");
    }
    assert!(b.router.pushes.is_empty() && b.router.flash.is_empty());

    let lists = [&[7; 512][..], &[1; 40_000]].concat();
    let mut c = b.connect(STRANGER).unwrap();
    let (code, text) = b.ask(&mut c, "PUT /lists", &lists);
    let answer: Lists = serde_json::from_str(&text).unwrap();
    assert_eq!((code, answer.arrival), (200, Arrival::Checking));
    let sent = b.router.pushes.iter();
    let sent = sent.filter_map(|p| p.strip_prefix("data ")?.parse::<usize>().ok());
    assert_eq!(sent.sum::<usize>(), 40_000);
    b.router.pushes.retain(|p| !p.starts_with("data"));
    assert_eq!(b.router.pushes, ["begin Lists", "finish"]);
    b.router.pushes.clear();

    let mut admin = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut admin, "PUT /lists?force=1", &lists).0, 200);
    let mut admin = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut admin, "PUT /lists", &lists).0, 200);
    b.router.pushes.retain(|p| p.starts_with("begin"));
    assert_eq!(b.router.pushes, ["begin Insisting", "begin Admin"]);
    let mut admin = b.connect(ADMIN).unwrap();
    assert_eq!(b.fails(&mut admin, "PUT /lists", &[7; 512]).0, 413);
    let mut admin = b.connect(ADMIN).unwrap();
    assert_eq!(b.fails(&mut admin, "PUT /lists", &[6; 600]).0, 422);
}

/// Whoever brings lists slowly, or never finishes, does not keep the owner from his work.
#[test]
fn lists_make_room_for_the_administrator() {
    let mut b = with_nightly();
    let mut nightly = b.connect(STRANGER).unwrap();
    assert_eq!(b.say(&mut nightly, &begin_lists(9000)), "");
    let mut admin = b.connect(ADMIN).unwrap();
    let keys = [KEYS[0], KEYS[1], (STRANGER, "nightly", "lists")];
    let next = document_with(2, &keys).0;
    assert_eq!(b.ask(&mut admin, "PUT /config", &next).0, 200);
    let answer = b.say(&mut nightly, &[1; 100]);
    assert!(answer.starts_with("HTTP/1.1 409 "), "{answer}");
    assert!(!b.server.is_open(nightly.id));
    assert!(!b.router.pushes.contains(&"finish".into()));

    // A config on trial does not keep lists out.
    let mut nightly = b.connect(STRANGER).unwrap();
    assert_eq!(b.ask(&mut nightly, "PUT /lists", &[7; 600]).0, 200);
    let mut admin = b.connect(ADMIN).unwrap();
    assert!(b.trial(&mut admin).is_some());
}

/// One byte now and then kept everybody else out for as long as a thief liked.
#[test]
fn slow_lists_make_room_for_those_of_the_administrator() {
    let mut b = with_nightly();
    let mut nightly = b.connect(STRANGER).unwrap();
    b.say(&mut nightly, &begin_lists(9000));
    let mut admin = b.connect(ADMIN).unwrap();
    assert_eq!(b.say(&mut admin, &begin_lists(9000)), "");
    let answer = b.say(&mut nightly, &[1; 100]);
    assert!(answer.starts_with("HTTP/1.1 409 "), "{answer}");
    // Nobody pushes out an administrator, not even another one with lists.
    for key in [STRANGER, ADMIN] {
        let mut other = b.connect(key).unwrap();
        assert_eq!(b.fails(&mut other, "PUT /lists", &[7; 600]).0, 409);
    }
    // He has ten minutes.
    for _ in 0..12 {
        b.poll(b.now + 40_000);
        assert_eq!(b.say(&mut admin, &[1; 700]), "");
    }
    let answer = b.say(&mut admin, &[1; 88]);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");

    // Others have two, however often they send something.
    let mut nightly = b.connect(STRANGER).unwrap();
    b.say(&mut nightly, &begin_lists(9000));
    let start = b.now;
    while b.server.is_open(nightly.id) {
        assert!(b.now <= start + 121_000);
        b.poll(b.now + 1000);
        b.say(&mut nightly, &[1]);
    }
    assert!(b.now >= start + 119_000);
}

#[test]
fn a_key_that_loses_its_role_cannot_bring_lists() {
    let mut b = with_nightly();
    let [admin, reader] = KEYS;
    let next = document_with(2, &[admin, reader, (STRANGER, "nightly", "read")]).0;
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut c, "PUT /config", &next).0, 200);
    let mut nightly = b.connect(STRANGER).unwrap();
    assert_eq!(b.fails(&mut nightly, "PUT /lists", &[7; 600]).0, 403);
}

#[test]
fn categories_can_be_switched_off_for_a_while() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    let off = |text: &str| {
        let lists: Lists = serde_json::from_str(text).unwrap();
        let all = lists.categories.iter().map(|c| c.off_seconds);
        all.collect::<Vec<_>>()
    };
    let (_, text) = b.ask(&mut c, "POST /lists/off?seconds=60&category=tracking", b"");
    assert_eq!(off(&text), [0, 60]);
    let (_, text) = b.ask(&mut c, "POST /lists/off?seconds=600", b"");
    assert_eq!(off(&text), [600, 600]);
    let (_, text) = b.ask(&mut c, "POST /lists/on?category=ads", b"");
    assert_eq!(off(&text), [0, 600]);
    let (_, text) = b.ask(&mut c, "POST /lists/on", b"");
    assert_eq!(off(&text), [0, 0]);
    for (what, code) in [
        ("POST /lists/off", 422),
        ("POST /lists/off?seconds=0", 422),
        ("POST /lists/off?seconds=604801", 422),
        ("POST /lists/off?seconds=60&category=none", 404),
        ("POST /lists/on?category=longer-than-sixteen-letters", 404),
        ("GET /lists/why", 422),
        ("GET /lists/why?of=a..b", 422),
        ("PUT /lists/on", 405),
    ] {
        let mut c = b.connect(ADMIN).unwrap();
        assert_eq!(b.fails(&mut c, what, b"").0, code, "{what}");
        b.server.disconnect(c.id);
    }
}

#[test]
fn a_name_is_explained() {
    let mut b = Bench::new();
    let mut c = b.connect(READER).unwrap();
    let (_, text) = b.ask(&mut c, "GET /lists/why?of=A.Example.", b"");
    let why: Why = serde_json::from_str(&text).unwrap();
    assert_eq!(why.categories, ["ads", "tracking"]);
    assert_eq!(why.blocked, ["ads"]);
    assert!(!why.allowed);
    for name in ["ptbtime1.ptb.de", "x.nts.netnod.se"] {
        let (_, text) = b.ask(&mut c, &format!("GET /lists/why?of={name}"), b"");
        let why: Why = serde_json::from_str(&text).unwrap();
        assert!(why.allowed, "{name} is never blocked");
    }

    let name = Subject::parse("Ab.example.").unwrap();
    assert_eq!(name.encode(), b"\x02ab\x07example\0");
    let address = Subject::parse("192.0.2.1").unwrap();
    assert_eq!(address.encode(), [192, 0, 2, 1]);
    let long = ["a"; 127].join(".");
    assert_eq!(Subject::parse(&long).unwrap().encode().len(), 255);
    assert_eq!(Subject::parse(&(long + "a.a")), None);
    for bad in ["", ".", "a b", "a..b", "a/b", &"a".repeat(64)] {
        assert_eq!(Subject::parse(bad), None, "{bad:?}");
    }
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
    let before = b.router.preshared.clone();
    for (what, body) in [
        ("PUT /psk/hub-2", line.as_bytes()),
        ("DELETE /psk/hub-1", b""),
    ] {
        let (code, answer) = b.ask(&mut c, &format!("{what}?check=1"), body);
        assert!(code == 200 && answer.contains("true"), "{answer}");
        assert_eq!(b.router.preshared, before);
    }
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

/// A reader goes through the log from any place, and learns where the answer begins.
#[test]
fn the_log_comes_in_parts() {
    let mut b = Bench::new();
    let mut c = b.connect(READER).unwrap();
    for (from, at, body) in [(0, 100, "log text"), (104, 104, "text"), (500, 108, "")] {
        let request = format!("GET /logs?from={from} HTTP/1.1\r\n{HOST}\r\n");
        let answer = b.say(&mut c, request.as_bytes());
        let (head, got) = answer.split_once("\r\n\r\n").unwrap();
        assert!(
            head.lines().any(|l| l == format!("Log-Position: {at}")),
            "{head}"
        );
        assert_eq!(got, body);
    }
    assert_eq!(b.fails(&mut c, "GET /logs?from=x", b"").0, 400);
}

/// The same for a login, which is text and not base64.
#[test]
fn a_login_is_stored_and_never_repeated() {
    let mut b = Bench::new();
    let secret = "cm91dGVyOnBhc3N3b3Jk";
    let good = format!("Basic {secret}");
    let long = format!("Bearer {}", secret.repeat(10));
    let mut c = b.connect(ADMIN).unwrap();
    for (name, body) in [
        ("metrics_2", &good[..]),
        ("", &good),
        ("a/b", &good),
        (secret, &good),
        ("metrics-2", secret),
        ("metrics-2", "Basic "),
        ("metrics-2", &format!("Digest {secret}")),
        ("metrics-2", &format!("{good} x")),
        ("metrics-2", &format!("{good}\r\nX: y")),
        ("metrics-2", &format!("{good}\n\0")),
        ("metrics-2", &format!("{good}ä")),
        ("metrics-2", &long[..193]),
        ("metrics-2", &long),
    ] {
        let (code, why) = b.fails(&mut c, &format!("PUT /login/{name}"), body.as_bytes());
        assert!(code == 422 && why.contains("a login is"), "{body}: {why}");
        assert!(!why.contains(secret), "{why}");
        if !b.server.is_open(c.id) {
            c = b.connect(ADMIN).unwrap();
        }
    }
    let line = format!("{good}\n");
    assert_eq!(
        b.ask(&mut c, "PUT /login/metrics-2", line.as_bytes()).0,
        200
    );
    assert_eq!(b.router.logins[1].1, good.as_bytes());
    assert_eq!(
        b.ask(&mut c, "PUT /login/m-3", &long.as_bytes()[..192]).0,
        200
    );
    // The server for the log has one of its own.
    let text = format!(
        "{}\n[log]\nserver = \"10.1.0.10:9428\"\n[log.tls]\nname = \"logs.example.org\"\n\
         trust = {{ authority = \"isrg\" }}\nlogin = \"logs-1\"\n",
        example_with(&KEYS)
    );
    let needs = written(2, &text).0;
    let (code, why) = b.fails(&mut c, "PUT /config", &needs);
    assert!(code == 409 && why.contains("login logs-1, which"), "{why}");
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.ask(&mut c, "DELETE /login/metrics-1", b"").0, 200);
    let (code, why) = b.fails(&mut c, "PUT /config", &document(2).0);
    assert!(
        code == 409 && why.contains("login metrics-1, which"),
        "{why}"
    );
    assert_eq!((b.router.runs(), b.router.restored), (1, 0));
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.fails(&mut c, "POST /login/discard-damaged", b"").0, 409);
    assert_eq!(b.fails(&mut c, "GET /login/metrics-2", b"").0, 405);
    let (_, status) = b.ask(&mut c, "GET /status", b"");
    let log = b.router.lines.concat();
    assert!(!status.contains(secret) && !log.contains(secret));
    assert!(log.contains("laptop asks to store a login"));
}

#[test]
fn the_routers_own_keys_come_from_outside() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    let key = config::Key([5; 32]).to_string();
    for kind in ["tunnel", "router"] {
        let put = format!("PUT /{kind}-key/b-1");
        assert_eq!(b.fails(&mut c, &put, &key.as_bytes()[1..]).0, 422);
        c = b.connect(ADMIN).unwrap();
        for changed in [true, false] {
            let answer = b.ask(&mut c, &put, key.as_bytes());
            assert_eq!(answer, (200, format!("{{\n  \"changed\": {changed}\n}}")));
        }
        let mut reader = b.connect(READER).unwrap();
        assert_eq!(b.fails(&mut reader, &put, key.as_bytes()).0, 403);
    }
    assert_eq!(b.router.tunnel_keys[1].1, [5; 32]);
    let (_, status) = b.ask(&mut c, "GET /status", b"");
    let log = b.router.lines.concat();
    assert!(!status.contains(&key) && !log.contains(&key));
}

/// The router proves who it is with the key that the config names, also when a trial ends.
#[test]
fn the_routers_key_changes_with_the_config() {
    let mut b = Bench::new();
    b.router.router_keys[0].1 = vec![5; 32];
    let mut c = b.connect(ADMIN);
    assert!(c.is_some(), "the server has asked for the key only once");
    b.crash();
    assert!(b.connect(ADMIN).is_none(), "another key");
    b.router.router_keys[0].1 = vec![ROUTER; 32];
    b.crash();
    c = b.connect(ADMIN);
    // Under a trial with another one, whoever expects the old one does not confirm.
    let (new, _) = with_router_key(2, "b-1");
    b.router
        .router_keys
        .push(("b-1".try_into().unwrap(), vec![5; 32]));
    let mut c = c.unwrap();
    assert_eq!(b.ask(&mut c, "PUT /config", &new).0, 200);
    assert!(b.connect(ADMIN).is_none());
    assert_eq!(b.router.runs(), 2);
    let end = b.now + 700_000;
    b.poll(end);
    assert_eq!(b.router.runs(), 1);
    assert!(b.connect(ADMIN).is_some());
}

/// The example with another key for the admin interface.
fn with_router_key(generation: u32, name: &str) -> (Vec<u8>, HashText) {
    let text = example_with(&KEYS).replace("\"a-router-1\"", &format!("\"{name}\""));
    let config = toml::from_str(&text).unwrap();
    let mut out = vec![0; config::MAX_DOCUMENT];
    let len = config::Document::write(generation, &config, &text, &mut out).unwrap();
    out.truncate(len);
    let hash = HashText(*out.last_chunk().unwrap());
    (out, hash)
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
fn only_the_named_trial_is_taken_back() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    let revert = |n| format!("POST /config/revert?hash={}", document(n).1);
    let nothing = (409, "nothing is on trial".to_string());
    assert_eq!(b.fails(&mut c, &revert(2), b""), nothing);
    b.apply(&mut c, "");
    let (code, why) = b.fails(&mut c, &revert(3), b"");
    assert!(code == 409 && why.contains("different config"), "{why}");
    assert_eq!((b.router.runs(), b.router.restored), (2, 0));
    assert_eq!(b.ask(&mut c, &revert(2), b"").0, 200);
    assert_eq!((b.router.runs(), b.router.restored), (1, 1));
    assert_eq!(b.fails(&mut c, &revert(2), b""), nothing);
}

#[test]
fn the_image_that_waits_is_discarded_but_not_during_another_update() {
    let mut b = Bench::new();
    let mut c = b.connect(ADMIN).unwrap();
    assert_eq!(b.status(&mut c).role, Some(config::Role::Admin));
    let mut reader = b.connect(READER).unwrap();
    assert_eq!(b.status(&mut reader).role, Some(config::Role::Read));
    let (code, text) = b.ask(&mut c, "DELETE /image", b"");
    assert!(code == 200 && text.contains("\"changed\": true"), "{text}");
    let mut other = b.connect(ADMIN).unwrap();
    let begun = format!("PUT /image HTTP/1.1\r\n{HOST}Content-Length: 5000\r\n\r\n");
    b.say(&mut other, &[begun.as_bytes(), &[7; 512]].concat());
    assert!(b.fails(&mut c, "DELETE /image", b"").1.contains("busy"));
    assert_eq!(b.router.flash, ["discard", "begin false"]);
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
        ("Referer: https://10.1.0.1:443/", 403),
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
        ("10.99.0.2:443", 200),
        ("Router", 200),
        ("router.a.home.arpa:443", 200),
        ("evil.example", 421),
        ("10.1.0.10", 421),
        ("router:x", 421),
        ("router.", 421),
        ("[::1]:443", 421),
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

fn mac(n: u8) -> [u8; 6] {
    [2, 0, 0, 0, 0, n]
}

/// A host that was heard three seconds after the start.
fn report(n: u8, address: std::net::Ipv4Addr) -> hosts::Report {
    hosts::Report {
        mac: Some(mac(n)),
        address: Some(address),
        seen_secs: 3,
        up: [1, 2, 3, 4],
        down: [10, 20, 30, 40],
        rates: [5, 6],
        dropped: 0,
        tried: None,
    }
}

fn hosts_of(b: &mut Bench) -> Vec<Host> {
    let mut c = b.connect(READER).unwrap();
    let (code, text) = b.ask(&mut c, "GET /hosts", b"");
    b.server.disconnect(c.id);
    assert_eq!(code, 200);
    serde_json::from_str(&text).unwrap()
}

#[test]
fn hosts_are_listed_once_with_all_there_is_to_know() {
    let mut b = Bench::new();
    b.router.leases = 0;
    let nas = b.router.access().fixed[0].clone();
    let all = hosts_of(&mut b);
    assert_eq!((all.len(), all[0].mac), (1, Some(nas.mac)));
    assert_eq!((all[0].seen_secs_ago, all[0].traffic), (None, None));

    b.router.leases = 2; // for the same device, which was not heard
    b.router.hosts = vec![
        report(1, address(50)),
        hosts::Report {
            mac: Some(nas.mac.0),
            ..report(0, nas.address)
        },
        hosts::Report {
            mac: None,
            ..report(0, address(0))
        },
    ];
    let all = hosts_of(&mut b);
    assert_eq!(all.len(), 3 + 2);
    assert_eq!(all[0].address, Some(address(50)));
    assert_eq!((all[0].lease, &all[0].name), (None, &None));
    let traffic = all[0].traffic.unwrap();
    assert_eq!((traffic.up_per_second, traffic.down_per_second), (5, 6));
    let sides = Sides {
        internet: 10,
        router: 20,
        hub: 30,
        site: 40,
    };
    assert_eq!((traffic.down, traffic.down.total()), (sides, 100));
    assert_eq!(all[1].lease, Some(LeaseKind::Fixed));
    assert_eq!(all[1].name.as_deref(), Some(&*nas.name));
    assert_eq!(all[2].mac, None);
    assert_eq!(all[3].lease, Some(LeaseKind::Dynamic));
    assert_eq!(all[3].name.as_ref().unwrap().len(), 63);
}

/// The kernel goes on counting while the list is made.
#[test]
fn a_host_that_begins_to_talk_meanwhile_is_listed() {
    let mut b = Bench::new();
    b.router.leases = 0;
    let nas = b.router.access().fixed[0].clone();
    for looks in 0..4 {
        b.router.hosts = vec![hosts::Report {
            mac: Some(nas.mac.0),
            up: [u64::MAX >> 20; 4],
            down: [u64::MAX >> 20; 4],
            ..report(0, nas.address)
        }];
        b.router.silent_looks = looks * hosts::Census::HOSTS;
        let all = hosts_of(&mut b);
        assert_eq!((all.len(), all[0].mac), (1, Some(nas.mac)), "{looks}");
    }
}

#[test]
fn a_full_list_of_hosts_fits() {
    let mut b = Bench::new();
    b.router.hosts = (0..hosts::PLACES as u32)
        .map(|n| {
            let [_, _, high, low] = n.to_be_bytes();
            hosts::Report {
                mac: Some([2, 0, 0, 0, high, low]),
                up: [u64::MAX >> 20; 4],
                down: [u64::MAX >> 20; 4],
                ..report(0, address(0))
            }
        })
        .collect();
    assert!(hosts_of(&mut b).len() >= hosts::PLACES);
}

#[test]
fn a_host_is_blocked_and_unblocked() {
    let mut b = Bench::new();
    b.router.leases = 0;
    b.router.hosts = vec![report(1, address(50)), report(9, address(ADMIN))];
    let mut c = b.connect(ADMIN).unwrap();
    let ok = |stored| (200, format!("{{\n  \"stored\": {stored}\n}}"));
    let path = "/hosts/02:00:00:00:00:01/block";
    assert_eq!(
        b.ask(&mut c, &format!("PUT {path}?seconds=3600"), b""),
        ok(true)
    );
    b.router.hosts[0].dropped = 7;
    b.router.hosts[0].tried = Some(hosts::Tried {
        address: address(1),
        protocol: 17,
        port: 53,
    });
    let all = hosts_of(&mut b);
    let blocked = all[0].blocked.as_ref().unwrap();
    assert_eq!((&*blocked.by, blocked.seconds_left), ("laptop", Some(3600)));
    assert_eq!(blocked.dropped, 7);
    assert_eq!(blocked.last_try.as_deref(), Some("10.1.0.1 UDP port 53"));
    // For good, on a router with a broken disk.
    b.router.refuse_store = true;
    assert_eq!(b.ask(&mut c, &format!("PUT {path}"), b""), ok(false));
    assert_eq!(b.router.blocks[0].left, None);
    assert_eq!(b.ask(&mut c, &format!("DELETE {path}"), b""), ok(false));
    assert!(b.router.blocks.is_empty());
    assert_eq!(b.fails(&mut c, &format!("DELETE {path}"), b"").0, 404);
    let lines = b.router.lines.concat();
    for line in [
        "laptop asks to block a host",
        "02:00:00:00:00:01 is blocked for 3600 s",
        "02:00:00:00:00:01 is not blocked any more",
    ] {
        assert!(lines.contains(line), "{lines}");
    }
    // It has never been heard, and is listed all the same.
    b.ask(&mut c, "PUT /hosts/02:00:00:00:00:77/block", b"");
    let all = hosts_of(&mut b);
    let unheard = |h: &Host| h.blocked.is_some() && h.mac == Some(config::Mac(mac(0x77)));
    assert!(all.iter().any(unheard));
}

#[test]
fn mistakes_with_blocks_are_refused() {
    let mut b = Bench::new();
    let nas = b.router.access().fixed[0].clone();
    b.router.hosts = vec![report(1, address(50)), report(9, address(ADMIN))];
    let mut c = b.connect(ADMIN).unwrap();
    let own = "PUT /hosts/02:00:00:00:00:09/block";
    for (what, code, why) in [
        (own.into(), 409, "that you are using"),
        (format!("{own}?force=1"), 409, "that you are using"),
        (
            "PUT /hosts/ff:ff:ff:ff:ff:ff/block".into(),
            422,
            "address of the router",
        ),
        (
            "PUT /hosts/01:00:5e:00:00:01/block".into(),
            422,
            "address of the router",
        ),
        (
            "PUT /hosts/00:00:00:00:00:00/block?force=1".into(),
            422,
            "address of the router",
        ),
        ("PUT /hosts/tv/block".into(), 422, "address of the router"),
        (
            "PUT /hosts/02:00:00:00:00:01".into(),
            404,
            "no such resource",
        ),
        (
            "PUT /hosts/02:00:00:00:00:01/block?seconds=9".into(),
            422,
            "lasts 10 to",
        ),
        (
            "PUT /hosts/02:00:00:00:00:01/block?seconds=99999999".into(),
            422,
            "lasts 10 to",
        ),
        (
            "PUT /hosts/02:00:00:00:00:01/block?seconds=-1".into(),
            400,
            "understand",
        ),
        (
            "PUT /hosts/02:00:00:00:00:01/block?for=1h".into(),
            400,
            "understand",
        ),
        ("POST /hosts/02:00:00:00:00:01/block".into(), 405, "method"),
        (
            format!("PUT /hosts/{}/block", nas.mac),
            428,
            "which has a fixed",
        ),
    ] {
        let (found, text) = b.fails(&mut c, &what, b"");
        assert!(
            found == code && text.contains(why),
            "{what}: {found} {text}"
        );
    }
    assert!(b.router.blocks.is_empty());
    let forced = format!("PUT /hosts/{}/block?force=1", nas.mac);
    assert_eq!(b.ask(&mut c, &forced, b"").0, 200);

    // Somebody else takes the administrator's address. That does not protect him.
    b.router.hosts.push(report(7, address(ADMIN)));
    assert!(b.fails(&mut c, own, b"").1.contains("cannot tell"));
    let other = "PUT /hosts/02:00:00:00:00:07/block";
    assert!(b.fails(&mut c, other, b"").1.contains("cannot tell"));
    assert_eq!(b.ask(&mut c, &format!("{other}?force=1"), b"").0, 200);
    // Nobody knows where the administrator is.
    b.router.hosts.clear();
    assert!(b.fails(&mut c, own, b"").1.contains("cannot tell"));

    let mut reader = b.connect(READER).unwrap();
    for method in ["PUT", "DELETE"] {
        let what = format!("{method} /hosts/02:00:00:00:00:01/block");
        assert_eq!(b.fails(&mut reader, &what, b"").0, 403);
    }
}

/// Whoever comes through a tunnel cannot lock himself out.
#[test]
fn an_administrator_from_elsewhere_blocks_whom_he_likes() {
    let mut b = Bench::new();
    let id = b
        .server
        .connect(b.now, "10.99.0.5".parse().unwrap())
        .unwrap();
    let mut c = Client {
        id,
        tls: client(ADMIN),
        text: vec![],
        reboot: false,
    };
    assert!(b.exchange(&mut c));
    assert_eq!(
        b.ask(&mut c, "PUT /hosts/02:00:00:00:00:09/block", b"").0,
        200
    );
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
        ("/config/revert?hash=12", Refusal::NoHash),
        ("/config/revert?force=1", Refusal::Malformed),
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
