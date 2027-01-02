//! The real `omniactl` binary against a simulated router.

mod simulator;

use std::io::{Read, Write};
use std::net::{Shutdown::Both, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use simulator::{RATE, Simulator, wait_until};

const EXAMPLE: &str = include_str!("../../../crates/config/example.toml");

struct Bench {
    dir: tempfile::TempDir,
    router: Simulator,
    environment: Vec<(&'static str, String)>,
}

fn run(arguments: &[&str], environment: &[(&str, String)]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_omniactl"));
    // Not the files of whoever runs the test.
    command.env("XDG_CONFIG_HOME", "/nonexistent");
    command.env("HOME", "/nonexistent");
    command.args(arguments).envs(environment.iter().cloned());
    command.output().unwrap()
}

fn tool(arguments: &[&str], environment: &[(&str, String)]) -> (bool, String) {
    let output = run(arguments, environment);
    let text = [output.stdout, output.stderr].concat();
    (output.status.success(), String::from_utf8(text).unwrap())
}

fn good(arguments: &[&str]) -> String {
    let (ok, text) = tool(arguments, &[]);
    assert!(ok, "{arguments:?}: {text}");
    text.trim().to_string()
}

/// Makes an SSH key without a passphrase. Returns its public line.
fn ssh_key(kind: &str, path: &str) -> String {
    let command = ["-q", "-N", "", "-C", "me@laptop", "-t", kind, "-f", path];
    let done = Command::new("ssh-keygen").args(command).status().unwrap();
    assert!(done.success());
    let line = std::fs::read_to_string(format!("{path}.pub")).unwrap();
    line.trim().into()
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        let admin = ssh_key("ed25519", &path("admin"));
        let signing = good(&["keygen", &path("signing")]);
        assert_eq!(good(&["pubkey", &path("signing")]), signing);

        let toml = config_text(&admin);
        std::fs::write(path("1.toml"), &toml).unwrap();
        let config: config::Config = toml::from_str(&toml).unwrap();
        let mut document = vec![0; config::MAX_DOCUMENT];
        let len = config::Document::write(1, &config, &toml, &mut document).unwrap();

        let trust = image::Trust {
            platform: image::platform("test").unwrap(),
            keys: [signing.parse::<config::Key>().unwrap().0, [0; 32]],
        };
        let mut bench_dir = Files {
            dir: dir.path().into(),
        };
        let image = std::fs::read(bench_dir.image("good", "1.0.0")).unwrap();
        let secret = [77; 32];
        let router = Simulator::start(secret, trust, &document[..len], &image);
        let router_key = tls::HostKeys::derive(&secret).pins().hybrid;
        let environment = vec![
            ("OMNIA_ROUTER", router.address.to_string()),
            ("OMNIA_ROUTER_KEY", router_key.to_string()),
            ("OMNIA_KEY", path("admin")),
            ("OMNIACTL_TEST_RATE", RATE.to_string()),
        ];
        Self {
            dir,
            router,
            environment,
        }
    }

    fn run(&self, arguments: &[&str]) -> (bool, String) {
        tool(arguments, &self.environment)
    }

    fn good(&self, arguments: &[&str]) -> String {
        let (ok, text) = self.run(arguments);
        assert!(ok, "{arguments:?}: {text}");
        text
    }

    fn fails(&self, arguments: &[&str], why: &str) {
        let (ok, text) = self.run(arguments);
        assert!(!ok && text.contains(why), "{arguments:?}: {text}");
    }

    /// The exit code, and what programs would read.
    fn json(&self, arguments: &[&str]) -> (i32, String) {
        let output = run(arguments, &self.environment);
        let text = String::from_utf8(output.stdout).unwrap();
        (output.status.code().unwrap(), text.trim().into())
    }

    /// The same, and what people would read.
    fn all(&self, arguments: &[&str]) -> (i32, String, String) {
        let output = run(arguments, &self.environment);
        let text = |bytes| String::from_utf8(bytes).unwrap().trim().to_string();
        let code = output.status.code().unwrap();
        (code, text(output.stdout), text(output.stderr))
    }

    fn code(&self, arguments: &[&str]) -> i32 {
        self.json(arguments).0
    }

    /// Writes a config that differs from the example, and returns its path.
    fn config(&self, from: &str, to: &str) -> String {
        let old = std::fs::read_to_string(self.dir.path().join("1.toml")).unwrap();
        let new = old.replacen(from, to, 1);
        assert_ne!(old, new);
        let path = self.dir.path().join("new.toml");
        std::fs::write(&path, new).unwrap();
        path.to_str().unwrap().into()
    }

    fn image(&self, kind: &str, version: &str) -> String {
        Files {
            dir: self.dir.path().into(),
        }
        .image(kind, version)
    }

    fn status_has(&self, text: &str) {
        let status = self.good(&["status"]);
        assert!(status.contains(text), "{text}: {status}");
    }
}

/// Waits until the router has given up on a config.
fn returns_to(b: &Bench, generation: &str) {
    wait_until(|| {
        let status = b.run(&["status"]).1;
        // During a trial it shows the old generation as well.
        status.contains(generation) && !status.contains("ON TRIAL")
    });
}

struct Files {
    dir: PathBuf,
}

impl Files {
    fn image(&mut self, kind: &str, version: &str) -> String {
        let path = |name: &str| self.dir.join(name).to_str().unwrap().to_string();
        std::fs::write(path("kernel"), kind.repeat(3000)).unwrap();
        let (key, kernel, image) = (path("signing"), path("kernel"), path("image"));
        good(&[
            "image",
            "sign",
            "--platform",
            "test",
            "--version",
            version,
            "--signing-key",
            &key,
            &kernel,
            &image,
        ]);
        image
    }
}

/// The example with our own key as its admin.
fn config_text(admin: &str) -> String {
    let old = EXAMPLE.split('"').find(|t| t.starts_with("ssh-ed25519"));
    EXAMPLE.replace(old.unwrap(), admin)
}

/// The router would only say that the server's certificate is from somebody else.
#[test]
fn a_ca_must_be_a_certificate() {
    let b = Bench::new();
    let der = [&[0x30, 0x82, 0, 200][..], &[0xaa; 200]].concat();
    let pem = |der: &[u8]| {
        let lines: Vec<_> = der.chunks(48).map(Base64::encode_string).collect();
        let text = lines.join("\n");
        format!(
            "ca = \"\"\"\n-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n\"\"\""
        )
    };
    let isrg = "authority = \"isrg\" }\n# Stored";
    let with = |der| b.config(isrg, &format!("{} }}\n# Stored", pem(der)));
    b.fails(&["config", "check", &with(&der)], "is not a certificate");
    let root = include_bytes!("../../../crates/webtls/roots/isrg-x2.der");
    b.good(&["config", "check", &with(root)]);
}

#[test]
fn a_config_is_applied_confirmed_and_read_back() {
    let b = Bench::new();
    b.status_has("generation 1\n");
    let new = b.config("lease_secs = 43200", "lease_secs = 3600 # shorter");
    let text = b.good(&["config", "apply", &new]);
    assert!(text.contains("confirmed: generation 2"), "{text}");
    b.router.power_cut();
    b.status_has("generation 2\n");
    let (_, text) = b.run(&["config", "get"]);
    assert!(
        text.contains("3600 # shorter") && !text.contains("does not match"),
        "{text}"
    );
    assert_eq!(b.good(&["logs"]).lines().count(), 700);
    // In many parts, none of which ends with a line.
    let all = b.good(&["logs", "--all"]);
    let (first, rest) = all.split_once('\n').unwrap();
    assert_eq!(first, "(1 KiB before this are gone)");
    assert_eq!(rest, "a line of log\n".repeat(700));
    let leases = b.good(&["leases"]);
    assert!(
        leases.contains("10.1.0.77       02:00:00:00:00:07   1000 s printer"),
        "{leases}"
    );
}

#[test]
fn what_is_in_place_already_stays() {
    let b = Bench::new();
    let same = b.dir.path().join("1.toml").to_str().unwrap().to_string();
    let apply = |more: &[&str]| b.json(&[&["config", "apply", "--json"], more].concat());
    let unchanged = |generation| {
        (
            0,
            format!("{{\"changed\":false,\"generation\":{generation}}}"),
        )
    };
    let changed = |generation| {
        (
            0,
            format!("{{\"changed\":true,\"generation\":{generation}}}"),
        )
    };
    assert_eq!(apply(&[&same]), unchanged(1));
    let new = b.config("lease_secs = 43200", "lease_secs = 3600");
    assert_eq!(apply(&["--check", &new]), changed(2));
    b.status_has("generation 1\n");
    assert_eq!(apply(&[&new]), changed(2));
    assert_eq!(apply(&[&new]), unchanged(2));
    // Only what the router would do counts, not how it is written.
    let text = std::fs::read_to_string(&new).unwrap();
    std::fs::write(&new, format!("# Made by hand\n{text}")).unwrap();
    assert_eq!(apply(&[&new]), unchanged(2));
    b.status_has("generation 2\n");

    // What the router would refuse is no change, and what comes later is mentioned.
    let stranger = b.dir.path().join("stranger").to_str().unwrap().to_string();
    let other = config_text(&ssh_key("ed25519", &stranger));
    std::fs::write(&new, other).unwrap();
    assert_eq!(b.code(&["config", "apply", "--check", &new]), 4);
    let later = b.config("\"hub-1\"", "\"hub-2\"");
    let (ok, text) = b.run(&["config", "apply", "--check", &later]);
    assert!(ok && text.contains("preshared key hub-2, which"), "{text}");
}

#[test]
fn secrets_say_whether_they_would_change() {
    let b = Bench::new();
    let path = |name: &str| b.dir.path().join(name).to_str().unwrap().to_string();
    let (psk, key) = (path("psk"), path("router"));
    std::fs::write(&psk, config::Key([5; 32]).to_string()).unwrap();
    allow(&psk, 0o600);
    ssh_key("ed25519", &key);
    let pin = good(&["router-key", "show", &key]);
    let curl = good(&["router-key", "show", "--curl", &key]);
    assert_ne!(curl, pin);
    let shown = good(&["router-key", "show", "--json", &key]);
    assert_eq!(
        shown,
        format!("{{\"curl\":\"{curl}\",\"public_key\":\"{pin}\"}}")
    );
    let answer = |changed| (0, format!("{{\"changed\":{changed}}}"));
    for (kind, file) in [
        (&["psk"][..], &psk),
        (&["login"], &psk),
        (&["router-key"], &key),
    ] {
        let run = |what: &str, more: &[&str]| {
            let user = ["--token"];
            let user = if kind == ["login"] && what == "add" {
                &user[..]
            } else {
                &[]
            };
            let (code, text) = b.json(&[kind, &[what, "x-2", "--json"], user, more].concat());
            (
                code,
                text.replace(&format!(",\"public_key\":\"{pin}\""), ""),
            )
        };
        assert_eq!(run("add", &[file, "--check"]), answer(true));
        assert_eq!(
            run("add", &[file, "--check"]),
            answer(true),
            "it did something"
        );
        assert_eq!(run("remove", &[]), answer(false));
        assert_eq!(run("add", &[file]), answer(true));
        assert_eq!(run("add", &[file, "--check"]), answer(false));
        assert_eq!(run("add", &[file]), answer(false));
        assert_eq!(run("remove", &["--check"]), answer(true));
        assert_eq!(run("remove", &[]), answer(true));
        assert_eq!(run("remove", &["--check"]), answer(false));
        assert_eq!(run("remove", &[]), answer(false));
    }
    assert_eq!(b.code(&["psk", "add", "hub-1", &psk, "--check"]), 4);
    let (code, keys) = b.json(&["keys", "--json"]);
    let tunnel = config::Key([7; 32]);
    let start = format!("{{\"admin\":\"{}\"", b.environment[1].1);
    assert!(code == 0 && keys.starts_with(&start), "{keys}");
    assert!(keys.contains(&format!("\"tunnel\":\"{tunnel}\"")), "{keys}");
}

#[test]
fn a_trial_begins_and_is_confirmed_in_steps() {
    let b = Bench::new();
    let new = b.config("lease_secs = 43200", "lease_secs = 3600");
    let begin = ["config", "try", "--json", "--seconds", "600", &new];
    let confirm = ["config", "confirm", "--json", &new];
    // Nothing was begun.
    assert_eq!(b.code(&confirm), 5);
    let on_trial = "{\"changed\":true,\"generation\":2,\"seconds\":600}";
    assert_eq!(b.json(&begin), (0, on_trial.into()));
    b.status_has("ON TRIAL");
    let (code, again) = b.json(&begin);
    let expected = "{\"changed\":false,\"generation\":2,\"seconds\":";
    assert!(code == 0 && again.starts_with(expected), "{again}");
    // Somebody else's config is neither taken nor confirmed.
    let mine = std::fs::read_to_string(&new).unwrap();
    std::fs::write(&new, mine.replace("3600", "7200")).unwrap();
    assert_eq!((b.code(&begin), b.code(&confirm)), (4, 4));
    std::fs::write(&new, mine).unwrap();
    let confirmed = |changed| (0, format!("{{\"changed\":{changed},\"generation\":2}}"));
    assert_eq!(b.json(&confirm), confirmed(true));
    assert_eq!(b.json(&confirm), confirmed(false));
    let unchanged = "{\"changed\":false,\"generation\":2}";
    assert_eq!(b.json(&begin), (0, unchanged.into()));
}

/// Passes on so many bytes of each connection in each direction, and then cuts it.
struct Wire {
    address: String,
    /// To the router, and from it.
    limits: Arc<[AtomicUsize; 2]>,
    /// The most that one connection has had.
    seen: Arc<[AtomicUsize; 2]>,
    /// Whether another connection gets through after one was cut.
    heals: Arc<AtomicBool>,
    cut: Arc<AtomicBool>,
}

impl Wire {
    fn new(router: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let wire = Self {
            address: listener.local_addr().unwrap().to_string(),
            limits: Arc::new([usize::MAX; 2].map(AtomicUsize::new)),
            seen: Arc::default(),
            heals: Arc::new(true.into()),
            cut: Arc::default(),
        };
        let (limits, seen) = (wire.limits.clone(), wire.seen.clone());
        let (heals, cut) = (wire.heals.clone(), wire.cut.clone());
        std::thread::spawn(move || {
            for client in listener.incoming().map(Result::unwrap) {
                if cut.load(SeqCst) && !heals.load(SeqCst) {
                    continue;
                }
                let router = TcpStream::connect(router).unwrap();
                let ends = [(&client, &router), (&router, &client)];
                for (n, (from, to)) in ends.into_iter().enumerate() {
                    let (mut from, mut to) = (from.try_clone().unwrap(), to.try_clone().unwrap());
                    let (limits, seen, cut) = (limits.clone(), seen.clone(), cut.clone());
                    std::thread::spawn(move || {
                        let (mut bytes, mut total) = ([0; 4096], 0);
                        while let Ok(count @ 1..) = from.read(&mut bytes) {
                            let left = limits[n].load(SeqCst) - total;
                            let sent = to.write_all(&bytes[..count.min(left)]);
                            total += count.min(left);
                            seen[n].fetch_max(total, SeqCst);
                            cut.fetch_or(count > left, SeqCst);
                            if count > left || sent.is_err() {
                                break;
                            }
                        }
                        let _ = (from.shutdown(Both), to.shutdown(Both));
                    });
                }
            }
        });
        wire
    }
}

#[test]
fn a_trial_is_only_reported_if_the_config_has_arrived() {
    let b = Bench::new();
    let new = b.config("lease_secs = 43200", "lease_secs = 3600");
    let wire = Wire::new(b.router.address);
    let begin = |more: &[&str]| {
        let before = ["--router", &wire.address, "config", "try", "--json", &new];
        let (code, out, text) = b.all(&[&before, more].concat());
        (code, out, text)
    };
    assert_eq!(begin(&["--check"]).0, 0);
    // What the questions before the upload need.
    let asked = [0, 1].map(|n| wire.seen[n].load(SeqCst));
    for more in [0, 1, 40, 200, 1000, 2000] {
        wire.limits[0].store(asked[0] + more, SeqCst);
        let (code, out, text) = begin(&[]);
        assert_eq!((code, &*out), (3, ""), "after {more} bytes: {text}");
        b.status_has("generation 1\n");
        assert!(!b.good(&["status"]).contains("ON TRIAL"));
    }
    // Now everything arrives, but not the answer. The next connection has it. The answers
    // before the upload may have grown since, as the status tells of more connections.
    wire.limits[0].store(usize::MAX, SeqCst);
    wire.seen[1].store(0, SeqCst);
    assert_eq!(begin(&["--check"]).0, 0);
    wire.limits[1].store(wire.seen[1].load(SeqCst) + 60, SeqCst);
    let (code, out, text) = begin(&[]);
    let on_trial = "{\"changed\":true,\"generation\":2,\"seconds\":120}";
    assert_eq!((code, &*out), (0, on_trial), "{text}");
    b.good(&["config", "revert", &new]);
    // The router cannot be reached any more, as when the change has cut the way to it.
    wire.heals.store(false, SeqCst);
    wire.cut.store(false, SeqCst);
    let (code, out, text) = begin(&[]);
    let sent = "{\"changed\":true,\"generation\":2,\"seconds\":120,\"answered\":false}";
    assert_eq!((code, &*out), (0, sent), "{text}");
    assert!(text.contains("has not answered since"), "{text}");
    b.good(&["config", "confirm", &new]);
}

#[test]
fn only_the_given_config_is_taken_back() {
    let b = Bench::new();
    let new = b.config("lease_secs = 43200", "lease_secs = 3600");
    let revert = ["config", "revert", "--json", &new];
    let done = |changed, generation| {
        let text = format!("{{\"changed\":{changed},\"generation\":{generation}}}");
        (0, text)
    };
    assert_eq!(b.json(&revert), done(false, 1));
    b.good(&["config", "try", &new]);
    assert_eq!(b.json(&revert), done(true, 1));
    assert!(!b.good(&["status"]).contains("ON TRIAL"));
    // Somebody else's stays, unless one says no name.
    b.good(&["config", "try", &new]);
    let mine = std::fs::read_to_string(&new).unwrap();
    std::fs::write(&new, mine.replace("3600", "7200")).unwrap();
    assert_eq!(b.code(&revert), 4);
    b.status_has("ON TRIAL");
    b.good(&["config", "revert"]);
    assert_eq!(b.code(&["config", "revert"]), 4);
    // One that is stored cannot be taken back.
    b.good(&["config", "apply", &new]);
    b.fails(&revert, "it is stored, as generation 2");
}

/// The hub tunnel of the simulated router is up whenever the config has one, and there is
/// no other site.
#[test]
fn a_trial_that_has_not_proven_itself_is_not_confirmed() {
    let b = Bench::new();
    let text = std::fs::read_to_string(b.dir.path().join("1.toml")).unwrap();
    let start = text.find("[tunnel]").unwrap();
    let end = text.find("[[firewall.set]]").unwrap();
    let bare = b.config(&text[start..end], "");
    assert_eq!(b.code(&["config", "try", &bare]), 0);
    assert_eq!(b.code(&["config", "confirm", &bare]), 6);
    // Whoever allows the loss can still say what he needs.
    let confirm = ["config", "confirm", "--allow-loss", &bare, "--needs"];
    assert_eq!(b.code(&[&confirm[..], &["hub"]].concat()), 6);
    b.status_has("ON TRIAL");
    b.good(&[&confirm[..], &["wan"]].concat());
    // Now the hub tunnel was down before, so nothing is lost.
    let new = std::fs::read_to_string(&bare)
        .unwrap()
        .replace("43200", "3600");
    std::fs::write(&bare, new).unwrap();
    assert_eq!(b.code(&["config", "try", "--seconds", "10", &bare]), 0);
    assert_eq!(b.code(&["config", "confirm", "--needs", "hub", &bare]), 6);
    returns_to(&b, "generation 2\n");
    assert_eq!(b.code(&["config", "confirm", &bare]), 5);
}

/// Routers in the user's file need only their names, and no other key is ever taken.
#[test]
fn known_routers() {
    let b = Bench::new();
    let folder = b.dir.path().join("omniactl");
    std::fs::create_dir(&folder).unwrap();
    let from = |name: &str| {
        let found = b.environment.iter().find(|(n, _)| *n == name);
        found.unwrap().1.clone()
    };
    let (address, pin, key) = (
        from("OMNIA_ROUTER"),
        from("OMNIA_ROUTER_KEY"),
        from("OMNIA_KEY"),
    );
    let wrong = tls::HostKeys::derive(&[5; 32]).pins().hybrid.to_string();
    let entry = |name: &str, address: &str, pin: &str| {
        format!("[router.{name}]\naddress = \"{address}\"\nrouter_key = \"{pin}\"\n")
    };
    let write = |text: String| std::fs::write(folder.join("routers.toml"), text).unwrap();
    // "imposter" is a router with another key than the one in the file.
    let list = [
        format!("key = \"{key}\"\n"),
        entry("alx", &address, &pin),
        entry(
            "imposter",
            &address.replace("127.0.0.1", "localhost"),
            &wrong,
        ),
    ];
    write(list.concat());

    let home = (
        "XDG_CONFIG_HOME",
        b.dir.path().to_str().unwrap().to_string(),
    );
    let code = |arguments: &[&str], more: &[(&'static str, &str)]| {
        let more = more.iter().map(|(n, v)| (*n, v.to_string()));
        let environment: Vec<_> = [home.clone()].into_iter().chain(more).collect();
        run(arguments, &environment).status.code().unwrap()
    };
    // By name, before or after the command, by address, or from the environment.
    assert_eq!(code(&["--router", "alx", "status"], &[]), 0);
    assert_eq!(code(&["status", "--router", "alx"], &[]), 0);
    assert_eq!(code(&["status", "--router", &address], &[]), 0);
    assert_eq!(code(&["status"], &[("OMNIA_ROUTER", "alx")]), 0);
    assert_eq!(code(&["status"], &[]), 2);
    assert_eq!(code(&["status", "--router", "imposter"], &[]), 3);
    assert_eq!(code(&["status", "--router", "stranger"], &[]), 2);
    assert_eq!(code(&["status", "--router", "127.0.0.1:9"], &[]), 2);

    // What is said on the command line counts most. A key in the environment belongs to
    // the router there, not to another one that the command line names.
    let with_key = ["status", "--router", "alx", "--router-key", &wrong];
    assert_eq!(code(&with_key, &[]), 3);
    let other = [
        ("OMNIA_ROUTER", "127.0.0.1:9"),
        ("OMNIA_ROUTER_KEY", &wrong),
    ];
    assert_eq!(code(&["status", "--router", "alx"], &other), 0);
    assert_eq!(code(&["--router", "alx", "status"], &other), 0);
    let pair = [("OMNIA_ROUTER", &*address), ("OMNIA_ROUTER_KEY", &wrong)];
    assert_eq!(code(&["status"], &pair), 3);

    // After a change of the router's key, the old one no longer does.
    let (_, keys) = tool(&["keys", "--router", "alx"], std::slice::from_ref(&home));
    assert!(keys.contains(&pin), "{keys}");
    let file = b.dir.path().join("router").to_str().unwrap().to_string();
    ssh_key("ed25519", &file);
    let new_pin = good(&["router-key", "show", &file]);
    b.good(&["router-key", "add", "b-1", &file]);
    let new = b.config("\"a-router-1\"", "\"b-1\"");
    let apply = [
        "config",
        "apply",
        "--router",
        "alx",
        "--new-router-key",
        &new_pin,
        &new,
    ];
    let (ok, text) = tool(&apply, std::slice::from_ref(&home));
    assert!(ok && text.contains(&format!("to {new_pin}")), "{text}");
    assert_eq!(code(&["status", "--router", "alx"], &[]), 3);
    write([list[0].clone(), entry("alx", &address, &new_pin)].concat());
    assert_eq!(code(&["status", "--router", "alx"], &[]), 0);

    // A file with a mistake is not taken for an empty one.
    write("router = 1".into());
    assert_eq!(code(&["status", "--router", "alx"], &[]), 2);
}

/// Without --key, those in ~/.ssh are tried, like ssh does.
#[test]
fn the_usual_ssh_keys() {
    let b = Bench::new();
    let folder = b.dir.path().join(".ssh");
    std::fs::create_dir(&folder).unwrap();
    let path = |name: &str| folder.join(name).to_str().unwrap().to_string();
    let mut environment = b.environment.clone();
    let admin = environment.iter().position(|(n, _)| *n == "OMNIA_KEY");
    let admin = environment.remove(admin.unwrap()).1;
    environment.push(("HOME", b.dir.path().to_str().unwrap().to_string()));
    let status = |environment: &[(&str, String)]| {
        let output = run(&["status"], environment);
        let text = String::from_utf8(output.stderr).unwrap();
        (output.status.code().unwrap(), text)
    };
    let (code, text) = status(&environment);
    assert!(code == 2 && text.contains("missing --key"), "{text}");

    // The router knows none of these.
    ssh_key("ed25519", &path("id_ed25519"));
    assert_eq!(status(&environment).0, 4);
    ssh_key("ecdsa", &path("id_ecdsa"));
    let (code, text) = status(&environment);
    assert!(
        code == 4 && text.contains("id_ed25519") && text.contains("id_ecdsa"),
        "{text}"
    );
    // The name says nothing about the kind.
    std::fs::copy(&admin, path("id_ecdsa")).unwrap();
    allow(&path("id_ecdsa"), 0o600);
    assert_eq!(status(&environment).0, 0);

    // One with a passphrase comes last, so nobody is asked without need. One that others
    // may read is left out, and that is said.
    std::fs::remove_file(path("id_ed25519")).unwrap();
    let locked = path("id_ed25519");
    let command = ["-q", "-N", "secret", "-t", "ed25519", "-f", &locked];
    std::fs::remove_file(path("id_ed25519.pub")).unwrap();
    assert!(
        Command::new("ssh-keygen")
            .args(command)
            .status()
            .unwrap()
            .success()
    );
    let (code, text) = status(&environment);
    assert!(code == 0 && text.is_empty(), "{text}");
    allow(&path("id_ed25519"), 0o644);
    let (code, text) = status(&environment);
    assert!(code == 0 && text.contains("others may read"), "{text}");

    // A key that somebody names is the only one.
    let stranger = path("stranger");
    ssh_key("ed25519", &stranger);
    environment.push(("OMNIA_KEY", stranger));
    assert_eq!(status(&environment).0, 4);
    environment.pop();
    environment[0].1 = "127.0.0.1:9".into();
    assert_eq!(status(&environment).0, 3);
}

#[test]
fn the_exit_code_says_what_went_wrong() {
    let b = Bench::new();
    let missing = b.dir.path().join("none").to_str().unwrap().to_string();
    let new = b.config("lease_secs = 43200", "lease_secs = 3600");
    for usage in [
        &["statsu"][..],
        &["--router-key", "sha256//x", "status"],
        &["--key", &missing, "status"],
        &["config", "apply", &missing],
        &["config", "check", &missing],
        &["psk", "add", "Hub", &missing],
        &["flash", &missing],
        &["flash", &new],
        &["lists", "push", &missing],
    ] {
        assert_eq!(b.code(usage), 2, "{usage:?}");
    }
    assert_eq!(run(&["status"], &[]).status.code(), Some(2));
    let wrong = tls::HostKeys::derive(&[5; 32]).pins().hybrid.to_string();
    assert_eq!(b.code(&["--router-key", &wrong, "status"]), 3);
    assert_eq!(b.code(&["--router", "127.0.0.1:9", "status"]), 3);
    let stranger = b.dir.path().join("stranger").to_str().unwrap().to_string();
    ssh_key("ed25519", &stranger);
    assert_eq!(b.code(&["--key", &stranger, "status"]), 4);
    assert_eq!(b.code(&["config", "revert"]), 4);
    let away = b.config("10.1.0.1/24", "10.1.0.2/24");
    assert_eq!(b.code(&["config", "apply", "--seconds", "10", &away]), 5);
}

#[test]
fn a_device_is_blocked_after_a_question() {
    let b = Bench::new();
    let list = b.good(&["hosts", "--split"]);
    for line in [
        "10.1.0.77       02:00:00:00:00:07 * printer              16m40s",
        "1.0k    1.5k    2.0M",
        "down internet 2.0M, other site 0, hub 3.0k, router 0",
    ] {
        assert!(list.contains(line), "{line}: {list}");
    }
    // Nobody answers the question.
    b.fails(&["block", "printer", "--for", "2h"], "nothing was changed");
    b.fails(&["block", "10.1.0.99", "--yes"], "no such host");
    let done = b.good(&["block", "printer", "--for", "2h", "--yes"]);
    assert!(
        done.contains("02:00:00:00:00:07 is blocked for 2h0m"),
        "{done}"
    );
    b.status_has("leases, 1 BLOCKED");
    let list = b.good(&["hosts"]);
    assert!(
        list.contains("BLOCKED for another 2h0m, 0s ago by laptop"),
        "{list}"
    );
    // This one has a fixed address in the config.
    let done = b.good(&["block", "nas", "--yes"]);
    assert!(
        done.contains("FIXED ADDRESS") && done.contains("for good"),
        "{done}"
    );
    b.fails(&["unblock", "10.1.0.78", "--yes"], "no such host");
    b.good(&["unblock", "02:00:00:00:00:07", "--yes"]);
    b.good(&["unblock", "nas", "--yes"]);
    assert!(!b.good(&["hosts"]).contains("BLOCKED"));
}

#[test]
fn a_device_is_found_by_what_it_does() {
    let b = Bench::new();
    let count = |arguments: &[&str]| b.good(arguments).matches("10.1.0.").count();
    assert!(count(&["hosts"]) > 1);
    assert_eq!(count(&["hosts", "--active"]), 1);
    let recent = b.good(&["hosts", "--recent"]);
    assert!(recent.contains("10.1.0.78") && !recent.contains("nas"));
    b.good(&["block", "nas", "--yes"]);
    assert!(b.good(&["hosts", "--recent", "1h"]).contains("BLOCKED"));

    let (code, text) = b.json(&["hosts", "--active", "--json"]);
    let hosts: Vec<admin::Host> = serde_json::from_str(&text).unwrap();
    assert_eq!((code, hosts.len()), (0, 2));
    assert!(hosts[0].traffic.unwrap().down_per_second == 1000 && hosts[1].blocked.is_some());

    for wrong in [
        &["hosts", "--active", "--recent"][..],
        &["hosts", "--watch", "--json"],
        &["hosts", "--recent", "10"],
    ] {
        assert_eq!(b.code(wrong), 2, "{wrong:?}");
    }
}

#[test]
fn devices_are_watched_over_one_connection() {
    let b = Bench::new();
    let before = b.router.shared.lock().unwrap().connections;
    let mut program = Command::new(env!("CARGO_BIN_EXE_omniactl"))
        .args(["hosts", "--watch", "--active"])
        .env("XDG_CONFIG_HOME", "/nonexistent")
        .env("HOME", "/nonexistent")
        .envs(b.environment.iter().cloned())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = program.stdout.take().unwrap();
    let mut text = String::new();
    while text.matches("10.1.0.78").count() < 5 {
        assert!(text.len() < 10_000, "{text}");
        let mut part = [0; 1000];
        let count = out.read(&mut part).unwrap();
        assert!(count > 0, "it ended: {text}");
        text += std::str::from_utf8(&part[..count]).unwrap();
    }
    assert!(!text.contains('\x1b'), "no terminal reads this: {text}");
    // Nobody reads any more, as with "head".
    drop(out);
    assert!(program.wait().unwrap().success());
    let count = b.router.shared.lock().unwrap().connections - before;
    assert_eq!(count, 1);
}

#[test]
fn a_config_that_cuts_off_the_admin_is_taken_back() {
    let b = Bench::new();
    let away = b.config("10.1.0.1/24", "10.1.0.2/24");
    b.fails(
        &["config", "apply", "--seconds", "10", &away],
        "to generation 1: ",
    );
    returns_to(&b, "generation 1\n");
    assert!(b.good(&["config", "get"]).contains("10.1.0.1/24"));
}

#[test]
fn a_config_that_breaks_the_hub_tunnel_needs_permission() {
    let b = Bench::new();
    let text = std::fs::read_to_string(b.dir.path().join("1.toml")).unwrap();
    let (start, end) = (
        text.find("[tunnel]").unwrap(),
        text.find("[[firewall.set]]").unwrap(),
    );
    let mut bare = text.clone();
    bare.replace_range(start..end, "");
    let bare = b.config(&text, &bare);
    b.fails(
        &["config", "apply", "--seconds", "10", &bare],
        "worked before the change but not now: hub",
    );
    returns_to(&b, "generation 1\n");
    b.good(&["config", "apply", "--allow-loss", &bare]);
    b.status_has("generation 2\n");
}

fn allow(path: &str, mode: u32) {
    let permissions = std::os::unix::fs::PermissionsExt::from_mode(mode);
    std::fs::set_permissions(path, permissions).unwrap();
}

#[test]
fn a_preshared_key_is_replaced_by_one_with_another_name() {
    let b = Bench::new();
    let file = b.dir.path().join("psk");
    let path = file.to_str().unwrap();
    std::fs::write(&file, "not a key\n").unwrap();
    allow(path, 0o640);
    b.fails(&["psk", "add", "hub-2", path], "others may read this key");
    allow(path, 0o600);
    b.fails(&["psk", "add", "hub-2", path], "not a preshared key");
    std::fs::write(&file, format!("{}\n", config::Key([5; 32]))).unwrap();
    b.fails(&["psk", "add", "hub-1", path], "under a new name");

    let new = b.config("\"hub-1\"", "\"hub-2\"");
    b.fails(&["config", "apply", &new], "preshared key hub-2, which");
    b.good(&["psk", "add", "hub-2", path]);
    b.status_has("hub-2 is not used");
    b.good(&["config", "apply", &new]);
    b.good(&["psk", "remove", "hub-1"]);
    let keys = b.router.shared.lock().unwrap().preshared.clone();
    assert!(keys.contains(&("hub-2".into(), vec![5; 32])) && keys.len() == 2);
    b.fails(&["psk", "discard-damaged"], "not damaged");
}

#[test]
fn a_login_is_a_user_with_a_password_or_a_token() {
    let b = Bench::new();
    let file = b.dir.path().join("secret");
    let path = file.to_str().unwrap();
    std::fs::write(&file, "pass word:1\nsecond line\n").unwrap();
    allow(path, 0o644);
    let user = ["login", "add", "metrics-2", "--user", "router", path];
    b.fails(&user, "others may read this key");
    allow(path, 0o600);
    b.fails(&["login", "add", "metrics-2", path], "--user");
    b.fails(&["login", "add", "m-2", "--token", path], "no spaces");
    b.fails(&["login", "add", "m-2", "--user", "a:b", path], "colon");
    b.fails(
        &["login", "add", "metrics-1", "--user", "a", path],
        "under a new name",
    );
    b.good(&user);
    b.status_has("telemetry uses metrics-1");
    b.status_has("metrics-2 is not used");
    std::fs::write(&file, "token-1\n").unwrap();
    b.good(&["login", "add", "metrics-3", "--token", path]);
    std::fs::write(&file, "x".repeat(200)).unwrap();
    b.fails(&["login", "add", "m-4", "--token", path], "no room");
    let new = b.config("\"metrics-1\"", "\"metrics-4\"");
    b.fails(&["config", "apply", &new], "login metrics-4, which");
    b.good(&["login", "remove", "metrics-1"]);
    b.fails(&["login", "discard-damaged"], "not damaged");
    // "router:pass word:1", by base64(1).
    let wanted = [
        (
            "metrics-2".into(),
            b"Basic cm91dGVyOnBhc3Mgd29yZDox".to_vec(),
        ),
        ("metrics-3".into(), b"Bearer token-1".to_vec()),
    ];
    assert_eq!(b.router.shared.lock().unwrap().logins, wanted);
}

#[test]
fn own_keys_come_from_outside_and_change_like_the_others() {
    let b = Bench::new();
    let path = |name: &str| b.dir.path().join(name).to_str().unwrap().to_string();
    // What "wg pubkey" says about the key further down, which only differs in the bits that
    // X25519 ignores.
    let (secret, public) = (
        "dwdtCnMYpX08FsFyUbJmRd9ML5LrwJkqwXf7pR25LCo=",
        "+KlTWi0v9gXo4UTVT071xiMTogVduyH93T/ZwpnrAV0=",
    );
    let file = path("tunnel");
    let another = "odfhur0NwDqarcCBtgCElD8/3NoUkHkjs3FHixJh32M=";
    std::fs::write(&file, another).unwrap();
    allow(&file, 0o600);
    b.fails(&["tunnel-key", "add", "b-1", &file], "is it a public one?");
    std::fs::write(&file, secret).unwrap();
    b.fails(
        &["tunnel-key", "add", "b-1", &file],
        "as \"wg genkey\" makes it",
    );
    std::fs::write(&file, "cAdtCnMYpX08FsFyUbJmRd9ML5LrwJkqwXf7pR25LGo=\n").unwrap();
    let add = ["tunnel-key", "add", "b-1", &file, "--json"];
    let changed = format!("{{\"changed\":true,\"public_key\":\"{public}\"}}");
    assert_eq!(b.json(&add), (0, changed.clone()));
    assert_eq!(b.json(&add), (0, changed.replace("true", "false")));
    b.fails(
        &["tunnel-key", "add", "a-tunnel-1", &file],
        "under a new name",
    );
    b.status_has("tunnel key b-1 is not used");
    let new = b.config("\"a-tunnel-1\"", "\"b-1\"");
    b.good(&["config", "apply", &new]);
    b.status_has("tunnel key a-tunnel-1 is not used");
    b.good(&["tunnel-key", "remove", "a-tunnel-1"]);
    let missing = b.config("\"a-tunnel-1\"", "\"c-1\"");
    b.fails(&["config", "apply", &missing], "tunnel key c-1, which");
    let new = b.config("\"a-tunnel-1\"", "\"b-1\"");

    let file = path("router");
    ssh_key("ed25519", &file);
    let pin = good(&["router-key", "show", &file]);
    assert!(b.good(&["router-key", "add", "b-1", &file]).contains(&pin));
    b.fails(
        &["router-key", "add", "a-router-1", &file],
        "under a new name",
    );
    let text = std::fs::read_to_string(&new).unwrap();
    std::fs::write(&new, text.replace("\"a-router-1\"", "\"b-1\"")).unwrap();
    // Whoever does not expect another key does not confirm it.
    b.fails(
        &["config", "apply", "--seconds", "10", &new],
        "not confirmed",
    );
    returns_to(&b, "generation 2\n");
    b.good(&["config", "apply", "--new-router-key", &pin, &new]);
    b.fails(&["status"], "key");
    let (ok, text) = b.run(&["status", "--router-key", &pin]);
    assert!(ok && text.contains("router key b-1\n"), "{text}");

    let locked = path("locked");
    let command = ["-q", "-N", "secret", "-t", "ed25519", "-f", &locked];
    Command::new("ssh-keygen").args(command).status().unwrap();
    b.fails(
        &["router-key", "add", "c", &locked],
        "must not have a passphrase",
    );
}

#[test]
fn a_power_cut_during_the_trial_returns_to_the_stored_config() {
    let b = Bench::new();
    let away = b.config("10.1.0.1/24", "10.1.0.2/24");
    let environment = b.environment.clone();
    let apply = std::thread::spawn(move || {
        tool(&["config", "apply", "--seconds", "60", &away], &environment)
    });
    b.router.wait_trial();
    b.router.power_cut();
    let (ok, text) = apply.join().unwrap();
    assert!(
        !ok && text.contains("already returned to generation 1"),
        "{text}"
    );
    b.status_has("generation 1\n");
}

#[test]
fn mistakes_are_found_before_anything_is_sent() {
    let b = Bench::new();
    let bad = b.config("9.9.9.9", "192.168.0.1");
    b.fails(
        &["config", "check", &bad],
        "dns.public number 3: must be a public address",
    );
    b.fails(&["config", "apply", &bad], "dns.public number 3");
    let bad = b.config("lease_secs", "lease_sec");
    b.fails(&["config", "check", &bad], "unknown field");
    // Only the router's packet path finds this one.
    let bad = b.config(
        "source = \"guests\"\nverdict = \"reject\"",
        "source = \"guests\"\nstate = \"established\"\nverdict = \"reject\"",
    );
    b.fails(
        &["config", "check", &bad],
        "established connections are always accepted",
    );
    b.fails(
        &["config", "apply", &bad],
        "established connections are always accepted",
    );

    let good = b.good(&["config", "check", &b.config("43200", "3600")]);
    assert!(!good.contains("warning"), "{good}");
    let missing = b.config("wan = [\"192.168.100.0/24\"]", "");
    let text = b.good(&["config", "check", &missing]);
    assert!(text.contains("warning: private.wan is missing"), "{text}");

    let path = b.dir.path().join("signing");
    let mode = std::os::unix::fs::PermissionsExt::mode(&path.metadata().unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    b.fails(&["keygen", path.to_str().unwrap()], "exists");
}

#[test]
fn a_signing_key_of_another_kind_is_named() {
    let b = Bench::new();
    let path = b.dir.path().join("old").to_str().unwrap().to_string();
    let secret = config::Key([7; 32]);
    let write = |text: String| {
        std::fs::write(&path, text).unwrap();
        allow(&path, 0o600);
    };
    write(format!("omnia-signing-secret {secret}\n"));
    b.fails(&["pubkey", &path], "before images had two signatures");
    // Half of a key.
    write(format!("omnia-signing-seeds {secret}\n"));
    b.fails(&["pubkey", &path], "not an omnia-signing-seeds");
    write(String::new());
    b.fails(&["pubkey", &path], "not an omnia-signing-seeds");
}

#[test]
fn files_that_cannot_be_right_are_not_read() {
    let b = Bench::new();
    let path = |name: &str| b.dir.path().join(name).to_str().unwrap().to_string();
    let large = path("large");
    let file = std::fs::File::create(&large).unwrap();
    file.set_len(layout::SLOT_SIZE as u64 + 1).unwrap();
    allow(&large, 0o600);
    // If this goes wrong, it must not take all memory of the machine.
    let run = |arguments: &[&str]| {
        let mut command = Command::new("sh");
        command.args(["-c", "ulimit -v 1000000; exec \"$@\"", "sh"]);
        command.arg(env!("CARGO_BIN_EXE_omniactl")).args(arguments);
        // Nobody answers there, so an attempt to connect fails in another way.
        let key = b.environment[1].1.clone();
        command.args(["--router", "127.0.0.1:9", "--router-key", &key]);
        let output = command.output().unwrap();
        assert!(!output.status.success());
        String::from_utf8(output.stderr).unwrap()
    };
    let (admin, signing) = (path("admin"), path("signing"));
    let key = good(&["pubkey", &signing]);
    for (name, why) in [
        ("/dev/zero", "not a regular file"),
        (b.dir.path().to_str().unwrap(), "not a regular file"),
        (&large, "too large"),
    ] {
        let sign = ["image", "sign", "--platform", "test", "--version", "1.0.0"];
        let check = ["image", "check", "--platform", "test", "--public-key", &key];
        for arguments in [
            vec!["flash", name, "--key", &admin],
            vec!["config", "check", name],
            vec!["config", "apply", name, "--key", &admin],
            vec!["pubkey", name],
            vec!["status", "--key", name],
            [&sign[..], &["--signing-key", &signing, name, &path("out")]].concat(),
            [&sign[..], &["--signing-key", name, &admin, &path("out")]].concat(),
            [&check[..], &[name]].concat(),
        ] {
            let text = run(&arguments);
            assert!(text.contains(why), "{arguments:?}: {text}");
        }
    }
    // One of the largest size is read.
    file.set_len(layout::SLOT_SIZE as u64).unwrap();
    let text = run(&["flash", &large, "--key", &admin]);
    assert!(!text.contains("too large"), "{text}");
}

#[test]
fn strangers_get_nothing_and_readers_cannot_write() {
    let b = Bench::new();
    let key = b.dir.path().join("second").to_str().unwrap().to_string();
    let public = ssh_key("ecdsa", &key);
    b.fails(&["--key", &key, "status"], "does not know your key");
    allow(&key, 0o604);
    b.fails(&["--key", &key, "status"], "others may read this key");
    allow(&key, 0o600);
    let wrong = tls::HostKeys::derive(&[5; 32]).pins().hybrid.to_string();
    let unexpected = "does not have the expected key";
    b.fails(&["--router-key", &wrong, "status"], unexpected);
    let tunnel = config::Key([7; 32]).to_string();
    assert!(b.good(&["keys"]).contains(&tunnel));

    let reader = format!(
        "[[admin.key]]\nname = \"monitor\"\nrole = \"read\"\nssh = \"{public}\"\n\n[[admin.key]]"
    );
    let new = b.config("[[admin.key]]", &reader);
    b.good(&["config", "apply", &new]);
    b.good(&["--key", &key, "status"]);
    b.fails(&["--key", &key, "reboot"], "does not have the role");
    let text = std::fs::read_to_string(&new).unwrap();
    std::fs::write(&new, text.replace("43200", "3600")).unwrap();
    b.fails(
        &["--key", &key, "config", "apply", &new],
        "does not have the role",
    );
}

/// The desktop gets a key beside the laptop's, and then the laptop's is removed.
/// "--check" says no where the router would.
#[test]
fn a_check_foresees_that_a_reader_is_refused() {
    let b = Bench::new();
    let path = |name: &str| b.dir.path().join(name).to_str().unwrap().to_string();
    let (key, first) = (path("reader"), "[[admin.key]]\n");
    let ssh = ssh_key("ed25519", &key);
    let reader =
        |role| format!("{first}name = \"reader\"\nssh = \"{ssh}\"\nrole = \"{role}\"\n\n{first}");
    b.good(&["config", "apply", &b.config(first, &reader("read"))]);
    let more = b.config(first, &reader("admin"));
    let image = b.image("next", "2.0.0");
    for what in [
        &["config", "apply", &more][..],
        &["config", "try", &more],
        &["flash", &image],
    ] {
        for look in [&["--check"][..], &[]] {
            let command = [&["--key", &key], what, look].concat();
            b.fails(&command, "does not have the role");
            assert_eq!(b.code(&command), 4);
        }
    }
    b.good(&["config", "apply", "--check", &more]);

    // The router's own key as that of the hub, which it can tell for the one in use.
    let hub = path("hub.toml");
    let text = std::fs::read_to_string(path("1.toml")).unwrap();
    let start = text.find("[tunnel.hub]").unwrap();
    let old = text[start..].split("key = \"").nth(1).unwrap();
    let old = old.split('"').next().unwrap();
    let own = config::Key([7; 32]).to_string();
    std::fs::write(&hub, text.replacen(old, &own, 1)).unwrap();
    b.fails(&["config", "apply", "--check", &hub], "is also the key");
}

#[test]
fn an_administrator_does_not_remove_himself_by_mistake() {
    let b = Bench::new();
    let desktop = b.dir.path().join("desktop").to_str().unwrap().to_string();
    let entry = format!(
        "[[admin.key]]\nname = \"desktop\"\nrole = \"admin\"\nssh = \"{}\"\n\n",
        ssh_key("ed25519", &desktop)
    );
    let both = b.config("[[admin.key]]", &(entry.clone() + "[[admin.key]]"));
    b.good(&["config", "apply", &both]);
    b.status_has("applied by laptop\n");
    let status = b.good(&["--key", &desktop, "status"]);
    assert!(
        status.contains("desktop (admin) from 127.0.0.1"),
        "{status}"
    );

    let old = std::fs::read_to_string(b.dir.path().join("1.toml")).unwrap();
    let start = old.find("[[admin.key]]").unwrap();
    let end = old.find("# Nothing else with a private").unwrap();
    let one = b.config(&old[start..end], &entry);
    b.fails(&["config", "apply", &one], "--confirm-with");
    b.status_has("generation 2\n");
    // A key that does not get in confirms nothing.
    let stranger = b.dir.path().join("stranger").to_str().unwrap().to_string();
    ssh_key("ed25519", &stranger);
    let apply = ["config", "apply", "--seconds", "10", &one, "--confirm-with"];
    b.fails(
        &[&apply[..], &[&stranger]].concat(),
        "does not know your key",
    );
    returns_to(&b, "generation 2\n");
    b.good(&[&apply[..], &[&desktop]].concat());
    b.fails(&["status"], "does not know your key");
    let status = b.good(&["--key", &desktop, "status"]);
    assert!(status.contains("generation 3\n") && status.contains("applied by laptop"));
}

#[test]
fn a_good_image_is_installed_and_confirmed() {
    let b = Bench::new();
    let image = b.image("good", "1.1.0");
    let text = b.good(&["flash", &image]);
    assert!(
        text.contains("confirmed: version 1.1.0 runs from slot B"),
        "{text}"
    );
    for _ in 0..5 {
        b.router.power_cut();
    }
    b.status_has("1.1.0 in slot B\n");

    let older = b.image("good", "1.0.5");
    b.fails(&["flash", &older], "older than the running system");
    b.status_has("1.1.0 in slot B\n");
    assert_eq!(b.code(&["flash", "--check", &older]), 4);
    let flash = ["flash", "--json", "--allow-older", &older];
    let answer = |changed| {
        (
            0,
            format!("{{\"changed\":{changed},\"version\":\"1.0.5\"}}"),
        )
    };
    assert_eq!(b.json(&[&flash[..], &["--check"]].concat()), answer(true));
    b.status_has("1.1.0 in slot B\n");
    assert_eq!(b.json(&flash), answer(true));
    let starts = b.router.started().len();
    assert_eq!(b.json(&flash), answer(false));
    // Another one that has the same version.
    b.image("more", "1.0.5");
    assert_eq!(b.json(&[&flash[..], &["--check"]].concat()), answer(true));
    assert_eq!(b.router.started().len(), starts);
    b.status_has("1.0.5 in slot A\n");
}

/// "flash" was interrupted before the restart, or somebody has used curl.
#[test]
fn an_image_that_waits_for_a_restart_is_seen_and_handled() {
    let b = Bench::new();
    let copy = |name: &str, version: &str| {
        let path = b.dir.path().join(format!("{name}.img"));
        std::fs::copy(b.image(name, version), &path).unwrap();
        path.to_str().unwrap().to_string()
    };
    let (old, new) = (copy("good", "1.0.0"), copy("next", "2.0.0"));
    let flash = |more: &[&str]| b.json(&[&["flash", "--json"], more].concat());
    let done = |changed, version| {
        let text = format!("{{\"changed\":{changed},\"version\":\"{version}\"}}");
        (0, text)
    };
    assert_eq!(flash(&[&old]), done(false, "1.0.0"));

    // Whoever wants the running one does not get the other at the next restart.
    b.router.prepare(&std::fs::read(&new).unwrap());
    b.status_has("2.0.0 in slot B IS TRIED AT THE NEXT RESTART");
    assert_eq!(flash(&["--check", &old]), done(true, "1.0.0"));
    b.status_has("AT THE NEXT RESTART");
    assert_eq!(flash(&[&old]), done(true, "1.0.0"));
    assert_eq!(flash(&["--check", &old]), done(false, "1.0.0"));
    assert_eq!(flash(&[&old]), done(false, "1.0.0"));
    b.router.power_cut();
    b.status_has("1.0.0 in slot A\n");

    // Whoever wants the other gets it, without sending it again.
    b.router.prepare(&std::fs::read(&new).unwrap());
    assert_eq!(flash(&["--check", &new]), done(true, "2.0.0"));
    let text = b.good(&["flash", &new]);
    assert!(text.contains("written and checked already"), "{text}");
    b.status_has("2.0.0 in slot B\n");
    b.fails(&["flash", "--check", &old], "older than the running system");
}

#[test]
fn a_hanging_image_is_left_after_one_try() {
    let b = Bench::new();
    let image = b.image("hang", "1.1.0");
    // The restart is only visible once the uptime falls behind.
    std::thread::sleep(Duration::from_secs(4) / RATE);
    b.fails(
        &["flash", &image],
        "the old one is back (last reset: watchdog)",
    );
    b.status_has("1.0.0 in slot A\n");
    assert_eq!(b.router.started(), ["good", "hang", "good"]);
}

#[test]
fn an_image_that_breaks_the_hub_tunnel_is_not_confirmed() {
    let b = Bench::new();
    let image = b.image("lame", "1.1.0");
    b.fails(&["flash", "--wait", "10", &image], "not now: hub");
    b.status_has("1.1.0 in slot B, ON TRIAL");
    let new = b.config("43200", "3600");
    b.fails(&["config", "apply", &new], "confirm it first");
    b.router.skip(Duration::from_secs(600));
    b.status_has("1.0.0 in slot A\n");
}

#[test]
fn only_images_with_a_good_signature_are_accepted() {
    let b = Bench::new();
    let path = b.image("good", "1.1.0");
    let key = good(&["pubkey", b.dir.path().join("signing").to_str().unwrap()]);
    let check = |key: &str| {
        tool(
            &[
                "image",
                "check",
                "--platform",
                "test",
                "--public-key",
                key,
                &path,
            ],
            &[],
        )
    };
    assert!(check(&key).1.contains("good: test 1.1.0, 12000 bytes"));
    assert!(!check(&config::Key([8; 32]).to_string()).0);

    let mut image = std::fs::read(&path).unwrap();
    // In what both signatures cover, and in the second one.
    for at in [30, 3000] {
        image[at] ^= 1;
        std::fs::write(&path, &image).unwrap();
        b.fails(&["flash", &path], "not signed with a trusted key");
        assert!(!check(&key).0);
        image[at] ^= 1;
    }
    image[image::HEADER + 100] ^= 1;
    std::fs::write(&path, &image).unwrap();
    b.fails(&["flash", &path], "damaged");
    b.router.power_cut();
    b.status_has("1.0.0 in slot A\n");
}

/// As OpenSSH 10.6 makes them, with and without a passphrase.
#[test]
fn a_hybrid_ssh_key_logs_in() {
    let b = Bench::new();
    let path = |name: &str| b.dir.path().join(name).to_str().unwrap().to_string();
    let (key, stranger) = (path("hybrid"), path("stranger"));
    let line = ssh_key("mldsa44-ed25519", &key);
    ssh_key("mldsa44-ed25519", &stranger);
    b.fails(&["status", "--key", &key], "does not know your key");
    let new = b.config(
        "[[admin.key]]",
        &format!(
            "[[admin.key]]\nname = \"pq\"\nssh = \"{line}\"\nrole = \"admin\"\n\n[[admin.key]]"
        ),
    );
    b.good(&[
        "config",
        "apply",
        "--key",
        &path("admin"),
        "--confirm-with",
        &key,
        &new,
    ]);
    let status = b.good(&["status", "--key", &key]);
    assert!(status.contains("pq (admin)"), "{status}");
    b.fails(&["status", "--key", &stranger], "does not know your key");
    b.fails(
        &["curl-key", &path("no-curl"), "--key", &key],
        "cannot use a hybrid key",
    );
    // The two halves are not keys of their own.
    assert!(!std::path::Path::new(&path("no-curl")).exists());
}

/// With the real curl, if it can do this.
#[test]
fn curl_works_with_a_copy_of_the_key() {
    let b = Bench::new();
    let path = |name: &str| b.dir.path().join(name).to_str().unwrap().to_string();
    let folder = path("curl");
    let text = b.good(&["curl-key", &folder]);
    assert!(text.contains("second copy of your SSH key"), "{text}");
    for file in ["", "/omnia.key", "/omnia.crt"] {
        let about = std::fs::metadata(folder.clone() + file).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&about.permissions());
        assert_eq!(mode & 0o077, 0, "{file}");
    }
    b.fails(&["curl-key", &folder], "exists");
    let open = path("open");
    std::fs::create_dir(&open).unwrap();
    let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o777);
    std::fs::set_permissions(&open, permissions).unwrap();
    b.fails(&["curl-key", &open], "others can write");
    assert_eq!(std::fs::read_dir(&open).unwrap().count(), 0);
    if text.contains("will not work here") {
        return;
    }

    let command = text.lines().find(|l| l.starts_with("curl ")).unwrap();
    let keys = b.good(&["keys"]);
    let pin = keys.lines().find_map(|l| l.strip_prefix("curl    "));
    let command = command.replace("sha256//ROUTER-KEY-FOR-CURL", pin.unwrap());
    let (command, url) = command.rsplit_once(' ').unwrap();
    let url = url.strip_suffix("/status").unwrap();
    let curl = |more: &str| {
        let command = format!("{command} -sS -H 'Host: router' {more}");
        let output = Command::new("sh").args(["-c", &command]).output().unwrap();
        String::from_utf8([output.stdout, output.stderr].concat()).unwrap()
    };
    let status = curl(&format!("{url}/status"));
    assert!(status.contains("\"generation\": 1"), "{status}");
    // The document that is made for it is the one that the router takes.
    let new = b.config("lease_secs = 43200", "lease_secs = 3600");
    let packed = path("packed");
    let pack = format!(
        "{} config pack --generation 2 {new} > {packed}",
        env!("CARGO_BIN_EXE_omniactl")
    );
    assert!(
        Command::new("sh")
            .args(["-c", &pack])
            .status()
            .unwrap()
            .success()
    );
    let answer = curl(&format!("-T {packed} {url}/config"));
    let hash = answer.split("\"hash\": \"").nth(1).expect(&answer);
    let confirm = format!("{url}/config/confirm?hash={}", &hash[..64]);
    assert_eq!(curl(&format!("-X POST '{confirm}'")), "{}\n");
    b.status_has("generation 2\n");

    let certificate = b.good(&["certificate"]);
    assert!(
        certificate.starts_with("-----BEGIN CERTIFICATE-----\nMII"),
        "{certificate}"
    );
}

/// A file with one name, as "lists make" writes it.
fn lists_file(b: &Bench, name: &str, made: u64) -> String {
    let mut categories = [lists::Category::default(); lists::CATEGORIES];
    categories[0] = lists::Category::new("ads").unwrap();
    let names = [(lists::build::wire("ads.example").unwrap(), 1)];
    let ranges = lists::build::ranges(&[(0xc000_0200, 0xc000_02ff, 1)], &[]);
    let salt = || lists::Salt([(); 2].map(|()| getrandom::u64().unwrap()));
    let file = lists::build::file(made, categories, &names, &ranges, salt).unwrap();
    let path = b.dir.path().join(name);
    std::fs::write(&path, file).unwrap();
    path.to_str().unwrap().into()
}

#[test]
fn lists_are_pushed_asked_and_switched_off() {
    let b = Bench::new();
    b.status_has("lists      none");
    assert!(
        b.good(&["lists", "ask", "ads.example"])
            .contains("is not listed")
    );
    let file = lists_file(&b, "lists", 1_797_000_000);
    let said = b.good(&["lists", "push", &file]);
    assert!(
        said.contains("uses them") && said.contains("stored"),
        "{said}"
    );
    b.status_has("lists      1 names and ");

    // The router would refuse these.
    let unusual = lists_file(&b, "unusual", 1);
    b.fails(&["lists", "push", &unusual], "--force");
    std::fs::write(b.dir.path().join("lists"), [7; 5000]).unwrap();
    b.fails(&["lists", "push", &file], "not a file with blocklists");

    let ask = |what: &str| b.good(&["lists", "ask", what]);
    assert!(ask("x.ads.example").contains("is blocked as ads"));
    assert!(ask("192.0.2.9").contains("is blocked as ads"));
    assert!(ask("192.0.3.9").contains("is not listed"));
    b.fails(&["lists", "ask", "a b"], "refused");

    let off = b.good(&["lists", "off", "ads", "--for", "2h"]);
    assert!(
        off.contains("ads: 1 names, 256 addresses, NOT BLOCKED for 2h0m"),
        "{off}"
    );
    assert!(ask("ads.example").contains("is not blocked now"));
    b.fails(&["lists", "off", "none"], "no such category");
    assert!(b.good(&["lists", "on"]).contains("addresses, blocked"));
    assert!(b.good(&["lists", "status", "--json"]).contains("\"ads\""));
}
