//! The real `omniactl` binary against a simulated router.

mod simulator;

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use simulator::{RATE, Simulator, wait_until};

const EXAMPLE: &str = include_str!("../../../crates/config/example.toml");

struct Bench {
    dir: tempfile::TempDir,
    router: Simulator,
    environment: Vec<(&'static str, String)>,
}

fn tool(arguments: &[&str], environment: &[(&str, String)]) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_omniactl"));
    command.args(arguments).envs(environment.iter().cloned());
    let output = command.output().unwrap();
    let text = [output.stdout, output.stderr].concat();
    (output.status.success(), String::from_utf8(text).unwrap())
}

fn good(arguments: &[&str]) -> String {
    let (ok, text) = tool(arguments, &[]);
    assert!(ok, "{arguments:?}: {text}");
    text.trim().to_string()
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        let admin = good(&["keygen", "admin", &path("admin")]);
        let signing = good(&["keygen", "signing", &path("signing")]);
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
        let router_key = noise::SecretKey::from_bytes(secret).public().0;
        let environment = vec![
            ("OMNIA_ROUTER", router.address.to_string()),
            ("OMNIA_ROUTER_KEY", config::Key(router_key).to_string()),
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
    wait_until(|| b.run(&["status"]).1.contains(generation));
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
    let old = config::Key([3; 32]).to_string();
    assert!(EXAMPLE.contains(&old));
    EXAMPLE.replace(&old, admin)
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

#[test]
fn a_preshared_key_is_replaced_by_one_with_another_name() {
    let b = Bench::new();
    let file = b.dir.path().join("psk");
    let path = file.to_str().unwrap();
    std::fs::write(&file, "not a key\n").unwrap();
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
    assert!(keys.contains(&("hub-2".into(), [5; 32])) && keys.len() == 2);
    b.fails(&["psk", "discard-damaged"], "not damaged");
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

    let good = b.good(&["config", "check", &b.config("43200", "3600")]);
    assert!(!good.contains("warning"), "{good}");
    let missing = b.config("wan = [\"192.168.100.0/24\"]", "");
    let text = b.good(&["config", "check", &missing]);
    assert!(text.contains("warning: private.wan is missing"), "{text}");

    let path = b.dir.path().join("admin");
    let mode = std::os::unix::fs::PermissionsExt::mode(&path.metadata().unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    b.fails(&["keygen", "admin", path.to_str().unwrap()], "exists");
}

#[test]
fn files_that_cannot_be_right_are_not_read() {
    let b = Bench::new();
    let path = |name: &str| b.dir.path().join(name).to_str().unwrap().to_string();
    let large = path("large");
    let file = std::fs::File::create(&large).unwrap();
    file.set_len(layout::SLOT_SIZE as u64 + 1).unwrap();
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
fn strangers_get_no_answer_and_readers_cannot_write() {
    let b = Bench::new();
    let key = b.dir.path().join("second").to_str().unwrap().to_string();
    let public = good(&["keygen", "admin", &key]);
    b.fails(&["--key", &key, "status"], "no answer");
    let wrong = config::Key([5; 32]).to_string();
    b.fails(&["--router-key", &wrong, "status"], "no answer");
    let tunnel = config::Key([7; 32]).to_string();
    assert!(b.good(&["keys"]).contains(&tunnel));

    let reader = format!(
        "[[admin.key]]\nname = \"reader\"\nrole = \"read\"\nkey = \"{public}\"\n\n[[admin.key]]"
    );
    let new = b.config("[[admin.key]]", &reader);
    b.good(&["config", "apply", &new]);
    b.good(&["--key", &key, "status"]);
    b.fails(&["--key", &key, "reboot"], "may only read");
    b.fails(&["--key", &key, "config", "apply", &new], "may only read");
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
    b.good(&["flash", "--allow-older", &older]);
    b.status_has("1.0.5 in slot A\n");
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
    image[30] ^= 1;
    std::fs::write(&path, &image).unwrap();
    b.fails(&["flash", &path], "not signed with a trusted key");
    image[30] ^= 1;
    image[600] ^= 1;
    std::fs::write(&path, &image).unwrap();
    b.fails(&["flash", &path], "damaged");
    b.router.power_cut();
    b.status_has("1.0.0 in slot A\n");
}
