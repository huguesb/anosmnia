//! `omniactl lists` with sources that work, fail and change. A script takes the place of
//! curl: it gives out files from a folder.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime};

struct Bench(tempfile::TempDir);

const PLAN: &str = r#"
cache = "copies"
public_suffixes = "suffixes"

[[category]]
name = "ads"
names = ["https://lists.example/ads"]
block = ["own.example", "github.io", "192.0.2.7"]

[[category]]
name = "malware"
names = ["https://lists.example/bad"]
addresses = ["networks"]
"#;

impl Bench {
    fn new() -> Self {
        let bench = Self(tempfile::tempdir().unwrap());
        fs::create_dir(bench.path("web")).unwrap();
        let curl = "#!/bin/sh\n[ \"$1\" = -q ] || exit 9\nwhile [ $# -gt 1 ]; do\n\
            case \"$1\" in --output) to=\"$2\";; --url) url=\"$2\";; esac; shift\ndone\n\
            cp \"${0%/*}/web/${url##*/}\" \"$to\" 2>/dev/null || { echo no such page >&2; exit 22; }\n";
        // Another process makes the file that runs. Had we written it, a child that another
        // test starts just then could still hold it open, and Linux would not run it.
        bench.write("curl.sh", curl);
        let made = Command::new("install")
            .args(["-m", "755"])
            .args([bench.path("curl.sh"), bench.path("curl")])
            .status();
        assert!(made.unwrap().success());
        bench.write("sources.toml", PLAN);
        bench.write("suffixes", "com\nuk\nco.uk\ngithub.io\n");
        bench.write(
            "web/ads",
            "ads.example\nwww.ads.example\nco.uk\nboth.example\n",
        );
        bench.write(
            "web/bad",
            "0.0.0.0 both.example\n0.0.0.0 bad.www.ads.example\n",
        );
        bench.write(
            "networks",
            "203.0.113.0/24\n203.0.113.9\n10.0.0.0/8\n198.18.0.1\n128.0.0.0/2\n",
        );
        bench
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.path(name), text).unwrap();
    }

    fn run(&self, command: &str, more: &[&str]) -> (bool, String) {
        let path = std::env::var("PATH").unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_omniactl"))
            .args(["lists", command])
            .args(more)
            .current_dir(self.0.path())
            .env("PATH", format!("{}:{path}", self.0.path().display()))
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        (output.status.success(), String::from_utf8(text).unwrap())
    }

    fn make(&self, more: &[&str]) -> String {
        let (ok, text) = self.run("make", &[&["sources.toml", "out"], more].concat());
        assert!(ok, "{text}");
        text
    }

    fn fails(&self, command: &str, more: &[&str], why: &str) {
        let (ok, text) = self.run(command, more);
        assert!(!ok && text.contains(why), "{command} {more:?}: {text}");
    }
}

#[test]
fn merges_all_sources() {
    let b = Bench::new();
    let text = b.make(&[]);
    // www.ads.example is below another one, and the malware below it is not.
    for part in [
        "out: 5 names,",
        "ads: 4 names, 1 addresses",
        "malware: 2 names, 256 addresses",
        "1 names are not blocked",
        "co.uk",
        "128.0.0.0 to 191.255.255.255 is too wide",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(b.run("check", &["out"]).0);

    let why = |what: &str| b.run("why", &["sources.toml", what]).1;
    let both = why("x.Both.example.");
    assert!(
        both.contains("ads: both.example, in https://lists.example/ads"),
        "{both}"
    );
    assert!(
        both.contains("malware: both.example, in https://lists.example/bad"),
        "{both}"
    );
    assert!(why("me.github.io").contains("ads: github.io, in your own entries"));
    assert!(why("203.0.113.9").contains("malware: 203.0.113.0 to 203.0.113.255, in networks"));
    assert!(why("198.18.0.1").contains("never blocked"));
    for other in [
        "shop.co.uk",
        "example",
        "ds.example",
        "130.0.0.1",
        "203.0.114.0",
    ] {
        assert!(why(other).contains("is not listed"), "{other}");
    }
}

#[test]
fn a_bad_source_does_not_stop_the_others() {
    let b = Bench::new();
    b.make(&[]);
    // Three weeks later, one is gone, and the other gets a new name.
    let copies = fs::read_dir(b.path("copies")).unwrap();
    let weeks = Duration::from_secs(21 * 86400);
    for copy in copies.map(|c| c.unwrap().path()) {
        let file = fs::File::options().write(true).open(copy).unwrap();
        file.set_modified(SystemTime::now() - weeks).unwrap();
    }
    b.write("web/ads", "ads.example\nboth.example\nnew.example\n");
    fs::remove_file(b.path("web/bad")).unwrap();
    let text = b.make(&[]);
    assert!(
        text.contains("no such page") && text.contains("THE LAST COPY IS USED"),
        "{text}"
    );
    assert!(
        text.contains("out: 6 names") && text.contains("21d0h old"),
        "{text}"
    );
    // So is one that is no list any more.
    b.write("web/bad", "<html>\n<p>Moved\n");
    assert!(b.make(&[]).contains("no list of the right kind"));
    b.write("web/bad", "0.0.0.0 both.example\n");
    let text = b.make(&[]);
    // How many seconds old depends on how busy this machine is.
    assert!(
        !text.contains("THE LAST COPY IS USED") && !text.contains("d0h old"),
        "{text}"
    );
}

#[test]
fn a_very_different_size_needs_a_second_word() {
    let b = Bench::new();
    let many = |n: usize| {
        (0..n)
            .map(|n| format!("n{n}.example\n"))
            .collect::<String>()
    };
    b.write("web/ads", &many(3000));
    b.make(&[]);
    b.write("web/ads", &many(1400));
    let text = b.make(&[]);
    assert!(
        text.contains("it had 3000 entries and now has 1400"),
        "{text}"
    );
    assert!(text.contains("ads: 3002 names"), "{text}");
    let text = b.make(&["--accept-changes"]);
    assert!(text.contains("ads: 1402 names"), "{text}");
}

#[test]
fn what_is_wrong_leaves_the_old_file() {
    let b = Bench::new();
    b.make(&[]);
    let before = fs::read(b.path("out")).unwrap();
    let plan = |from: &str, to: &str| {
        assert!(PLAN.contains(from));
        b.write("sources.toml", &PLAN.replacen(from, to, 1));
    };
    let make = ["sources.toml", "out"];
    for (from, to, why) in [
        (
            "https://lists.example/ads",
            "http://lists.example/ads",
            "only https://",
        ),
        (
            "https://lists.example/ads",
            "https://lists.example/none",
            "there is no older copy",
        ),
        ("own.example", "example", "cannot block"),
        ("\"malware\"", "\"ads\"", "is there twice"),
        ("\"malware\"", "\"Mal\"", "lower-case"),
        ("cache", "cash", "unknown field"),
        ("\"suffixes\"", "\"networks\"", "not the public suffix list"),
    ] {
        plan(from, to);
        b.fails("make", &make, why);
    }
    assert!(fs::read(b.path("out")).unwrap() == before);
    let mut damaged = before;
    damaged[9000] ^= 1;
    fs::write(b.path("damaged"), &damaged).unwrap();
    b.fails("check", &["damaged"], "damaged: Hash");
    fs::write(b.path("damaged"), &damaged[..9000]).unwrap();
    b.fails("check", &["damaged"], "not a file with blocklists");
}
