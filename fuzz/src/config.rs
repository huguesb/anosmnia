//! Configs as an administrator writes them and as they are stored. What is accepted
//! can be stored, read again, and used by the kernel.
use std::sync::LazyLock;

use ::config::{Config, Document, MAX_DOCUMENT};
use router::Settings;
use sha2::{Digest, Sha256};

use crate::input::{Input, random};

const EXAMPLE: &str = include_str!("../../crates/config/example.toml");

/// The example, the owner's policy, and the example without a hub, with an endpoint for the
/// other site and a time server known by its key: each of schema 2 and 4, and what is new in 4.
static TEXTS: LazyLock<[String; 3]> = LazyLock::new(|| {
    let (before, rest) = EXAMPLE.split_once("[tunnel.hub]").unwrap();
    let (_, after) = rest.split_once("[tunnel.site]").unwrap();
    let key = format!("sha256//{}", ::config::Key([7; 32]));
    let alone = format!("{before}[tunnel.site]{after}")
        .replace(
            "dns = \"10.2.0.1\"\n",
            "dns = \"10.2.0.1\"\nendpoint = \"b.example.net:51900\"\n",
        )
        .replace(
            "authority = \"digicert\"",
            &format!("trust = {{ key = \"{key}\" }}"),
        );
    assert!(alone.contains("endpoint") && alone.contains("sha256//"));
    [
        EXAMPLE.into(),
        include_str!("../../crates/config/ingress.toml").into(),
        alone,
    ]
});

static DOCUMENTS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    let all = TEXTS
        .iter()
        .map(|t| write(&toml::from_str(t).unwrap(), t).unwrap());
    all.collect()
});

fn write(config: &Config, text: &str) -> Option<Vec<u8>> {
    let mut out = vec![0; MAX_DOCUMENT];
    let len = Document::write(7, config, text, &mut out).ok()?;
    out.truncate(len);
    Some(out)
}

/// The kernel takes what passed the check, or says no. It can always store the copy for an
/// older system, which must pass the check there.
fn use_it(document: &Document) {
    let config = &document.config;
    config.check().unwrap();
    let mut settings = Settings::NONE;
    let _ = settings.translate(config);
    let mut out = vec![0; MAX_DOCUMENT];
    let len = document.write_previous(&mut out).unwrap();
    let old = Document::parse(&out[..len]).unwrap();
    let _ = settings.translate(&old.config);
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let which = i.u8();
    let n = usize::from(which >> 4) % TEXTS.len();
    if which & 2 == 0 {
        // The stored form, with a hash that is right.
        let mut bytes = DOCUMENTS[n].clone();
        let body = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        while !i.is_empty() {
            let at = usize::from(i.u16()) % (20 + body);
            match which & 12 {
                0 => bytes[at] = i.u8(),
                4 => bytes[at] = bytes[at].wrapping_add(i.u8() % 5).wrapping_sub(2),
                _ => {
                    let from = usize::from(i.u16()) % (20 + body);
                    let len = i.below(32).min(20 + body - at.max(from));
                    bytes.copy_within(from..from + len, at);
                }
            }
        }
        let end = bytes.len() - 32;
        let hash = Sha256::digest(&bytes[..end]);
        bytes[end..].copy_from_slice(&hash);
        if let Ok(d) = Document::parse(&bytes) {
            use_it(&d);
            let again = write(&d.config, d.text).unwrap();
            assert_eq!(Document::parse(&again).unwrap().config, d.config);
        }
        return;
    }
    // The text, with parts moved, doubled, removed or made up.
    let mut lines: Vec<String> = TEXTS[n]
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && !l.is_empty())
        .map(str::to_owned)
        .collect();
    while !i.is_empty() {
        let count = lines.len().clamp(1, 256);
        let at = i.below(count);
        let Some(line) = lines.get_mut(at) else { break };
        match i.u8() % 6 {
            0 => {
                lines.remove(at);
            }
            1 => {
                let copy = line.clone();
                let to = i.below(count);
                lines.insert(to, copy);
            }
            2 | 3 => {
                // Another value of any kind.
                let values = [
                    "0",
                    "1",
                    "-1",
                    "65535",
                    "65536",
                    "4294967295",
                    "true",
                    "\"\"",
                    "[]",
                    "{}",
                    "\"0.0.0.0/0\"",
                    "\"10.1.0.1/24\"",
                    "\"255.255.255.255/32\"",
                    "\"10.1.0.255\"",
                    "\"192.0.2.1:0\"",
                    "\"a\"",
                    "\"ff:ff:ff:ff:ff:ff\"",
                    "\"0.0.0.0\"",
                    "\"10.99.0.0/16\"",
                    "\"10.2.0.1/8\"",
                    "1280",
                    "9000",
                    "[\"10.1.0.0/24\", \"10.1.0.0/24\"]",
                    "\"192.0.2.7:51900\"",
                    "\"b.example.net:1\"",
                    "\"10.2.0.1:51900\"",
                    "{ authority = \"isrg\" }",
                ];
                if let Some((name, _)) = line.split_once('=') {
                    *line = format!("{name}= {}", i.pick(&values));
                }
            }
            4 => {
                let mut bytes = std::mem::take(line).into_bytes();
                let at = i.below(bytes.len().clamp(1, 256));
                let c = b' ' + i.u8() % 95;
                match bytes.get_mut(at) {
                    Some(b) => *b = c,
                    None => bytes.push(c),
                }
                *line = String::from_utf8_lossy(&bytes).into_owned();
            }
            _ => {
                let len = i.below(100);
                *line = String::from_utf8_lossy(i.bytes(len)).into_owned();
            }
        }
    }
    let text = lines.join("\n");
    let Ok(config) = toml::from_str::<Config>(&text) else {
        return;
    };
    if config.check().is_ok()
        && let Some(bytes) = write(&config, &text)
    {
        let document = Document::parse(&bytes).unwrap();
        assert_eq!(document.config, config);
        use_it(&document);
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = random(100, 24);
    all.extend((0..16).map(|n| vec![n]));
    all
}
