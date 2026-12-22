use base64ct::{Base64, Encoding};

use super::*;

const EXAMPLE: &str = include_str!("../example.toml");

fn example() -> Config {
    toml::from_str(EXAMPLE).unwrap()
}

fn document(config: &Config) -> Vec<u8> {
    let mut out = vec![0; MAX_DOCUMENT];
    let len = Document::write(7, config, EXAMPLE, &mut out).unwrap();
    out.truncate(len);
    out
}

/// Replaces the hash at the end, as an attacker with a valid key could.
fn rehash(bytes: &mut [u8]) {
    let (signed, hash) = bytes.split_last_chunk_mut::<HASH>().unwrap();
    hash.copy_from_slice(&Sha256::digest(signed));
}

#[test]
fn a_document_survives_the_trip() {
    let bytes = document(&example());
    let read = Document::parse(&bytes).unwrap();
    assert_eq!(read.generation, 7);
    assert_eq!(read.config, example());
    assert_eq!(read.text, EXAMPLE);
}

#[test]
fn damaged_documents_are_refused_without_panic() {
    let good = document(&example());
    for len in 0..good.len() {
        assert!(Document::parse(&good[..len]).is_err());
    }
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0x10;
        assert!(Document::parse(&bad).is_err(), "byte {i}");
    }
}

#[test]
fn hostile_binary_parts_never_panic() {
    let good = document(&example());
    let body = good.len() - EXAMPLE.len() - HASH;
    let mut accepted = 0;
    for i in 0..body {
        for v in [0, 1, 0x7f, 0x80, 0xff, good[i] ^ 1] {
            let mut bad = good.clone();
            bad[i] = v;
            rehash(&mut bad);
            accepted += u32::from(Document::parse(&bad).is_ok());
        }
    }
    assert!(accepted > 0); // some changes, such as a letter in a name, are harmless
}

/// Several changes at once, as after damage to the disk but with a correct hash. What
/// is accepted can be written again.
#[test]
fn whatever_is_accepted_is_a_config() {
    let good = document(&example());
    let mut random = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random >> 16) as usize % n
    };
    let body = good.len() - EXAMPLE.len() - HASH;
    let mut accepted = 0;
    for _ in 0..5000 {
        let mut bad = good.clone();
        for _ in 0..=next(3) {
            let at = next(body);
            match next(4) {
                0 => bad[at] = next(256) as u8,
                1 => bad[at] ^= 1 << next(8),
                2 => bad.copy_within(at..at + next(good.len() - at), next(at + 1)),
                _ => bad.truncate(HEADER + HASH + next(good.len())),
            }
            bad.resize(good.len(), 0);
        }
        rehash(&mut bad);
        if let Ok(document) = Document::parse(&bad) {
            accepted += 1;
            document.config.check().unwrap();
            document.write_previous(&mut vec![0; MAX_DOCUMENT]).unwrap();
        }
    }
    assert!(accepted > 0);
}

#[test]
fn another_schema_is_named() {
    let mut bytes = document(&example());
    bytes[4] = 9;
    rehash(&mut bytes);
    assert_eq!(Document::parse(&bytes), Err(Error::UnknownSchema(9)));
}

#[test]
fn a_config_without_exceptions_for_the_wan_gets_a_warning() {
    let count = |from: &str, to: &str| {
        assert!(EXAMPLE.contains(from), "{from}");
        let config: Config = toml::from_str(&EXAMPLE.replacen(from, to, 1)).unwrap();
        config.check().unwrap();
        config.warnings().count()
    };
    let wan = "wan = [\"192.168.100.0/24\"]";
    let host = "host = \"hub.example.net\"";
    let with = |address: &str| format!("{host}\nfallback = \"{address}\"");
    assert_eq!(count(wan, wan), 0);
    assert_eq!(count(wan, "wan = []"), 0);
    assert_eq!(count(wan, ""), 1);
    assert_eq!(count(host, &with("192.0.2.10")), 0);
    assert_eq!(count(host, &with("192.168.100.4")), 0);
    assert_eq!(count(host, &with("10.77.0.4")), 1);
}

#[test]
fn tunnels_should_have_preshared_keys_of_their_own() {
    let parse = |text: &str| toml::from_str::<Config>(text).unwrap();
    let hub = "preshared_key = \"hub-1\"";
    let without = parse(&EXAMPLE.replace(hub, ""));
    without.check().unwrap();
    let warning = without.warnings().next().unwrap();
    assert!(warning.starts_with("tunnel.hub.preshared_key is missing"));
    let shared = parse(&EXAMPLE.replace("\"hub-1\"", "\"site-1\""));
    assert_eq!(
        shared.check().unwrap_err().field,
        "tunnel.site.preshared_key"
    );
    // The key itself does not belong here, and does not even fit.
    let key = Key([5; 32]).to_string();
    assert!(toml::from_str::<Config>(&EXAMPLE.replace("hub-1", &key)).is_err());
    assert!(parse(&EXAMPLE.replace("hub-1", "Hub_1")).check().is_err());
}

/// The older system runs what `write_previous` leaves.
#[test]
fn an_older_system_gets_a_config_that_is_as_strict() {
    let mut config = example();
    (config.keys, config.time_server) = (None, None);
    let bytes = document(&config);
    let new = Document::parse(&bytes).unwrap();
    let mut out = vec![0; MAX_DOCUMENT];
    let len = new.write_previous(&mut out).unwrap();
    let old = Document::parse(&out[..len]).unwrap();
    assert_eq!((old.generation, old.text), (new.generation, new.text));
    // A new schema needs its own test like this, with each field that is not in the one
    // before: what the older system allows without it must be allowed with it too.
    assert_eq!(SCHEMA, 4, "add these cases for the new schema");
    // Without these sections, nothing is sent and nobody is asked for the time.
    let (telemetry, time) = (new.config.telemetry.clone(), new.config.time.clone());
    assert!(telemetry.is_some() && old.config.telemetry.is_none());
    assert!(time.is_some() && old.config.time.is_none());
    // Nothing is blocked, as in every older system.
    let blocklists = new.config.blocklists.clone();
    assert!(blocklists.is_some() && old.config.blocklists.is_none());
    // Whoever has the unknown role may do nothing.
    let mut admin = new.config.admin.clone();
    admin.key.retain(|k| k.role != Role::Lists);
    assert_eq!(admin.key.len() + 1, new.config.admin.key.len());
    assert_eq!(old.config.admin, admin);
    // Without it, the numbers would go over plain HTTP. But they do not go at all.
    let telemetry_tls = new.config.telemetry_tls.clone();
    assert!(telemetry_tls.is_some() && old.config.telemetry_tls.is_none());
    // Nor does it answer questions to other DNS servers, which came with the blocklists.
    assert!(new.config.redirects_dns() && !old.config.redirects_dns());
    let old = Config {
        telemetry_tls,
        telemetry,
        time,
        blocklists,
        admin: new.config.admin.clone(),
        dns: new.config.dns.clone(),
        ..old.config
    };
    assert_eq!(old, new.config);
}

/// The copy for a system with schema 3 has no section `time_server`, so that one neither
/// answers questions for the time nor names itself in DHCP. It has all the rest.
#[test]
fn an_older_system_does_not_serve_the_time() {
    let config = example();
    let bytes = document(&config);
    let new = Document::parse(&bytes).unwrap();
    let mut out = vec![0; MAX_DOCUMENT];
    let len = new.write_previous(&mut out).unwrap();
    assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), 4);
    assert_eq!(u16::from_le_bytes([out[4], out[5]]), 3);
    let old = Document::parse(&out[..len]).unwrap();
    assert_eq!(
        new.config.time_servers().collect::<Vec<_>>(),
        [config.lan.address.address()]
    );
    assert_eq!(old.config.time_servers().count(), 0);
    let time_server = config.time_server.clone();
    assert!(time_server.is_some() && old.config.time_server.is_none());
    assert_eq!(
        Config {
            time_server,
            ..old.config
        },
        config
    );
}

/// The example without `time_server`, changed, and the copy of it for a system with schema 3.
fn older(changes: &[(&str, &str)]) -> (Config, Config) {
    let mut text = EXAMPLE.replace("[time_server]\nenabled = true", "");
    for (from, to) in changes {
        assert!(text.contains(from), "{from}");
        text = text.replacen(from, to, 1);
    }
    let new: Config = toml::from_str(&text).unwrap();
    new.check().unwrap();
    let bytes = document(&new);
    assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), 4, "{changes:?}");
    assert_eq!(Document::parse(&bytes).unwrap().config, new);
    let mut out = vec![0; MAX_DOCUMENT];
    let len = Document::parse(&bytes)
        .unwrap()
        .write_previous(&mut out)
        .unwrap();
    assert_eq!(u16::from_le_bytes([out[4], out[5]]), 3);
    (new, Document::parse(&out[..len]).unwrap().config)
}

/// What schema 4 added to the sections, one at a time. An older system does what it
/// always did, unless that would allow more than the config does.
#[test]
fn an_older_system_is_as_strict_about_each_new_key() {
    let plain: Config =
        toml::from_str(&EXAMPLE.replace("[time_server]\nenabled = true", "")).unwrap();
    // It answers DNS questions and administrators that come through the hub, and cannot be
    // told otherwise. Without the tunnels they cannot come; nor can the NAS's flow, which
    // needs the site's networks.
    for change in [
        (
            "[[admin.key]]",
            "[admin]\nfrom_hub = false\n\n[[admin.key]]",
        ),
        ("hub_only = [", "from_hub = false\nhub_only = ["),
    ] {
        let (new, old) = older(&[change]);
        assert!(new.tunnel.is_some() && new.nas.is_some());
        assert!(old.tunnel.is_none() && old.nas.is_none());
        assert_eq!(
            Config {
                tunnel: new.tunnel.clone(),
                nas: new.nas.clone(),
                ..old
            },
            plain
        );
    }
    // Where this config asks no public resolver while the hub is down, the older one gets the
    // hub's address in their place, which answers nothing there.
    let fallback = (
        "host = \"hub.example.net\"",
        "host = \"hub.example.net\"\nfallback = \"203.0.113.9\"",
    );
    let hub = [core::net::Ipv4Addr::new(203, 0, 113, 9)];
    let (new, old) = older(&[
        fallback,
        ("hub_only = [", "public_fallback = false\nhub_only = ["),
    ]);
    assert_eq!((new.dns.public.len(), &old.dns.public[..]), (3, &hub[..]));
    let (new, old) = older(&[fallback, ("[\"1.1.1.1\", \"8.8.8.8\", \"9.9.9.9\"]", "[]")]);
    assert_eq!((new.dns.public.len(), &old.dns.public[..]), (0, &hub[..]));
    // It knows redirection only as part of the blocklists. Without categories, nothing is
    // blocked.
    let lists = "[blocklists]\ncategories = [\"ads\", \"malware\"]\nallow_names = [\"shop.example\"]\nallow_addresses = [\"203.0.113.0/28\"]\n";
    let (new, old) = older(&[(lists, "")]);
    assert!(new.blocklists.is_none() && new.redirects_dns());
    let b = old.blocklists.as_ref().unwrap();
    assert!(b.categories.is_empty() && old.redirects_dns());
    // These only make it work differently, and the older system does what it always did:
    // ask the hub, give what leaves through the WAN its address, shape as for Ethernet,
    // name itself as the DNS server, use port 53 at the hub, and say that lists are old
    // after 14 days. Each is at least as strict. Only a shorter time without blocklists
    // than a week is not: the older system allows a week, to administrators.
    for change in [
        ("hub_only = [", "upstream = \"public\"\nhub_only = ["),
        (
            "[[admin.key]]",
            "[nat]\nwan_masquerade = false\n\n[[admin.key]]",
        ),
        ("[[admin.key]]", "[admin]\nport = 8443\n\n[[admin.key]]"),
        (
            "default = \"normal\"",
            "default = \"normal\"\noverhead = 46\nqueue_ms = 20",
        ),
        (
            "address = \"10.1.0.1/24\"",
            "address = \"10.1.0.1/24\"\nmtu = 1400",
        ),
        (
            "lease_secs = 43200",
            "lease_secs = 43200\ndns = [\"10.1.0.10\"]",
        ),
        ("dns = \"10.99.0.1\"", "dns = \"10.99.0.1:5353\""),
        (
            "allow_names = [",
            "outdated_days = 3\nmax_off_days = 2\nallow_names = [",
        ),
    ] {
        let (new, old) = older(&[change]);
        assert_ne!(new, plain, "{change:?}");
        assert_eq!(old, plain, "{change:?}");
    }
}

/// Defaults and older forms of the keys of schema 4.
#[test]
fn new_keys_have_defaults_and_old_forms() {
    let c = example();
    assert_eq!(
        (c.upstream(), c.dns.public_fallback, c.dns.from_hub),
        (Upstream::Hub, true, true)
    );
    assert_eq!(
        c.tunnel.as_ref().unwrap().hub.as_ref().unwrap().dns,
        "10.99.0.1:53".parse().unwrap()
    );
    let alone = Config {
        tunnel: None,
        nas: None,
        ..example()
    };
    assert_eq!(alone.upstream(), Upstream::Public);
    let port: Config =
        toml::from_str(&EXAMPLE.replace("\"10.99.0.1\"", "\"10.99.0.1:5353\"")).unwrap();
    assert_eq!(port.tunnel.unwrap().hub.unwrap().dns.port(), 5353);
    assert!(toml::from_str::<Config>(&EXAMPLE.replace("\"10.99.0.1\"", "\"hub:53\"")).is_err());
    // The older place of dns.redirect still works, with a warning.
    let text = EXAMPLE
        .replace("redirect = true\n", "")
        .replace("[blocklists]\n", "[blocklists]\nredirect_dns = true\n");
    let old: Config = toml::from_str(&text).unwrap();
    assert!(old.redirects_dns() && old.check().is_ok());
    assert!(
        old.warnings()
            .any(|w| w.starts_with("blocklists.redirect_dns is now dns.redirect"))
    );
    let read = Document::parse(&document(&old)).unwrap().config;
    assert!(read.dns.redirect && read.redirects_dns());
}

/// What the section says, and what it may not say.
#[test]
fn the_time_server() {
    let read = |section: &str| {
        let text = EXAMPLE.replace("[time_server]\nenabled = true", section);
        toml::from_str::<Config>(&text).map_err(|e| e.to_string())
    };
    let c = read("[time_server]\nenabled = true").unwrap();
    let t = c.time_server.as_ref().unwrap();
    assert_eq!(
        (&t.from[..], t.per_source, t.burst, t.total),
        (&[Zone::Lan][..], 1, 8, 500)
    );
    assert!(t.advertise && t.answers(Zone::Lan) && !t.answers(Zone::Site));
    // Off, nothing is named either; with others named, they are named instead.
    let off = read("[time_server]\nenabled = false").unwrap();
    assert_eq!((off.check(), off.time_servers().count()), (Ok(()), 0));
    assert!(!off.time_server.as_ref().unwrap().answers(Zone::Lan));
    let quiet = read("[time_server]\nenabled = true\nadvertise = false").unwrap();
    assert_eq!(quiet.time_servers().count(), 0);
    let others =
        read("[time_server]\nenabled = true\nadvertise_addresses = [\"10.1.0.10\", \"10.99.0.1\"]");
    let others = others.unwrap();
    let others: Vec<_> = others.time_servers().collect();
    let at = core::net::Ipv4Addr::new;
    assert_eq!(others, [at(10, 1, 0, 10), at(10, 99, 0, 1)]);
    let all = read("[time_server]\nenabled = true\nfrom = [\"lan\", \"hub\", \"site\"]").unwrap();
    assert!(all.check().is_ok() && all.time_server.as_ref().unwrap().answers(Zone::Hub));
    assert!(
        read("[time_server]\nfrom = [\"lan\"]").is_err(),
        "enabled must be said"
    );
    assert!(read("[time_server]\nenabled = true\nport = 124").is_err());
    for (bad, field) in [
        ("from = [\"wan\"]", "time_server.from"),
        ("from = [\"self\"]", "time_server.from"),
        ("from = [\"lan\", \"lan\"]", "time_server.from"),
        ("per_source = 0", "time_server.per_source"),
        ("per_source = 101", "time_server.per_source"),
        ("burst = 0", "time_server.burst"),
        ("burst = 65", "time_server.burst"),
        ("total = 0", "time_server.total"),
        ("total = 1001", "time_server.total"),
        ("per_source = 20\ntotal = 10", "time_server.total"),
        (
            "advertise_addresses = [\"192.0.2.1\"]",
            "time_server.advertise_addresses",
        ),
        (
            "advertise_addresses = [\"10.1.0.255\"]",
            "time_server.advertise_addresses",
        ),
        (
            "advertise_addresses = [\"10.1.0.10\", \"10.1.0.10\"]",
            "time_server.advertise_addresses",
        ),
    ] {
        let c = read(&format!("[time_server]\nenabled = true\n{bad}")).unwrap();
        assert_eq!(c.check().unwrap_err().field, field, "{bad}");
    }
    // Without time, there is nothing to pass on.
    let mut c = read("[time_server]\nenabled = true").unwrap();
    c.time.as_mut().unwrap().server.clear();
    c.telemetry_tls = None;
    assert_eq!(c.check().unwrap_err().field, "time_server.enabled");
    c.time_server.as_mut().unwrap().enabled = false;
    assert_eq!(c.check(), Ok(()));
}

/// Only a config that needs schema 3 has it. The copy for older systems lacks nothing but the
/// keys: such a system uses those that it made itself. The hub does not know that one, so the
/// tunnels stay down.
#[test]
fn only_the_names_of_keys_need_schema_3() {
    let schema = |bytes: &[u8]| u16::from_le_bytes([bytes[4], bytes[5]]);
    let mut out = vec![0; MAX_DOCUMENT];
    let mut config = example();
    config.time_server = None;
    let new = document(&config);
    let len = Document::parse(&new).unwrap().write_previous(&mut out);
    let old = Document::parse(&out[..len.unwrap()]).unwrap();
    config.keys = None;
    assert_eq!((schema(&new), schema(&out)), (3, 2));
    assert_eq!((old.generation, old.text), (7, EXAMPLE));
    assert_eq!(old.config, config);
    assert_eq!(schema(&document(&config)), 2);
}

/// A document that main had made from the example before there were names of keys (commit
/// b4f1128). It must be able to read what we write for it, so that has to be the same.
#[test]
fn schema_2_is_read_and_written_as_it_was() {
    const SCHEMA_2: &[u8] = include_bytes!("tests/schema2.bin");
    let old = Document::parse(SCHEMA_2).unwrap();
    let keys = example().keys;
    assert!(keys.is_some() && old.config.keys.is_none());
    let mut out = vec![0; MAX_DOCUMENT];
    let len = Document::write(old.generation, &old.config, old.text, &mut out).unwrap();
    assert!(out[..len] == *SCHEMA_2);

    let mut new = old.config.clone();
    new.keys = keys;
    assert_eq!(
        new,
        Config {
            time_server: None,
            ..example()
        }
    );
    let len = Document::write(old.generation, &new, old.text, &mut out).unwrap();
    let mut copy = vec![0; MAX_DOCUMENT];
    let new = Document::parse(&out[..len]).unwrap();
    let len = new.write_previous(&mut copy).unwrap();
    assert!(copy[..len] == *SCHEMA_2);
}

/// A document that the last system with schema 1 has made from the example. That one
/// must be able to read what we write for it, so that has to be the same.
#[test]
fn schema_1_is_read_and_written_as_it_was() {
    const SCHEMA_1: &[u8] = include_bytes!("tests/schema1.bin");
    let old = Document::parse(SCHEMA_1).unwrap();
    assert_eq!((&old.config.telemetry, &old.config.time), (&None, &None));
    assert_eq!(old.config.blocklists, None);
    assert_eq!(old.config.telemetry_tls, None);
    assert_eq!(old.config.own_keys(), [None; 2]);
    let mut new = old.config.clone();
    let (telemetry, time) = (example().telemetry, example().time);
    for (telemetry, time) in [(None, None), (telemetry, None), (None, time)] {
        (new.telemetry, new.time) = (telemetry, time);
        let (mut current, mut previous) = (vec![0; MAX_DOCUMENT], vec![0; MAX_DOCUMENT]);
        let len = Document::write(old.generation, &new, old.text, &mut current).unwrap();
        let current = Document::parse(&current[..len]).unwrap();
        assert_eq!(current.config, new);
        let len = current.write_previous(&mut previous).unwrap();
        assert!(previous[..len] == *SCHEMA_1);
    }
}

/// Test routers have configs of the first systems with schema 2, which end one byte earlier
/// for each of these sections that they do not have.
#[test]
fn the_first_form_of_schema_2_is_read() {
    let mut config = example();
    (config.blocklists, config.telemetry_tls, config.keys) = (None, None, None); // schema 2
    (config.time_server, config.dns.redirect) = (None, false);
    let mut out = vec![0; MAX_DOCUMENT];
    let mut len = Document::write(7, &config, "text", &mut out).unwrap();
    for _ in ["telemetry_tls", "blocklists"] {
        let size = u32::from_le_bytes(out[12..16].try_into().unwrap()) as usize;
        assert_eq!(out.remove(HEADER + size - 1), 0);
        out[12..16].copy_from_slice(&(size as u32 - 1).to_le_bytes());
        len -= 1;
        let end = len - HASH;
        let hash = Sha256::digest(&out[..end]);
        out[end..end + HASH].copy_from_slice(&hash);
        assert_eq!(Document::parse(&out[..len]).unwrap().config, config);
    }
}

#[test]
fn a_server_is_only_trusted_for_a_reason() {
    let trust = "trust = { authority = \"isrg\" }";
    let read = |new: &str| toml::from_str::<Config>(&EXAMPLE.replacen(trust, new, 1));
    // As openssl writes it, with a length that fits.
    let der = [&[0x30, 0x82, 5, 0][..], &[7; 1280]].concat();
    let certificate = |der: &[u8]| {
        let lines = der.chunks(48).map(Base64::encode_string);
        let lines = lines.collect::<Vec<_>>().join("\n");
        format!("-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n")
    };
    let ca = |pem: &str| read(&format!("trust = {{ ca = \"\"\"\n{pem}\"\"\" }}"));
    let pem = certificate(&der);
    let config = ca(&pem).unwrap();
    let Trust::Ca(c) = &config.telemetry_tls.as_ref().unwrap().trust else {
        panic!("not a certificate");
    };
    assert_eq!((c.der(), c.to_string()), (&der[..], pem.clone()));
    let bytes = document(&config);
    assert_eq!(Document::parse(&bytes).unwrap().config, config);
    let pin = format!("sha256//{}", Key([7; 32]));
    let config = read(&format!("trust = {{ key = \"{pin}\" }}")).unwrap();
    assert_eq!(
        config.telemetry_tls.as_ref().unwrap().trust,
        Trust::Key(ServerKey([7; 32]))
    );
    assert_eq!(Document::parse(&document(&config)).unwrap().config, config);

    let mut longer = der.clone();
    longer.push(7);
    for bad in [
        "",
        "x",
        &format!("{pem}{pem}"),
        &certificate(&longer),
        &certificate(&der[..99]),
    ] {
        assert!(ca(bad).is_err(), "{bad}");
    }
    let huge = [&[0x30, 0x82, 0x10, 0][..], &[7; 4096]].concat();
    assert!(ca(&certificate(&huge)).is_err());
    let key = format!("key = \"{pin}\"");
    for bad in [
        "", // it has no default
        "trust = {}",
        "trust = \"anybody\"",
        "trust = { key = \"sha256//AAAA\" }",
        &format!("trust = {{ key = \"{}\" }}", Key([7; 32])),
        &format!("trust = {{ authority = \"isrg\", {key} }}"),
    ] {
        assert!(read(bad).is_err(), "{bad}");
    }
}

/// A certificate says until when it is valid, so somebody has to know what day it is.
#[test]
fn own_keys_are_named_and_not_shown() {
    let mut c = example();
    let names = c.own_keys().map(|n| n.unwrap().to_string());
    assert_eq!(names, ["a-tunnel-1", "a-router-1"]);
    c.keys = toml::from_str("tunnel = \"b\"").unwrap();
    assert_eq!((c.check(), c.own_keys()[1]), (Ok(()), None));
    let key = Key([7; 32]).to_string();
    for (field, bad) in [("tunnel", &key[..32]), ("router", "a b"), ("tunnel", "")] {
        c.keys = toml::from_str(&format!("{field} = \"{bad}\"")).unwrap();
        assert_eq!(c.check().unwrap_err().field, format!("keys.{field}"));
    }
}

#[test]
fn a_certificate_needs_the_time() {
    let mut c = example();
    c.time_server = None;
    c.time.as_mut().unwrap().server.clear();
    assert_eq!(c.check().unwrap_err().field, "telemetry_tls.trust");
    c.telemetry_tls.as_mut().unwrap().trust = Trust::Key(ServerKey([1; 32]));
    assert_eq!(c.check(), Ok(()));
    c.time = None;
    c.telemetry_tls = example().telemetry_tls;
    assert_eq!(c.check(), Ok(()));
    c.telemetry = None;
    assert_eq!(c.check().unwrap_err().field, "telemetry_tls");
}

#[test]
fn blocklists_are_checked() {
    for (from, to, problem) in [
        ("\"ads\", ", "\"Ads\", ", "categories number 1: use only"),
        (
            "\"ads\", ",
            "\"malware\", ",
            "categories number 2: is there twice",
        ),
        (
            "shop.example",
            "shop..example",
            "allow_names number 1: not a valid",
        ),
        (
            "203.0.113.0/28",
            "203.0.113.1/28",
            "allow_addresses number 1: the address has",
        ),
    ] {
        let found = self::problem(from, to);
        assert!(
            found.starts_with(&format!("blocklists.{problem}")),
            "{found}"
        );
    }
    assert_eq!(problem("\"ads\", \"malware\"", ""), "no problem");
}

/// The network of the answers for blocked names must lead nowhere.
#[test]
fn nobody_uses_the_network_for_blocked_names() {
    for (from, to) in [
        ("10.99.0.0/24", "198.18.0.0/16"),
        ("10.99.0.0/24", "198.0.0.0/8"),
        ("10.2.0.0/24", "198.19.7.0/24"),
        ("10.1.0.192/26", "198.18.0.1/32"),
        ("\"1.1.1.1\"", "\"198.18.0.1\""),
        ("10.1.0.20", "198.19.255.255"),
        ("address = \"10.99.0.2\"", "address = \"198.18.0.2\""),
        ("address = \"10.99.0.3\"", "address = \"198.18.0.3\""),
        (
            "port = 51820\n",
            "port = 51820\nfallback = \"198.18.0.3\"\n",
        ),
    ] {
        let found = problem(from, to);
        assert!(
            found.ends_with("reserved for blocked names"),
            "{to}: {found}"
        );
    }
}

#[test]
fn numbers_never_leave_through_the_wan() {
    let server = "server = \"10.1.0.10:8428\"";
    let at = |address: &str| problem(server, &format!("server = \"{address}\""));
    // The LAN, the other site, and a network of the hub.
    for good in ["10.1.0.10:8428", "10.2.0.7:80", "10.99.0.1:8428"] {
        assert_eq!(at(good), "no problem");
    }
    for bad in [
        "192.0.2.1:8428",
        "10.3.0.1:8428",
        "192.168.100.1:8428", // on the WAN, as private.wan allows
        "10.1.0.1:8428",      // the router
        "10.99.0.2:8428",     // the router
        "10.1.0.255:8428",
        "0.0.0.0:8428",
    ] {
        assert!(at(bad).starts_with("telemetry.server: must be in"), "{bad}");
    }
    assert!(at("10.1.0.10:0").contains("port"));
}

#[test]
fn servers_for_the_time() {
    let list = Time::default();
    assert_eq!(list.server.len(), 5);
    let mut c = example();
    c.time_server = None;
    c.time = Some(list.clone());
    assert_eq!((c.check(), c.warnings().count()), (Ok(()), 0));
    c.time.as_mut().unwrap().server.clear();
    c.telemetry_tls = None;
    assert_eq!((c.check(), c.warnings().count()), (Ok(()), 0));
    c.time.as_mut().unwrap().server = list.server[..2].iter().cloned().collect();
    assert_eq!(c.check().unwrap_err().field, "time.server");
    // One authority for three of five.
    let mut same = list.clone();
    same.server[4].trust = TimeTrust::Authority(Authority::Isrg);
    c.time = Some(same);
    assert_eq!(c.check(), Ok(()));
    let warning = c.warnings().next().unwrap();
    assert!(warning.starts_with("one authority signs"), "{warning}");
    for bad in ["nts.netnod.se", "Time.example", "10.0.0.1:123", ""] {
        let mut list = list.clone();
        list.server[4].host = bad.try_into().unwrap();
        c.time = Some(list);
        let index = Some(4);
        assert!(c.check().is_err_and(|e| e.index == index), "{bad}");
    }
    let other = include_str!("../example.toml").replace("\"isrg\"", "\"verisign\"");
    assert!(toml::from_str::<Config>(&other).is_err());
}

/// The first version had it as the default, so it is in stored configs.
#[test]
fn the_path_for_the_old_format_becomes_the_new_one() {
    let mut c = example();
    let old = "/api/v1/import/prometheus";
    c.telemetry.as_mut().unwrap().path = old.try_into().unwrap();
    let mut bytes = vec![0; MAX_DOCUMENT];
    let len = crate::wire::write(SCHEMA, &c, &mut bytes).unwrap();
    assert!(bytes[..len].windows(old.len()).any(|w| w == old.as_bytes()));
    assert_eq!(crate::wire::read(SCHEMA, &bytes[..len]).unwrap(), example());
    let line = format!("interval_secs = 15\npath = \"{old}\"");
    let text = EXAMPLE.replacen("interval_secs = 15", &line, 1);
    assert_eq!(toml::from_str::<Config>(&text).unwrap(), example());
}

#[test]
fn nothing_strange_gets_into_a_request() {
    let (interval, hosts) = ("interval_secs = 15", "hosts = 0");
    for path in ["", "x", "/a b", "/a\\r\\nHost: x", "/a#b", "/ä"] {
        let line = format!("{interval}\npath = \"{path}\"");
        assert!(problem(interval, &line).starts_with("telemetry.path"));
    }
    let line = format!("{interval}\npath = \"/insert/0/prometheus/api/v1/import/prometheus\"");
    assert!(problem(interval, &line).contains("such as /write"));
    for path in ["/insert/0/influx/write", "/api/v2/write?org=a%20b&bucket=c"] {
        let line = format!("{interval}\npath = \"{path}\"");
        assert_eq!(problem(interval, &line), "no problem");
    }
    for name in ["Metrics.example.org", "metrics_1", "a b", "a\\r\\nX: y", ""] {
        let found = problem("metrics.example.org", name);
        assert!(found.starts_with("telemetry_tls.name"), "{found}");
    }
    assert!(problem("login = \"metrics-1\"", "login = \"a b\"").starts_with("telemetry_tls.login"));
    assert!(problem(interval, "interval_secs = 4").contains("from 5"));
    assert!(problem(interval, "interval_secs = 3601").contains("from 5"));
    assert!(problem(hosts, "hosts = 65").contains("64"));
    let label = |name: &str, value: &str| {
        let new = format!("{{ name = \"{name}\", value = \"{value}\" }}");
        problem("{ name = \"site\", value = \"a\" }", &new)
    };
    assert_eq!(label("rack_1", "a.B-c_9"), "no problem");
    for (name, value) in [
        ("instance", "a"),
        ("mac", "a"),
        ("Site", "a"),
        ("1a", "a"),
        ("__name__", "a"),
        ("", "a"),
        ("site", ""),
        ("site", "a b"),
        ("site", "a\\\"} 1"),
    ] {
        assert!(label(name, value).starts_with("telemetry.labels"), "{name}");
    }
    let twice = "{ name = \"x\", value = \"a\" }, { name = \"x\", value = \"b\" }";
    let text = problem("{ name = \"site\", value = \"a\" }", twice);
    assert!(text.contains("already used"));
}

#[test]
fn the_ingress_policy_is_valid() {
    let config: Config = toml::from_str(include_str!("../ingress.toml")).unwrap();
    config.check().unwrap();
}

/// Edits the example text and returns the problem found, with its place.
fn problem(from: &str, to: &str) -> String {
    assert!(EXAMPLE.contains(from), "{from}");
    let config: Config = toml::from_str(&EXAMPLE.replacen(from, to, 1)).unwrap();
    match config.check() {
        Ok(()) => "no problem".into(),
        Err(invalid) => invalid.to_string(),
    }
}

#[test]
fn each_rule_is_enforced() {
    example().check().unwrap();
    let key = |n: u8| Key([n; 32]).to_string();
    let record = "[[dns.record]]\nname = \"nas\"\naddress = \"10.1.0.21\"\n\n[tunnel]";
    let rule = "[[firewall.rule]]\nname = \"extra\"\nverdict = \"accept\"\n";
    let with_rule = |extra: &str| format!("{rule}{extra}\n[[nat.forward]]");
    let forward = |extra: &str| {
        format!("[[nat.forward]]\nname = \"extra\"\nto = \"10.1.0.10\"\n{extra}\n[shaping]")
    };
    let masquerade = |to: &str, extra: &str| {
        format!(
            "[[nat.masquerade]]\nname = \"extra\"\nfrom = \"hub\"\nto = \"{to}\"\n{extra}\n[shaping]"
        )
    };
    let cases = [
        ("\"router\"", "\"Router\"", "hostname: use only"),
        (
            "nas.example.com",
            "nas..com",
            "private.names number 1: not a valid",
        ),
        (
            "192.168.100.0/24",
            "198.51.100.0/24",
            "private.wan number 1: is not a private",
        ),
        (
            "192.168.100.0/24",
            "10.2.0.0/16",
            "private.wan number 1: overlaps",
        ),
        (
            "192.168.100.0/24",
            "10.1.0.8/30",
            "private.wan number 1: overlaps",
        ),
        (
            "192.168.100.0/24",
            "10.99.0.0/24",
            "private.wan number 1: overlaps",
        ),
        (
            "192.168.100.0/24",
            "192.168.100.1/24",
            "private.wan number 1: the address",
        ),
        ("[lan]", "[wan]\nmtu = 9000\n[lan]", "wan.mtu"),
        ("10.1.0.1/24", "10.1.0.0/24", "lan.address: not a usable"),
        (
            "10.1.0.1/24",
            "192.0.2.1/24",
            "lan.address: must be a private",
        ),
        ("10.1.0.1/24", "10.1.0.1/31", "lan.address: the prefix"),
        (
            "10.1.0.1/24",
            "10.1.0.150/24",
            "dhcp.first: the range contains",
        ),
        ("10.1.0.199", "10.1.0.99", "dhcp.last: comes before"),
        ("10.1.0.199", "10.1.0.255", "dhcp.last: the address"),
        ("43200", "5", "dhcp.lease_secs"),
        (
            "address = \"10.1.0.10\"",
            "address = \"10.3.0.10\"",
            "dhcp.fixed number 1: the address",
        ),
        (
            "name = \"nas\"",
            "name = \"router\"",
            "dhcp.fixed number 1: the name",
        ),
        ("[tunnel]", record, "dns.record number 2: the name"),
        (
            "[\"1.1.1.1\", \"8.8.8.8\", \"9.9.9.9\"]",
            "[]",
            "tunnel.hub.fallback: needs a public address",
        ),
        (
            "public = [",
            "upstream = \"public\"\npublic = [",
            "no problem",
        ),
        (
            "[\"1.1.1.1\", \"8.8.8.8\", \"9.9.9.9\"]",
            "[]\nupstream = \"public\"",
            "dns.public: needs at least one",
        ),
        (
            "dns = \"10.99.0.1\"",
            "dns = \"10.99.0.1:0\"",
            "tunnel.hub.dns: the port",
        ),
        (
            "dns = \"10.99.0.1\"",
            "dns = \"10.98.0.1:5353\"",
            "tunnel.hub.dns: not in",
        ),
        (
            "address = \"10.1.0.1/24\"",
            "address = \"10.1.0.1/24\"\nmtu = 1600",
            "lan.mtu",
        ),
        (
            "lease_secs = 43200",
            "lease_secs = 43200\ndns = [\"10.1.0.1\", \"10.1.0.1\"]",
            "dhcp.dns number 2: is there",
        ),
        (
            "lease_secs = 43200",
            "lease_secs = 43200\ndns = [\"192.168.7.1\"]",
            "dhcp.dns number 1: a private",
        ),
        (
            "lease_secs = 43200",
            "lease_secs = 43200\ndns = [\"0.0.0.0\"]",
            "dhcp.dns number 1: not the",
        ),
        (
            "lease_secs = 43200",
            "lease_secs = 43200\ndns = [\"10.2.0.1\", \"9.9.9.9\", \"10.1.0.10\"]",
            "no problem",
        ),
        (
            "default = \"normal\"",
            "default = \"normal\"\noverhead = 129",
            "shaping.overhead",
        ),
        (
            "[[admin.key]]",
            "[admin]\nport = 53\n\n[[admin.key]]",
            "admin.port",
        ),
        (
            "[[admin.key]]",
            "[admin]\nport = 0\n\n[[admin.key]]",
            "admin.port",
        ),
        (
            "[[admin.key]]",
            "[admin]\nport = 15000\n\n[[admin.key]]",
            "admin.port",
        ),
        (
            "[[admin.key]]",
            "[admin]\nport = 8443\n\n[[admin.key]]",
            "no problem",
        ),
        (
            "default = \"normal\"",
            "default = \"normal\"\nqueue_ms = 4",
            "shaping.queue_ms",
        ),
        (
            "allow_names = [",
            "outdated_days = 0\nallow_names = [",
            "blocklists.outdated_days",
        ),
        (
            "allow_names = [",
            "max_off_days = 91\nallow_names = [",
            "blocklists.max_off_days",
        ),
        (
            "redirect = true",
            "redirect = true\npublic_fallback = false",
            "tunnel.hub.fallback: needs",
        ),
        (
            "host = \"hub.example.net\"",
            "host = \"hub.example.net\"\nfallback = \"203.0.113.9\"",
            "no problem",
        ),
        ("8.8.8.8", "192.168.1.1", "dns.public number 2"),
        ("vpn.example", "a.home.arpa", "dns.suffix: the same"),
        ("b.home.arpa", "a.home.arpa", "dns.suffix: the same"),
        ("10.99.0.2", "10.1.0.2", "tunnel.address"),
        ("port = 51900", "port = 51900\nmtu = 1480", "tunnel.mtu"),
        (
            "dns = \"10.99.0.1\"",
            "dns = \"10.98.0.1\"",
            "tunnel.hub.dns",
        ),
        (
            "lookup = \"10.99.0.1:5454\"",
            "",
            "tunnel.site.endpoint: needed",
        ),
        (
            "10.99.0.0/24",
            "10.99.0.0/8",
            "tunnel.hub.networks number 1: the address",
        ),
        (
            "[\"10.99.0.0/24\"]",
            "[\"10.99.0.0/24\", \"10.1.0.0/25\"]",
            "tunnel.hub.networks number 2: takes",
        ),
        (
            "[\"10.99.0.0/24\"]",
            "[\"10.99.0.0/24\", \"10.2.0.0/24\"]",
            "tunnel.site.networks number 1: the hub",
        ),
        (
            "[\"10.99.0.0/24\"]",
            "[\"0.0.0.0/0\"]",
            "tunnel.hub.networks number 1: the prefix",
        ),
        (
            "[\"10.2.0.0/24\"]",
            "[\"10.2.0.0/24\", \"10.1.0.0/16\"]",
            "tunnel.site.networks number 2: overlaps",
        ),
        (&key(2), &key(1), "tunnel.site.key: is the same"),
        (&key(1), &key(0), "tunnel.hub.key: missing"),
        ("remote = \"10.2.0.10", "remote = \"10.9.0.10", "nas.remote"),
        (
            "local = \"10.1.0.10:51821\"",
            "local = \"10.1.0.10:51900\"",
            "nas.local: the port is",
        ),
        ("10.1.0.192/26", "10.1.0.193/26", "firewall.set number 1"),
        (
            "source = \"guests\"",
            "source = \"nobody\"",
            "firewall.rule number 1: there is no address",
        ),
        (
            "protocol = \"tcp\"\nports = [",
            "ports = [",
            "firewall.rule number 4: ports need",
        ),
        (
            "[[nat.forward]]",
            &with_rule("per_second = 0"),
            "firewall.rule number 5: per_second",
        ),
        (
            "class = \"bulk\"",
            "class = \"none\"",
            "firewall.rule number 4: there is no shaping",
        ),
        (
            "[shaping]",
            &forward("protocol = \"icmp\"\nports = \"1\""),
            "nat.forward number 2: the protocol",
        ),
        (
            "[shaping]",
            &forward("protocol = \"tcp\"\nports = \"8000-9000\""),
            "nat.forward number 2: the ports",
        ),
        (
            "[shaping]",
            &forward("protocol = \"udp\"\nports = \"51821\""),
            "nat.forward number 2: the router",
        ),
        (
            "[shaping]",
            &forward("protocol = \"tcp\"\nports = \"1-9\"\nto_port = 65530"),
            "nat.forward number 2: to_port",
        ),
        (
            "to = \"10.1.0.10\"",
            "to = \"10.1.0.1\"",
            "nat.forward number 1: the address",
        ),
        (
            "default = \"normal\"",
            "default = \"other\"",
            "shaping.default",
        ),
        ("500000", "850000", "shaping.class: the guarantees"),
        ("role = \"admin\"", "role = \"read\"", "admin.key: at least"),
        ("name = \"laptop\"", "name = \"my laptop\"", "admin.key"),
        (
            "[[admin.key]]",
            "[admin]\nconfirm_secs = 5\n[[admin.key]]",
            "admin.confirm_secs",
        ),
        ("[shaping]", &masquerade("lan", ""), "no problem"),
        (
            "[shaping]",
            &masquerade("wan", ""),
            "nat.masquerade number 1: always",
        ),
        (
            "[shaping]",
            &format!("[nat]\nwan_masquerade = false\n{}", masquerade("wan", "")),
            "no problem",
        ),
        (
            "[shaping]",
            &masquerade("self", ""),
            "nat.masquerade number 1: does not",
        ),
        (
            "[shaping]",
            &masquerade("lan", "source = \"nobody\""),
            "nat.masquerade number 1: there is no address",
        ),
    ];
    for (from, to, expected) in cases {
        let got = problem(from, to);
        assert!(
            got.starts_with(expected),
            "{to}: got '{got}', expected '{expected}'"
        );
    }
}

#[test]
fn the_text_form_is_strict() {
    for (from, to) in [
        ("hostname", "hostnam"),
        ("10.1.0.1/24", "10.1.0.1"),
        ("10.1.0.1/24", "10.1.0.1/33"),
        ("8000-8010", "8010-8000"),
        ("8000-8010", "0"),
        ("02:00:00:00:01:10", "02:00:00:00:01"),
        ("AQEB", "AQE"),
        ("\"reject\"", "\"refuse\""),
    ] {
        let text = EXAMPLE.replacen(from, to, 1);
        assert_ne!(text, EXAMPLE);
        assert!(toml::from_str::<Config>(&text).is_err(), "{to}");
    }
}

/// The largest config that the schema can hold must fit the promised limit.
#[test]
fn sizes_stay_within_their_limits() {
    fn fill<T: Clone, const N: usize>(list: &mut heapless::Vec<T, N>, item: T) {
        list.clear();
        while list.push(item.clone()).is_ok() {}
    }
    fn long<const N: usize>() -> heapless::String<N> {
        "x".repeat(N).as_str().try_into().unwrap()
    }
    let mut c = example();
    let net: Net = "255.255.255.255/32".parse().unwrap();
    let ip = net.address();
    fill(
        &mut c.dhcp.fixed,
        FixedLease {
            name: long(),
            mac: Mac([255; 6]),
            address: ip,
        },
    );
    fill(
        &mut c.dns.record,
        Record {
            name: long(),
            address: ip,
        },
    );
    fill(&mut c.dns.hub_only, long());
    let mut set = AddressSet {
        name: long(),
        networks: heapless::Vec::new(),
    };
    fill(&mut set.networks, net);
    fill(&mut c.firewall.set, set);
    let mut rule = Rule {
        name: long(),
        from: Some(Zone::Router),
        to: Some(Zone::Router),
        source: Some(long()),
        destination: Some(long()),
        protocol: Some(Protocol::Icmp),
        ports: heapless::Vec::new(),
        state: Some(State::Invalid),
        per_second: Some(u32::MAX),
        verdict: Verdict::Reject,
        class: Some(long()),
    };
    fill(&mut rule.ports, Ports::new(65535, 65535).unwrap());
    fill(&mut c.firewall.rule, rule);
    let mut forward = c.nat.forward[0].clone();
    (forward.name, forward.source) = (long(), Some(long()));
    fill(&mut c.nat.forward, forward);
    fill(
        &mut c.nat.masquerade,
        Masquerade {
            name: long(),
            from: Zone::Router,
            to: Zone::Router,
            source: Some(long()),
        },
    );
    fill(
        &mut c.admin.key,
        AdminKey {
            name: long(),
            ssh: SshKey([4; 32]),
            role: Role::Admin,
        },
    );

    let telemetry = c.telemetry.as_mut().unwrap();
    telemetry.path = long();
    let (name, value) = (long(), long());
    fill(&mut telemetry.labels, MetricLabel { name, value });

    let server = TimeServer {
        host: long(),
        trust: TimeTrust::Key(ServerKey([255; 32])),
    };
    fill(&mut c.time.as_mut().unwrap().server, server);
    let site = c.tunnel.as_mut().unwrap().site.as_mut().unwrap();
    site.endpoint = Some(Endpoint {
        host: long(),
        port: u16::MAX,
    });

    let mut der = heapless::Vec::<u8, 1536>::new();
    der.extend_from_slice(&[0x30, 0x82, 5, 252]).unwrap();
    while der.push(1).is_ok() {}
    let pem = Base64::encode_string(&der);
    let lines = pem.as_bytes().chunks(64).map(String::from_utf8_lossy);
    let pem = lines.collect::<Vec<_>>().join("\n");
    let pem = format!("-----BEGIN CERTIFICATE-----\n{pem}\n-----END CERTIFICATE-----");
    c.time.as_mut().unwrap().ca = Some(pem.parse().unwrap());
    c.telemetry_tls = Some(TelemetryTls {
        name: long(),
        trust: Trust::Ca(pem.parse().unwrap()),
        login: Some(long()),
    });

    c.keys = Some(OwnKeys {
        tunnel: Some(long()),
        router: Some(long()),
    });

    let b = c.blocklists.as_mut().unwrap();
    fill(&mut b.categories, long());
    fill(&mut b.allow_names, long());
    fill(&mut b.allow_addresses, net);

    fill(&mut c.private.names, long());
    fill(c.private.wan.insert(heapless::Vec::new()), net);

    let serving = c.time_server.as_mut().unwrap();
    fill(&mut serving.from, Zone::Router);
    fill(&mut serving.advertise_addresses, ip);
    (serving.per_source, serving.burst, serving.total) = (u16::MAX, u16::MAX, u16::MAX);
    let mut room = [0; 96];
    assert!(postcard::to_slice(&c.time_server, &mut room).is_ok());
    assert!(postcard::to_slice(&c.keys, &mut room).is_ok());

    let binary = postcard::to_stdvec(&c).unwrap().len();
    // The tunnel and shaping parts of the example are not at their limit; they
    // can grow by less than 1 KiB.
    println!("largest binary {binary}, in memory {}", size_of::<Config>());
    assert!(binary + 1024 <= 38 * 1024);
    assert!(size_of::<Config>() <= 44 * 1024);
}

#[test]
fn pools_have_a_limit() {
    let mut c = example();
    c.lan.address = "10.1.0.1/16".parse().unwrap();
    c.dhcp.first = "10.1.4.0".parse().unwrap();
    c.dhcp.last = "10.1.7.255".parse().unwrap();
    c.check().unwrap();
    c.dhcp.last = "10.1.8.0".parse().unwrap();
    assert!(
        c.check()
            .unwrap_err()
            .to_string()
            .contains("more than 1024")
    );
}

/// A line made by ssh-keygen for this test.
const P256: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFCbe27Uiywn2YhVb3ttFJOVViNL50xWtNxbMcXZjNbNd17KnAOrw/q9dr1jZs0YfNJgXSKrcYc4J8v2y4/VBYE= someone@example";

#[test]
fn ssh_keys_are_read_as_in_their_files() {
    let read = |text: &str| text.parse::<SshKey>();
    let line = EXAMPLE.split('"').find(|t| t.starts_with("ssh-ed25519"));
    let line = line.unwrap().strip_suffix(" me@laptop").unwrap();
    // From "openssl pkey -pubin -outform DER" and sha256.
    let hashes = [
        (line, "sha256//JRv3xDc3XiHzRWDNfSoRFfHKXjwCPElbHpHQ0SFXrn4="),
        (P256, "sha256//CgyOtc3QISMkKjRiHW2ZNuLie9IqbK7WS6avryk2Gbo="),
    ];
    for (line, hash) in hashes {
        let key = read(line).unwrap();
        assert_eq!(key.to_string(), hash);
        assert_eq!(read(&format!("  {line}  a comment \n")), Ok(key));
        let binary = postcard::to_stdvec(&key).unwrap();
        assert_eq!(binary.len(), 32);
        assert_eq!(postcard::from_bytes(&binary), Ok(key));
        let line = line.strip_suffix(" someone@example").unwrap_or(line);
        for at in 0..line.len() {
            let mut bytes = line.as_bytes().to_vec();
            bytes[at] = b'Q';
            let changed = String::from_utf8(bytes).unwrap();
            // It may be another key, but never the same.
            assert!(changed == line || read(&changed) != Ok(key), "{changed}");
            assert!(read(&line[..at]).is_err(), "{at}");
        }
    }
    let of = |kind: &str| line.replace("ssh-ed25519", kind);
    for (kind, why) in [
        ("ssh-rsa", "RSA"),
        ("sk-ssh-ed25519@openssh.com", "security key"),
        ("ssh-mldsa44-ed25519", "post-quantum"),
        ("ecdsa-sha2-nistp256", "expected"),
    ] {
        assert!(read(&of(kind)).unwrap_err().contains(why), "{kind}");
    }
    assert!(read(&format!("restrict {line}")).is_err());
    let empty = format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{}", "A".repeat(43));
    assert!(read(&empty).is_err());
    assert!(read(&empty.replace("IAAA", "IAAB")).is_ok());
}

/// Without them the router would lose the hub or the time, whatever somebody lists.
#[test]
fn the_hub_and_the_time_servers_are_never_blocked() {
    let mut config = example();
    let time = Time::default();
    let hub = config
        .tunnel
        .as_ref()
        .unwrap()
        .hub
        .as_ref()
        .unwrap()
        .host
        .to_string();
    config.time = None;
    let allowed = config.blocklists.as_ref().unwrap().allow_names[0].to_string();
    let names: Vec<_> = config.never_blocked(&time).collect();
    assert!(names.contains(&&*allowed) && names.contains(&&*hub));
    assert!(names.contains(&"nts.netnod.se"));
    let mut own = time.clone();
    own.server.truncate(1);
    own.server[0].host = "ntp.example".try_into().unwrap();
    (config.time, config.blocklists, config.tunnel) = (Some(own), None, None);
    assert!(config.never_blocked(&time).eq(["ntp.example"]));
}

fn schema_of(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[4], bytes[5]])
}

/// The copy that an older system gets, read as it would read it.
fn previous(config: &Config) -> Config {
    let new = document(config);
    let mut out = vec![0; MAX_DOCUMENT];
    let len = Document::parse(&new)
        .unwrap()
        .write_previous(&mut out)
        .unwrap();
    assert_eq!((schema_of(&new), schema_of(&out)), (4, 3));
    Document::parse(&out[..len]).unwrap().config
}

const HUB: &str = "[tunnel.hub]
key = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"
preshared_key = \"hub-1\"
host = \"hub.example.net\"
port = 51820
networks = [\"10.99.0.0/24\"]
# Its resolver, inside the tunnel; \"10.99.0.1:5353\" for another port.
dns = \"10.99.0.1\"
lookup = \"10.99.0.1:5454\"
";

const SITE_DNS: &str = "dns = \"10.2.0.1\"\n";

/// Two sites can have a tunnel without a hub, if each knows where the other is.
#[test]
fn a_tunnel_needs_no_hub() {
    assert!(EXAMPLE.contains(HUB));
    let without = EXAMPLE.replace(HUB, "");
    let mut c: Config = toml::from_str(&without).unwrap();
    assert_eq!(c.check().unwrap_err().field, "tunnel.site.endpoint");
    let with = without.replace(
        SITE_DNS,
        &format!("{SITE_DNS}endpoint = \"192.0.2.7:51900\"\n"),
    );
    c = toml::from_str(&with).unwrap();
    assert_eq!(c.check(), Ok(()));
    assert!(
        !c.warnings().any(|w| w.contains("hub")),
        "{:?}",
        c.warnings().collect::<Vec<_>>()
    );
    // Names that only the hub may answer then get no answer, which is allowed.
    assert!(!c.dns.hub_only.is_empty());

    // An older system gets a hub that it can never reach, which takes addresses that nobody
    // uses, and asks nobody for the other site.
    let old = previous(&c);
    let tunnel = old.tunnel.as_ref().unwrap();
    let hub = tunnel.hub.as_ref().unwrap();
    assert_eq!((hub.key, &*hub.host), (wire::NOBODY, "hub.invalid"));
    assert_eq!(hub.networks.as_slice(), ["240.0.0.0/24".parse().unwrap()]);
    assert_eq!(hub.lookup, Some("240.0.0.1:9".parse().unwrap()));
    assert_eq!(tunnel.site.as_ref().unwrap().endpoint, None);
    // A network that the config uses is skipped.
    c.tunnel.as_mut().unwrap().address = "240.0.0.5".parse().unwrap();
    if let Err(e) = c.check() {
        panic!("{e}");
    }
    let old = previous(&c);
    let hub = old.tunnel.unwrap().hub.unwrap();
    assert_eq!(hub.networks.as_slice(), ["240.0.1.0/24".parse().unwrap()]);

    // A tunnel to nobody is a mistake.
    let mut c: Config = toml::from_str(&without).unwrap();
    c.tunnel.as_mut().unwrap().site = None;
    c.nas = None;
    assert_eq!(c.check().unwrap_err().field, "tunnel");
}

/// The other site can have an endpoint of its own, with or without the hub's lookup.
#[test]
fn the_other_site_can_have_a_fixed_endpoint() {
    let read = |endpoint: &str| {
        let text = EXAMPLE.replace(SITE_DNS, &format!("{SITE_DNS}endpoint = \"{endpoint}\"\n"));
        toml::from_str::<Config>(&text)
    };
    for good in ["192.0.2.7:51900", "b.example.net:1", "10.250.0.1:51900"] {
        let c = read(good).unwrap();
        assert_eq!(c.check(), Ok(()), "{good}");
        assert_eq!(
            c.tunnel
                .as_ref()
                .unwrap()
                .site
                .as_ref()
                .unwrap()
                .endpoint
                .as_ref()
                .unwrap()
                .to_string(),
            good
        );
        assert_eq!(Document::parse(&document(&c)).unwrap().config, c);
        // An older system finds it where it has last been, or through the hub.
        let mut old = previous(&c);
        assert_eq!(
            old.tunnel.as_ref().unwrap().site.as_ref().unwrap().endpoint,
            None
        );
        old.time_server = c.time_server.clone();
        old.tunnel.as_mut().unwrap().site.as_mut().unwrap().endpoint = c
            .tunnel
            .as_ref()
            .unwrap()
            .site
            .as_ref()
            .unwrap()
            .endpoint
            .clone();
        assert_eq!(old, c);
    }
    // A private address must be one that the WAN may reach.
    let private = read("10.250.0.1:51900").unwrap();
    assert!(
        private
            .warnings()
            .any(|w| w.starts_with("tunnel.site.endpoint"))
    );
    assert!(
        !read("192.0.2.7:51900")
            .unwrap()
            .warnings()
            .any(|w| w.starts_with("tunnel.site.endpoint"))
    );
    for bad in ["192.0.2.7", "192.0.2.7:x", ":1", "192.0.2.7:65536"] {
        assert!(read(bad).is_err(), "{bad}");
    }
    for bad in [
        "192.0.2.7:0",
        "Hub.example:1",
        "10.1.0.5:51900",
        "10.2.0.9:51900",
        "10.99.0.1:51900",
        "127.0.0.1:1",
        "0.0.0.0:1",
        "198.18.0.1:1",
        "224.0.0.1:1",
    ] {
        let c = read(bad).unwrap();
        assert_eq!(
            c.check().unwrap_err().field,
            "tunnel.site.endpoint",
            "{bad}"
        );
    }
}

/// A time server can be trusted for the same reasons as the telemetry server.
#[test]
fn time_servers_are_trusted_for_a_reason() {
    let list = "    { host = \"nts.meta.com\", authority = \"digicert\" },\n";
    assert!(EXAMPLE.contains(list));
    let read = |servers: &str| toml::from_str::<Config>(&EXAMPLE.replace(list, servers));
    let der = [&[0x30, 0x82, 2, 0][..], &[7; 512]].concat();
    let pem = |der: &[u8]| {
        let lines = der.chunks(48).map(Base64::encode_string);
        let lines = lines.collect::<Vec<_>>().join("\n");
        format!("-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n")
    };
    let pin = format!("sha256//{}", Key([7; 32]));
    let server =
        |host: &str, trust: &str| format!("    {{ host = \"{host}\", trust = {trust} }},\n");
    let ca = format!("{{ ca = \"\"\"\n{}\"\"\" }}", pem(&der));
    let key = format!("{{ key = \"{pin}\" }}");
    let text = [
        server("a.example", &ca),
        server("b.example", &key),
        server("c.example", "{ authority = \"google\" }"),
    ]
    .concat();
    let c = read(&text).unwrap();
    assert_eq!(c.check(), Ok(()));
    let time = c.time.as_ref().unwrap();
    let trust: Vec<_> = time.server.iter().map(|s| s.trust).collect();
    let own = [TimeTrust::Ca, TimeTrust::Key(ServerKey([7; 32]))];
    assert_eq!(
        trust[2..],
        [own[0], own[1], TimeTrust::Authority(Authority::Google)]
    );
    assert_eq!(time.ca.as_ref().unwrap().der(), der);
    assert_eq!(Document::parse(&document(&c)).unwrap().config, c);
    assert!(!c.warnings().any(|w| w.contains("time.server")));

    // An older system cannot check them: in their place are names that nobody has.
    let old = previous(&c);
    let hosts: Vec<_> = old
        .time
        .as_ref()
        .unwrap()
        .server
        .iter()
        .map(|s| s.host.to_string())
        .collect();
    assert_eq!(
        hosts,
        [
            "time.cloudflare.com",
            "nts.netnod.se",
            "unknown-2.invalid",
            "unknown-3.invalid",
            "c.example"
        ]
    );
    assert_eq!(old.time.unwrap().ca, None);

    // One authority of one's own, or one key, for more than half is a warning.
    let three = |trust: &str| {
        read(
            &[
                server("a.example", trust),
                server("b.example", trust),
                server("c.example", trust),
            ]
            .concat(),
        )
        .unwrap()
    };
    for trust in [&ca, &key] {
        let c = three(trust);
        assert_eq!(c.check(), Ok(()));
        assert!(
            c.warnings().any(|w| w.starts_with("one authority")),
            "{trust}"
        );
    }
    // Two keys are two.
    let other = format!("{{ key = \"sha256//{}\" }}", Key([8; 32]));
    let c = read(
        &[
            server("a.example", &key),
            server("b.example", &other),
            server("c.example", &key),
        ]
        .concat(),
    )
    .unwrap();
    assert!(!c.warnings().any(|w| w.starts_with("one authority")));

    let mut other_der = der.clone();
    other_der[9] = 8;
    let other_ca = format!("{{ ca = \"\"\"\n{}\"\"\" }}", pem(&other_der));
    for bad in [
        [server("a.example", &ca), server("b.example", &other_ca)].concat(),
        "    { host = \"a.example\", authority = \"isrg\", trust = { authority = \"isrg\" } },\n"
            .into(),
        "    { host = \"a.example\" },\n".into(),
        "    { host = \"a.example\", trust = { authority = \"nobody\" } },\n".into(),
    ] {
        assert!(read(&bad).is_err(), "{bad}");
    }
    // The certificate and the servers that use it come together.
    let mut c = read(&text).unwrap();
    c.time.as_mut().unwrap().ca = None;
    assert_eq!(c.check().unwrap_err().field, "time.server");
    let mut c = example();
    c.time.as_mut().unwrap().ca = Some(pem(&der).parse().unwrap());
    assert_eq!(c.check().unwrap_err().field, "time.server");
}
