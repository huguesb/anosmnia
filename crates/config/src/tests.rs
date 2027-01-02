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

/// Defaults that depend on other keys, and the forms of `tunnel.hub.dns`.
#[test]
fn keys_have_defaults() {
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
    // The older place of dns.redirect is gone.
    let text = EXAMPLE.replace("[blocklists]\n", "[blocklists]\nredirect_dns = true\n");
    assert!(toml::from_str::<Config>(&text).is_err());
}

/// A config is written in the oldest schema that has room for it, and so is the copy for an
/// older system, which is then the same.
#[cfg(not(next_schema))]
#[test]
fn a_config_without_ipv6_is_in_the_first_schema() {
    let bytes = document(&example());
    assert_eq!((SCHEMA, u16::from_le_bytes([bytes[4], bytes[5]])), (4, 1));
    let mut out = vec![0; MAX_DOCUMENT];
    let len = Document::parse(&bytes)
        .unwrap()
        .write_previous(&mut out)
        .unwrap();
    assert!(out[..len] == bytes[..]);
    assert_eq!(example().lost_in_previous().count(), 0);
}

/// Where the other ends are over IPv6: what may be said, and that an older system does
/// without it.
#[test]
fn tunnels_over_ipv6() {
    let read = |ipv6: &str, section: &str| {
        let ipv6 = format!("[ipv6]\ninternet = {ipv6}\nlan = \"fd00:0:0:a::/64\"\n");
        let text = format!("{EXAMPLE}\n{ipv6}\n[tunnel_ipv6]\n{section}\n");
        toml::from_str::<Config>(&text).unwrap()
    };
    let hub = "hub = \"2001:db8::1\"";
    let c = read("true", &format!("{hub}\nsite = \"[2001:db8:b::1]:51900\""));
    assert_eq!(c.check(), Ok(()));
    let field = |c: Config| c.check().unwrap_err().field;
    assert_eq!(field(read("false", hub)), "tunnel_ipv6");
    for bad in ["fd00::1", "::", "fe80::1", "ff02::1", "::ffff:192.0.2.1"] {
        let hub = format!("hub = \"{bad}\"");
        assert_eq!(field(read("true", &hub)), "tunnel_ipv6.hub", "{bad}");
    }
    for bad in ["[fd00::1]:5", "[2001:db8::1]:0"] {
        let site = format!("site = \"{bad}\"");
        assert_eq!(field(read("true", &site)), "tunnel_ipv6.site", "{bad}");
    }

    let bytes = document(&c);
    let mut out = vec![0; MAX_DOCUMENT];
    let new = Document::parse(&bytes).unwrap();
    assert_eq!(new.config, c);
    let len = new.write_previous(&mut out).unwrap();
    assert_eq!((bytes[4], out[4]), (3, 2));
    let old = Document::parse(&out[..len]).unwrap().config;
    let without = Config {
        tunnel_ipv6: None,
        ..c.clone()
    };
    assert_eq!((old, without.check()), (without, Ok(())));
    assert_eq!(c.lost_in_previous().count(), 1);
}

/// Where the log goes, and the copy for a system that cannot send it.
#[test]
fn the_log_server() {
    let read = |section: &str| {
        let text = format!("{EXAMPLE}\n[log]\n{section}\n");
        toml::from_str::<Config>(&text).map_err(|e| e.to_string())
    };
    let c = read("server = \"10.1.0.10:9428\"").unwrap();
    assert_eq!(c.check(), Ok(()));
    let log = c.log.as_ref().unwrap();
    let defaults = (&*log.path, log.interval_secs, log.devices);
    assert_eq!(defaults, ("/insert/jsonline", 5, false));
    assert!(log.tls.is_none() && c.log_login().is_none());

    let tls = "server = \"10.1.0.10:9428\"\n[log.tls]\nname = \"nas.example.org\"\ntrust = { authority = \"isrg\" }\nlogin = \"logs-1\"";
    let c = read(tls).unwrap();
    assert_eq!(
        (c.check(), c.log_login().map(|n| &**n)),
        (Ok(()), Some("logs-1"))
    );
    assert_eq!(c.logins().count(), c.login().iter().len() + 1);

    for (bad, field) in [
        ("server = \"1.2.3.4:9428\"", "log.server"),
        ("server = \"10.1.0.1:9428\"", "log.server"),
        ("server = \"10.1.0.10:0\"", "log.server"),
        ("server = \"10.1.0.10:1\"\npath = \"x\"", "log.path"),
        (
            "server = \"10.1.0.10:1\"\ninterval_secs = 0",
            "log.interval_secs",
        ),
        (&tls.replace("nas.example.org", "no name"), "log.tls.name"),
        (&tls.replace("logs-1", "No Label"), "log.tls.login"),
    ] {
        match read(bad) {
            Ok(c) => assert_eq!(c.check().unwrap_err().field, field, "{bad}"),
            Err(why) => assert!(field == "log.tls.name" || field == "log.path", "{why}"),
        }
    }

    let bytes = document(&c);
    let mut out = vec![0; MAX_DOCUMENT];
    let new = Document::parse(&bytes).unwrap();
    assert_eq!(new.config, c);
    let len = new.write_previous(&mut out).unwrap();
    assert_eq!((bytes[4], out[4]), (4, 3));
    let old = Document::parse(&out[..len]).unwrap().config;
    assert_eq!(
        old,
        Config {
            log: None,
            ..c.clone()
        }
    );
    assert_eq!(c.lost_in_previous().count(), 1);
}

/// The binary part is the fields of the config in their order, with postcard.
#[test]
fn the_binary_form_is_the_fields_in_their_order() {
    let config = example();
    let bytes = document(&config);
    let size = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let body = &bytes[HEADER..HEADER + size];
    // Less the absent fields that a newer schema adds, as in the test build with the next one.
    let all = postcard::to_allocvec(&config).unwrap();
    let schema = u16::from_le_bytes([bytes[4], bytes[5]]);
    assert_eq!(body, &all[..all.len() - usize::from(SCHEMA - schema)]);
    let (first, _) = postcard::take_from_bytes::<Label>(body).unwrap();
    assert_eq!(first, config.hostname);
}

/// The test build with `NEXT_SCHEMA=1` has a schema 5 with one more field. It shows how a
/// new schema has to be written: the copy for a system with schema 4 does without the field,
/// and is at least as strict as the config.
#[cfg(next_schema)]
mod next_schema {
    use super::*;

    fn copy(config: &Config) -> (Vec<u8>, Vec<u8>) {
        let bytes = document(config);
        let mut out = vec![0; MAX_DOCUMENT];
        let len = Document::parse(&bytes)
            .unwrap()
            .write_previous(&mut out)
            .unwrap();
        out.truncate(len);
        (bytes, out)
    }

    #[test]
    fn a_config_is_in_the_oldest_schema_with_room_for_it() {
        let schema = |b: &[u8]| u16::from_le_bytes([b[4], b[5]]);
        let (plain, copy_of_plain) = copy(&example());
        assert_eq!((SCHEMA, schema(&plain)), (5, 1));
        assert!(copy_of_plain == plain);
        assert_eq!(Document::parse(&plain).unwrap().config.next, None);

        let mut quiet = example();
        quiet.next = Some(Next { quiet_hub: true });
        let (new, old) = copy(&quiet);
        assert_eq!((schema(&new), schema(&old)), (5, 4));
        assert_eq!(Document::parse(&new).unwrap().config, quiet);
        // The copy has the stricter config.
        let stricter = Config {
            tunnel: None,
            nas: None,
            next: None,
            ..quiet.clone()
        };
        let old_doc = Document::parse(&old).unwrap();
        assert_eq!((old_doc.generation, old_doc.text), (7, EXAMPLE));
        assert_eq!(old_doc.config, stricter);
        assert!(quiet.lost_in_previous().count() == 1);
        // Without the field, nothing is lost.
        quiet.next = Some(Next::default());
        let (new, old) = copy(&quiet);
        assert_eq!((schema(&new), schema(&old)), (5, 4));
        assert_eq!(
            Document::parse(&old).unwrap().config.tunnel,
            example().tunnel
        );
    }

    /// Whoever comes through the hub gets no answer.
    #[test]
    fn the_new_field_is_strict() {
        let mut c = example();
        assert!(c.dns_from_hub() && c.admin_from_hub());
        c.next = Some(Next { quiet_hub: true });
        assert!(!c.dns_from_hub() && !c.admin_from_hub());
        let text = format!("{EXAMPLE}\n[next]\nquiet_hub = true\n");
        assert_eq!(toml::from_str::<Config>(&text).unwrap(), c);
    }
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
    let renamed = |name: &str| {
        format!("[[dns.override]]\nname = \"{name}\"\naddress = \"10.1.0.21\"\n\n[tunnel]")
    };
    let ours = example().dns.suffix.to_string();
    let theirs = example().tunnel.unwrap().site.unwrap().suffix.to_string();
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
        ("[tunnel]", &renamed("play.example.com"), "no problem"),
        (
            "[tunnel]",
            &renamed("play..com"),
            "dns.override number 2: not a",
        ),
        (
            "[tunnel]",
            &renamed("game.example.org"),
            "dns.override number 2: the name",
        ),
        (
            "[tunnel]",
            &renamed(&ours),
            "dns.override number 2: names of",
        ),
        (
            "[tunnel]",
            &renamed(&format!("x.{ours}")),
            "dns.override number 2: names of",
        ),
        ("[tunnel]", &renamed(&format!("x{ours}")), "no problem"),
        (
            "[tunnel]",
            &renamed(&theirs),
            "dns.override number 2: names of",
        ),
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
            "macs = [\"02:00:5e\"",
            "networks = [\"10.1.0.8/32\"]\nmacs = [\"02:00:5e\"",
            "firewall.set number 2: has networks and macs",
        ),
        (
            "macs = [\"02:00:5e\", \"02:00:00:00:01:20\"]",
            "",
            "firewall.set number 2: needs networks or macs",
        ),
        (
            "\"02:00:00:00:01:20\"",
            "\"02:00:5e:00:01:20\"",
            "firewall.set number 2: one of the macs is covered",
        ),
        (
            "\"02:00:00:00:01:20\"",
            "\"02:00:5e\"",
            "firewall.set number 2: one of the macs is covered",
        ),
        (
            "from = \"lan\"\nsource = \"cameras\"",
            "source = \"cameras\"",
            "firewall.rule number 1: a set with macs",
        ),
        (
            "from = \"lan\"\nsource = \"cameras\"",
            "from = \"site\"\nsource = \"cameras\"",
            "firewall.rule number 1: a set with macs",
        ),
        (
            "source = \"cameras\"",
            "destination = \"cameras\"",
            "firewall.rule number 1: a set with macs",
        ),
        (
            "[shaping]",
            &masquerade("lan", "source = \"cameras\""),
            "nat.masquerade number 1: a set with macs",
        ),
        (
            "[shaping]",
            &forward("protocol = \"tcp\"\nports = \"99\"\nsource = \"cameras\""),
            "nat.forward number 2: a set with macs",
        ),
        (
            "source = \"guests\"",
            "source = \"nobody\"",
            "firewall.rule number 4: there is no address",
        ),
        (
            "protocol = \"tcp\"\nports = [",
            "ports = [",
            "firewall.rule number 7: ports need",
        ),
        (
            "[[nat.forward]]",
            &with_rule("per_second = 0"),
            "firewall.rule number 11: per_second",
        ),
        (
            "class = \"bulk\"",
            "class = \"none\"",
            "firewall.rule number 7: there is no shaping",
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
        ("02:00:5e", "02:00"),
        ("02:00:5e", "02:00:5e:00"),
        ("02:00:5e", "02:00:5"),
        ("02:00:5e", "03:00:5e"),
        ("02:00:00:00:01:20", "ff:ff:ff:ff:ff:ff"),
        ("02:00:00:00:01:20", "00:00:00:00:00:00"),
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
    fn fill<T: Clone, L: heapless::LenType, const N: usize>(
        list: &mut heapless::Vec<T, N, L>,
        item: T,
    ) {
        list.clear();
        while list.push(item.clone()).is_ok() {}
    }
    fn long<L: heapless::LenType, const N: usize>() -> heapless::String<N, L> {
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
    fill(
        &mut c.dns.overrides,
        Override {
            name: long(),
            address: ip,
        },
    );
    let mut set = AddressSet {
        name: long(),
        networks: heapless::Vec::new(),
        macs: heapless::Vec::new(),
    };
    // It has either these or networks, which take less.
    fill(&mut set.macs, Device::One([254; 6]));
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

    let net6: Net6 = "fd00::1/128".parse().unwrap();
    let mut v6 = Ipv6 {
        internet: true,
        lan: net6,
        tunnel: Some(net6.network()),
        hub_networks: heapless::Vec::new(),
        site_address: Some(net6.network()),
        site_networks: heapless::Vec::new(),
        names: heapless::Vec::new(),
        set: heapless::Vec::new(),
    };
    fill(&mut v6.hub_networks, net6);
    fill(&mut v6.site_networks, net6);
    fill(&mut v6.names, long());
    let mut set = AddressSet6 {
        name: long(),
        networks: heapless::Vec::new(),
    };
    fill(&mut set.networks, net6);
    fill(&mut v6.set, set);
    println!("ipv6: {}", size_of::<Ipv6>());
    c.ipv6 = Some(v6);

    let binary = postcard::to_stdvec(&c).unwrap().len();
    // The tunnel and shaping parts of the example are not at their limit; they
    // can grow by less than 1 KiB.
    println!("largest binary {binary}, in memory {}", size_of::<Config>());
    assert!(binary + 1024 <= 44 * 1024);
    assert!(size_of::<Config>() <= 48 * 1024);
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

/// Another one.
const HYBRID: &str = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA9DqSokMLMdNpoZ8AfUYKBcKShDS+g6HrOIxycuiW/vxSN2csAlSzSzEmcDUgwhQ134yk9+xYyCUJJGoxuYwBL/sca43ztug5BlxvNcdfFxPTZUEKmBz0XPQV+MuPxa8XSVdf4/0zRrYG5uEadMhDPljfDSzHzdqyKQE6gQKpCSKjbJjaBla5wrovaY36rybi8UjVFLUDYqXJKJ6G93VfOYKOxIsEob0cwj+bb3U79LZnPbamzI7T3v35uVZO4Hs1G1RmeuOgcq2TezPMZa8/QwXRjUOj4DP99bq612iPoPN+gbM+4po+WgVkmTZdUyHqJpIr5jJf54GSW4I7AnNKpTX3tTLUD0gR4oEXt8NDuU4HclbwIvQDNbfTaTwpisEDUvNetYnLNYsvrsIFZD3ePqSlza2UalFSNsplYUPFTWDCylEPp3sNg2iUrdXK4jwdDvLTu/5MjraDdP/SR2uEH+lS8HI07sKzGwuc5xAZ5B9dwqxocuHvw7avPeszfXChxevKnyL5SY7ojTAP6vv40UCuwuIE/TlwPU2gNBxPmkD4xEldYaj/3SmQANNQNhZaoFJrpwhb85FOVDUsDpbDtAu7c3gOKTYtVCg0tuySHzUM1cUAW0JHDyw1azaM53xcO4KMSpIZxVAhTqecL7KNlB8tm0n9ApTnMqgBeYQ55s2J9yS243d6KhpfOCBbXDxKrvlEHLYUPpDVaGzlWrPsWCs944BASyVAknf1W1qvOBS7D7LThgQq31HiSm3fweqQQg669tg8wtgw2zvtQUgx9pJYblpwHpiOqQDL03paPkWYKOHxkLFPCwl0LWzLMi4vXoCeg1nLdUIL5AdUTqisjL8eidFVlHuyBHPLq7/eQSBLYW7QUvVrFRbllcVJbb1+r5BfLv57FcFtkWycRq5lA0n1C3+WOy521L+j8DoLQVhU/MJ64/jLnpfNy+8VVa9gR2L6b4vdoNZROWDXAq/1gfb03ZNY/pwlV5Hkhm3KlTcRmdj9R/sE6mssuDQHnmZfMkEvzSKKNF42yalPePjm3u91aCk1xAfysAolqVwEt3rlFVaT+547E22i/OCryfC9eMv9Wmw1N4Y16za1BUg59RtamQyW1n9t1uNph8PhJ7IDkkWh6R8c75VYwkpNlnkVfRYy1a9cR8QKvVqspYLqAKKtaT/udFmCCYEnkfHnEu9xkuLHhuau3hkwN+Gpk4wChqHk31R/YsGErZDILKvXKlXo47hO8LqEuyxCyXfqzxrqauMI7tNXNhEniAPPkiZ8aIcXxXDZhTYR2GzeFvLlduD2uAkVrPGdWFOoMB/xS7S6raNlagZJdC/bk6i3nP96CXBPENBU3xcWFm6ydzDZzCiO8XzHH5QXJvetlenVkhxE4Yimqp0kbA18iSZS4KiRl7UTIoRRG/rZgINAiGu13OYTr1R6YYgJoyYbChlCy6J6k7MtFsftbR5Ky1PBRhyGlBdX9xSmey2NzynjSlxmXz06wp/D/mB4eKryvS1LZyhKa/DH7AsK3VqXspZnJqPEeBZBkTvohd/9laqhUmyjrEVQiKmrl2fx4QZ4pABX52h3P9WEL0NLK42DhjsDXQoEFgd9qRXn0Y1Vfz4VL6wmHiFuYHMPO11xvDyr6ZCEN32D+gPFkOuP9wRQLRm4hzUez230RWujEWPrySXSRv0KMghGgNnF8uuuXtIDp4aoful2x63wXdvw64w5tPXaPikYGyEKRjwsbpUguHb+ZTNh7SQ3+Jn1rW/UlxS/TUKJKytXghO+Nm5EaTx8pUPl/rCK someone@example";

#[test]
fn ssh_keys_are_read_as_in_their_files() {
    let read = |text: &str| text.parse::<SshKey>();
    let line = EXAMPLE.split('"').find(|t| t.starts_with("ssh-ed25519"));
    let line = line.unwrap().strip_suffix(" me@laptop").unwrap();
    // From "openssl pkey -pubin -outform DER" and sha256.
    let hashes = [
        (line, "sha256//JRv3xDc3XiHzRWDNfSoRFfHKXjwCPElbHpHQ0SFXrn4="),
        (
            HYBRID,
            "sha256//1auGVDVqeOTQ4It2mVJaIw/Ygba+/zIuSpQNYMm0VV4=",
        ),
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
        ("ssh-mldsa44-ed25519", "expected"),
        ("ssh-mldsa87-p384", "post-quantum"),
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

/// The example must not shut administrators out, and a config that does must say so.
#[test]
fn a_config_that_shuts_the_lan_out_is_noticed() {
    let shut_out = |c: &Config| c.warnings().any(|w| w.contains("admin.port"));
    let c = example();
    assert!(!shut_out(&c));
    let at = c
        .firewall
        .rule
        .iter()
        .position(|r| r.name == "lan-to-router")
        .unwrap();
    let with = |change: &dyn Fn(&mut Rule)| {
        let mut c = c.clone();
        change(&mut c.firewall.rule[at]);
        shut_out(&c)
    };
    assert!(with(&|r| r.verdict = Verdict::Drop));
    assert!(with(&|r| r.to = Some(Zone::Wan)));
    assert!(with(&|r| r.protocol = Some(Protocol::Udp)));
    assert!(with(&|r| {
        r.protocol = Some(Protocol::Tcp);
        r.ports.push(Ports::new(53, 53).unwrap()).unwrap();
    }));
    assert!(!with(&|r| {
        r.protocol = Some(Protocol::Tcp);
        r.ports
            .push(Ports::new(c.admin.port, c.admin.port).unwrap())
            .unwrap();
    }));
    // Some get in, or some do not.
    assert!(!with(&|r| r.source = Some("guests".try_into().unwrap())));
    let mut c = c.clone();
    let mut first = c.firewall.rule[at].clone();
    (first.source, first.verdict) = (Some("guests".try_into().unwrap()), Verdict::Reject);
    c.firewall.rule.insert(at, first).unwrap();
    assert!(!shut_out(&c));
}

/// The section for IPv6 that goes with the example.
const IPV6: &str = r#"
[ipv6]
internet = true
lan = "fd00:0:0:a::/64"
tunnel = "fd00::10.99.0.2"
hub_networks = ["fd00::/64"]
site_address = "fd00::10.99.0.3"
site_networks = ["fd00:0:0:b::/64"]
names = ["printer"]

[[ipv6.set]]
name = "guests"
networks = ["fd00:0:0:a::10.1.0.192/122"]
"#;

fn with_ipv6(change: impl Fn(&str) -> String) -> Result<Config, String> {
    let text = format!("{EXAMPLE}\n{}", change(IPV6));
    let config: Config = toml::from_str(&text).map_err(|e| e.message().to_string())?;
    config.check().map_err(|e| e.to_string())?;
    Ok(config)
}

#[test]
fn ipv6_is_checked() {
    let good = with_ipv6(str::to_string).unwrap();
    let v6 = good.ipv6.as_ref().unwrap();
    assert_eq!(v6.own(&good.lan).to_string(), "fd00::a:0:0:a01:1");
    assert_eq!(v6.networks_of(&"guests".try_into().unwrap()).len(), 1);
    for (from, to, problem) in [
        ("lan = \"fd00:0:0:a::/64\"", "", "missing field"),
        ("a::/64", "a::/60", "beyond its prefix"),
        ("0:a::/64", "0::/60", "/64"),
        ("\"fd00:0:0:a::/64", "\"2001:db8::/64", "private"),
        ("\"fd00:0:0:a::/64", "\"fc00::/64", "private"),
        ("tunnel = \"fd00::10.99.0.2\"", "", "needed with"),
        ("::10.99.0.2", ":0:0:a::2", "inside the LAN"),
        ("::10.99.0.2", ":0:0:b::2", "contains ipv6.tunnel"),
        ("::10.99.0.2", "::", "address of a network"),
        ("::10.99.0.2", "::10.99.0.3", "same as ipv6.tunnel"),
        ("[\"fd00::/64\"]", "[\"::/0\"]", "private"),
        ("[\"fd00::/64\"]", "[\"fd00:0:0:a::1/128\"]", "of the LAN"),
        ("[\"fd00::/64\"]", "[\"fd00:0:0:b::/64\"]", "hub also"),
        ("0:b::/64", "0:8::/61", "overlaps"),
        ("\"printer\"", "\"fax\"", "ipv6.names number 1"),
        ("\"printer\"", "\"printer\", \"printer\"", "twice"),
        ("\"guests\"", "\"others\"", "no firewall.set"),
        ("\"guests\"", "\"cameras\"", "as it is"),
        ("[\"fd00:0:0:a::10.1.0.192/122\"]", "[]", "at least one"),
    ] {
        assert!(IPV6.contains(from), "{from}");
        let found = with_ipv6(|t| t.replacen(from, to, 1)).unwrap_err();
        assert!(found.contains(problem), "{from} -> {to}: {found}");
    }
    // Wider is fine for the hub, as with IPv4: the most specific route wins.
    with_ipv6(|t| t.replace("[\"fd00::/64\"]", "[\"fd00::/48\"]")).unwrap();
    // Neither tunnel is needed.
    let alone = "[ipv6]\nlan = \"fd00:0:0:a::/64\"\n";
    let alone = with_ipv6(|_| alone.to_string()).unwrap();
    assert!(!alone.ipv6.unwrap().internet);
    let mut c = good.clone();
    c.nas = None;
    c.tunnel.as_mut().unwrap().site = None;
    assert_eq!(c.check().unwrap_err().field, "ipv6.site_networks");
    c.tunnel = None;
    assert_eq!(c.check().unwrap_err().field, "ipv6.hub_networks");
}

/// A system that does not know IPv6 gets the config without it, and passes on none.
#[cfg(not(next_schema))]
#[test]
fn an_older_system_gets_no_ipv6() {
    let c = with_ipv6(str::to_string).unwrap();
    let bytes = document(&c);
    let read = Document::parse(&bytes).unwrap();
    assert_eq!((bytes[4], &read.config), (2, &c));
    assert_eq!(c.lost_in_previous().count(), 1);
    let mut out = vec![0; MAX_DOCUMENT];
    let len = read.write_previous(&mut out).unwrap();
    // To the byte what the first version writes for the config without the section.
    assert!(out[..len] == document(&example())[..]);
}

/// A rule that keeps somebody out must do so for IPv6 too, or the admin hears of it.
#[test]
fn rules_that_do_not_hold_for_ipv6_are_named() {
    let open = |c: &Config| c.open_to_ipv6().map(|n| n.to_string()).collect::<Vec<_>>();
    assert!(open(&example()).is_empty(), "there is no IPv6");
    let c = with_ipv6(str::to_string).unwrap();
    assert!(open(&c).is_empty(), "{:?}", open(&c));
    let at = IPV6.find("[[ipv6.set]]").unwrap();
    let mut c = with_ipv6(|t| t[..at].to_string()).unwrap();
    assert_eq!(open(&c), ["guests-stay-out"]);
    // What nothing later allows stays closed, and so does what is refused as a whole.
    c.firewall.rule.retain(|r| r.name != "lan-to-site");
    assert!(open(&c).is_empty());
}
