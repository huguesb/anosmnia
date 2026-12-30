//! What the configuration turns into, beyond what the tests of the whole path
//! show.

use config::{Config, State, Verdict};
use fw::policy::{Action, Addrs, Ports, Zones};
use fw::{Limit, Zone};
use router::{Error, Lease, Settings};
use std::net::Ipv4Addr;

fn ingress() -> Config {
    toml::from_str(include_str!("../../config/ingress.toml")).unwrap()
}

fn with(extra: &str) -> Config {
    let text = include_str!("../../config/ingress.toml");
    let config: Config = toml::from_str(&format!("{text}\n{extra}")).unwrap();
    config.check().unwrap();
    config
}

fn translate(c: &Config) -> Result<Settings, Error> {
    let mut s = Settings::NONE;
    s.translate(c).map(|()| s)
}

#[test]
fn implied_rules_come_first() {
    let s = translate(&ingress()).unwrap();
    s.policy.validate().unwrap();
    let ports: Vec<_> = s.policy.rules.iter().take(2).map(|r| r.dport).collect();
    assert_eq!(ports, [Ports::Range(68, 68), Ports::Range(51900, 51900)]);
    for r in &s.policy.rules[..2] {
        assert_eq!(
            (r.from, r.to),
            (Zones::of(&[Zone::WAN]), Zones::of(&[Zone::SELF]))
        );
        assert_eq!(r.action, Some(Action::Accept));
    }
    assert_eq!(s.policy.rules.len(), 2 + ingress().firewall.rule.len());
    let m = &s.policy.masquerades;
    assert_eq!((m[0].from, m[0].to), (Zones::ANY, Zones::of(&[Zone::WAN])));
    assert_eq!(m[1].to, Zones::of(&[Zone::LAN]));
    assert_eq!(s.policy.reserved_ports[..], [68, 51900, 51821, 443]);
}

#[test]
fn rules_keep_their_conditions() {
    let s = translate(&ingress()).unwrap();
    let rule = |name| {
        let at = ingress().firewall.rule.iter().position(|r| r.name == name);
        s.policy.rules[2 + at.unwrap()]
    };
    let nas = rule("nas-to-hub-tcp");
    assert_eq!((nas.src, nas.dst), (Addrs::In(0), Addrs::In(1)));
    assert_eq!(nas.dport, Ports::Range(443, 443));
    let limit = Some(Limit {
        per_minute: 1200,
        burst: 20,
    });
    assert_eq!(rule("ping").limit, limit);
    assert_eq!(rule("others-reject").action, Some(Action::Reject));
}

#[test]
fn forwards_are_allowed_before_the_rules() {
    let s = translate(&with(
        r#"
        [[nat.forward]]
        name = "web"
        protocol = "tcp"
        ports = "8080-8081"
        to = "10.1.0.40"
        to_port = 80
        source = "nas"
        "#,
    ))
    .unwrap();
    assert!(s.policy.rules[0].forwarded);
    let f = s.policy.port_forwards[0];
    assert_eq!((f.ports, f.to_port), ((8080, 8081), Some(80)));
    assert_eq!((f.to, f.src), (Ipv4Addr::new(10, 1, 0, 40), Addrs::In(0)));
}

#[test]
fn several_ports_make_a_set() {
    let mut c = ingress();
    c.firewall.rule[6].ports = ["80", "443", "8000-8010"]
        .map(|p| {
            config::Ports::new(
                p.split('-').next().unwrap().parse().unwrap(),
                p.split('-').next_back().unwrap().parse().unwrap(),
            )
            .unwrap()
        })
        .into_iter()
        .collect();
    let s = translate(&c).unwrap();
    assert_eq!(s.policy.rules[8].dport, Ports::In(0));
    assert_eq!(
        s.policy.port_sets[0][..],
        [(80, 80), (443, 443), (8000, 8010)]
    );
}

#[test]
fn established_connections_cannot_be_refused() {
    let mut c = ingress();
    c.firewall.rule[0].state = Some(State::Established);
    let rules = translate(&c).unwrap().policy.rules.len();
    assert_eq!(
        rules,
        1 + c.firewall.rule.len(),
        "accepting them is implied"
    );
    c.firewall.rule[0].verdict = Verdict::Drop;
    assert_eq!(translate(&c), Err(Error::EstablishedRefused));
}

#[test]
fn the_direct_flow_has_a_port_of_its_own() {
    let mut c = ingress();
    c.nas.as_mut().unwrap().remote.set_port(51900);
    c.nas.as_mut().unwrap().local.set_port(51901);
    assert_eq!(translate(&c), Err(Error::PortInUse));
}

#[test]
fn shaping_classes_have_priorities_and_shares() {
    let s = translate(&with(
        r#"
        [shaping]
        rate_kbit = 20000
        default = "bulk"
        [[shaping.class]]
        name = "calls"
        guaranteed_kbit = 5000
        [[shaping.class]]
        name = "bulk"
        guaranteed_kbit = 15000
        "#,
    ))
    .unwrap();
    let shape = s.shape.unwrap();
    assert_eq!(shape.rate, Some(2_500_000));
    assert_eq!(shape.weights[..2], [8, 24]);
    let first = s.policy.rules[0];
    assert_eq!((first.class, first.action), (Some(1), None));
}

/// What the config may change of what the router does for itself.
#[test]
fn settings_of_the_config() {
    let ingress = include_str!("../../config/ingress.toml");
    let read = |from: &str, to: &str| {
        assert!(ingress.contains(from), "{from}");
        let c: Config = toml::from_str(&ingress.replacen(from, to, 1)).unwrap();
        c.check().unwrap();
        translate(&c).unwrap()
    };
    let lan = "[lan]\n";
    let plain = read(lan, lan);
    assert_eq!(plain.interfaces()[1].1.mtu, 1500);
    assert!(plain.policy.port_forwards.is_empty());
    let to_wan = |s: &Settings| {
        s.policy
            .masquerades
            .iter()
            .filter(|m| m.to == Zones::of(&[Zone::WAN]))
            .count()
    };
    assert_eq!(to_wan(&plain), 1);
    assert_eq!(read(lan, "[lan]\nmtu = 1400\n").interfaces()[1].1.mtu, 1400);
    let none = read(lan, "[nat]\nwan_masquerade = false\n[lan]\n");
    assert_eq!(to_wan(&none), 0);
    let redirect = read("[dns]\n", "[dns]\nredirect = true\n");
    let f = &redirect.policy.port_forwards;
    assert_eq!(
        (f.len(), f[0].ports, f[0].to),
        (2, (53, 53), redirect.lan.0)
    );
}

#[test]
fn shaping_can_say_the_overhead_and_the_queue() {
    let shaping = |extra: &str| {
        let s = translate(&with(&format!(
            "[shaping]\nrate_kbit = 20000\ndefault = \"bulk\"\n{extra}\n[[shaping.class]]\nname = \"bulk\"\nguaranteed_kbit = 15000\n"
        )))
        .unwrap();
        let shape = s.shape.unwrap();
        (shape.overhead, shape.limit)
    };
    // 2.5 MB/s: 50 ms is 125 kB.
    assert_eq!(shaping(""), (38, 125_000));
    assert_eq!(shaping("overhead = 46\nqueue_ms = 100"), (46, 250_000));
}

#[test]
fn the_isp_cannot_take_over_our_networks() {
    let s = translate(&ingress()).unwrap();
    let lease = |address: &str, prefix, gateway: &str| router::Lease {
        address: address.parse().unwrap(),
        prefix,
        gateway: gateway.parse().unwrap(),
    };
    assert!(s.allows(&lease("198.51.100.10", 24, "198.51.100.1")));
    assert!(s.allows(&lease("192.168.1.10", 24, "192.168.1.1")));
    // Our LAN, a part of it, the other site, a tunnel, and all of them.
    assert!(!s.allows(&lease("10.1.0.77", 24, "10.1.0.78")));
    assert!(!s.allows(&lease("10.1.0.130", 25, "10.1.0.129")));
    assert!(!s.allows(&lease("10.2.0.9", 24, "10.2.0.1")));
    assert!(!s.allows(&lease("10.99.0.9", 28, "10.99.0.10")));
    assert!(!s.allows(&lease("10.200.0.9", 8, "10.200.0.1")));
    assert!(!s.allows(&lease("198.51.100.10", 24, "192.0.2.1")));
}

#[test]
fn blocklists_have_exceptions() {
    let mut c = with(
        r#"
        [blocklists]
        categories = ["ads", "malware"]
        allow_addresses = ["203.0.113.0/28"]
        "#,
    );
    c.dns.redirect = true;
    let s = translate(&c).unwrap();
    s.policy.validate().unwrap();
    assert_eq!(s.categories[..], ["ads", "malware"]);
    let except = s.policy.listed_except[0];
    assert_eq!(except.network(), Ipv4Addr::new(203, 0, 113, 0));
    let f = &s.policy.port_forwards;
    assert_eq!((f.len(), f[0].ports, f[0].to), (2, (53, 53), s.lan.0));
    // An ISP that hands out an address where blocked names lead does not get far.
    let lease = |a: [u8; 4], gateway: [u8; 4]| Lease {
        address: a.into(),
        prefix: 24,
        gateway: gateway.into(),
    };
    assert!(s.allows(&lease([198, 17, 0, 9], [198, 17, 0, 1])));
    assert!(!s.allows(&lease([198, 18, 0, 9], [198, 18, 0, 1])));
}
