use std::collections::{HashMap, HashSet};

use abi::time::{self, Clock};
use abi::{COUNTERS, COUNTS, Disk, Keys, Lease, Network, ServiceState, ServiceStatus, System};

use super::*;

fn service(name: &str, published: u32, counts: [u32; COUNTS]) -> ServiceStatus {
    let mut padded = [0; 16];
    padded[..name.len()].copy_from_slice(name.as_bytes());
    ServiceStatus {
        name: padded,
        state: ServiceState::Running,
        failures: 1,
        running_secs: 2,
        published,
        reason: [0; abi::REASON_LEN],
        cpu_us: 12_000_345,
        memory: 65536,
        counts,
    }
}

/// Made-up numbers, all different.
fn with<R>(hosts: usize, f: impl FnOnce(&Numbers) -> R) -> R {
    let counts = core::array::from_fn(|i| 100 + i as u32);
    let services = [
        service("dhcpc", 5000, [0; COUNTS]),
        service("dhcpd", 7, [0; COUNTS]),
        service("dns", 1, counts),
        service("tunnel", 0, [0; COUNTS]),
        service("admin", 200_000, [0; COUNTS]),
        service("telemetry", 0, counts),
        service("time", 3, time_counts()),
        service("ntp", 1, counts),
    ];
    let hosts: Vec<Host> = (0..hosts)
        .map(|i| Host {
            mac: [2, 0, 0, 0, 1, i as u8],
            name: if i == 0 { "nas" } else { "" },
            up: [i as u64, 1, 2, 3],
            down: [u64::MAX; 4],
        })
        .collect();
    let tunnel = Tunnel {
        name: "hub",
        up: true,
        session_age_ms: Some(61_005),
        received: 1 << 40,
        sent: 3,
    };
    let site = Tunnel {
        name: "site",
        up: false,
        session_age_ms: None,
        ..tunnel
    };
    let mut lists = abi::Lists {
        kept: abi::ListsKept::Yes,
        made: 1_797_000_000,
        ..abi::Lists::default()
    };
    lists.categories[0].name[..3].copy_from_slice(b"ads");
    lists.categories[0].names = 5;
    lists.categories[0].wanted = true;
    f(&Numbers {
        instance: "ingress",
        labels: &[("site", "a")],
        uptime_ms: 1_234_567,
        generation: 9,
        system: System {
            slot: Some(1),
            image: [0; 32],
            on_trial: false,
            version: Some([1, 2, 3]),
            disk: Disk::Good,
            last_start: [0; abi::LAST_START_LEN],
            keys: Keys::Own,
            tunnel_key: [0; 32],
            config_on_trial: false,
            config_is_older_form: false,
            waiting: None,
        },
        network: Network {
            wan_link: true,
            lan_link: true,
            lease: Some(Lease {
                address: [192, 0, 2, 7].into(),
                prefix: 24,
                gateway: [192, 0, 2, 1].into(),
            }),
            wan_mac: [0; 6],
            lan_mac: [0; 6],
            speeds: [1000, 0, 1, 100, Network::NO_SOCKET, Network::NO_SOCKET],
            wants_uplink: true,
            uplink: abi::Uplink {
                network: Some(abi::Delegated {
                    network: "2001:db8:a::".parse().unwrap(),
                    len: 56,
                    preferred_until: 4000,
                    valid_until: 6000,
                }),
                gateway: None,
            },
        },
        kernel: core::array::from_fn(|i| 1_000_000 + i as u64),
        services: &services,
        tunnels: &[tunnel, site],
        hosts: &hosts,
        time: Time {
            clock: Some(Clock {
                started_us: 1_797_000_000_000_000,
                error_us: 2500,
                set_us: 234_567_000,
                stratum: 2,
                reference: [192, 0, 2, 7],
            }),
            needed: 2,
            servers: &["one.example", "two.example", "three.example"],
        },
        lists,
    })
}

fn time_counts() -> [u32; COUNTS] {
    let server = |state, ahead| time::Server { state, ahead }.encode();
    let mut counts = [0; COUNTS];
    counts[0] = server(1, Some(-12));
    counts[1] = server(16, Some(i32::MAX));
    counts[8..].copy_from_slice(&[7, 8, 9, 77_000]);
    counts
}

fn text(hosts: usize, room: usize) -> String {
    text_as(Format::Prometheus, hosts, room)
}

fn text_as(format: Format, hosts: usize, room: usize) -> String {
    let mut out = vec![0; room];
    let len = with(hosts, |n| write(n, format, &mut out));
    String::from_utf8(out[..len].to_vec()).unwrap()
}

/// Reads the line protocol as VictoriaMetrics does, and returns each series as the other
/// format would have it.
fn read_influx(text: &str) -> HashMap<String, f64> {
    assert!(text.is_empty() || text.ends_with('\n'));
    let line = |line: &str| {
        // What is behind a backslash does not end anything.
        let (mut parts, mut quoted) = (vec![String::new()], false);
        let mut name = None;
        for c in line.chars() {
            match c {
                '\\' if !quoted => quoted = true,
                ' ' | ',' if !quoted => {
                    assert!(name.is_none() || c == ' ', "{line}");
                    if c == ' ' {
                        assert!(name.replace(parts.len()).is_none(), "{line}");
                    }
                    parts.push(String::new());
                }
                _ => {
                    parts.last_mut().unwrap().push(c);
                    quoted = false;
                }
            }
        }
        assert_eq!(name, Some(parts.len() - 1), "{line}");
        let (field, value) = parts
            .pop()
            .unwrap()
            .split_once('=')
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .unwrap();
        let labels = parts[1..].iter().map(|l| {
            let (label, value) = l.split_once('=').unwrap();
            assert!(!value.is_empty(), "{line}");
            format!("{label}=\"{value}\"")
        });
        let labels: Vec<_> = labels.collect();
        let id = format!("{}_{field}{{{}}}", parts[0], labels.join(","));
        (id, value.parse().unwrap())
    };
    text.lines().map(line).collect()
}

/// The telemetry service has room for this much text, see its `TEXT`.
#[test]
fn the_largest_sample_fits() {
    let len = text_as(Format::Influx, 64, 1 << 20).len();
    println!("{len} bytes with 64 hosts");
    assert!(len < 80 << 10);
}

#[test]
fn both_formats_say_the_same() {
    let size = 1 << 17;
    // An empty label is the same as none.
    let others = read(&text(3, size)).into_iter();
    let others: HashMap<_, _> = others
        .map(|(id, n)| (id.replace(",name=\"\"", ""), n))
        .collect();
    let whole = text_as(Format::Influx, 3, size);
    println!("{whole}\n{} bytes", whole.len());
    assert_eq!(read_influx(&whole), others);
    for room in 0..whole.len() {
        let part = text_as(Format::Influx, 3, room);
        assert!(whole.starts_with(&part) && part.len() <= room);
        read_influx(&part);
    }
    for (value, escaped) in [
        ("a b", "a\\ b"),
        ("a,b=c", "a\\,b\\=c"),
        (" ", "\\ "),
        ("é", "é"),
    ] {
        let line = with(0, |n| {
            let mut numbers = Numbers {
                labels: &[("x", value)],
                ..*n
            };
            numbers.hosts = &[];
            let mut out = vec![0; 200];
            let len = write(&numbers, Format::Influx, &mut out);
            String::from_utf8(out[..len].to_vec()).unwrap()
        });
        assert!(
            line.starts_with(&format!(
                "omnia,instance=ingress,x={escaped},version=1.2.3,slot=B info=1\n"
            )),
            "{line}"
        );
    }
}

/// Checks the text against the format, and returns the value of each series.
fn read(text: &str) -> HashMap<String, f64> {
    let (mut series, mut kinds) = (HashMap::new(), HashMap::new());
    let mut current = String::new();
    let mut done = HashSet::new();
    let name_ok = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_lowercase())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    assert!(text.is_empty() || text.ends_with('\n'));
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, help) = rest.split_once(' ').unwrap();
            assert!(help.ends_with('.') && !help.contains('\\'), "{line}");
            // All of one name are together.
            assert!(done.insert(name.to_string()), "{line}");
            current = name.into();
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').unwrap();
            assert_eq!(name, current);
            assert_eq!(kind == "counter", name.ends_with("_total"), "{line}");
            assert!(matches!(kind, "counter" | "gauge"));
            kinds.insert(name.to_string(), kind.to_string());
            continue;
        }
        let (name, rest) = line.split_once('{').unwrap();
        assert!(
            name_ok(name) && name.starts_with("omnia_") && name == current,
            "{line}"
        );
        assert!(kinds.contains_key(name), "{line}");
        let (labels, value) = rest.split_once("} ").unwrap();
        let mut seen = HashSet::new();
        for label in labels.split(',') {
            let (label, value) = label.split_once('=').unwrap();
            assert!(name_ok(label) && seen.insert(label), "{line}");
            let known = config::METRIC_LABELS.contains(&label);
            assert!(
                known || label == "site",
                "{label} could clash with the config"
            );
            let inner = value.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
            assert!(!inner.contains(['"', '\\', '{', '}']), "{line}");
        }
        let value: f64 = value.parse().unwrap();
        let negative = name == "omnia_time_server_ahead_seconds";
        assert!(value.is_finite() && (value >= 0.0 || negative));
        let id = line.rsplit_once(' ').unwrap().0;
        assert!(
            series.insert(id.to_string(), value).is_none(),
            "{line} twice"
        );
    }
    series
}

#[test]
fn the_text_has_the_right_form_and_values() {
    let text = text(3, 1 << 17);
    let series = read(&text);
    println!("{text}\n{} series, {} bytes", series.len(), text.len());
    let of = |id: &str| {
        let (name, labels) = id.split_once('{').unwrap();
        let more = if labels == "}" { "" } else { "," };
        series[&format!("{name}{{instance=\"ingress\",site=\"a\"{more}{labels}")]
    };
    let kernel = |name: &str| {
        let at = COUNTERS.iter().position(|c| *c == name).unwrap();
        1_000_000.0 + at as f64
    };
    assert_eq!(of("omnia_info{version=\"1.2.3\",slot=\"B\"}"), 1.0);
    assert_eq!(of("omnia_uptime_seconds{}"), 1234.567);
    assert_eq!(
        of("omnia_cpu_seconds_total{core=\"0\",use=\"dns\"}"),
        12.000345
    );
    let idle = of("omnia_cpu_seconds_total{core=\"1\",use=\"idle\"}");
    assert_eq!(idle, kernel("core 1: idle") / 1e6);
    let bytes = "omnia_port_bytes_total{port=\"lan\",direction=\"out\"}";
    assert_eq!(of(bytes), kernel("lan: bytes out"));
    let dropped = "omnia_port_dropped_total{port=\"wan\",direction=\"in\"}";
    assert_eq!(of(dropped), kernel("wan: no room in"));
    let refused = "omnia_port_refused_total{port=\"lan\",direction=\"in\"}";
    assert_eq!(of(refused), kernel("lan: refused in"));
    let reason = "omnia_dropped_packets_total{reason=\"no address\"}";
    assert_eq!(of(reason), kernel("dropped: no address"));
    assert_eq!(
        of("omnia_disk_written_bytes_total{}"),
        512.0 * kernel("disk: blocks written")
    );
    assert_eq!(of("omnia_wan_lease_seconds{}"), 5000.0 - 1234.0);
    assert_eq!(of("omnia_wan_ipv6_network_seconds{}"), 6000.0 - 1234.0);
    assert_eq!(of("omnia_wan_ipv6_up{}"), 0.0);
    assert_eq!(
        of("omnia_tunnel_session_age_seconds{tunnel=\"hub\"}"),
        61.005
    );
    assert!(!text.contains("session_age_seconds{instance=\"ingress\",site=\"a\",tunnel=\"site\"}"));
    assert_eq!(
        of("omnia_dns_answers_total{result=\"no such name\"}"),
        101.0
    );
    assert_eq!(of("omnia_dns_questions_total{server=\"hub\"}"), 105.0);
    assert_eq!(of("omnia_telemetry_samples_total{result=\"lost\"}"), 101.0);
    assert_eq!(of("omnia_time_seconds{}"), 1_797_001_234.567);
    assert_eq!(of("omnia_time_error_seconds{}"), 0.1025);
    assert_eq!(of("omnia_time_servers_agreeing{}"), 3.0);
    assert_eq!(of("omnia_time_server_good{server=\"one.example\"}"), 1.0);
    assert_eq!(of("omnia_time_server_good{server=\"three.example\"}"), 0.0);
    let ahead = |server: &str| {
        of(&format!(
            "omnia_time_server_ahead_seconds{{server=\"{server}\"}}"
        ))
    };
    assert_eq!(
        (ahead("one.example"), ahead("two.example")),
        (-0.0012, 838.8607)
    );
    let reason = "server=\"two.example\",reason=\"most others say another time\"";
    assert_eq!(of(&format!("omnia_time_server_problem{{{reason}}}")), 1.0);
    assert_eq!(of("omnia_service_heap_used_bytes{service=\"time\"}"), 77e3);
    let nas = "mac=\"02:00:00:00:01:00\",name=\"nas\",direction=\"from\"";
    assert_eq!(
        of(&format!("omnia_host_bytes_total{{{nas},side=\"other\"}}")),
        6.0
    );
    // Every counter of the kernel is somewhere.
    let count = |start: &str| series.keys().filter(|k| k.starts_with(start)).count();
    assert_eq!(count("omnia_port_"), 18);
    assert_eq!(count("omnia_dropped_packets_total"), 14);
    assert_eq!(count("omnia_dns_questions_total"), 3);
    assert_eq!(count("omnia_dns_blocked_total"), 1);
    assert_eq!(count("omnia_blocklists_names"), 1);
    assert_eq!(count("omnia_socket_link"), 4);
    assert_eq!(count("omnia_ntp_questions_total"), 4);
    assert_eq!(of("omnia_ntp_synchronized{}"), 1.0);
}

/// If this grows, so does what it costs on the server.
#[test]
fn there_are_not_many_series() {
    let few = read(&text(0, 1 << 17)).len();
    assert!(few <= 137, "{few}");
    assert_eq!(read(&text(64, 1 << 17)).len(), few + 64 * 4);
}

#[test]
fn a_text_without_enough_room_ends_with_a_whole_line() {
    let whole = text(2, 1 << 17);
    for room in 0..whole.len() {
        let part = text(2, room);
        assert!(whole.starts_with(&part) && part.len() <= room);
        read(&part);
    }
    assert_eq!(text(2, whole.len()), whole);
}

/// The address and the names of others stay here.
#[test]
fn nothing_personal_is_sent() {
    let text = text(0, 1 << 17);
    assert!(!text.contains("192.0.2.7") && !text.contains("mac="));
}

/// For the test with a real server: TELEMETRY_SAMPLE=FILE cargo test -p telemetry
#[test]
fn a_sample_for_a_real_server() {
    if let Some(path) = std::env::var_os("TELEMETRY_SAMPLE") {
        std::fs::write(path, text_as(Format::Influx, 2, 1 << 17)).unwrap();
    }
}
