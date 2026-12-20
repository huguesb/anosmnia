use std::collections::{HashMap, HashSet};
use std::net::SocketAddrV4;

use abi::time::{self, Clock};
use abi::{COUNTERS, COUNTS, Disk, Keys, Lease, Network, ServiceState, ServiceStatus, System};
use tcp::{Io, Stack};

use super::*;
use crate::push::{NotHttp, status};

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
            on_trial: false,
            version: Some([1, 2, 3]),
            disk: Disk::Good,
            last_start: [0; abi::LAST_START_LEN],
            keys: Keys::Own,
            tunnel_key: [0; 32],
            config_on_trial: false,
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
    let mut out = vec![0; room];
    let len = with(hosts, |n| write(n, &mut out));
    String::from_utf8(out[..len].to_vec()).unwrap()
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
}

/// If this grows, so does what it costs on the server.
#[test]
fn there_are_not_many_series() {
    let few = read(&text(0, 1 << 17)).len();
    assert!(few <= 125, "{few}");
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
        std::fs::write(path, text(2, 1 << 17)).unwrap();
    }
}

#[test]
fn only_the_status_of_an_answer_counts() {
    let good: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
    for len in 0..good.len() {
        let wanted = if len < 13 { Ok(None) } else { Ok(Some(204)) };
        assert_eq!(status(&good[..len]), wanted, "{len}");
    }
    assert_eq!(status(b"HTTP/1.0 400\r\n"), Ok(Some(400)));
    for bad in [
        &b"SSH-2.0-OpenSSH"[..],
        b"H\0",
        b"HTTP/2 204 ..........",
        b"HTTP/1.1 2040 ......",
        b"HTTP/1.1 0204 ......",
        b"HTTP/1.1 -04 ......",
        b"HTTP/1.1  204 .....",
        b"HTTP/1.1 \xff\xff\xff ....",
    ] {
        assert_eq!(status(bad), Err(NotHttp), "{bad:?}");
    }
    let mut random = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..20_000 {
        let mut bytes = good.to_vec();
        for _ in 0..3 {
            random = random.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            let at = (random >> 40) as usize % bytes.len();
            bytes[at] = (random >> 56) as u8;
        }
        if let Ok(Some(status)) = status(&bytes) {
            assert!((100..1000).contains(&status));
        }
    }
}

struct Wire {
    out: Vec<Vec<u8>>,
    random: u64,
}

impl Io for Wire {
    fn send(&mut self, packet: &[u8]) {
        self.out.push(packet.to_vec());
    }
    fn random(&mut self) -> u32 {
        self.random = self
            .random
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(11);
        (self.random >> 32) as u32
    }
}

/// What the router does: replaces the source 0.0.0.0.
fn with_source(mut p: Vec<u8>) -> Vec<u8> {
    use wire::checksum::Delta;
    let mut ip = wire::ipv4::Ipv4Mut::parse(&mut p).unwrap();
    let (src, dst) = (ip.view().src(), ip.view().dst());
    if src.is_unspecified() {
        let own = u32::from_be_bytes([10, 0, 0, 2]);
        let delta = Delta::NONE.long(src.to_bits(), own);
        ip.set_addrs(own.into(), dst, delta);
        let field = ip.payload_mut()[16..].first_chunk_mut::<2>().unwrap();
        *field = delta.apply(u16::from_be_bytes(*field)).to_be_bytes();
    }
    p
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Behaviour {
    Answer(&'static str),
    /// The same, but leaves it to the router to end the connection.
    AnswerAndStay(&'static str),
    /// Takes the request, and then nothing.
    Silent,
    /// Ends the connection instead of an answer.
    HangUp,
    /// Nobody listens.
    Refuse,
    /// Nobody is there.
    Gone,
}
use Behaviour::*;

const INTERVAL: u64 = 15_000;
const GOOD: Behaviour = Answer("HTTP/1.1 204 No Content\r\nDate: today\r\n\r\n");

/// Runs for some intervals against a server that behaves like this at each time, on a
/// line that loses some packets. Returns what became of the samples, and the bodies
/// that arrived.
fn run(
    until: u64,
    loss: u32,
    behave: impl Fn(u64) -> Behaviour,
) -> (Vec<(u64, Event)>, Vec<Vec<u8>>) {
    run_every(INTERVAL, until, loss, behave)
}

fn run_every(
    interval_ms: u64,
    until: u64,
    loss: u32,
    behave: impl Fn(u64) -> Behaviour,
) -> (Vec<(u64, Event)>, Vec<Vec<u8>>) {
    let address: SocketAddrV4 = "10.0.0.1:8428".parse().unwrap();
    let server = Server {
        address,
        path: "/api/v1/import/prometheus",
        interval_ms,
    };
    let mut io = Wire {
        out: vec![],
        random: 5,
    };
    let mut memory = vec![0; 40_000];
    let ports = abi::telemetry::PORTS;
    let mut push = Box::new(Push::new(server, ports.clone(), &mut memory, 0, &mut io));
    let mut other = Box::new(Stack::<8, 60_000, 1000>::new());
    let mut line: Vec<(u64, bool, Vec<u8>)> = vec![];
    let (mut events, mut bodies, mut made) = (vec![], vec![], 0u32);
    let mut answered = HashSet::new();
    for now in 0..until {
        let behaviour = behave(now);
        let (due, later) = line.into_iter().partition(|(at, ..)| *at <= now);
        line = later;
        for (_, to_server, p) in due {
            if io.random() % 100 < loss || behaviour == Gone {
                continue;
            }
            match to_server {
                true => {
                    let p = with_source(p);
                    let tcp = wire::ipv4::Ipv4::parse(&p).unwrap();
                    let from = u16::from_be_bytes(tcp.payload()[..2].try_into().unwrap());
                    assert!(ports.contains(&from) && tcp.dst() == *address.ip());
                    other.receive(now, &p, (behaviour != Refuse).then_some(1), &mut io);
                    line.extend(io.out.drain(..).map(|p| (now + 3, false, p)));
                }
                false => {
                    push.receive(now, &p, &mut io);
                    line.extend(io.out.drain(..).map(|p| (now + 3, true, p)));
                }
            }
        }
        let open: Vec<_> = (0..8).filter_map(|i| other.at(i)).collect();
        assert!(loss > 0 || open.len() <= 2, "{} connections", open.len());
        for id in open {
            let got = other.received(id).to_vec();
            let head = got.windows(4).position(|w| w == b"\r\n\r\n");
            let Some(head) = head.map(|at| at + 4) else {
                continue;
            };
            let text = std::str::from_utf8(&got[..head]).unwrap();
            assert!(
                text.starts_with(
                    "POST /api/v1/import/prometheus HTTP/1.1\r\nHost: 10.0.0.1:8428\r\n"
                )
            );
            let len = text.split("Content-Length: ").nth(1).unwrap();
            let len: usize = len.split_once('\r').unwrap().0.parse().unwrap();
            if got.len() < head + len || !answered.insert(format!("{id:?}")) {
                continue;
            }
            assert_eq!(got.len(), head + len);
            match behaviour {
                Answer(text) => {
                    bodies.push(got[head..].to_vec());
                    other.send(id, now, text.as_bytes(), &mut io);
                    other.close(id, now, &mut io);
                }
                AnswerAndStay(text) => {
                    bodies.push(got[head..].to_vec());
                    other.send(id, now, text.as_bytes(), &mut io);
                }
                HangUp => other.close(id, now, &mut io),
                _ => {}
            }
        }
        other.poll(now, &mut io);
        line.extend(io.out.drain(..).map(|p| (now + 3, false, p)));
        if push.deadline() <= now || now % 5 == 0 {
            let event = push.poll(
                now,
                |out| {
                    made += 1;
                    let body = format!("sample {made}\n").repeat(1500);
                    out[..body.len()].copy_from_slice(body.as_bytes());
                    body.len()
                },
                &mut io,
            );
            events.extend(event.map(|e| (now, e)));
        }
        line.extend(io.out.drain(..).map(|p| (now + 3, true, p)));
        assert!(line.len() < 200, "too much on its way");
    }
    // One for each interval, whatever happens.
    assert!(u64::from(made).abs_diff(until / interval_ms) <= 1, "{made}");
    (events, bodies)
}

#[test]
fn samples_arrive_whole_and_on_time() {
    let (events, bodies) = run(10 * INTERVAL, 0, |_| GOOD);
    assert!(events.len() >= 9 && events.iter().all(|(_, e)| e.is_ok()));
    for (i, body) in bodies.iter().enumerate() {
        let wanted = format!("sample {}\n", i + 1).repeat(1500);
        assert!(body == wanted.as_bytes());
    }
    for pair in events.windows(2) {
        assert!((pair[1].0 - pair[0].0).abs_diff(INTERVAL) < 100);
    }
}

#[test]
fn a_bad_line_loses_few() {
    let (events, bodies) = run(40 * INTERVAL, 5, |_| GOOD);
    let good = events.iter().filter(|(_, e)| e.is_ok()).count();
    assert!(good >= 35 && bodies.len() >= good, "{good}");
}

/// It may have little room for connections, and some may be left from a bad line.
#[test]
fn a_server_that_never_closes_has_two_connections_at_most() {
    let stay = AnswerAndStay("HTTP/1.1 204 No Content\r\n\r\n");
    let (events, _) = run_every(5_000, 100_000, 0, |_| stay);
    assert!(events.len() >= 19 && events.iter().all(|(_, e)| e.is_ok()));
}

#[test]
fn each_failure_has_its_reason() {
    for (behaviour, failure) in [
        (
            Answer("HTTP/1.1 401 Unauthorized\r\n\r\n"),
            Failure::Refused(401),
        ),
        (Answer("HTTP/1.1 302 Found\r\n\r\n"), Failure::Refused(302)),
        (Answer("220 mail ESMTP\r\n"), Failure::NotHttp),
        (HangUp, Failure::Closed),
        (Refuse, Failure::Closed),
        (Silent, Failure::Silent),
    ] {
        let (events, _) = run(4 * INTERVAL, 0, |_| behaviour);
        assert!(events.len() >= 3, "{behaviour:?}");
        assert!(
            events.iter().all(|(_, e)| *e == Err(failure)),
            "{behaviour:?}: {events:?}"
        );
    }
}

/// What was made while the server was away is lost, and nothing is sent twice.
#[test]
fn after_an_outage_only_new_samples_come() {
    let away = 3 * INTERVAL..9 * INTERVAL;
    for how in [Gone, Silent, Refuse] {
        let (events, bodies) = run(14 * INTERVAL, 0, |now| {
            if away.contains(&now) { how } else { GOOD }
        });
        let lost = events.iter().filter(|(_, e)| e.is_err()).count();
        assert!((5..=7).contains(&lost), "{how:?}: {lost}");
        assert!(events.last().unwrap().1.is_ok());
        assert_eq!(bodies.iter().collect::<HashSet<_>>().len(), bodies.len());
        assert!((7..=9).contains(&bodies.len()), "{how:?}: {}", bodies.len());
        let first = events.iter().find(|(at, e)| *at >= away.end && e.is_ok());
        assert!(first.unwrap().0 < away.end + INTERVAL + 1000, "{how:?}");
    }
}
