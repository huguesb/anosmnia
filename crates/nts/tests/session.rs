//! Whole visits, with a server of our own and with the certificates of real ones.
#![cfg(feature = "server")]

use nts::server::{Connection, Manners, Server, TestAuthority, Valid};
use nts::{Authority, Exchange, Problem, Reading, Session, Trust, provider};
use rustls::NamedGroup;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use webtls::Untrusted;

const BUILT: u64 = 1_790_000_000;
const NOW: f64 = 1_797_724_731.25;
const VALID: Valid = 1_795_000_000..1_800_000_000;
const HOST: &str = "time.example";

fn random(out: &mut [u8]) {
    use std::cell::Cell;
    std::thread_local!(static STATE: Cell<u64> = const { Cell::new(1) });
    for byte in out {
        let next = STATE
            .get()
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(11);
        STATE.set(next);
        *byte = (next >> 56) as u8;
    }
}

fn server(manners: Manners) -> (Server, Authority) {
    let authority = TestAuthority::new(1);
    let server = Server::new(&authority, HOST, &VALID, random, manners);
    (server, authority.authority())
}

/// Connects a client with a server, with what is sent in pieces.
fn exchange(
    server: &Server,
    name: &str,
    trust: impl Into<Trust>,
    piece: usize,
) -> Result<(Session, Connection), Problem> {
    let mut there = server.accept();
    let mut sent = vec![];
    let mut client = Exchange::new(&provider(random), name, trust.into(), &mut sent)?;
    loop {
        let (_, answer) = there.receive(&std::mem::take(&mut sent));
        assert!(!answer.is_empty(), "it does not go on");
        for part in answer.chunks(piece) {
            if let Some(session) = client.receive(part, &mut sent)? {
                return Ok((session, there));
            }
        }
    }
}

fn visit(server: &Server, session: &mut Session, time_s: f64) -> Result<Reading, Problem> {
    let (packet, question) = session.ask(random).expect("cookies");
    let answer = server.answer(&packet, time_s).expect("an answer");
    assert!(answer.len() <= packet.len(), "good for attacks on others");
    let read = session.answer(&question, &answer, BUILT)?;
    Ok(read.expect("the answer"))
}

#[test]
fn the_time_with_and_without_the_hybrid() {
    for (classical, piece) in [(false, 5000), (false, 1), (true, 700)] {
        let (server, authority) = server(Manners {
            classical,
            ..Manners::default()
        });
        let (mut session, there) = exchange(&server, HOST, authority, piece).unwrap();
        let expected = match classical {
            true => NamedGroup::X25519,
            false => NamedGroup::X25519MLKEM768,
        };
        assert_eq!(there.group(), Some(expected));
        for n in 0..20 {
            let time_s = NOW + f64::from(n) * 3600.0;
            let reading = visit(&server, &mut session, time_s).unwrap();
            assert_eq!(reading.sent_us, (time_s * 1e6) as u64);
            assert_eq!(reading.error_us, 3906);
        }
    }
}

#[test]
fn lost_answers_cost_cookies_until_one_arrives() {
    let (server, authority) = server(Manners::default());
    let (mut session, _) = exchange(&server, HOST, authority, 5000).unwrap();
    for _ in 0..7 {
        let _ = session.ask(random).unwrap();
    }
    // The last one brings eight new ones.
    visit(&server, &mut session, NOW).unwrap();
    for _ in 0..8 {
        let (packet, _) = session.ask(random).unwrap();
        assert!(packet.len() < 1200);
    }
    assert!(session.ask(random).is_none());
}

#[test]
fn certificates_count_at_the_time_that_the_server_claims() {
    let (server, authority) = server(Manners::default());
    let at = |time_s: u64| {
        let (mut session, _) = exchange(&server, HOST, authority, 5000).unwrap();
        visit(&server, &mut session, time_s as f64).map(|r| r.sent_us / 1_000_000)
    };
    assert_eq!(at(VALID.start), Ok(VALID.start));
    assert_eq!(at(VALID.end), Ok(VALID.end));
    assert_eq!(at(VALID.start - 1), Err(Problem::NotValidYet));
    assert_eq!(at(VALID.end + 1), Err(Problem::Expired));
    // Whatever is before the build is 136 years later.
    assert_eq!(at(BUILT - 1), Err(Problem::Expired));
}

#[test]
fn a_certificate_from_before_the_build_is_of_no_use() {
    let authority = TestAuthority::new(1);
    let old = BUILT - 9_000_000..BUILT - 1000;
    let server = Server::new(&authority, HOST, &old, random, Manners::default());
    for time_s in [BUILT - 2000, BUILT] {
        let (mut session, _) = exchange(&server, HOST, authority.authority(), 5000).unwrap();
        let result = visit(&server, &mut session, time_s as f64);
        assert_eq!(result, Err(Problem::Expired));
    }
}

#[test]
fn others_cannot_speak_for_a_server() {
    let (server, authority) = server(Manners::default());
    let other = TestAuthority::new(2).authority();
    for (name, authority, problem) in [
        ("other.example", authority, Problem::OtherName),
        (HOST, other, Problem::BadCertificate), // same name of the root, another key
        (HOST, Authority::Isrg, Problem::OtherAuthority),
    ] {
        let (mut session, _) = exchange(&server, name, authority, 5000).unwrap();
        assert_eq!(visit(&server, &mut session, NOW), Err(problem));
        // It does not get better by asking again.
        assert_eq!(visit(&server, &mut session, NOW), Err(problem));
    }
}

/// The config can name an authority of one's own, or a key, instead of a public one.
#[test]
fn a_root_from_the_config_is_believed() {
    let own = TestAuthority::new(3);
    let server = Server::new(&own, HOST, &VALID, random, Manners::default());
    let other = TestAuthority::new(1);
    for (trust, problem) in [
        (Trust::Root(own.root().to_vec()), None),
        (
            Trust::Root(other.root().to_vec()),
            Some(Problem::BadCertificate),
        ),
        (
            Trust::Authority(Authority::Isrg),
            Some(Problem::OtherAuthority),
        ),
        (Trust::Key([7; 32]), Some(Problem::BadCertificate)),
    ] {
        let (mut session, _) = exchange(&server, HOST, trust.clone(), 5000).unwrap();
        let result = visit(&server, &mut session, NOW);
        assert_eq!(result.err(), problem, "{trust:?}");
    }
}

#[test]
fn servers_that_do_not_know_the_time_or_us() {
    for (manners, problem) in [
        (
            Manners {
                lost: true,
                ..Manners::default()
            },
            Problem::NotSynchronized,
        ),
        (
            Manners {
                kiss: Some(*b"NTSN"),
                ..Manners::default()
            },
            Problem::OldCookie,
        ),
        (
            Manners {
                kiss: Some(*b"RATE"),
                ..Manners::default()
            },
            Problem::Refused,
        ),
        (
            Manners {
                kiss: Some(*b"DENY"),
                ..Manners::default()
            },
            Problem::Refused,
        ),
    ] {
        let (server, authority) = server(manners);
        let (mut session, _) = exchange(&server, HOST, authority, 5000).unwrap();
        assert_eq!(visit(&server, &mut session, NOW), Err(problem));
    }
}

#[test]
fn packets_that_were_changed_or_belong_to_another_question() {
    let (server, authority) = server(Manners::default());
    let (mut session, _) = exchange(&server, HOST, authority, 5000).unwrap();
    let (first, old) = session.ask(random).unwrap();
    let (second, question) = session.ask(random).unwrap();
    let late = server.answer(&first, NOW).unwrap();
    let good = server.answer(&second, NOW).unwrap();
    assert!(session.answer(&question, &late, BUILT).unwrap().is_none());
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert!(
            session.answer(&question, &bad, BUILT).unwrap().is_none(),
            "byte {at}"
        );
        assert!(
            session
                .answer(&question, &good[..at], BUILT)
                .unwrap()
                .is_none()
        );
    }
    assert!(session.answer(&old, &late, BUILT).unwrap().is_some());
    assert!(session.answer(&question, &good, BUILT).unwrap().is_some());
}

#[test]
fn another_place_to_ask() {
    let host = Some(("192.0.2.7".to_owned(), 4123));
    let (server, authority) = server(Manners {
        host,
        ..Manners::default()
    });
    let (session, _) = exchange(&server, HOST, authority, 5000).unwrap();
    assert_eq!(session.host.as_deref(), Some("192.0.2.7"));
    assert_eq!(session.port, 4123);
}

/// The defaults, with what the servers have shown on 2026-12-20.
const REAL: [(&str, Authority); 5] = [
    ("time.cloudflare.com", Authority::SslCom),
    ("nts.netnod.se", Authority::Isrg),
    ("ptbtime1.ptb.de", Authority::Isrg),
    ("any.time.nl", Authority::Harica),
    ("nts.meta.com", Authority::DigiCert),
];

#[test]
fn real_certificates_and_only_their_own_authority() {
    let now = NOW as u64;
    for (host, authority) in REAL {
        let path = format!("{}/tests/chains/{host}.pem", env!("CARGO_MANIFEST_DIR"));
        let chain: Vec<CertificateDer> = CertificateDer::pem_file_iter(path)
            .unwrap()
            .map(|c| c.unwrap())
            .collect();
        assert_eq!(authority.check(host, &chain, now), Ok(()), "{host}");
        assert_eq!(
            authority.check("a.example", &chain, now),
            Err(Untrusted::OtherName)
        );
        let years = 3 * 366 * 86_400;
        assert_eq!(
            authority.check(host, &chain, now + years),
            Err(Untrusted::Expired)
        );
        assert_eq!(
            authority.check(host, &chain, now - years),
            Err(Untrusted::NotValidYet)
        );
        for other in Authority::ALL.iter().filter(|a| **a != authority) {
            let result = other.check(host, &chain, now);
            assert_eq!(result, Err(Untrusted::OtherAuthority), "{host} and {other}");
        }
        for certificate in 0..chain.len() - 1 {
            let mut bad = chain.clone();
            let mut bytes = bad[certificate].to_vec();
            *bytes.last_mut().unwrap() ^= 1;
            bad[certificate] = bytes.into();
            assert!(authority.check(host, &bad, now).is_err());
        }
    }
}

/// The largest chains fit, with 1000 bytes to spare, also if all arrives at once.
#[test]
fn chains_as_long_as_those_of_real_servers() {
    for (host, _) in REAL {
        let path = format!("{}/tests/chains/{host}.pem", env!("CARGO_MANIFEST_DIR"));
        let real = CertificateDer::pem_file_iter(path).unwrap();
        // In one piece, since no more certificates would be accepted.
        let mut more = real
            .map(|c| c.unwrap().to_vec())
            .collect::<Vec<_>>()
            .concat();
        more.extend([0; 300]); // our own two have some 700 bytes
        let more = vec![more];
        let (server, authority) = server(Manners {
            more,
            ..Manners::default()
        });
        let (mut session, _) = exchange(&server, HOST, authority, 20_000).unwrap();
        visit(&server, &mut session, NOW).unwrap();
    }
}

/// How much arrives at once makes no difference.
#[test]
fn the_longest_chain() {
    for piece in [500, 1460, 20_000] {
        let fits = |zeros: usize| {
            let (server, authority) = server(Manners {
                more: vec![vec![0; zeros]],
                ..Manners::default()
            });
            exchange(&server, HOST, authority, piece).is_ok()
        };
        assert_eq!([7000, 7500].map(fits), [true, false]);
    }
}

#[test]
fn authorities_have_names_and_roots() {
    for authority in Authority::ALL {
        assert_eq!(authority.name().parse(), Ok(*authority));
    }
    assert!("Isrg".parse::<Authority>().is_err());
    // The config has the same ones, and the defaults of section 8.4.
    assert_eq!(config::Authority::ALL.len(), Authority::ALL.len());
    for authority in config::Authority::ALL {
        assert!(authority.name().parse::<Authority>().is_ok());
    }
    let defaults = config::Time::default().server;
    let defaults: Vec<_> = defaults
        .iter()
        .map(|s| match s.trust {
            config::TimeTrust::Authority(a) => (&*s.host, a.name()),
            _ => panic!("not a public authority"),
        })
        .collect();
    assert_eq!(defaults, REAL.map(|(host, a)| (host, a.name())));
}
