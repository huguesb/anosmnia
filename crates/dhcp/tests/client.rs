//! The client against scripted servers.

mod common;

use common::*;
use dhcp::client::{Action, Client, Lease};
use dhcp::{MAX_MESSAGE, Transmit};
use std::net::Ipv4Addr;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const S: u64 = 1000;

struct Bench {
    client: Client,
    now: u64,
    rng: Rng,
}

impl Bench {
    fn new() -> Self {
        Self::with(Client::new(MAC, 0), 0)
    }

    fn with(client: Client, now: u64) -> Self {
        Self {
            client,
            now,
            rng: Rng(7),
        }
    }

    fn poll(&mut self) -> Option<(Action, Option<Msg>)> {
        let mut out = [0; MAX_MESSAGE];
        let action = self.client.poll(self.now, self.rng.next(), &mut out)?;
        let msg = match action {
            Action::Send(t) => Some(Msg::decode(&out[..t.len])),
            _ => None,
        };
        Some((action, msg))
    }

    /// Runs the clock to the next message, which must exist.
    fn sent(&mut self) -> (Transmit, Msg) {
        for _ in 0..10 {
            match self.poll() {
                Some((Action::Send(t), m)) => return (t, m.unwrap()),
                Some(other) => panic!("unexpected {other:?}"),
                None => self.now = self.now.max(self.client.deadline()),
            }
        }
        panic!("nothing sent");
    }

    fn configured(&mut self) -> Lease {
        match self.poll() {
            Some((Action::Configure(lease), _)) => lease,
            other => panic!("expected a lease, got {other:?}"),
        }
    }

    fn deconfigured(&mut self) {
        assert_eq!(self.poll().unwrap().0, Action::Deconfigure);
    }

    fn receive(&mut self, m: &Msg) {
        self.client.receive(self.now, &m.encode());
    }

    fn bound(secs: u32) -> (Self, Lease) {
        let mut b = Self::new();
        let (_, discover) = b.sent();
        b.receive(&reply(OFFER, &discover, secs));
        let (_, request) = b.sent();
        b.receive(&reply(ACK, &request, secs));
        let lease = b.configured();
        (b, lease)
    }
}

fn reply(kind: u8, to: &Msg, secs: u32) -> Msg {
    let mut m = Msg::new(2, kind, to.xid, to.hwaddr)
        .with_ip(54, "100.64.0.1")
        .with(51, secs.to_be_bytes())
        .with_ip(1, "255.255.252.0")
        .with_ip(3, "100.64.0.1")
        .with_ip(6, "100.64.0.53");
    m.yiaddr = ip("100.64.1.9");
    m
}

fn nak(to: &Msg) -> Msg {
    Msg::new(2, NAK, to.xid, to.hwaddr).with_ip(54, "100.64.0.1")
}

#[test]
fn obtains_a_lease() {
    let mut b = Bench::new();
    let (t, discover) = b.sent();
    assert_eq!(b.now, 0);
    assert_eq!((discover.op, discover.kind), (1, DISCOVER));
    assert_eq!((t.src, t.dst), (ip("0.0.0.0"), ip("255.255.255.255")));
    assert_eq!(t.hwaddr, Some([0xff; 6]));
    assert!(!discover.option(55).unwrap().contains(&6), "asked for DNS");
    b.receive(&reply(OFFER, &discover, 3600));
    let (_, request) = b.sent();
    assert_eq!(request.kind, REQUEST);
    assert_eq!(request.xid, discover.xid);
    assert_eq!(request.ip_option(50), Some(ip("100.64.1.9")));
    assert_eq!(request.ip_option(54), Some(ip("100.64.0.1")));
    b.now = 500;
    b.receive(&reply(ACK, &request, 3600));
    let lease = b.configured();
    assert_eq!(
        lease,
        Lease {
            address: ip("100.64.1.9"),
            prefix_len: 22,
            router: Some(ip("100.64.0.1")),
            server: ip("100.64.0.1"),
            // Counted from the request, not from the answer.
            renew_ms: 1800 * S,
            rebind_ms: 3150 * S,
            expiry_ms: 3600 * S,
        }
    );
    // A duplicate of the answer changes nothing.
    b.receive(&reply(ACK, &request, 9999));
    assert!(b.poll().is_none());
    assert_eq!(b.client.lease(), Some(&lease));
}

#[test]
fn backs_off_without_an_answer() {
    let mut b = Bench::new();
    let mut last = 0;
    let mut flags = vec![];
    for want in [0, 4, 8, 16, 32, 64, 64, 64] {
        let (_, m) = b.sent();
        assert_eq!(m.kind, DISCOVER);
        assert!((b.now - last).abs_diff(want * S) <= S);
        last = b.now;
        flags.push(m.broadcast);
    }
    assert!(flags.contains(&true) && flags.contains(&false));
}

#[test]
fn renews_then_rebinds_then_expires() {
    let (mut b, lease) = Bench::bound(3600);
    let (t, m) = b.sent();
    assert_eq!(b.now, 1800 * S);
    assert_eq!(
        (t.src, t.dst, t.hwaddr),
        (lease.address, lease.server, None)
    );
    assert_eq!((m.kind, m.ciaddr), (REQUEST, lease.address));
    assert_eq!((m.option(50), m.option(54)), (None, None));

    let mut last = b.now;
    loop {
        let (t, m) = b.sent();
        assert!(b.now - last >= 60 * S || b.now == lease.rebind_ms);
        assert_eq!(m.ciaddr, lease.address);
        last = b.now;
        if b.now >= lease.rebind_ms {
            assert_eq!((t.src, t.dst), (lease.address, Ipv4Addr::BROADCAST));
            break;
        }
    }
    while b.client.deadline() < lease.expiry_ms {
        b.sent();
    }
    b.now = lease.expiry_ms;
    b.deconfigured();
    let (_, m) = b.sent();
    assert_eq!(b.now, lease.expiry_ms);
    assert_eq!(m.kind, DISCOVER);
    assert_eq!(m.ip_option(50), Some(lease.address), "asks for it again");
}

#[test]
fn renewal_counts_from_the_answered_attempt() {
    let (mut b, _) = Bench::bound(3600);
    let (_, first) = b.sent();
    let (_, second) = b.sent();
    let sent_at = b.now;
    b.now += 100;
    b.receive(&reply(ACK, &first, 3600));
    assert!(b.poll().is_none(), "answer to an abandoned attempt");
    b.receive(&reply(ACK, &second, 3600));
    assert_eq!(b.configured().expiry_ms, sent_at + 3600 * S);
}

#[test]
fn short_leases_survive_a_lost_renewal() {
    let (mut b, lease) = Bench::bound(60);
    let mut sent = 0;
    while b.client.deadline() < lease.expiry_ms {
        b.sent();
        sent += 1;
    }
    assert!((4..=12).contains(&sent), "{sent}");
}

#[test]
fn endless_lease_never_renews() {
    let (mut b, lease) = Bench::bound(u32::MAX);
    assert_eq!(lease.expiry_ms, u64::MAX);
    assert_eq!(b.client.deadline(), u64::MAX);
    b.now = u64::MAX / 2;
    assert!(b.poll().is_none());
}

#[test]
fn refusal_restarts_with_growing_pauses() {
    let (mut b, _) = Bench::bound(3600);
    let (_, m) = b.sent();
    b.receive(&nak(&m));
    b.deconfigured();
    let mut pauses = vec![];
    for n in 0..9 {
        let start = b.now;
        let (_, m) = b.sent();
        pauses.push((b.now - start) / S);
        assert_eq!((m.kind, m.option(50)), (DISCOVER, None));
        b.receive(&reply(OFFER, &m, 3600));
        let (_, mut m) = b.sent();
        if n > 0 {
            // A server that refuses its own offer is passed over at first.
            assert_eq!(m.kind, DISCOVER);
            let (_, again) = b.sent();
            b.receive(&reply(OFFER, &again, 3600));
            m = b.sent().1;
        }
        assert_eq!(m.kind, REQUEST);
        b.receive(&nak(&m));
    }
    assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 64, 64, 64]);
}

#[test]
fn prefers_another_server_after_one_goes_silent() {
    let mut b = Bench::new();
    let (_, m) = b.sent();
    b.receive(&reply(OFFER, &m, 3600));
    for _ in 0..4 {
        assert_eq!(b.sent().1.kind, REQUEST);
    }
    let (_, m) = b.sent();
    assert_eq!(m.kind, DISCOVER);
    b.receive(&reply(OFFER, &m, 3600));
    let mut other = reply(OFFER, &m, 3600);
    other.options[0].1 = ip("100.64.0.2").octets().to_vec();
    b.receive(&other);
    assert_eq!(b.sent().1.ip_option(54), Some(ip("100.64.0.2")));
}

#[test]
fn ignores_forged_and_unusable_replies() {
    let mut b = Bench::new();
    let (_, m) = b.sent();
    let good = reply(OFFER, &m, 3600);
    let change = |f: &dyn Fn(&mut Msg)| {
        let mut m = good.clone();
        f(&mut m);
        m
    };
    for bad in [
        change(&|m| m.xid ^= 1),
        change(&|m| m.hwaddr[5] ^= 1),
        change(&|m| m.op = 1),
        change(&|m| m.kind = ACK),
        change(&|m| m.kind = NAK),
        change(&|m| m.yiaddr = ip("0.0.0.0")),
        change(&|m| m.yiaddr = ip("127.0.0.1")),
        change(&|m| m.yiaddr = ip("239.1.1.1")),
        change(&|m| m.options.retain(|o| o.0 != 54)),
    ] {
        b.receive(&bad);
        assert!(b.poll().is_none(), "accepted {bad:?}");
    }
    b.receive(&good);
    let (_, m) = b.sent();
    let mut other = nak(&m);
    other.options[0].1 = ip("100.64.0.66").octets().to_vec();
    b.receive(&other);
    let mut network = reply(ACK, &m, 3600);
    network.yiaddr = ip("100.64.0.0");
    b.receive(&network);
    assert!(b.poll().is_none());
    b.receive(&reply(ACK, &m, 3600));
    b.configured();
}

#[test]
fn tolerates_sloppy_servers() {
    let mut b = Bench::new();
    let (_, m) = b.sent();
    b.receive(&reply(OFFER, &m, 3600));
    let (_, m) = b.sent();
    // No lease time, mask or server identifier, and an unusable router.
    let mut ack = Msg::new(2, ACK, m.xid, MAC).with_ip(3, "0.0.0.0");
    ack.yiaddr = ip("192.0.2.7");
    b.receive(&ack);
    let lease = b.configured();
    assert_eq!((lease.prefix_len, lease.router), (24, None));
    assert_eq!(lease.server, ip("100.64.0.1"));
    assert_eq!(lease.expiry_ms, 3600 * S);

    // Renewal and rebinding times that make no sense.
    let (_, m) = b.sent();
    let sent = b.now;
    b.receive(
        &reply(ACK, &m, 100)
            .with(58, 90u32.to_be_bytes())
            .with(59, 80u32.to_be_bytes()),
    );
    let lease = b.configured();
    assert_eq!(
        (lease.renew_ms, lease.rebind_ms),
        (sent + 50 * S, sent + 88 * S)
    );

    // A lease time of zero must not cause a flood of renewals.
    let (_, m) = b.sent();
    let sent = b.now;
    b.receive(&reply(ACK, &m, 0));
    assert_eq!(b.configured().expiry_ms, sent + 10 * S);
}

#[test]
fn process_restart_keeps_the_lease() {
    let (_, lease) = Bench::bound(3600);
    let saved = lease.to_bytes();
    let mut b = Bench::with(Client::restore(MAC, &saved, 100 * S, true), 100 * S);
    assert_eq!(b.configured(), lease);
    b.sent();
    assert_eq!(b.now, lease.renew_ms);

    let mut b = Bench::with(Client::restore(MAC, &saved, 3600 * S, true), 3600 * S);
    let (_, m) = b.sent();
    assert_eq!((m.kind, m.ciaddr), (REQUEST, ip("0.0.0.0")));
}

#[test]
fn reboot_confirms_the_remembered_address() {
    let (_, lease) = Bench::bound(3600);
    let restore = || Bench::with(Client::restore(MAC, &lease.to_bytes(), 5, false), 5);

    let mut b = restore();
    let (t, m) = b.sent();
    assert_eq!((m.kind, m.ip_option(50)), (REQUEST, Some(lease.address)));
    assert_eq!((m.option(54), t.dst), (None, Ipv4Addr::BROADCAST));
    b.receive(&reply(ACK, &m, 3600));
    assert_eq!(b.configured().address, lease.address);

    let mut b = restore();
    let (_, m) = b.sent();
    b.receive(&nak(&m));
    assert_eq!(b.sent().1.kind, DISCOVER);

    let mut b = restore();
    assert_eq!(b.sent().1.kind, REQUEST);
    assert_eq!(b.sent().1.kind, REQUEST);
    let (_, m) = b.sent();
    assert_eq!((m.kind, m.ip_option(50)), (DISCOVER, Some(lease.address)));
}

#[test]
fn damaged_saved_leases_are_ignored() {
    let (_, lease) = Bench::bound(3600);
    let good = lease.to_bytes();
    for saved in [&good[..37], &[], &[0; 38], &[0xff; 38]] {
        let mut b = Bench::with(Client::restore(MAC, saved, 0, true), 0);
        let (_, m) = b.sent();
        assert_eq!((m.kind, m.option(50)), (DISCOVER, None));
    }
}

#[test]
fn link_change_checks_the_address() {
    let (mut b, lease) = Bench::bound(3600);
    b.now = 10 * S;
    b.client.link_up(b.now);
    // No answer: the lease stays in use. The first request is repeated soon.
    for _ in 0..3 {
        assert_eq!(b.sent().1.ip_option(50), Some(lease.address));
    }
    let (t, _) = b.sent();
    assert_eq!((b.now, t.dst), (lease.renew_ms, lease.server));
    assert!(b.client.lease().is_some());

    // The renewal time passes during the check.
    let (mut b, lease) = Bench::bound(3600);
    b.now = lease.renew_ms - S;
    b.client.link_up(b.now);
    b.sent();
    b.sent();
    b.sent();
    let (t, m) = b.sent();
    assert_eq!((t.dst, m.ciaddr), (lease.server, lease.address));

    let (mut b, _) = Bench::bound(3600);
    b.client.link_up(b.now);
    let (_, m) = b.sent();
    b.receive(&nak(&m));
    b.deconfigured();
}

/// The far side may not pass frames yet when the link has just come up.
#[test]
fn repeats_the_first_message_after_the_link_comes_up() {
    let mut b = Bench::new();
    b.now = 7 * S;
    b.client.link_up(b.now);
    let (_, first) = b.sent();
    assert_eq!((b.now, first.kind), (7 * S, DISCOVER));
    let (_, second) = b.sent();
    assert_eq!(
        (b.now, second.kind, second.xid),
        (7 * S + 250, DISCOVER, first.xid)
    );
    b.receive(&reply(OFFER, &first, 3600));
    assert_eq!(b.sent().1.kind, REQUEST);

    // Then the usual pauses.
    let mut b = Bench::new();
    b.client.link_up(b.now);
    b.sent();
    b.sent();
    let mut at = b.now;
    for want in [4, 8, 16] {
        b.sent();
        assert!((b.now - at).abs_diff(want * S) <= S, "{} after {at}", b.now);
        at = b.now;
    }
}

#[test]
fn declines_an_address_in_use() {
    let (mut b, lease) = Bench::bound(3600);
    b.now = 5 * S;
    b.client.conflict(b.now);
    b.deconfigured();
    let (_, m) = b.sent();
    assert_eq!(m.kind, DECLINE);
    assert_eq!(m.ip_option(50), Some(lease.address));
    assert_eq!(m.ip_option(54), Some(lease.server));
    let (_, m) = b.sent();
    assert_eq!((b.now, m.kind, m.option(50)), (15 * S, DISCOVER, None));
}
