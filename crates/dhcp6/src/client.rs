//! The client on the WAN: it asks the provider for a network for the LAN (prefix
//! delegation), and for nothing else. The router itself needs no address of its own there.
//!
//! It never gives a network back. The provider would hand out another one the next time, and
//! every device on the LAN would keep an address that leads nowhere (RFC 9096).

use crate::HwAddr;
use crate::message::{Association, Duid, Message, Writer, duid, kind, option};
use core::net::Ipv6Addr;

const SECOND: u64 = 1000;
/// Our only association.
const ID: [u8; 4] = [0, 0, 0, 1];
/// Most bits of a network that is of use: devices make their addresses from 64.
const LONGEST: u8 = 64;
/// More than any provider has to give.
const SHORTEST: u8 = 16;

/// First and longest time to wait for an answer, in milliseconds (RFC 8415, section 7.6).
type Pace = (u64, u64);
const SOLICIT_PACE: Pace = (SECOND, 3600 * SECOND);
const REQUEST_PACE: Pace = (SECOND, 30 * SECOND);
const RENEW_PACE: Pace = (10 * SECOND, 600 * SECOND);
/// So many requests without an answer, then another server may have a chance.
const REQUESTS: u8 = 10;
const SOLICIT_MAX_RT: core::ops::RangeInclusive<u32> = 60..=86_400;

/// A network that is ours for some time, in milliseconds of the caller's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub network: Ipv6Addr,
    pub len: u8,
    pub preferred_until: u64,
    pub valid_until: u64,
}

impl Delegation {
    /// Length of the stored form.
    pub const LEN: usize = 33;

    fn is_usable(&self) -> bool {
        let host = u128::MAX.checked_shr(self.len.into()).unwrap_or(0);
        let bits = self.network.to_bits();
        // 2000::/3 is all that providers have.
        bits >> 125 == 1 && bits & host == 0 && (SHORTEST..=LONGEST).contains(&self.len)
    }

    fn to_bytes(self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        let parts = self.network.octets().into_iter().chain([self.len]);
        let parts = parts.chain(self.preferred_until.to_le_bytes());
        let parts = parts.chain(self.valid_until.to_le_bytes());
        out.iter_mut().zip(parts).for_each(|(o, b)| *o = b);
        out
    }

    fn from_bytes(b: &[u8; Self::LEN]) -> Option<Self> {
        let (network, rest) = b.split_first_chunk::<16>()?;
        let (len, rest) = rest.split_first()?;
        let (preferred, valid) = rest.split_first_chunk::<8>()?;
        let new = Self {
            network: (*network).into(),
            len: *len,
            preferred_until: u64::from_le_bytes(*preferred),
            valid_until: u64::from_le_bytes(*valid.first_chunk()?),
        };
        new.is_usable().then_some(new)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send the message in the buffer, which has this length, to all servers of the link.
    Send(usize),
    /// Use this network from now on, or for longer.
    Use(Delegation),
    /// There is no network any more.
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Solicit,
    Request,
    Bound,
    Renew,
    Rebind,
}

pub struct Client {
    own: Duid,
    state: State,
    transaction: [u8; 3],
    /// When the first message of this exchange went out.
    started: Option<u64>,
    /// When to send next, and the wait after the last time.
    send_at: u64,
    wait: u64,
    sent: u8,
    server: Duid,
    current: Option<Delegation>,
    /// What to ask for while there is none: the network of last time, or the one offered.
    wanted: Option<(Ipv6Addr, u8)>,
    renew_at: u64,
    rebind_at: u64,
    /// The provider may want to be asked less often.
    longest: u64,
    news: bool,
}

impl Client {
    /// Goes on with what [`Self::save`] wrote, if anything, under the same clock.
    pub fn restore(own: HwAddr, saved: &[u8], now_ms: u64) -> Self {
        let mut new = Self {
            own: duid(own),
            state: State::Solicit,
            transaction: [0; 3],
            started: None,
            send_at: now_ms,
            wait: 0,
            sent: 0,
            server: Duid::new(),
            current: None,
            wanted: None,
            renew_at: 0,
            rebind_at: 0,
            longest: SOLICIT_PACE.1,
            news: false,
        };
        let current = saved.first_chunk().and_then(Delegation::from_bytes);
        if let Some(d) = current.filter(|d| d.valid_until > now_ms) {
            new.current = Some(d);
            new.news = true;
            // The server's name is not stored, so ask whichever it is.
            (new.renew_at, new.rebind_at) = (now_ms, now_ms);
            new.enter(State::Rebind, now_ms);
        }
        new
    }

    /// The network from before a restart that took the clock with it. Providers tend to give
    /// the same one again if asked for it.
    pub fn prefer(&mut self, network: Ipv6Addr, len: u8) {
        self.wanted = Some((network, len));
    }

    /// What [`Self::restore`] needs.
    pub fn save(&self) -> Option<[u8; Delegation::LEN]> {
        self.current.map(Delegation::to_bytes)
    }

    pub fn delegation(&self) -> Option<Delegation> {
        self.current
    }

    /// The cable was plugged in, or a router has appeared: there may be an answer now.
    pub fn hurry(&mut self, now_ms: u64) {
        match self.current {
            Some(_) => self.enter(State::Rebind, now_ms),
            None => self.enter(State::Solicit, now_ms),
        }
    }

    fn enter(&mut self, state: State, now_ms: u64) {
        self.state = state;
        (self.started, self.wait, self.sent) = (None, 0, 0);
        self.send_at = now_ms;
    }

    pub fn deadline(&self) -> u64 {
        if self.news {
            return 0;
        }
        let end = self.current.map_or(u64::MAX, |d| d.valid_until);
        let next = match self.state {
            State::Bound => self.renew_at,
            State::Renew => self.send_at.min(self.rebind_at),
            _ => self.send_at,
        };
        next.min(end)
    }

    /// The next thing to do, if any. `out` gets the message.
    pub fn poll(&mut self, now_ms: u64, random: u32, out: &mut [u8]) -> Option<Action> {
        if self.current.is_some_and(|d| d.valid_until <= now_ms) {
            self.current = None;
            self.news = false;
            self.enter(State::Solicit, now_ms);
            return Some(Action::Lost);
        }
        if core::mem::take(&mut self.news) {
            return self.current.map(Action::Use);
        }
        match self.state {
            State::Bound if now_ms >= self.renew_at => self.enter(State::Renew, now_ms),
            State::Renew if now_ms >= self.rebind_at => self.enter(State::Rebind, now_ms),
            State::Request if now_ms >= self.send_at && self.sent >= REQUESTS => {
                self.enter(State::Solicit, now_ms);
            }
            _ => {}
        }
        if self.state == State::Bound || now_ms < self.send_at {
            return None;
        }
        let (first, longest) = match self.state {
            State::Solicit => (SOLICIT_PACE.0, self.longest),
            State::Request => REQUEST_PACE,
            _ => RENEW_PACE,
        };
        if self.started.is_none() {
            let [a, b, c, _] = random.to_le_bytes();
            self.transaction = [a, b, c];
            self.started = Some(now_ms);
        }
        self.wait = match self.wait {
            0 => first,
            w => w.saturating_mul(2).min(longest),
        };
        // Up to a tenth more, so that all the clients in a street do not ask at once.
        let more = u64::from(random >> 22).saturating_mul(self.wait) / 10_240;
        self.send_at = now_ms.saturating_add(self.wait).saturating_add(more);
        self.sent = self.sent.saturating_add(1);
        self.write(now_ms, out).map(Action::Send)
    }

    fn write(&self, now_ms: u64, out: &mut [u8]) -> Option<usize> {
        let kind = match self.state {
            State::Solicit => kind::SOLICIT,
            State::Request => kind::REQUEST,
            State::Renew => kind::RENEW,
            _ => kind::REBIND,
        };
        let mut w = Writer::new(out, kind, self.transaction);
        w.option(option::CLIENT_ID, &self.own);
        if matches!(self.state, State::Request | State::Renew) {
            w.option(option::SERVER_ID, &self.server);
        }
        let elapsed = now_ms.saturating_sub(self.started?) / 10;
        let elapsed = u16::try_from(elapsed).unwrap_or(u16::MAX);
        w.option(option::ELAPSED, &elapsed.to_be_bytes());
        w.option(option::REQUESTED, &option::SOLICIT_MAX_RT.to_be_bytes());
        w.nested(option::IA_PD, |w| {
            w.put(&ID);
            w.put(&[0; 8]);
            // Without a wish, any will do.
            let current = self.current.map(|d| (d.network, d.len));
            if let Some((network, len)) = current.or(self.wanted) {
                w.nested(option::IA_PREFIX, |w| {
                    w.put(&[0; 8]);
                    w.put(&[len]);
                    w.put(&network.octets());
                });
            }
        });
        w.finish()
    }

    /// Takes a message to port 546.
    pub fn receive(&mut self, now_ms: u64, message: &[u8]) {
        let _ = self.take(now_ms, message);
    }

    fn take(&mut self, now_ms: u64, message: &[u8]) -> Option<()> {
        let m = Message::parse(message)?;
        self.started?;
        if m.transaction != self.transaction
            || m.options.find(option::CLIENT_ID)? != self.own.as_slice()
        {
            return None;
        }
        let server = Duid::from_slice(m.options.find(option::SERVER_ID)?).ok()?;
        if let Some(secs) = m.options.find(option::SOLICIT_MAX_RT) {
            let secs = u32::from_be_bytes(*secs.first_chunk()?);
            if SOLICIT_MAX_RT.contains(&secs) {
                self.longest = u64::from(secs).saturating_mul(SECOND);
            }
        }
        match (self.state, m.kind) {
            (State::Solicit, kind::ADVERTISE) => {
                let (offer, ..) = offered(&m, now_ms)?;
                self.wanted = Some((offer.network, offer.len));
                self.server = server;
                self.enter(State::Request, now_ms);
                Some(())
            }
            (State::Request | State::Renew, kind::REPLY) if server != self.server => None,
            (State::Request | State::Renew | State::Rebind, kind::REPLY) => {
                let Some((new, renew, rebind)) = offered(&m, now_ms) else {
                    // It knows nothing of us, or has nothing for us. What we have stays
                    // until its time is over or there is something else.
                    self.enter(State::Solicit, now_ms);
                    self.send_at = now_ms.saturating_add(SECOND);
                    return None;
                };
                self.server = server;
                self.current = Some(new);
                self.wanted = Some((new.network, new.len));
                self.news = true;
                self.enter(State::Bound, now_ms);
                (self.renew_at, self.rebind_at) = (renew, rebind);
                Some(())
            }
            _ => None,
        }
    }
}

/// The network in an answer that will last the longest, and when to ask for more time.
fn offered(m: &Message, now_ms: u64) -> Option<(Delegation, u64, u64)> {
    if m.options.error().is_some() {
        return None;
    }
    let ours = m.options.with(option::IA_PD).filter_map(Association::parse);
    let ia = ours.into_iter().find(|a| a.id == ID)?;
    if ia.options.error().is_some() {
        return None;
    }
    let later = |secs: u32| match secs {
        u32::MAX => u64::MAX,
        secs => now_ms.saturating_add(u64::from(secs).saturating_mul(SECOND)),
    };
    let read = |data: &[u8]| {
        let (&preferred, rest) = data.split_first_chunk::<4>()?;
        let (&valid, rest) = rest.split_first_chunk::<4>()?;
        let (&len, rest) = rest.split_first()?;
        let (&network, _) = rest.split_first_chunk::<16>()?;
        let [preferred, valid] = [preferred, valid].map(u32::from_be_bytes);
        let new = Delegation {
            network: network.into(),
            len,
            preferred_until: later(preferred),
            valid_until: later(valid),
        };
        (new.is_usable() && valid > 0 && preferred <= valid).then_some((new, preferred))
    };
    let all = ia.options.with(option::IA_PREFIX).filter_map(read);
    let (new, preferred) = all.max_by_key(|(d, _)| (d.preferred_until, d.valid_until))?;
    // Zero leaves it to us (RFC 8415, section 14.2), and what makes no sense does too.
    let good = 0 < ia.renew && ia.renew <= ia.rebind;
    let (renew, rebind) = match good {
        true => (ia.renew, ia.rebind),
        false if preferred == u32::MAX => (u32::MAX, u32::MAX),
        false => (preferred / 2, (preferred / 5).saturating_mul(4)),
    };
    // Not again at once, whatever it says.
    let [renew, rebind] = [renew, rebind].map(|s| s.max(30));
    Some((new, later(renew), later(rebind)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: HwAddr = [2, 0, 0, 0, 0, 9];
    const SERVER: &[u8] = &[0, 1, 7, 7, 7];

    /// `[(network, length, preferred, valid)]`
    type Networks<'a> = &'a [(&'a str, u8, u32, u32)];

    fn reply(to: &[u8], kind: u8, times: (u32, u32), networks: Networks, error: u16) -> Vec<u8> {
        let m = Message::parse(to).unwrap();
        let mut b = vec![0; 512];
        let mut w = Writer::new(&mut b, kind, m.transaction);
        w.option(
            option::CLIENT_ID,
            m.options.find(option::CLIENT_ID).unwrap(),
        );
        w.option(option::SERVER_ID, SERVER);
        w.nested(option::IA_PD, |w| {
            w.put(&ID);
            w.put(&times.0.to_be_bytes());
            w.put(&times.1.to_be_bytes());
            for (network, len, preferred, valid) in networks {
                w.nested(option::IA_PREFIX, |w| {
                    w.put(&preferred.to_be_bytes());
                    w.put(&valid.to_be_bytes());
                    w.put(&[*len]);
                    w.put(&network.parse::<Ipv6Addr>().unwrap().octets());
                });
            }
            if error != 0 {
                w.status(error);
            }
        });
        let len = w.finish().unwrap();
        b.truncate(len);
        b
    }

    struct Test {
        client: Client,
        now: u64,
    }

    impl Test {
        fn new() -> Self {
            let client = Client::restore(MAC, &[], 0);
            Self { client, now: 0 }
        }

        /// The next message and when it goes out, or what else happens.
        fn next(&mut self) -> Result<(u8, Vec<u8>), Action> {
            let mut out = [0; crate::MAX_MESSAGE];
            loop {
                match self.client.poll(self.now, 0, &mut out) {
                    Some(Action::Send(len)) => return Ok((out[0], out[..len].to_vec())),
                    Some(other) => return Err(other),
                    None => {
                        assert!(self.client.deadline() > self.now);
                        self.now = self.client.deadline();
                    }
                }
            }
        }

        fn sent(&mut self, kind: u8) -> Vec<u8> {
            let (found, message) = self.next().unwrap();
            assert_eq!(found, kind);
            message
        }

        fn used(&mut self) -> Delegation {
            match self.next() {
                Err(Action::Use(d)) => d,
                other => panic!("{other:?}"),
            }
        }

        /// Up to a network of 56 bits for 6 hours, of which 4 preferred.
        fn bound() -> Self {
            let mut t = Self::new();
            let networks: Networks = &[("2001:db8:a:100::", 56, 14_400, 21_600)];
            let solicit = t.sent(kind::SOLICIT);
            let offer = reply(&solicit, kind::ADVERTISE, (0, 0), networks, 0);
            t.client.receive(t.now, &offer);
            let request = t.sent(kind::REQUEST);
            let m = Message::parse(&request).unwrap();
            assert_eq!(m.options.find(option::SERVER_ID), Some(SERVER));
            let answer = reply(&request, kind::REPLY, (0, 0), networks, 0);
            t.client.receive(t.now, &answer);
            let d = t.used();
            assert_eq!(
                (d.network, d.len),
                ("2001:db8:a:100::".parse().unwrap(), 56)
            );
            assert_eq!((d.preferred_until, d.valid_until), (14_400_000, 21_600_000));
            t
        }
    }

    #[test]
    fn asks_more_and_more_slowly() {
        let mut t = Test::new();
        let mut at = vec![];
        for _ in 0..15 {
            t.sent(kind::SOLICIT);
            at.push(t.now / 1000);
        }
        assert_eq!(at[..6], [0, 1, 3, 7, 15, 31]);
        assert_eq!(at[14] - at[13], 3600);
        // A router has appeared.
        t.client.hurry(t.now + 5);
        t.now += 5;
        t.sent(kind::SOLICIT);
    }

    #[test]
    fn keeps_what_it_has() {
        let mut t = Test::bound();
        let renew = t.sent(kind::RENEW);
        assert_eq!(t.now, 7_200_000);
        let networks: Networks = &[("2001:db8:a:100::", 56, 14_400, 21_600)];
        t.client
            .receive(t.now, &reply(&renew, kind::REPLY, (100, 200), networks, 0));
        assert_eq!(t.used().valid_until, 28_800_000);
        // Its server is gone, so any may answer after a while, and then none does.
        assert_eq!(t.next().unwrap().0, kind::RENEW);
        assert_eq!(t.now, 7_300_000);
        while t.now < 7_400_000 {
            t.next().unwrap();
        }
        let mut last = 0;
        loop {
            match t.next() {
                Ok((kind, _)) => last = kind,
                Err(end) => break assert_eq!((end, last), (Action::Lost, kind::REBIND)),
            }
        }
        assert_eq!(t.now, 28_800_000);
        t.sent(kind::SOLICIT);
    }

    #[test]
    fn goes_on_after_a_restart() {
        let t = Test::bound();
        let saved = t.client.save().unwrap();
        let mut client = Client::restore(MAC, &saved, 1_000_000);
        let mut out = [0; crate::MAX_MESSAGE];
        let d = t.client.delegation().unwrap();
        assert_eq!(client.poll(1_000_000, 0, &mut out), Some(Action::Use(d)));
        assert!(matches!(
            client.poll(1_000_000, 0, &mut out),
            Some(Action::Send(_))
        ));
        assert_eq!(out[0], kind::REBIND);
        let late = Client::restore(MAC, &saved, 21_600_000);
        assert_eq!(late.delegation(), None);
    }

    #[test]
    fn another_network() {
        let mut t = Test::bound();
        let renew = t.sent(kind::RENEW);
        let networks: Networks = &[
            ("2001:db8:a:100::", 56, 0, 600),
            ("2001:db8:b:200::", 60, 14_400, 21_600),
            ("fd00::", 48, u32::MAX, u32::MAX),
        ];
        t.client
            .receive(t.now, &reply(&renew, kind::REPLY, (0, 0), networks, 0));
        let d = t.used();
        assert_eq!(
            (d.network, d.len),
            ("2001:db8:b:200::".parse().unwrap(), 60)
        );
        // The provider does not know it any more. It is ours until there is another.
        let renew = t.sent(kind::RENEW);
        t.client
            .receive(t.now, &reply(&renew, kind::REPLY, (0, 0), &[], 3));
        assert_eq!(t.client.delegation(), Some(d));
        t.sent(kind::SOLICIT);
    }

    /// Without a clock that went on, there is only the wish for the same network.
    #[test]
    fn asks_for_the_network_of_last_time() {
        let prefix = |m: &[u8]| {
            let m = Message::parse(m).unwrap();
            let ia = Association::parse(m.options.find(option::IA_PD).unwrap()).unwrap();
            let p = ia.options.find(option::IA_PREFIX)?;
            Some((p[8], Ipv6Addr::from(*p[9..].first_chunk::<16>().unwrap())))
        };
        let mut t = Test::new();
        assert_eq!(prefix(&t.sent(kind::SOLICIT)), None);
        let old: Ipv6Addr = "2001:db8:a:100::".parse().unwrap();
        t.client.prefer(old, 56);
        let solicit = t.sent(kind::SOLICIT);
        assert_eq!(prefix(&solicit), Some((56, old)));
        // It takes another one all the same.
        let networks: Networks = &[("2001:db8:b::", 60, 100, 200)];
        let offer = reply(&solicit, kind::ADVERTISE, (50, 80), networks, 0);
        t.client.receive(t.now, &offer);
        let new = "2001:db8:b::".parse().unwrap();
        assert_eq!(prefix(&t.sent(kind::REQUEST)), Some((60, new)));
    }

    #[test]
    fn answers_that_do_not_count() {
        let mut t = Test::new();
        let solicit = t.sent(kind::SOLICIT);
        let good: Networks = &[("2001:db8:a::", 48, 600, 600)];
        let offer = |n: Networks, error| reply(&solicit, kind::ADVERTISE, (0, 0), n, error);
        let mut another = offer(good, 0);
        another[1] ^= 1;
        let mut not_ours = offer(good, 0);
        not_ours[10] ^= 1;
        let bad = [
            another,
            not_ours,
            offer(good, 6),
            offer(&[], 0),
            offer(&[("2001:db8:a::", 80, 600, 600)], 0),
            offer(&[("2001:db8:a::1", 48, 600, 600)], 0),
            offer(&[("fd00::", 48, 600, 600)], 0),
            offer(&[("2001:db8:a::", 48, 600, 0)], 0),
            offer(&[("2001:db8:a::", 48, 601, 600)], 0),
            reply(&solicit, kind::REPLY, (0, 0), good, 0),
        ];
        for m in bad {
            t.client.receive(t.now, &m);
            assert_eq!(t.client.state, State::Solicit);
        }
        let good = offer(good, 0);
        for len in 0..good.len() {
            t.client.receive(t.now, &good[..len]);
        }
        assert_eq!(t.client.state, State::Solicit);
        t.client.receive(t.now, &good);
        assert_eq!(t.client.state, State::Request);
        // It never comes, so the search begins again.
        for _ in 0..REQUESTS {
            t.sent(kind::REQUEST);
        }
        t.sent(kind::SOLICIT);
    }
}
