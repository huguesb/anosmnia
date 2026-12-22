//! The WAN client.
//!
//! It does not ask for DNS servers and ignores any it is sent.

use crate::message::{self as msg, Builder, Header, Kind, Message};
use crate::{HW_BROADCAST, HwAddr, MAX_MESSAGE, Transmit, is_host};
use core::net::Ipv4Addr;

const SECOND: u64 = 1000;
/// Unanswered requests for an offered address before looking for another.
const REQUEST_ATTEMPTS: u32 = 4;
/// Unanswered requests for a remembered address before discovery.
const REBOOT_ATTEMPTS: u32 = 2;
/// Discoveries for which a server that let us down is passed over.
const AVOID_ATTEMPTS: u32 = 2;
/// The first message after the link comes up is sent again this soon, as it is
/// often lost: on the test bench, a switch passed nothing in the first moments.
const LINK_REPEAT: u64 = 250;
/// Pause after finding that another host uses the address (RFC 2131, 3.1).
const DECLINE_PAUSE: u64 = 10 * SECOND;
/// Shorter leases are treated as this long, to bound the renewal rate.
const MIN_LEASE_SECS: u32 = 10;
/// Used if a server leaves out the mandatory lease time.
const DEFAULT_LEASE_SECS: u32 = 3600;

const SAVED_VERSION: u8 = 1;
/// Size of the form returned by [`Lease::to_bytes`].
pub const SAVED_LEN: usize = 38;

/// An address lease. Times are on the caller's monotonic clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    /// Not necessarily inside the network given by `prefix_len`.
    pub router: Option<Ipv4Addr>,
    /// The broadcast address if the server did not identify itself.
    pub server: Ipv4Addr,
    pub renew_ms: u64,
    pub rebind_ms: u64,
    /// `u64::MAX` if the lease has no end.
    pub expiry_ms: u64,
}

impl Lease {
    fn from_ack(m: &Message, start_ms: u64, expected_server: Option<Ipv4Addr>) -> Option<Self> {
        let address = m.header.yiaddr;
        let mask = m.address(msg::SUBNET_MASK).map(Ipv4Addr::to_bits);
        let prefix_len = match mask {
            Some(mask) if mask != 0 && mask.leading_ones() == mask.count_ones() => {
                u8::try_from(mask.leading_ones()).ok()?
            }
            // Missing or nonsense: fall back to the address class.
            _ => match address.octets() {
                [0..128, ..] => 8,
                [128..192, ..] => 16,
                _ => 24,
            },
        };
        if !is_host(address, prefix_len) {
            return None;
        }
        let after = |secs: u32| match secs {
            u32::MAX => u64::MAX,
            _ => start_ms.saturating_add(u64::from(secs).saturating_mul(SECOND)),
        };
        let secs = m
            .seconds(msg::LEASE_TIME)
            .unwrap_or(DEFAULT_LEASE_SECS)
            .max(MIN_LEASE_SECS);
        let (renew, rebind) = match (m.seconds(msg::RENEWAL_TIME), m.seconds(msg::REBINDING_TIME)) {
            (Some(t1), Some(t2)) if 0 < t1 && t1 < t2 && t2 < secs => (t1, t2),
            _ if secs == u32::MAX => (secs, secs),
            _ => (secs / 2, secs.saturating_sub(secs / 8)),
        };
        Some(Self {
            address,
            prefix_len,
            router: m.address(msg::ROUTER).filter(|&r| is_host(r, 32)),
            server: m
                .address(msg::SERVER_ID)
                .or(expected_server)
                .filter(|&s| is_host(s, 32))
                .unwrap_or(Ipv4Addr::BROADCAST),
            renew_ms: after(renew),
            rebind_ms: after(rebind),
            expiry_ms: after(secs),
        })
    }

    /// Form for storage, read back by [`Client::restore`].
    pub fn to_bytes(&self) -> [u8; SAVED_LEN] {
        let mut out = [0; SAVED_LEN];
        let router = self.router.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let fields = [SAVED_VERSION, self.prefix_len]
            .into_iter()
            .chain(self.address.octets())
            .chain(router.octets())
            .chain(self.server.octets())
            .chain(self.renew_ms.to_be_bytes())
            .chain(self.rebind_ms.to_be_bytes())
            .chain(self.expiry_ms.to_be_bytes());
        for (slot, byte) in out.iter_mut().zip(fields) {
            *slot = byte;
        }
        out
    }

    fn from_bytes(saved: &[u8]) -> Option<Self> {
        let saved: &[u8; SAVED_LEN] = saved.try_into().ok()?;
        let address = |at: usize| Some(Ipv4Addr::from(*saved.get(at..)?.first_chunk::<4>()?));
        let time = |at: usize| Some(u64::from_be_bytes(*saved.get(at..)?.first_chunk::<8>()?));
        let &[version, prefix_len, ..] = saved;
        let lease = Self {
            address: address(2)?,
            prefix_len,
            router: address(6).filter(|r| !r.is_unspecified()),
            server: address(10)?,
            renew_ms: time(14)?,
            rebind_ms: time(22)?,
            expiry_ms: time(30)?,
        };
        let valid = version == SAVED_VERSION
            && (1..=32).contains(&prefix_len)
            && is_host(lease.address, prefix_len)
            && lease.renew_ms <= lease.rebind_ms
            && lease.rebind_ms <= lease.expiry_ms;
        valid.then_some(lease)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send the message in the buffer, from port 68 to port 67.
    Send(Transmit),
    /// Use this lease and store it. Sent for every renewal, changed or not.
    Configure(Lease),
    /// Stop using the address.
    Deconfigure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Init,
    Selecting,
    Requesting {
        address: Ipv4Addr,
        server: Ipv4Addr,
    },
    /// Checking a remembered or current address after a restart.
    Rebooting,
    Declining {
        address: Ipv4Addr,
        server: Ipv4Addr,
    },
    Bound,
    Renewing,
    Rebinding,
}

pub struct Client {
    hwaddr: HwAddr,
    state: State,
    /// When the current state acts next.
    timer_ms: u64,
    /// Messages sent in this state.
    attempt: u32,
    xid: u32,
    /// When the search for an address began.
    started_ms: u64,
    /// When the last message was sent. A lease counts from here.
    sent_ms: u64,
    lease: Option<Lease>,
    /// The address to ask for again.
    remembered: Option<Ipv4Addr>,
    avoid: Option<Ipv4Addr>,
    /// Refusals since the last lease.
    refusals: u32,
    pending: Option<Action>,
    /// Whether the next message is the first since the link came up.
    link_new: bool,
}

impl Client {
    pub fn new(hwaddr: HwAddr, now_ms: u64) -> Self {
        Self {
            hwaddr,
            state: State::Init,
            timer_ms: now_ms,
            attempt: 0,
            xid: 0,
            started_ms: now_ms,
            sent_ms: now_ms,
            lease: None,
            remembered: None,
            avoid: None,
            refusals: 0,
            pending: None,
            link_new: false,
        }
    }

    /// Continues from a stored lease; anything invalid is ignored.
    ///
    /// `same_clock` says that `now_ms` continues the clock the lease was stored
    /// under, so only this process restarted: a lease that is still valid is
    /// used at once. After a reboot its remaining time is unknown, so the
    /// address is used only once the server has confirmed it.
    pub fn restore(hwaddr: HwAddr, saved: &[u8], now_ms: u64, same_clock: bool) -> Self {
        let mut client = Self::new(hwaddr, now_ms);
        if let Some(lease) = Lease::from_bytes(saved) {
            client.remembered = Some(lease.address);
            if same_clock && now_ms < lease.expiry_ms {
                client.bind(lease);
            } else {
                client.state = State::Rebooting;
            }
        }
        client
    }

    pub fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }

    /// When `poll` must be called next.
    pub fn deadline(&self) -> u64 {
        if self.pending.is_some() {
            return 0;
        }
        self.lease
            .map_or(u64::MAX, |l| l.expiry_ms)
            .min(self.timer_ms)
    }

    /// The WAN link came up, perhaps to another network: check the address,
    /// and meanwhile keep using it.
    pub fn link_up(&mut self, now_ms: u64) {
        self.state = match self.lease {
            Some(_) => State::Rebooting,
            None => State::Init,
        };
        self.attempt = 0;
        self.timer_ms = now_ms;
        self.link_new = true;
    }

    /// The caller found another host using our address.
    pub fn conflict(&mut self, now_ms: u64) {
        if let Some(Lease {
            address, server, ..
        }) = self.lease
        {
            self.drop_lease();
            self.state = State::Declining { address, server };
            self.timer_ms = now_ms;
            self.link_new = false;
        }
    }

    /// Handles a UDP payload received on port 68.
    pub fn receive(&mut self, now_ms: u64, payload: &[u8]) {
        let Some(m) = Message::parse(payload) else {
            return;
        };
        if !m.header.reply || m.header.xid != self.xid || m.header.hwaddr != self.hwaddr {
            return;
        }
        let server = m.address(msg::SERVER_ID);
        let expected = match self.state {
            State::Selecting => {
                if m.kind == Kind::Offer {
                    self.receive_offer(now_ms, m.header.yiaddr, server);
                }
                return;
            }
            State::Requesting { server, .. } => Some(server),
            State::Renewing => self.lease.map(|l| l.server),
            State::Rebooting | State::Rebinding => None,
            State::Init | State::Declining { .. } | State::Bound => return,
        };
        let from_expected = server.is_none() || expected.is_none() || server == expected;
        match m.kind {
            // Clustered servers may renew each other's leases.
            Kind::Ack if from_expected || self.state == State::Renewing => {
                if let Some(lease) = Lease::from_ack(&m, self.sent_ms, expected) {
                    self.refusals = 0;
                    self.avoid = None;
                    self.remembered = Some(lease.address);
                    self.bind(lease);
                }
            }
            Kind::Nak if from_expected => {
                self.drop_lease();
                // Whoever refuses what he has just offered is of no use. That an old
                // address is not valid any more is news from the right one.
                if matches!(self.state, State::Requesting { .. }) {
                    self.avoid = server;
                }
                // A server that keeps refusing must not cause a tight loop.
                let pause = SECOND << self.refusals.min(6);
                self.refusals = self.refusals.saturating_add(1);
                self.state = State::Init;
                self.timer_ms = now_ms.saturating_add(pause);
            }
            _ => {}
        }
    }

    fn receive_offer(&mut self, now_ms: u64, address: Ipv4Addr, server: Option<Ipv4Addr>) {
        let Some(server) = server else { return };
        let avoided = self.avoid == Some(server) && self.attempt <= AVOID_ATTEMPTS;
        if is_host(address, 32) && !avoided {
            self.state = State::Requesting { address, server };
            self.attempt = 0;
            self.timer_ms = now_ms;
        }
    }

    fn bind(&mut self, lease: Lease) {
        self.lease = Some(lease);
        self.state = State::Bound;
        self.timer_ms = lease.renew_ms;
        self.pending = Some(Action::Configure(lease));
    }

    fn drop_lease(&mut self) {
        self.remembered = None;
        if self.lease.take().is_some() {
            self.pending = Some(Action::Deconfigure);
        }
    }

    fn discover(&mut self, now_ms: u64, random: u32) {
        self.state = State::Selecting;
        self.attempt = 0;
        self.xid = random;
        self.started_ms = now_ms;
    }

    /// Next thing to do, if any. `random` must be fresh for each call.
    pub fn poll(
        &mut self,
        now_ms: u64,
        random: u32,
        out: &mut [u8; MAX_MESSAGE],
    ) -> Option<Action> {
        if let Some(action) = self.pending.take() {
            return Some(action);
        }
        if self.lease.is_some_and(|l| now_ms >= l.expiry_ms) {
            self.lease = None;
            self.state = State::Init;
            self.timer_ms = now_ms;
            return Some(Action::Deconfigure);
        }
        if now_ms < self.timer_ms {
            return None;
        }
        match (self.state, self.lease) {
            (State::Init, _) => self.discover(now_ms, random),
            (State::Requesting { server, .. }, _) if self.attempt >= REQUEST_ATTEMPTS => {
                self.avoid = Some(server);
                self.discover(now_ms, random);
            }
            (State::Rebooting, lease) if self.attempt >= REBOOT_ATTEMPTS => match lease {
                // Nobody answered: carry on where the lease stands by now.
                Some(lease) if now_ms < lease.renew_ms => {
                    self.state = State::Bound;
                    self.timer_ms = lease.renew_ms;
                    return None;
                }
                Some(lease) if now_ms < lease.rebind_ms => self.state = State::Renewing,
                Some(_) => self.state = State::Rebinding,
                None => self.discover(now_ms, random),
            },
            (State::Bound, _) => self.state = State::Renewing,
            (State::Renewing, Some(lease)) if now_ms >= lease.rebind_ms => {
                self.state = State::Rebinding;
            }
            _ => {}
        }
        self.send(now_ms, random, out).map(Action::Send)
    }

    fn send(&mut self, now_ms: u64, random: u32, out: &mut [u8; MAX_MESSAGE]) -> Option<Transmit> {
        let current = self.lease.map(|l| l.address);
        let (kind, ciaddr, requested, server) = match self.state {
            State::Selecting | State::Init => (Kind::Discover, None, self.remembered, None),
            State::Requesting { address, server } => {
                (Kind::Request, None, Some(address), Some(server))
            }
            State::Declining { address, server } => {
                (Kind::Decline, None, Some(address), Some(server))
            }
            State::Rebooting => (Kind::Request, None, self.remembered, None),
            State::Bound | State::Renewing | State::Rebinding => {
                (Kind::Request, current, None, None)
            }
        };
        // Selecting and requesting form one exchange. The others are separate
        // attempts, and a lease must count from the attempt that got it.
        if !matches!(self.state, State::Selecting | State::Requesting { .. }) {
            self.xid = random;
        }
        let waited = now_ms.saturating_sub(self.started_ms) / SECOND;
        let header = Header {
            reply: false,
            xid: self.xid,
            secs: match self.state {
                State::Selecting | State::Requesting { .. } => {
                    u16::try_from(waited).unwrap_or(u16::MAX)
                }
                _ => 0,
            },
            // We can receive unicast before having an address, but not every
            // server can send it: ask for broadcast on every other attempt.
            broadcast: ciaddr.is_none() && self.attempt % 2 == 1,
            ciaddr: ciaddr.unwrap_or(Ipv4Addr::UNSPECIFIED),
            yiaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            hwaddr: self.hwaddr,
        };
        let mut b = Builder::new(out, &header, kind);
        if let Some(address) = requested {
            b.address(msg::REQUESTED_ADDRESS, address);
        }
        if let Some(server) = server {
            b.address(msg::SERVER_ID, server);
        }
        if kind != Kind::Decline {
            let wanted = [
                msg::SUBNET_MASK,
                msg::ROUTER,
                msg::LEASE_TIME,
                msg::RENEWAL_TIME,
                msg::REBINDING_TIME,
            ];
            b.option(msg::PARAMETER_LIST, &wanted);
        }

        // The repeat does not count as an attempt of its own.
        let repeat = core::mem::take(&mut self.link_new);
        self.timer_ms = now_ms.saturating_add(match (self.state, self.lease) {
            _ if repeat => LINK_REPEAT,
            (State::Renewing, Some(l)) => retry_delay(now_ms, l.rebind_ms, &l),
            (State::Rebinding, Some(l)) => retry_delay(now_ms, l.expiry_ms, &l),
            (State::Declining { .. }, _) => {
                self.state = State::Init;
                DECLINE_PAUSE
            }
            // 4, 8, 16, 32, 64 seconds, each up to a second more or less.
            _ => ((4 * SECOND) << self.attempt.min(4))
                .saturating_sub(SECOND)
                .saturating_add(u64::from(random % 2000)),
        });
        if !repeat {
            self.attempt = self.attempt.saturating_add(1);
        }
        self.sent_ms = now_ms;

        let unicast = match (self.state, self.lease) {
            (State::Renewing, Some(l)) => Some(l.server).filter(|s| !s.is_broadcast()),
            _ => None,
        };
        Some(Transmit {
            len: b.finish()?,
            src: header.ciaddr,
            dst: unicast.unwrap_or(Ipv4Addr::BROADCAST),
            hwaddr: match unicast {
                Some(_) => None,
                None => Some(HW_BROADCAST),
            },
        })
    }
}

/// Half of the time left until `limit_ms` but at least a minute, as RFC 2131
/// section 4.4.5 asks. Short leases get a lower minimum, so that one lost
/// packet does not cost the lease.
fn retry_delay(now_ms: u64, limit_ms: u64, lease: &Lease) -> u64 {
    let left = limit_ms.saturating_sub(now_ms);
    let half_life = lease.expiry_ms.saturating_sub(lease.renew_ms);
    let least = (half_life / 8).clamp(4 * SECOND, 60 * SECOND);
    (left / 2).max(least).min(left)
}
