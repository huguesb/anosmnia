//! Who is on the LAN, and who is blocked (docs/architecture.md, section 5.6).

use alloc::vec::Vec;
use core::fmt::Write;
use core::net::Ipv4Addr;

use config::{Label, Mac};
use heapless::String;
use hosts::{Block, Census, Command, MAX_SECONDS, MIN_SECONDS, Report, Tried};
use serde::{Deserialize, Serialize};

use crate::access::Access;
use crate::http::Answer;
use crate::message::Refusal;
use crate::work::{Context, Router, fits};

/// One device on the LAN, or in the end the sum of all for which there is no room.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Host {
    /// `None` for that sum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
    /// The one it used last, or else the one that it was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    /// From the config, or else what the device calls itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<Label>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease: Option<LeaseKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_seconds_left: Option<u32>,
    /// `None` if it was not heard since the router started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seen_secs_ago: Option<u32>,
    /// What passed through the router. Nothing is known about traffic within the LAN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic: Option<Traffic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked: Option<Blocked>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeaseKind {
    /// The config gives it this address.
    Fixed,
    Dynamic,
}

/// In bytes, seen from the host.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Traffic {
    pub up_per_second: u32,
    pub down_per_second: u32,
    pub up: Sides,
    pub down: Sides,
}

/// The other end of the traffic.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Sides {
    pub internet: u64,
    pub site: u64,
    pub hub: u64,
    /// The router itself.
    pub router: u64,
}

impl Sides {
    fn new([internet, router, hub, site]: [u64; hosts::SIDES]) -> Self {
        Self {
            internet,
            site,
            hub,
            router,
        }
    }

    pub fn total(&self) -> u64 {
        let all = [self.internet, self.site, self.hub, self.router];
        all.into_iter().fold(0, u64::saturating_add)
    }
}

/// Time is counted while the router runs.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Blocked {
    /// The administrator.
    pub by: String<32>,
    pub secs_ago: u32,
    /// `None`: for good.
    pub seconds_left: Option<u32>,
    /// Frames from it.
    pub dropped: u32,
    /// Where the last of them was to go.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_try: Option<String<40>>,
}

/// What a change of the blocks comes to.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Stored {
    /// Whether it will survive a restart. If not, the disk does not work.
    pub stored: bool,
}

/// Why a host was not blocked, or unblocked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BlockRefusal {
    /// This is the client's own device.
    Own,
    /// Nobody can tell which device the client uses.
    UnknownOwn,
    /// The config names this host.
    Fixed(Label),
    /// No host can have this address, or it is one of the router's.
    BadAddress,
    BadTime,
    Full,
    NotBlocked,
}

impl BlockRefusal {
    pub fn code(&self) -> u16 {
        match self {
            Self::BadAddress | Self::BadTime => 422,
            Self::NotBlocked => 404,
            // `force` helps.
            Self::Fixed(_) | Self::UnknownOwn => 428,
            _ => 409,
        }
    }
}

impl core::fmt::Display for BlockRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Own => f.write_str("this is the device that you are using"),
            Self::UnknownOwn => f.write_str(
                "the router cannot tell whether this is the device that you are using: if you are sure, use --yes or force=1",
            ),
            Self::Fixed(name) => write!(
                f,
                "this is {name}, which has a fixed address in the config: if you mean it, use --yes or force=1"
            ),
            Self::BadAddress => {
                f.write_str("this is an address of the router, or one that no single device can have")
            }
            Self::BadTime => write!(
                f,
                "a block lasts {MIN_SECONDS} to {MAX_SECONDS} seconds, or until somebody ends it"
            ),
            Self::Full => write!(
                f,
                "{} hosts are blocked already, which is the limit: change the password of the Wi-Fi instead",
                hosts::BLOCKED
            ),
            Self::NotBlocked => f.write_str("this host is not blocked"),
        }
    }
}

impl Host {
    /// Whether nothing is known but its address, and nobody needs to hear of it.
    fn is_idle(&self) -> bool {
        self.mac.is_none() && self.traffic.is_some_and(|t| t == Traffic::default())
    }
}

fn last_try(tried: Tried) -> String<40> {
    let mut text = String::new();
    // It has room for the longest one.
    let _ = match (tried.protocol, tried.port) {
        (0, _) => write!(text, "ARP for {}", tried.address),
        (1, _) => write!(text, "{} ICMP", tried.address),
        (6, port) => write!(text, "{} TCP port {port}", tried.address),
        (17, port) => write!(text, "{} UDP port {port}", tried.address),
        (other, _) => write!(text, "{} protocol {other}", tried.address),
    };
    text
}

/// All there is to know, from its several sources.
struct Sources<'a, R> {
    now_secs: u32,
    access: &'a Access,
    router: &'a mut R,
}

impl<R: Router> Sources<'_, R> {
    fn host(&mut self, mac: Option<Mac>, report: Option<&Report>, block: Option<&Block>) -> Host {
        let fixed = mac.and_then(|m| self.access.fixed.iter().find(|f| f.mac == m));
        let lease = mac.filter(|_| fixed.is_none());
        let lease = lease.and_then(|m| self.router.lease_of(m));
        let name = fixed.map(|f| f.name.clone());
        let name = name.or_else(|| Some(lease.as_ref()?.name.clone()));
        let name = name.filter(|n| !n.is_empty());
        let blocked = block.map(|b| Blocked {
            by: b.by.clone(),
            secs_ago: b.age,
            seconds_left: b.left,
            dropped: report.map_or(0, |r| r.dropped),
            last_try: report.and_then(|r| r.tried).map(last_try),
        });
        let seen = report
            .map(|r| r.seen_secs)
            .filter(|s| *s > 0 && mac.is_some());
        Host {
            mac,
            address: report
                .and_then(|r| r.address)
                .or(fixed.map(|f| f.address))
                .or(lease.as_ref().map(|l| l.address)),
            // It has no lease any more, and so no name of its own.
            name: name.or_else(|| {
                let name = block.map(|b| b.name.as_str()).filter(|n| !n.is_empty());
                name?.try_into().ok()
            }),
            lease: match (fixed, &lease) {
                (Some(_), _) => Some(LeaseKind::Fixed),
                (_, Some(_)) => Some(LeaseKind::Dynamic),
                _ => None,
            },
            lease_seconds_left: lease.map(|l| l.seconds_left),
            seen_secs_ago: seen.map(|s| self.now_secs.saturating_sub(s)),
            traffic: report.map(|r| Traffic {
                up_per_second: r.rates[0],
                down_per_second: r.rates[1],
                up: Sides::new(r.up),
                down: Sides::new(r.down),
            }),
            blocked,
        }
    }

    /// Calls this for every host once: those that were heard or are blocked, those with a
    /// lease, and those in the config.
    fn each(&mut self, mut found: impl FnMut(&Host)) {
        let blocks = self.router.blocks();
        let block_of = |mac: Mac| blocks.list().iter().find(|b| b.mac == mac.0);
        let mut known: Vec<Mac> = Vec::with_capacity(Census::HOSTS);
        for n in 0..Census::HOSTS {
            let Some(report) = self.router.host(n) else {
                continue;
            };
            let mac = report.mac.map(Mac);
            if mac.is_some_and(|m| known.contains(&m)) {
                continue;
            }
            known.extend(mac);
            let host = self.host(mac, Some(&report), mac.and_then(block_of));
            if !host.is_idle() {
                found(&host);
            }
        }
        // The table may lag behind by a moment.
        let blocked = blocks.list().iter().map(|b| Mac(b.mac));
        let fixed = self.access.fixed.iter().map(|f| f.mac);
        for mac in blocked.chain(fixed) {
            if !known.contains(&mac) {
                known.push(mac);
                let host = self.host(Some(mac), None, block_of(mac));
                found(&host);
            }
        }
        self.router.leases(&mut |lease| {
            if !known.contains(&lease.mac) {
                found(&Host {
                    mac: Some(lease.mac),
                    address: Some(lease.address),
                    name: Some(lease.name.clone()).filter(|n| !n.is_empty()),
                    lease: Some(LeaseKind::Dynamic),
                    lease_seconds_left: Some(lease.seconds_left),
                    ..Host::default()
                });
            }
        });
    }
}

fn seconds(now_ms: u64) -> u32 {
    u32::try_from(now_ms / 1000).unwrap_or(u32::MAX)
}

/// All hosts, one in a line.
pub fn list(context: &Context, router: &mut impl Router) -> Result<Answer, Refusal> {
    /// By how much the text about a host may get longer between two looks.
    const GROWTH: usize = 16;
    const TRIES: u8 = 4;
    let access = router.access();
    let mut sources = Sources {
        now_secs: seconds(context.now_ms),
        access: &access,
        router,
    };
    let text = |host: &Host| serde_json::to_vec(host).unwrap_or_default();
    let mut tries = 0u8;
    let mut body = loop {
        // The memory is taken at once, or it would be moved again and again.
        let mut len = 8usize;
        sources.each(|host| {
            let more = text(host).len().saturating_add(GROWTH);
            len = len.saturating_add(more);
        });
        fits(len, context.room)?;
        let mut body = Vec::with_capacity(len);
        let mut complete = true;
        sources.each(|host| {
            let text = text(host);
            let before: &[u8] = if body.is_empty() { b"[\n" } else { b",\n" };
            if body.len().saturating_add(text.len()).saturating_add(8) <= len {
                body.extend_from_slice(before);
                body.extend_from_slice(&text);
            } else {
                complete = false;
            }
        });
        // A host that begins to talk between the two looks needs more than that. If hosts
        // keep doing so, as with somebody who invents them, most are better than none.
        tries = tries.saturating_add(1);
        if complete || tries == TRIES {
            break body;
        }
    };
    body.extend_from_slice(if body.is_empty() { b"[]\n" } else { b"\n]\n" });
    let mut answer = Answer::text(body);
    answer.json = true;
    Ok(answer)
}

/// Blocks a host for so many seconds, or for good. `force` accepts what may be a mistake.
pub fn block(
    context: &Context,
    mac: Mac,
    seconds: Option<u32>,
    force: bool,
    router: &mut impl Router,
) -> Result<Stored, Refusal> {
    let refuse = |why| Err(Refusal::Block(why));
    if !hosts::is_device(mac.0) {
        return refuse(BlockRefusal::BadAddress);
    }
    if seconds.is_some_and(|s| !(MIN_SECONDS..=MAX_SECONDS).contains(&s)) {
        return refuse(BlockRefusal::BadTime);
    }
    let access = router.access();
    // Through a tunnel nobody can lock himself out, as blocks concern the LAN only.
    if access.lan.is_some_and(|l| l.contains(context.address)) {
        let (mut ours, mut others) = (false, false);
        for report in (0..Census::HOSTS).filter_map(|n| router.host(n)) {
            if report.address == Some(context.address) {
                ours |= report.mac == Some(mac.0);
                others |= report.mac != Some(mac.0);
            }
        }
        match (ours, others) {
            (true, false) => return refuse(BlockRefusal::Own),
            // Somebody may use the client's address to be spared, or nobody was seen.
            (true, true) | (false, false) if !force => return refuse(BlockRefusal::UnknownOwn),
            _ => {}
        }
    }
    let fixed = access.fixed.iter().find(|f| f.mac == mac);
    if let Some(fixed) = fixed
        && !force
    {
        return refuse(BlockRefusal::Fixed(fixed.name.clone()));
    }
    let name = fixed.map(|f| f.name.clone());
    let name = name.or_else(|| router.lease_of(mac).map(|l| l.name));
    let mut cut = hosts::Text::new();
    let name = name.unwrap_or_default();
    // If it is too long, only its start.
    name.chars().try_for_each(|c| cut.push(c)).unwrap_or(());
    let stored = router.change_block(Command::Block(Block {
        mac: mac.0,
        left: seconds,
        age: 0,
        by: hosts::Text::try_from(context.who.name.as_str()).unwrap_or_default(),
        name: cut,
    }))?;
    match seconds {
        Some(s) => router.log(format_args!("{mac} is blocked for {s} s")),
        None => router.log(format_args!("{mac} is blocked")),
    }
    Ok(Stored { stored })
}

pub fn unblock(mac: Mac, router: &mut impl Router) -> Result<Stored, Refusal> {
    let stored = router.change_block(Command::Unblock(mac.0))?;
    router.log(format_args!("{mac} is not blocked any more"));
    Ok(Stored { stored })
}
