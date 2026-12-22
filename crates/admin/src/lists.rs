//! Blocklists (docs/architecture.md, section 8.5).

use alloc::boxed::Box;
use core::net::Ipv4Addr;

use abi::{LIST_CATEGORIES, LIST_CATEGORY_NAME, ListCategory, ListsArrival, ListsKept};
use config::{Config, Document, Time};
use heapless::{String, Vec};
use serde::{Deserialize, Serialize};

use crate::message::Refusal;
use crate::work::Router;

/// Lists from longer ago should be replaced, unless the config says otherwise
/// (`blocklists.outdated_days`). They stay in use.
pub const OUTDATED_SECS: u64 = 14 * 86_400;
/// Longest time in which a category is not blocked, as `blocklists.max_off_days` allows
/// it at most. The config can do that for good.
pub const LONGEST_OFF: u32 = 90 * 86_400;

pub type CategoryName = String<LIST_CATEGORY_NAME>;

/// The lists in use, and new ones on their way.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Lists {
    /// The router has started and still reads those on its disk: nothing is blocked yet.
    pub loading: bool,
    /// What became of the last new ones.
    pub arrival: Arrival,
    /// Whether those in use will be there after a restart.
    pub kept: Kept,
    /// When their oldest part was current, in seconds since 1970. Missing without lists.
    pub made: Option<u64>,
    /// Missing if the router does not know the time.
    pub age_secs: Option<u64>,
    /// They are older than two weeks.
    pub outdated: bool,
    /// They say that they were made tomorrow or later, so a clock is wrong.
    pub from_future: bool,
    pub names: u32,
    pub ranges: u32,
    pub categories: Vec<Category, LIST_CATEGORIES>,
}

#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct Category {
    pub name: CategoryName,
    pub names: u32,
    pub addresses: u32,
    /// The config wants it blocked.
    pub wanted: bool,
    /// It is not blocked for so long.
    pub off_seconds: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Arrival {
    /// There were none since the router started.
    #[default]
    None,
    Receiving,
    Checking,
    Used,
    Refused(ListsRefusal),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kept {
    #[default]
    No,
    Writing,
    Yes,
    Failed,
    NoRoom,
}

/// Who brings lists, which decides how much they may differ, and how often they may come.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sender {
    /// Somebody with the role `lists`.
    Lists,
    Admin,
    /// An administrator who knows that they are unusual.
    Insisting,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ListsRefusal {
    Busy,
    NotLists,
    Unusual,
    TooManyAddresses,
    TooOften,
    Special,
    WrongLength,
    Damaged,
    Unavailable,
    /// About a request: no such category, or no lists.
    Unknown,
    BadTime,
    BadName,
}

impl ListsRefusal {
    pub fn code(self) -> u16 {
        match self {
            Self::Unknown => 404,
            Self::Busy | Self::Unusual => 409,
            Self::WrongLength => 413,
            Self::TooOften => 429,
            Self::Unavailable => 507,
            _ => 422,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::Busy => "the router still reads, checks or stores other lists: try again",
            Self::NotLists => "not a file with blocklists, or one that is too large",
            Self::Unusual => {
                "the lists have less than half or more than twice as much as before, or no names or no addresses for the first time: if that is right, an administrator can use --force"
            }
            Self::TooManyAddresses => {
                "the lists block more than a sixteenth of all addresses, or more than a /8 in one piece: if that is right, an administrator can use --force"
            }
            Self::TooOften => {
                "this key has brought four new lists while the router ran for the last 24 hours: wait, or use an administrator's key"
            }
            Self::Special => {
                "the lists have an address that is never listed, such as a private one"
            }
            Self::WrongLength => "the lists are not complete",
            Self::Damaged => "the lists are damaged",
            Self::Unavailable => "the router has no disk that it can use",
            Self::Unknown => "there is no such category in the lists",
            Self::BadTime => {
                "seconds must be from 1 to as many days as blocklists.max_off_days says"
            }
            Self::BadName => "neither a name nor an IPv4 address",
        }
    }
}

/// What is known about a name or an address.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct Why {
    /// Every category that it has.
    pub categories: Vec<CategoryName, LIST_CATEGORIES>,
    /// Those of them that are blocked now.
    pub blocked: Vec<CategoryName, LIST_CATEGORIES>,
    /// The config makes an exception.
    pub allowed: bool,
}

/// What to look for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Subject {
    /// In lower case, without a dot at the end.
    Name(Box<str>),
    Address(Ipv4Addr),
}

impl Subject {
    pub fn parse(text: &str) -> Option<Self> {
        if let Ok(address) = text.parse() {
            return Some(Self::Address(address));
        }
        let name = text.strip_suffix('.').unwrap_or(text);
        if name.len() > 253 {
            return None;
        }
        let name = name.to_ascii_lowercase().into_boxed_str();
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        let label = |l: &str| (1..=63).contains(&l.len()) && l.bytes().all(plain);
        name.split('.').all(label).then_some(Self::Name(name))
    }

    /// Whether the config says that it is never blocked.
    fn is_allowed(&self, config: &Config) -> bool {
        match self {
            Self::Name(name) => config.never_blocked(&Time::default()).any(|allowed| {
                let rest = name.strip_suffix(allowed);
                rest.is_some_and(|r| r.is_empty() || r.ends_with('.'))
            }),
            Self::Address(a) => config
                .blocklists
                .iter()
                .any(|l| l.allow_addresses.iter().any(|n| n.contains(*a))),
        }
    }

    /// As the kernel wants it: a name is as in a DNS message.
    pub fn encode(&self) -> Vec<u8, 255> {
        let mut out = Vec::new();
        match self {
            // It always fits.
            Self::Address(a) => _ = out.extend_from_slice(&a.octets()),
            Self::Name(name) => {
                for label in name.split('.') {
                    let _ = out.push(u8::try_from(label.len()).unwrap_or(0));
                    let _ = out.extend_from_slice(label.as_bytes());
                }
                let _ = out.push(0);
            }
        }
        out
    }
}

impl Lists {
    /// `now` is in seconds since 1970, if the router knows it.
    pub fn new(lists: &abi::Lists, now: Option<u64>, outdated_secs: u64) -> Self {
        let made = Some(lists.made).filter(|made| *made > 0);
        let age_secs = made.and_then(|made| Some(now?.saturating_sub(made)));
        let refused = |why| Arrival::Refused(why);
        Self {
            loading: lists.loading,
            arrival: match lists.arrival {
                ListsArrival::None => Arrival::None,
                ListsArrival::Receiving => Arrival::Receiving,
                ListsArrival::Checking => Arrival::Checking,
                ListsArrival::Used => Arrival::Used,
                other => refused(refusal(other).unwrap_or(ListsRefusal::Unavailable)),
            },
            kept: match lists.kept {
                ListsKept::No => Kept::No,
                ListsKept::Writing => Kept::Writing,
                ListsKept::Yes => Kept::Yes,
                ListsKept::Failed => Kept::Failed,
                ListsKept::NoRoom => Kept::NoRoom,
            },
            made,
            age_secs,
            outdated: age_secs.is_some_and(|age| age > outdated_secs),
            from_future: made.zip(now).is_some_and(|(made, now)| is_ahead(made, now)),
            names: lists.names,
            ranges: lists.ranges,
            categories: lists.categories.iter().filter_map(Category::new).collect(),
        }
    }
}

impl Category {
    fn new(c: &ListCategory) -> Option<Self> {
        Some(Self {
            name: c
                .name()
                .try_into()
                .ok()
                .filter(|n: &CategoryName| !n.is_empty())?,
            names: c.names,
            addresses: c.addresses,
            wanted: c.wanted,
            off_seconds: c.off_seconds,
        })
    }
}

/// Whether lists were made more than a day after `now`.
pub fn is_ahead(made: u64, now: u64) -> bool {
    made > now.saturating_add(86_400)
}

/// What a step of bringing new lists has met with. `None` if it went well.
pub fn refusal(arrival: ListsArrival) -> Option<ListsRefusal> {
    Some(match arrival {
        ListsArrival::None
        | ListsArrival::Receiving
        | ListsArrival::Checking
        | ListsArrival::Used => return None,
        ListsArrival::Busy => ListsRefusal::Busy,
        ListsArrival::NotLists => ListsRefusal::NotLists,
        ListsArrival::Unusual => ListsRefusal::Unusual,
        ListsArrival::TooManyAddresses => ListsRefusal::TooManyAddresses,
        ListsArrival::WrongLength => ListsRefusal::WrongLength,
        ListsArrival::Damaged => ListsRefusal::Damaged,
        ListsArrival::TooOften => ListsRefusal::TooOften,
        ListsArrival::Special => ListsRefusal::Special,
        ListsArrival::Unavailable => ListsRefusal::Unavailable,
    })
}

/// Why a name or an address is blocked, or is not.
pub(crate) fn why(subject: &Subject, router: &mut impl Router) -> Why {
    let (all, blocked) = router.listed(subject);
    let lists = router.lists();
    // Their order is that of the bits.
    let names = |set: u8| {
        let bits = [1, 2, 4, 8].into_iter().zip(&lists.categories);
        let bits = bits.filter(|(bit, _)| set & bit != 0);
        bits.map(|(_, c)| c.name.clone()).collect()
    };
    let config = Document::parse(router.running()).ok();
    Why {
        categories: names(all),
        blocked: names(blocked),
        allowed: config.is_some_and(|d| subject.is_allowed(&d.config)),
    }
}

/// Blocks a category or all of them again, or does not for some time.
pub(crate) fn switch(
    category: Option<&CategoryName>,
    seconds: u32,
    router: &mut impl Router,
) -> Result<Lists, Refusal> {
    let lists = router.lists();
    let number = match category {
        Some(name) => {
            let at = lists.categories.iter().position(|c| c.name == *name);
            let at = at.and_then(|at| u8::try_from(at).ok());
            Some(at.ok_or(Refusal::Lists(ListsRefusal::Unknown))?)
        }
        None => None,
    };
    router.switch_lists(number, seconds)?;
    Ok(router.lists())
}
