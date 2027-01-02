//! The binary form of a config in a document: the fields of [`Config`] in their order, with
//! `postcard`. Nothing in it names a field, so the order is the form.
//!
//! A new schema may only add fields at the very end of [`Config`], as one `Option`, which is
//! a single zero byte when absent. A system reads an older schema by reading such zeros where
//! the newer fields would be. For a system with the schema before, [`write`] leaves out what
//! that one does not know, and where that would allow more than the config does, puts
//! something stricter in its place. Each such case needs a test.

use postcard::de_flavors::Flavor;
use serde::Deserialize;

use crate::SCHEMA;
use crate::schema::Config;

/// The schema that a config needs: the oldest that has room for all of it.
pub(crate) fn needed(c: &Config) -> u16 {
    #[cfg(next_schema)]
    if c.next.is_some() {
        return 5;
    }
    if c.log.is_some() {
        return 4;
    }
    if c.tunnel_ipv6.is_some() {
        return 3;
    }
    if c.ipv6.is_some() { 2 } else { 1 }
}

/// Writes the binary form of `c` for systems with this schema. Returns the length used.
pub(crate) fn write(schema: u16, c: &Config, out: &mut [u8]) -> postcard::Result<usize> {
    if schema >= SCHEMA {
        return postcard::to_slice(c, out).map(|b| b.len());
    }
    let older = older(schema, c);
    let used = postcard::to_slice(&older, out)?.len();
    // The fields that the older system does not know are absent, and at the end.
    let unknown = usize::from(SCHEMA.saturating_sub(schema));
    let end = used.checked_sub(unknown);
    let tail = end.and_then(|end| out.get(end..used));
    match tail {
        Some(tail) if tail.iter().all(|b| *b == 0) => {
            end.ok_or(postcard::Error::SerializeBufferFull)
        }
        _ => Err(postcard::Error::SerializeBufferFull),
    }
}

/// The config for a system with an older schema, with the newer fields absent.
fn older(schema: u16, c: &Config) -> Config {
    let mut older = c.clone();
    #[cfg(next_schema)]
    if schema < 5 {
        if c.next.as_ref().is_some_and(|n| n.quiet_hub) {
            // An older system answers whoever comes through the hub. Without the tunnels,
            // nobody can; nor can the NAS's flow, which needs the site's networks.
            older.tunnel = None;
            older.nas = None;
            if let Some(v6) = &mut older.ipv6 {
                (v6.tunnel, v6.site_address) = (None, None);
                v6.hub_networks.clear();
                v6.site_networks.clear();
            }
        }
        older.next = None;
    }
    if schema < 4 {
        // Such a system keeps its log to itself.
        older.log = None;
    }
    if schema < 3 {
        // Such a system only makes tunnels over IPv4.
        older.tunnel_ipv6 = None;
    }
    if schema < 2 {
        // Such a system has no IPv6 at all, so nothing gets through that way.
        older.ipv6 = None;
    }
    older
}

impl Config {
    /// What a system with the schema before the one that this config needs would lack, for
    /// the log.
    pub fn lost_in_previous(&self) -> impl Iterator<Item = &'static str> {
        #[cfg(next_schema)]
        let quiet = self.next.as_ref().is_some_and(|n| n.quiet_hub) && self.tunnel.is_some();
        #[cfg(not(next_schema))]
        let quiet = false;
        let needed = needed(self);
        let all = [
            (
                quiet,
                "next.quiet_hub, and would answer through the hub, so it gets no tunnels",
            ),
            (needed == 4, "log, so it sends its log to nobody"),
            (
                needed == 3,
                "tunnel_ipv6, so its tunnels need IPv4 on the WAN",
            ),
            (needed == 2, "ipv6, so it routes no IPv6 at all"),
        ];
        all.into_iter().filter_map(|(on, text)| on.then_some(text))
    }
}

/// Reads what [`write`] wrote for a system with `schema`.
pub(crate) fn read(schema: u16, body: &[u8]) -> Option<Config> {
    // One zero for each field that a newer schema has added.
    let absent = [0; SCHEMA as usize];
    let absent = absent.get(..usize::from(SCHEMA.checked_sub(schema)?))?;
    let mut reader = postcard::Deserializer::from_flavor(Chain { body, absent });
    let config = Config::deserialize(&mut reader).ok()?;
    reader.finalize().ok()?;
    Some(config)
}

/// Reads one piece of memory after the other. No text may be in both.
struct Chain<'a> {
    body: &'a [u8],
    absent: &'a [u8],
}

impl<'a> Flavor<'a> for Chain<'a> {
    type Remainder = ();
    type Source = &'a [u8];

    fn pop(&mut self) -> postcard::Result<u8> {
        let from = match self.body.is_empty() {
            true => &mut self.absent,
            false => &mut self.body,
        };
        let (first, rest) = from
            .split_first()
            .ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
        *from = rest;
        Ok(*first)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.body.len())
    }

    fn try_take_n(&mut self, count: usize) -> postcard::Result<&'a [u8]> {
        let (taken, rest) = self
            .body
            .split_at_checked(count)
            .ok_or(postcard::Error::DeserializeUnexpectedEnd)?;
        self.body = rest;
        Ok(taken)
    }

    /// Everything that was sent must have been used, and all that is absent read.
    fn finalize(self) -> postcard::Result<()> {
        match self.body.is_empty() && self.absent.is_empty() {
            true => Ok(()),
            false => Err(postcard::Error::DeserializeBadEncoding),
        }
    }
}
