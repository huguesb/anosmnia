//! IPv6 for the LAN: tells devices about our networks and routes, and gives each its private
//! address, which follows from its IPv4 lease. So there are no leases of its own here, only
//! a list of who has asked for an address: DNS names only those.

use crate::{FRAMES_OUT, LAST_NETWORK, Leases, SIX_IN};
use abi::Delegated;
use config::{Config, MAX_POOL, Net6};
use core::net::{Ipv4Addr, Ipv6Addr};
use dhcp6::advert::{self, Advert, Network, Schedule};
use dhcp6::frame::{self, Content, Ends};
use dhcp6::server::{self, Change, Grant};
use dhcp6::{ALL_NODES, CLIENT_PORT, HwAddr, MAX_MESSAGE, SERVER_PORT};
use heapless::Vec;

/// Fixed leases of a config.
pub const FIXED: usize = 64;
/// How often the link and the network from the provider are looked at.
const CHECK_MS: u64 = 1000;
/// For so many seconds we are the way to the internet, and to the other networks.
const ROUTER_SECS: u16 = 1800;
/// Most time that devices keep addresses of the provider's network without hearing from us
/// again (RFC 9096, section 3.4): it can change while the power is off.
const PREFERRED_SECS: u32 = 2700;
const VALID_SECS: u32 = 5400;
const PRIVATE_SECS: u32 = 86_400;
/// Devices do not shorten an address's time below this when told so (RFC 4862, section
/// 5.5.3), so a network that has gone is named for this long, as not to be used any more.
const GONE_MS: u64 = 7_200_000;

/// What is stored with the leases, by its number there.
const NETWORK: u8 = 1;
const HOLDERS: u8 = 2;
const HOLDER: usize = 10;

pub struct Six<'c> {
    config: &'c Config,
    own: HwAddr,
    lan: Net6,
    routes: Vec<(Ipv6Addr, u8), 16>,
    schedule: Schedule,
    link: bool,
    internet: bool,
    /// The provider's network that devices have, and those that they had and until when to
    /// say so.
    public: Option<Delegated>,
    known: Option<(Ipv6Addr, u8)>,
    gone: Vec<(Ipv6Addr, u64), 2>,
    /// Who has its private address, and until when, in milliseconds.
    holders: Vec<(HwAddr, u64), { MAX_POOL + FIXED }>,
    /// From when on the log may say again that an address is taken.
    complain: u64,
    /// Changes with what is to be stored or told.
    pub revision: u32,
}

impl<'c> Six<'c> {
    /// `None` if the config has no IPv6. Then there may be something for [`Goodbye`].
    pub fn new(config: &'c Config, own: HwAddr, saved: &[u8], now: u64) -> Option<Self> {
        let v6 = config.ipv6.as_ref()?;
        let networks = v6.site_networks.iter().chain(&v6.hub_networks);
        let mut new = Self {
            config,
            own,
            lan: v6.lan,
            routes: networks.map(|n| (n.network(), n.prefix())).collect(),
            schedule: Schedule::new(now),
            link: false,
            internet: false,
            public: None,
            known: None,
            gone: Vec::new(),
            holders: Vec::new(),
            complain: 0,
            revision: 0,
        };
        for (kind, data) in dhcp::server::extras(saved) {
            match kind {
                NETWORK => new.known = network_of(data),
                HOLDERS => {
                    for h in data.as_chunks::<HOLDER>().0 {
                        let mac = core::array::from_fn(|i| h[i]);
                        let secs = u32::from_le_bytes([h[6], h[7], h[8], h[9]]);
                        let _ = new.holders.push((mac, now + u64::from(secs) * 1000));
                    }
                }
                _ => {}
            }
        }
        // It waits for this. An error means that it has not taken the last one yet.
        let last = new.known.map(bytes_of);
        let _ = abi::send(LAST_NETWORK, last.as_ref().map_or(&[][..], |b| b));
        Some(new)
    }

    /// Adds what [`Self::new`] needs to the stored leases, of which there are `len` bytes.
    /// Returns the new length.
    pub fn save(&self, now: u64, out: &mut [u8], mut len: usize) -> usize {
        let mut add = |kind, data: &[u8]| {
            len = dhcp::server::append(out, len, kind, data).unwrap_or(len);
        };
        if let Some(network) = self.known {
            add(NETWORK, &bytes_of(network));
        }
        for some in self.holders.chunks(24) {
            let mut data = Vec::<u8, { 24 * HOLDER }>::new();
            for (mac, until) in some {
                let left = (until.saturating_sub(now) / 1000) as u32;
                let _ = data.extend_from_slice(mac);
                let _ = data.extend_from_slice(&left.to_le_bytes());
            }
            add(HOLDERS, &data);
        }
        len
    }

    /// Whether this device has its private address, as far as we know.
    pub fn has_address(&self, mac: HwAddr) -> bool {
        self.holders.iter().any(|h| h.0 == mac)
    }

    /// When to call [`Self::poll`] next.
    pub fn deadline(&self, now: u64) -> u64 {
        self.schedule.deadline().min(now + CHECK_MS)
    }

    pub fn poll(&mut self, now: u64) {
        let before = self.holders.len();
        self.holders.retain(|h| h.1 > now);
        if self.holders.len() != before {
            self.revision += 1;
        }
        self.gone.retain(|g| g.1 > now);
        let network = abi::network();
        let public = network.uplink.network;
        let internet = public.is_some() && network.uplink.gateway.is_some();
        let same = |a: Option<Delegated>| a.map(|d| d.lan());
        if same(public) != same(self.public) || internet != self.internet {
            self.schedule.hurry(now);
        } else if public != self.public {
            // Ours for longer. Devices may not have time until the next regular one.
            self.schedule.ask(now);
        }
        // Nothing of the provider is wanted any more.
        if !network.wants_uplink
            && let Some((old, _)) = self.known.take()
        {
            let _ = self.gone.push((old, now + GONE_MS));
            self.revision += 1;
            self.schedule.hurry(now);
        }
        // After a restart, `known` is what devices may still have.
        if let Some(d) = public
            && self.known != Some((d.network, d.len))
        {
            let old = self.known.replace((d.network, d.len));
            if let Some((old, _)) = old.filter(|o| o.0 != d.lan()) {
                if self.gone.is_full() {
                    self.gone.remove(0);
                }
                let _ = self.gone.push((old, now + GONE_MS));
            }
            self.gone.retain(|g| g.0 != d.lan());
            self.revision += 1;
        }
        (self.public, self.internet) = (public, internet);
        if network.lan_link && !core::mem::replace(&mut self.link, network.lan_link) {
            self.schedule.hurry(now);
        }
        self.link = network.lan_link;
        if self.link && self.schedule.is_due(now, common::random_u32()) {
            self.advertise(now, &Ends::to_group(self.own, ALL_NODES));
        }
    }

    fn advertise(&self, now: u64, to: &Ends) {
        let left = |until: u32, most: u32| {
            let now = (now / 1000) as u32;
            until.saturating_sub(now).min(most)
        };
        let mut networks = Vec::<Network, 4>::new();
        let _ = networks.push(Network {
            network: self.lan.network(),
            own_addresses: false,
            preferred: PRIVATE_SECS,
            valid: PRIVATE_SECS,
        });
        if let Some(d) = self.public {
            let _ = networks.push(Network {
                network: d.lan(),
                own_addresses: true,
                preferred: left(d.preferred_until, PREFERRED_SECS),
                valid: left(d.valid_until, VALID_SECS),
            });
        } else if let Some((network, _)) = self.known {
            // The provider has taken it away, or not given it again yet.
            let _ = networks.push(old(network));
        }
        for (network, _) in &self.gone {
            let _ = networks.push(old(*network));
        }
        let advert = Advert {
            mac: self.own,
            mtu: self.config.lan.mtu,
            internet: if self.internet { ROUTER_SECS } else { 0 },
            networks: &networks,
            routes: &self.routes,
            routes_for: ROUTER_SECS.into(),
        };
        send(&advert, to);
    }

    /// Takes what has arrived. `wan` is our own port there, which somebody may have
    /// connected to the LAN.
    pub fn receive(&mut self, leases: &Leases, wan: HwAddr) {
        let mut frame = [0; 1514];
        for _ in 0..crate::BATCH {
            let Ok(frame) = abi::recv(SIX_IN, &mut frame) else {
                break;
            };
            let now = abi::now_ms();
            match frame::read(frame) {
                Some((ends, _)) if ends.from.0 == wan => {}
                Some((ends, Content::Icmp(m))) if advert::is_solicitation(m) => {
                    match ends.from.1.is_unicast_link_local() {
                        true if self.link => self.advertise(now, &ends.answer(self.own)),
                        _ => self.schedule.ask(now),
                    }
                }
                Some((ends, Content::Udp(SERVER_PORT, m))) => self.serve(leases, now, &ends, m),
                _ => {}
            }
        }
    }

    fn serve(&mut self, leases: &Leases, now: u64, ends: &Ends, message: &[u8]) {
        let mac = ends.from.0;
        let mut out = [0; MAX_MESSAGE];
        let grant = self.grant(leases, now, mac);
        let answer = server::answer(self.own, self.lan.network(), grant, message, &mut out);
        let Some(answer) = answer.filter(|_| ends.from.1.is_unicast_link_local()) else {
            return;
        };
        let had = self.has_address(mac);
        self.holders
            .retain(|h| h.0 != mac || answer.change.is_none());
        match answer.change {
            Some(Change::Has(secs)) => {
                // There is room for all that can have a lease.
                let _ = self.holders.push((mac, now + u64::from(secs) * 1000));
            }
            Some(Change::Taken) => {
                // Whoever says so again and again would leave no room for anything else.
                if now >= self.complain {
                    self.complain = now + 60_000;
                    abi::warn!("another device has the IPv6 address for {:02x?}", mac);
                }
            }
            _ => {}
        }
        // A longer time is stored with the next change of a lease, which comes about as often.
        if self.has_address(mac) != had {
            self.revision += 1;
        }
        let mut frame = [0; frame::MAX_FRAME];
        let ports = (SERVER_PORT, CLIENT_PORT);
        let to = ends.answer(self.own);
        if let Some(len) = frame::udp(&mut frame, &to, ports, &out[..answer.len]) {
            let _ = abi::send(FRAMES_OUT, &frame[..len]);
        }
    }

    /// The address that belongs to the IPv4 address of this device, for as long as that is
    /// its own.
    fn grant(&self, leases: &Leases, now: u64, mac: HwAddr) -> Option<Grant> {
        let fixed = self.config.dhcp.fixed.iter().find(|f| f.mac.0 == mac);
        let (address, secs): (Ipv4Addr, u32) = match fixed {
            Some(f) => (f.address, self.config.dhcp.lease_secs),
            None => {
                let lease = leases.leases().find(|l| l.hwaddr == mac)?;
                let left = lease.expiry_ms.saturating_sub(now) / 1000;
                (lease.address, u32::try_from(left).unwrap_or(u32::MAX))
            }
        };
        let address = self.lan.with(address);
        (secs > 0).then_some(Grant { address, secs })
    }
}

/// The config before had IPv6 for the internet, and this one has none, as when a trial ends.
/// Devices would go on trying it for half an hour.
pub struct Goodbye {
    own: HwAddr,
    mtu: u16,
    network: (Ipv6Addr, u8),
    until: u64,
    schedule: Schedule,
    link: bool,
}

impl Goodbye {
    /// `None` if there is nothing to take back.
    pub fn new(own: HwAddr, mtu: u16, saved: &[u8], now: u64) -> Option<Self> {
        let mut extras = dhcp::server::extras(saved);
        let network = extras.find_map(|(kind, data)| (kind == NETWORK).then(|| network_of(data)));
        Some(Self {
            own,
            mtu,
            network: network??,
            until: now + GONE_MS,
            schedule: Schedule::new(now),
            link: false,
        })
    }

    /// As in [`Six::save`]: after a restart, it goes on.
    pub fn save(&self, out: &mut [u8], len: usize) -> usize {
        dhcp::server::append(out, len, NETWORK, &bytes_of(self.network)).unwrap_or(len)
    }

    /// When to call [`Self::poll`] next.
    pub fn deadline(&self, now: u64) -> u64 {
        self.schedule.deadline().min(now + CHECK_MS)
    }

    /// Returns whether there is more to say.
    pub fn poll(&mut self, now: u64) -> bool {
        let link = abi::network().lan_link;
        if link && !self.link {
            self.schedule.hurry(now);
        }
        self.link = link;
        if link && self.schedule.is_due(now, common::random_u32()) {
            let advert = Advert {
                mac: self.own,
                mtu: self.mtu,
                internet: 0,
                networks: &[old(self.network.0)],
                routes: &[],
                routes_for: 0,
            };
            send(&advert, &Ends::to_group(self.own, ALL_NODES));
        }
        now < self.until
    }
}

fn send(advert: &Advert, to: &Ends) {
    let (mut message, mut frame) = ([0; MAX_MESSAGE], [0; frame::MAX_FRAME]);
    let len = advert
        .write(&mut message)
        .and_then(|len| frame::icmp(&mut frame, to, message.get(..len)?));
    match len {
        Some(len) => {
            let _ = abi::send(FRAMES_OUT, &frame[..len]);
        }
        None => abi::warn!("too many networks for an advertisement"),
    }
}

fn bytes_of((network, len): (Ipv6Addr, u8)) -> [u8; 17] {
    let mut out = [len; 17];
    out[..16].copy_from_slice(&network.octets());
    out
}

fn network_of(b: &[u8]) -> Option<(Ipv6Addr, u8)> {
    let (network, len) = b.split_first_chunk::<16>()?;
    Some(((*network).into(), *len.first()?))
}

/// Devices keep their addresses in it for connections that they have, and use others for new
/// ones.
fn old(network: Ipv6Addr) -> Network {
    Network {
        network,
        own_addresses: true,
        preferred: 0,
        valid: 0,
    }
}
