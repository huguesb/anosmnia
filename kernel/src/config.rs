//! The configuration: the document that is running and the one that is stored.
//! They differ while a new one is on trial.
//!
//! The stored one is on the disk twice: as it is, and in the previous schema, for an
//! older system in the other slot. The loader may start that one at any time. The
//! older form is written first, and a config is confirmed once both are stored. So
//! if the older form has a higher generation, either the power failed in between and
//! nobody was told that the config is stored, or every record of it in the other form
//! is damaged. Only then the older form is the one to use. It lacks what older systems do
//! not know, such as the names of the router's keys. To make this unlikely, the other form
//! is there twice, soon after it is stored.

use crate::net::Host;
use crate::storage::{Keeper, Key};
use crate::sync::Once;
use abi::Error;
use config::{Document, MAX_DOCUMENT, Name};
use router::Settings;
use storage::Area;
use storage::keyring::Kind;

/// The document in the image, for a router that has none stored. May be empty.
pub static IN_IMAGE: &[u8] = include_bytes!(concat!(env!("SERVICE_DIR"), "/config.bin"));

/// The admin service allows no more.
const LONGEST_TRIAL_SECS: u32 = 600;
/// More than it waits for the disk, so that we never interrupt it when it confirms a
/// config in the last moment.
const GRACE_SECS: u32 = 15;

type Documents = [[u8; MAX_DOCUMENT]; 4];

#[unsafe(link_section = ".noinit")]
static DOCUMENTS: Once<Documents> = Once::new([[0; MAX_DOCUMENT]; 4]);
static SETTINGS: Once<Settings> = Once::new(Settings::NONE);

/// The generation of a document that this system can read.
#[inline(never)] // it needs much of the stack
fn generation(document: Option<&[u8]>) -> Option<u32> {
    Some(Document::parse(document?).ok()?.generation)
}

pub struct Store {
    /// One place for each document, one for the next, and one for the copy in the
    /// previous schema.
    documents: &'static mut Documents,
    lengths: [usize; 3],
    running: usize,
    stored: usize,
    /// When to give up a document that is only running, in microseconds.
    until: u64,
    /// Which document that copy was made from, and its length.
    older: Option<(usize, usize)>,
    /// Whether the disk may contain something else than `stored`.
    replacing: bool,
    /// Whether what is on the disk must stay as it is until there is a new config.
    untouched: bool,
    /// Whether `stored` is the copy for older systems.
    older_form: bool,
    /// Services have to start again to notice a change.
    changed: bool,
    /// Those of the document that was read last.
    settings: &'static mut Settings,
}

impl Store {
    /// Read the stored config, or else the one in the image.
    ///
    /// # Safety
    /// Must be called once.
    pub unsafe fn load(keeper: &mut Keeper) -> Self {
        // SAFETY: promised by the caller.
        let (documents, settings) = unsafe { (DOCUMENTS.take(), SETTINGS.take()) };
        let mut store = Self {
            documents,
            lengths: [0; 3],
            running: 0,
            stored: 0,
            until: 0,
            older: None,
            replacing: false,
            untouched: true,
            older_form: false,
            changed: false,
            settings,
        };
        // A build for tests that only reads runs from memory. It must do what the test
        // asks for, whatever an earlier one has left on the disk.
        let for_test = cfg!(feature = "dev") && !crate::platform::CAN_WRITE;
        if for_test && store.begin(IN_IMAGE, " from the image") {
            return store;
        }
        let (stored, older) = (
            keeper.config(Area::Config),
            keeper.config(Area::OlderConfig),
        );
        let lost = keeper.is_config_outdated() && generation(older) > generation(stored);
        let mut places = [
            (Area::Config, stored, " stored"),
            (Area::OlderConfig, older, " stored for older systems"),
        ];
        if lost {
            places.reverse();
        }
        for (area, document, origin) in places {
            if document.is_some_and(|d| store.begin(d, origin)) {
                // Make the other one the same. But if this is not the usual one, the
                // disk stays as it is until there is a new config: a newer system may
                // return, or the damaged record be readable again.
                store.untouched = area != Area::Config || lost;
                store.replacing = !store.untouched;
                store.older_form = area == Area::OlderConfig;
                if store.older_form {
                    log!(
                        "config: THIS IS THE COPY FOR OLDER SYSTEMS. What they do not know is not in use, such as [keys]. Apply the config again"
                    );
                }
                return store;
            }
        }
        if stored.or(older).is_some() {
            keeper.refuse_config();
        }
        if !store.begin(IN_IMAGE, " from the image") {
            store.lengths[0] = 0;
            log!("config: none");
        }
        store
    }

    /// Use this document at the start. Returns false if that is impossible.
    fn begin(&mut self, document: &[u8], origin: &str) -> bool {
        let Some(place) = self.documents[0].get_mut(..document.len()) else {
            return false;
        };
        place.copy_from_slice(document);
        self.lengths[0] = document.len();
        !document.is_empty() && self.translate(0, origin).is_some()
    }

    /// The settings of the packet path at start.
    pub fn settings(&self) -> Option<&Settings> {
        (!self.running().is_empty()).then_some(self.settings)
    }

    /// The categories of the blocklists that the running config wants blocked.
    pub fn blocked_categories(&self) -> &[config::Name] {
        self.settings().map_or(&[], |s| &s.categories)
    }

    /// The document that is running. Empty if there is none.
    pub fn running(&self) -> &[u8] {
        &self.documents[self.running][..self.lengths[self.running]]
    }

    /// Whether the secret of this kind with this name is needed, in the config that is
    /// running or in the one to go back to.
    #[inline(never)] // it needs much of the stack
    pub fn uses(&self, kind: Kind, name: &[u8]) -> bool {
        [self.running, self.stored].into_iter().any(|which| {
            let document = Document::parse(&self.documents[which][..self.lengths[which]]);
            document.is_ok_and(|d| match kind {
                Kind::Preshared => d.config.tunnel.is_some_and(|t| {
                    let mut names = t.preshared_keys().into_iter().flatten();
                    names.any(|n| n.as_bytes() == name)
                }),
                Kind::Login => d.config.login().is_some_and(|n| n.as_bytes() == name),
                Kind::Tunnel | Kind::Router => {
                    let [tunnel, router] = d.config.own_keys();
                    let named = if kind == Kind::Tunnel { tunnel } else { router };
                    named.is_some_and(|n| n.as_bytes() == name)
                }
            })
        })
    }

    /// The name of the login that the running config needs.
    #[inline(never)] // it needs much of the stack
    pub fn login(&self) -> Option<Name> {
        Document::parse(self.running())
            .ok()?
            .config
            .login()
            .cloned()
    }

    /// The name that the running config has for this key of the router.
    #[inline(never)] // it needs much of the stack
    pub fn own_key(&self, which: Key) -> Option<Name> {
        let document = Document::parse(self.running()).ok()?;
        let [tunnel, admin] = document.config.own_keys();
        match which {
            Key::Tunnel => tunnel.cloned(),
            Key::Admin => admin.cloned(),
        }
    }

    pub fn is_on_trial(&self) -> bool {
        self.running != self.stored
    }

    /// Whether the stored config is only the copy for older systems.
    pub fn is_older_form(&self) -> bool {
        self.older_form
    }

    /// Whether the time for the document on trial is over.
    pub fn is_overdue(&self, now: u64) -> bool {
        self.is_on_trial() && now >= self.until
    }

    /// Whether another document runs since the last call.
    pub fn take_changed(&mut self) -> bool {
        core::mem::take(&mut self.changed)
    }

    /// The place that is neither running nor stored.
    fn spare(&self) -> usize {
        let used = [self.running, self.stored];
        (0..3).find(|i| !used.contains(i)).unwrap_or(2)
    }

    /// Take a part of a new document. It is not trusted.
    pub fn stage(&mut self, offset: usize, part: &[u8]) -> Result<(), Error> {
        let spare = self.spare();
        self.older.take_if(|(from, _)| *from == spare);
        let end = offset.checked_add(part.len());
        end.and_then(|end| self.documents[spare].get_mut(offset..end))
            .ok_or(Error::TooLong)?
            .copy_from_slice(part);
        Ok(())
    }

    /// Run the staged document for so many seconds. The admin service ends that, and we
    /// do so a little later if it does not. If this fails, the old one keeps running.
    pub fn run(
        &mut self,
        len: usize,
        secs: u32,
        now: u64,
        net: &mut Host,
        keeper: &Keeper,
    ) -> Result<(), Error> {
        let spare = self.spare();
        if len > MAX_DOCUMENT || secs > LONGEST_TRIAL_SECS {
            return Err(Error::Refused);
        }
        self.lengths[spare] = len;
        if self.has_peer_key(spare, keeper) {
            log!("config: the router's tunnel key is also that of the hub or of the other site");
            return Err(Error::PeerKey);
        }
        self.until = now + u64::from(secs + GRACE_SECS) * 1_000_000;
        self.switch(spare, net)
    }

    /// Whether the router would have the same tunnel key as somebody whom it calls. Such a
    /// tunnel cannot work.
    #[inline(never)] // it needs much of the stack
    fn has_peer_key(&self, which: usize, keeper: &Keeper) -> bool {
        let Ok(document) = Document::parse(&self.documents[which][..self.lengths[which]]) else {
            return false; // refused later
        };
        let [name, _] = document.config.own_keys();
        let (Some(tunnel), Some(own)) = (&document.config.tunnel, keeper.public_tunnel_key(name))
        else {
            return false;
        };
        tunnel.hub.key.0 == own || tunnel.site.as_ref().is_some_and(|s| s.key.0 == own)
    }

    /// Store the document that is running. It stays on trial until this returns
    /// `Ok`, and then it would survive losing power.
    pub fn keep(&mut self, keeper: &mut Keeper) -> Result<(), Error> {
        if !self.is_on_trial() {
            return Err(Error::Refused);
        }
        (self.replacing, self.untouched) = (true, false);
        // This one first; see above.
        keeper.keep_config(Area::OlderConfig, self.in_previous_schema(self.running)?)?;
        keeper.keep_config(Area::Config, self.running())?;
        self.replacing = false;
        self.older_form = false;
        self.stored = self.running;
        Ok(())
    }

    /// If storing a new document was given up, it may be on the disk all the same.
    /// Store the old one again, so that a restart changes nothing. Then make the second copy.
    pub fn settle(&mut self, keeper: &mut Keeper) {
        if self.is_on_trial() || self.untouched {
            return;
        }
        if !self.replacing {
            keeper.copy_config();
        } else {
            let stored = &self.documents[self.stored][..self.lengths[self.stored]];
            let config = keeper.keep_config(Area::Config, stored);
            let older = self
                .in_previous_schema(self.stored)
                .and_then(|older| keeper.keep_config(Area::OlderConfig, older));
            self.replacing = [config, older].contains(&Err(Error::Pending));
        }
    }

    /// The same document for a system that does not know our schema.
    #[inline(never)] // it needs much of the stack
    fn in_previous_schema(&mut self, which: usize) -> Result<&[u8], Error> {
        let [documents @ .., out] = &mut *self.documents;
        let len = match self.older {
            Some((from, len)) if from == which => len,
            _ => {
                let document = Document::parse(&documents[which][..self.lengths[which]]);
                // Only what is new in our schema is left out.
                if let Ok(d) = &document {
                    let c = &d.config;
                    if c.tunnel.is_some() && (!c.admin.from_hub || !c.dns.from_hub) {
                        log!(
                            "config: an older system would answer administrators and DNS through the hub, so it gets no tunnels"
                        );
                    } else if d.config.time_server.is_some() {
                        log!(
                            "config: an older system would not know [time_server], and would not serve the time"
                        );
                    } else if d.config.keys.is_some() {
                        log!(
                            "config: an older system would not know its [keys]. It would use its own, with the tunnels down"
                        );
                    }
                }
                document
                    .and_then(|d| d.write_previous(out))
                    .inspect_err(|e| log!("config for older systems: {e}"))
                    .map_err(|_| Error::Refused)?
            }
        };
        self.older = Some((which, len));
        Ok(&out[..len])
    }

    /// Run the stored document again. This cannot fail: the end of a trial is what
    /// an administrator relies on who has locked himself out.
    pub fn restore(&mut self, net: &mut Host, keeper: &mut Keeper) {
        if !self.is_on_trial() {
            return;
        }
        log!("config: back to the stored one");
        if self.switch(self.stored, net).is_ok() {
            return;
        }
        // The ISP may have assigned an address during the trial that the stored
        // config does not allow.
        log!("config: trying again without the WAN's address");
        let _ = net.set_lease(None);
        if self.switch(self.stored, net).is_err() {
            keeper.restart(format_args!("the stored config does not work"));
        }
    }

    fn switch(&mut self, to: usize, net: &mut Host) -> Result<(), Error> {
        let same_tunnels = self.translate(to, "").ok_or(Error::Refused)?;
        if let Err(e) = net.configure(self.settings, same_tunnels) {
            log!("config: the packet path refused it: {e:?}");
            // It may have taken parts of it.
            if self.translate(self.running, "").is_some() {
                let _ = net.configure(self.settings, true);
            }
            return Err(e);
        }
        self.running = to;
        self.changed = true;
        Ok(())
    }

    /// Read a document's settings. Returns whether its tunnels are the same as
    /// in the one that is running.
    #[inline(never)] // these are large
    fn translate(&mut self, which: usize, origin: &str) -> Option<bool> {
        let read = |i: usize| Document::parse(&self.documents[i][..self.lengths[i]]);
        let document = read(which)
            .inspect_err(|e| log!("config{origin}: {e}"))
            .ok()?;
        self.settings
            .translate(&document.config)
            .inspect_err(|e| log!("config{origin}: {e:?}"))
            .ok()?;
        log!(
            "config{origin}: router {}, generation {}",
            document.config.hostname,
            document.generation
        );
        let running = read(self.running).ok()?;
        // With another key of ours, no session may go on either.
        let [old, new] = [&running, &document].map(|d| (&d.config.tunnel, d.config.own_keys()[0]));
        Some(old == new)
    }
}
