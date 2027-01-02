//! What the requests do.

use alloc::vec::Vec;
use core::fmt::Write;
use core::net::Ipv4Addr;

use abi::admin::SAVED;
use config::{AdminKey, Document, Key, MAX_DOCUMENT, Mac, Name, Role};
use heapless::String;
use hosts::{Blocks, Command, Report};
use store::{BLOCK, Block};
use tls::HostKeys;
use zeroize::Zeroize;

use crate::access::Access;
use crate::http::{Answer, Request};
use crate::lan;
use crate::lists::{self, Lists, ListsRefusal, Sender, Subject};
use crate::message::{
    Applied, Changed, Connected, HashText, Health, Lease, Refusal, SecretChange, SecretKind,
    SecretNames, SecretRefusal, Status,
};
use crate::trial::Trial;

/// A new system resets itself after this long without being confirmed.
const SYSTEM_TRIAL_MS: u64 = 600_000;
/// Limits for the time a config runs without being confirmed, in seconds.
const TRIAL_SECONDS: core::ops::RangeInclusive<u16> = 10..=600;
/// Room for one lease as JSON.
const LEASE_MAX: usize = 176;

/// What the admin interface needs from the rest of the router.
pub trait Router {
    /// Who may do what in the running config.
    fn access(&mut self) -> Access;
    /// `Status::config`, `role` and `system_on_trial` are filled in by the server.
    fn status(&mut self) -> Status;
    fn health(&mut self) -> Health;
    /// Adds a line to the log.
    fn log(&mut self, line: core::fmt::Arguments<'_>);
    /// Recent entries of the log.
    fn logs(&mut self) -> &[u8];
    /// A part of the log from this byte on, or from the oldest one that is still there, and
    /// where that is. Empty at the end.
    fn logs_from(&mut self, from: u64) -> (u64, &[u8]);
    /// All numbers about the router, as text for Prometheus.
    fn metrics(&mut self) -> &[u8];
    /// Calls this for each lease of the LAN.
    fn leases(&mut self, each: &mut dyn FnMut(&Lease));

    /// The lease of a host.
    fn lease_of(&mut self, mac: Mac) -> Option<Lease>;
    /// What is known about the host in this place; see `hosts::Census`.
    fn host(&mut self, n: usize) -> Option<Report>;
    fn blocks(&mut self) -> Blocks;
    /// It takes effect at once. Returns whether it is stored.
    fn change_block(&mut self, command: Command) -> Result<bool, Refusal>;

    /// The generation of the stored config; 0 if there is none.
    fn generation(&mut self) -> u32;
    /// The config document that is running.
    fn running(&mut self) -> &[u8];
    /// Runs a config without storing it, and goes back by itself some time after this
    /// many seconds if neither `store` nor `restore` is called, even if we have failed.
    /// `bytes` is the whole document. After an error, `restore` follows.
    fn apply(&mut self, document: &Document<'_>, bytes: &[u8], seconds: u16)
    -> Result<(), Refusal>;
    /// Stores the document that is running now.
    fn store(&mut self) -> Result<(), Refusal>;
    /// Runs the config that is stored.
    fn restore(&mut self);
    /// Keeps these bytes in case we fail.
    fn remember(&mut self, trial: &[u8]);
    /// Returns them if the config that is running is on trial.
    fn remembered(&mut self) -> Option<heapless::Vec<u8, SAVED>>;

    /// Which secrets of this kind are stored.
    fn secrets(&mut self, kind: SecretKind) -> SecretNames;
    /// Afterwards it is stored for good. Returns whether anything is different now. With
    /// `check` the answer is the same, but nothing changes.
    fn change_secret(
        &mut self,
        kind: SecretKind,
        change: SecretChange<'_>,
        check: bool,
    ) -> Result<bool, Refusal>;
    /// The private keys with which the running config wants us to prove who we are, or our
    /// own if there are none with that name. `None` if nobody knows, so that it stays.
    fn identity(&mut self) -> Option<HostKeys>;

    /// These follow `image::BootState` and `image::Update`.
    fn flash_begin(&mut self, header: &Block, allow_older: bool) -> Result<(), Refusal>;
    fn flash_data(&mut self, data: &[u8]) -> Result<(), Refusal>;
    fn flash_finish(&mut self) -> Result<(), Refusal>;
    fn flash_confirm(&mut self) -> Result<(), Refusal>;
    /// The next start does not try the image that waits for it. Returns whether one did.
    fn flash_discard(&mut self) -> Result<bool, Refusal>;

    fn lists(&mut self) -> Lists;
    /// The categories of a name or an address, and those of them that are blocked now. The
    /// first category has the lowest bit.
    fn listed(&mut self, subject: &Subject) -> (u8, u8);
    /// Does not block one category, or none, for so many seconds.
    fn switch_lists(&mut self, category: Option<u8>, seconds: u32) -> Result<(), Refusal>;
    /// The longest time for which that may be, from `blocklists.max_off_days`.
    fn longest_off(&mut self) -> u32;
    /// New lists follow in parts. They are used some time after the last one.
    fn lists_begin(&mut self, header: &Block, sender: Sender) -> Result<(), Refusal>;
    fn lists_data(&mut self, data: &[u8]) -> Result<(), Refusal>;
    fn lists_finish(&mut self) -> Result<(), Refusal>;
}

/// Who asks, and when.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub now_ms: u64,
    pub who: &'a AdminKey,
    /// Where he is.
    pub address: Ipv4Addr,
    /// Everyone who is connected.
    pub clients: &'a [Connected],
    /// Number of the connection, and of the newest one.
    pub client: u32,
    pub newest: u32,
    /// Memory left for the answer.
    pub room: usize,
}

pub struct Work {
    upload: Option<(u32, Upload)>,
    /// The document being sent, or the first block of an image.
    pub buffer: [u8; MAX_DOCUMENT],
    trial: Option<Trial>,
    /// Who applied the stored config, if we know.
    applied_by: Option<Name>,
    /// When the running system gives up waiting to be confirmed.
    system_deadline_ms: Option<u64>,
    /// Another config runs since somebody last looked.
    pub changed: bool,
}

/// A body on its way. It ends with the client's connection.
enum Upload {
    Config {
        seconds: Option<u16>,
        without_me: bool,
        len: usize,
        received: usize,
    },
    Image {
        allow_older: bool,
        /// How much of the first block is there. It says what the rest is.
        filled: usize,
        left: usize,
    },
    Secret {
        kind: SecretKind,
        name: Name,
        /// Only say what this would do.
        check: bool,
        len: usize,
        received: usize,
    },
    Lists {
        sender: Sender,
        /// As for an image.
        filled: usize,
        left: usize,
    },
}

/// Bytes in the body for a secret of this kind, with the end of its line.
fn secret_text(kind: SecretKind) -> core::ops::RangeInclusive<usize> {
    match kind {
        // In base64.
        SecretKind::Preshared | SecretKind::Tunnel | SecretKind::Router => 44..=46,
        SecretKind::Login => 1..=194,
    }
}

/// Whether this can be the value of the header `Authorization`. It is sent as it is.
fn is_login(text: &str) -> bool {
    let kinds = ["Basic ", "Bearer "];
    let mut values = kinds.iter().filter_map(|kind| text.strip_prefix(kind));
    text.len() <= 192 && values.any(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic()))
}

impl Work {
    pub fn new(now_ms: u64, system_on_trial: bool) -> Self {
        Self {
            upload: None,
            buffer: [0; MAX_DOCUMENT],
            trial: None,
            applied_by: None,
            system_deadline_ms: system_on_trial.then_some(now_ms.saturating_add(SYSTEM_TRIAL_MS)),
            changed: false,
        }
    }

    /// Goes on with a trial that began before we failed.
    pub fn resume(&mut self, router: &mut impl Router) {
        if let Some(remembered) = router.remembered() {
            let running = router.running().last_chunk();
            self.trial = running.and_then(|hash| Trial::resume(&remembered, hash));
            if self.trial.is_none() {
                // Nobody knows until when it may run.
                self.restore(router);
            }
        }
    }

    pub fn disconnect(&mut self, client: u32) {
        if self.upload.as_ref().is_some_and(|(s, _)| *s == client) {
            self.end_upload();
        }
    }

    /// Nothing is left of a secret, also if only a part of it has arrived.
    fn end_upload(&mut self) {
        if let Some((_, Upload::Secret { .. })) = self.upload.take() {
            self.buffer.zeroize();
        }
    }

    /// When `poll` has something to do next.
    pub fn next_poll(&self) -> Option<u64> {
        let trial = self.trial.as_ref().map(Trial::deadline_ms);
        trial.into_iter().chain(self.system_deadline_ms).min()
    }

    /// Ends what has run out of time. Returns true if the router must restart.
    pub fn poll(&mut self, now_ms: u64, router: &mut impl Router) -> bool {
        if self.trial.as_ref().is_some_and(|t| t.expired(now_ms)) {
            self.restore(router);
        }
        self.system_deadline_ms.is_some_and(|at| now_ms >= at)
    }

    fn restore(&mut self, router: &mut impl Router) {
        self.trial = None;
        router.restore();
        router.remember(&[]);
        self.changed = true;
    }

    /// Answers a request without a body.
    pub fn handle(
        &mut self,
        context: Context,
        request: &Request,
        router: &mut impl Router,
    ) -> Result<Answer, Refusal> {
        match request {
            Request::Status => {
                let mut status = router.status();
                status.role = Some(context.who.role);
                status.system_on_trial = self.system_deadline_ms.is_some();
                status.config.generation = router.generation();
                status.config.applied_by = self.applied_by.clone();
                status.clients = context.clients.iter().cloned().collect();
                let trial = self.trial.as_ref();
                status.config.trial = trial.map(|t| t.status(context.now_ms, &status.health));
                return Ok(Answer::json(200, &status));
            }
            Request::Keys => return Ok(Answer::json(200, &router.status().keys)),
            Request::Leases => return leases(context.room, router),
            Request::Hosts => return lan::list(&context, router),
            Request::Block {
                mac,
                seconds,
                force,
            } => {
                let stored = lan::block(&context, *mac, *seconds, *force, router)?;
                return Ok(Answer::json(200, &stored));
            }
            Request::Unblock(mac) => return Ok(Answer::json(200, &lan::unblock(*mac, router)?)),
            Request::Logs(Some(from)) => {
                let (at, log) = router.logs_from(*from);
                fits(log.len(), context.room)?;
                let mut answer = Answer::text(log.to_vec());
                answer.log_position = Some(at);
                return Ok(answer);
            }
            Request::Logs(None) => {
                let log = router.logs();
                fits(log.len(), context.room)?;
                return Ok(Answer::text(log.to_vec()));
            }
            Request::Metrics => {
                let metrics = router.metrics();
                fits(metrics.len(), context.room)?;
                return Ok(Answer::text(metrics.to_vec()));
            }
            Request::Config => {
                let document = router.running();
                fits(document.len(), context.room)?;
                let document = Document::parse(document).map_err(|_| Refusal::NotFound)?;
                let mut answer = Answer::text(document.text.as_bytes().to_vec());
                answer.config = Some((document.generation, document.hash));
                return Ok(answer);
            }
            Request::Confirm { hash, force } => {
                let trial = self.trial.as_ref().ok_or(Refusal::NoTrial)?;
                let Context { now_ms, client, .. } = context;
                trial.confirm(now_ms, client, hash, &router.health(), *force)?;
                if let Err(refusal) = router.store() {
                    // Run whatever can be read back, so that a restart changes
                    // nothing.
                    self.restore(router);
                    return Err(refusal);
                }
                self.applied_by = self.trial.take().map(|t| t.by);
                router.remember(&[]);
            }
            Request::Revert(hash) => {
                let trial = self.trial.as_ref().ok_or(Refusal::NoTrial)?;
                if hash.is_some_and(|hash| !trial.is_of(&hash)) {
                    return Err(Refusal::OtherConfig);
                }
                self.restore(router);
            }
            Request::ConfirmSystem => {
                self.system_deadline_ms.ok_or(Refusal::NoTrial)?;
                router.flash_confirm()?;
                self.system_deadline_ms = None;
            }
            Request::DiscardImage => {
                if matches!(self.upload, Some((_, Upload::Image { .. }))) {
                    return Err(Refusal::Busy);
                }
                let changed = router.flash_discard()?;
                return Ok(Answer::json(200, &Changed { changed }));
            }
            Request::Reboot => {}
            Request::RemoveSecret(kind, name, check) => {
                let change = SecretChange::Remove { name };
                let changed = router.change_secret(*kind, change, *check)?;
                return Ok(Answer::json(200, &Changed { changed }));
            }
            Request::DiscardSecrets(kind) => {
                let changed = router.change_secret(*kind, SecretChange::DiscardDamaged, false)?;
                return Ok(Answer::json(200, &Changed { changed }));
            }
            Request::Lists => return Ok(Answer::json(200, &router.lists())),
            Request::WhyListed(subject) => {
                return Ok(Answer::json(200, &lists::why(subject, router)));
            }
            Request::SwitchLists { category, seconds } => {
                if *seconds > router.longest_off() {
                    return Err(Refusal::Lists(ListsRefusal::BadTime));
                }
                let lists = lists::switch(category.as_ref(), *seconds, router)?;
                return Ok(Answer::json(200, &lists));
            }
            Request::Apply { .. }
            | Request::Install { .. }
            | Request::AddSecret(..)
            | Request::PushLists { .. } => {
                return Err(Refusal::Malformed);
            }
        }
        Ok(Answer::json(200, &Done {}))
    }

    /// Whether a client may send this body, which is `len` bytes long. One client
    /// cannot interrupt another.
    pub fn begin(
        &mut self,
        client: u32,
        role: Role,
        request: &Request,
        len: usize,
    ) -> Result<(), Refusal> {
        // A secret may be what is missing while something is on trial. Blocklists
        // have nothing to do with it.
        let is_lists = matches!(request, Request::PushLists { .. });
        let apart = is_lists || matches!(request, Request::AddSecret(..));
        if !apart && self.system_deadline_ms.is_some() {
            return Err(Refusal::SystemOnTrial);
        }
        // They can wait until the next night, and so can an administrator's own if he sends
        // something else.
        if role == Role::Admin {
            self.upload.take_if(|(_, upload)| match upload {
                Upload::Lists { sender, .. } => !is_lists || *sender == Sender::Lists,
                _ => false,
            });
        }
        if !apart && self.trial.is_some() || self.upload.is_some() {
            return Err(Refusal::Busy);
        }
        let upload = match request {
            Request::AddSecret(kind, name, check) if secret_text(*kind).contains(&len) => {
                Upload::Secret {
                    kind: *kind,
                    name: name.clone(),
                    check: *check,
                    len,
                    received: 0,
                }
            }
            Request::AddSecret(kind, ..) => {
                return Err(Refusal::Secret(*kind, SecretRefusal::BadName));
            }
            Request::Apply {
                seconds,
                without_me,
            } if len <= MAX_DOCUMENT => Upload::Config {
                seconds: *seconds,
                without_me: *without_me,
                len,
                received: 0,
            },
            Request::Install { allow_older } if len > BLOCK => Upload::Image {
                allow_older: *allow_older,
                filled: 0,
                left: len,
            },
            Request::PushLists { force } if len > BLOCK => Upload::Lists {
                sender: match (role, force) {
                    (Role::Admin, true) => Sender::Insisting,
                    (Role::Admin, false) => Sender::Admin,
                    _ => Sender::Lists,
                },
                filled: 0,
                left: len,
            },
            _ => return Err(Refusal::WrongLength),
        };
        self.upload = Some((client, upload));
        Ok(())
    }

    /// Whether somebody with this role may go on with what he sends. It may be another one
    /// since he began.
    pub fn may_send(&self, client: u32, role: Role) -> bool {
        match &self.upload {
            Some((
                c,
                Upload::Lists {
                    sender: Sender::Lists,
                    ..
                },
            )) if *c == client => role != Role::Read,
            _ => role == Role::Admin,
        }
    }

    /// Whether his lists had to make room for something else.
    pub fn is_interrupted(&self, client: u32) -> bool {
        self.upload.as_ref().is_none_or(|(c, _)| *c != client)
    }

    /// Takes the next part of a body. Returns the answer when that was the last one.
    pub fn receive(
        &mut self,
        context: Context,
        data: &[u8],
        router: &mut impl Router,
    ) -> Result<Option<Answer>, Refusal> {
        let ours = self.upload.as_ref();
        ours.filter(|(sender, _)| *sender == context.client)
            .ok_or(Refusal::WrongLength)?;
        let result = self.part(context, data, router);
        if !matches!(result, Ok(None)) {
            self.end_upload();
        }
        result
    }

    fn part(
        &mut self,
        context: Context,
        mut data: &[u8],
        router: &mut impl Router,
    ) -> Result<Option<Answer>, Refusal> {
        match &mut self.upload {
            Some((
                _,
                Upload::Config {
                    seconds,
                    without_me,
                    len,
                    received,
                },
            )) => {
                if !collect(&mut self.buffer, received, *len, data)? {
                    return Ok(None);
                }
                let (seconds, without_me, len) = (*seconds, *without_me, *len);
                let result = self.apply(context, seconds, without_me, len, router);
                result.map(Some)
            }
            Some((
                _,
                Upload::Secret {
                    kind,
                    name,
                    check,
                    len,
                    received,
                },
            )) => {
                if !collect(&mut self.buffer, received, *len, data)? {
                    return Ok(None);
                }
                let text = self.buffer.get(..*len).unwrap_or_default();
                let text = core::str::from_utf8(text).unwrap_or_default().trim_end();
                let bad = Refusal::Secret(*kind, SecretRefusal::BadName);
                let mut key = Key([0; 32]);
                let secret = match kind {
                    SecretKind::Preshared | SecretKind::Tunnel | SecretKind::Router => {
                        // Straight into its place, so that no copy is left behind elsewhere.
                        if !Key::read_into(text, &mut key.0) {
                            key.0.zeroize();
                            return Err(bad);
                        }
                        &key.0[..]
                    }
                    SecretKind::Login if is_login(text) => text.as_bytes(),
                    SecretKind::Login => return Err(bad),
                };
                let change = SecretChange::Add { name, secret };
                let result = router.change_secret(*kind, change, *check);
                key.0.zeroize();
                // The running config may have waited for this one.
                self.changed |= *kind == SecretKind::Router;
                result.map(|changed| Some(Answer::json(200, &Changed { changed })))
            }
            Some((
                _,
                Upload::Image {
                    allow_older,
                    filled,
                    left,
                },
            )) => {
                let header: &mut Block = self.buffer.first_chunk_mut().ok_or(Refusal::Storage)?;
                *left = left.checked_sub(data.len()).ok_or(Refusal::WrongLength)?;
                if *filled < BLOCK {
                    if !fill(header, filled, &mut data) {
                        return Ok(None);
                    }
                    router.flash_begin(header, *allow_older)?;
                }
                if !data.is_empty() {
                    router.flash_data(data)?;
                }
                if *left > 0 {
                    return Ok(None);
                }
                router.flash_finish()?;
                Ok(Some(Answer::json(200, &Done {})))
            }
            Some((
                _,
                Upload::Lists {
                    sender,
                    filled,
                    left,
                },
            )) => {
                let header: &mut Block = self.buffer.first_chunk_mut().ok_or(Refusal::Storage)?;
                *left = left.checked_sub(data.len()).ok_or(Refusal::WrongLength)?;
                if *filled < BLOCK {
                    if !fill(header, filled, &mut data) {
                        return Ok(None);
                    }
                    router.lists_begin(header, *sender)?;
                }
                if !data.is_empty() {
                    router.lists_data(data)?;
                }
                if *left > 0 {
                    return Ok(None);
                }
                router.lists_finish()?;
                Ok(Some(Answer::json(200, &router.lists())))
            }
            None => Err(Refusal::WrongLength),
        }
    }

    fn apply(
        &mut self,
        context: Context,
        seconds: Option<u16>,
        without_me: bool,
        len: usize,
        router: &mut impl Router,
    ) -> Result<Answer, Refusal> {
        let bytes = self.buffer.get(..len).ok_or(Refusal::WrongLength)?;
        let document = Document::parse(bytes).map_err(|error| {
            let mut text = String::new();
            let _ = write!(text, "{error}"); // cut off if it is too long
            Refusal::Invalid(text)
        })?;
        let generation = router.generation();
        if Some(document.generation) != generation.checked_add(1) {
            return Err(Refusal::Outdated { generation });
        }
        let mut keys = document.config.admin.key.iter();
        if !without_me && !keys.any(|k| k.ssh == context.who.ssh && k.role == Role::Admin) {
            return Err(Refusal::OwnKey);
        }
        let seconds = seconds
            .unwrap_or(document.config.admin.confirm_secs)
            .clamp(*TRIAL_SECONDS.start(), *TRIAL_SECONDS.end());
        let tunnel = document.config.tunnel.as_ref();
        let own = document.config.own_keys();
        for (kind, name) in [SecretKind::Tunnel, SecretKind::Router]
            .into_iter()
            .zip(own)
        {
            if let Some(name) = name
                && !router.secrets(kind).stored.contains(name)
            {
                return Err(Refusal::MissingSecret(kind, name.clone()));
            }
        }
        let mut needed = tunnel.into_iter().flat_map(|t| t.preshared_keys());
        let stored = router.secrets(SecretKind::Preshared).stored;
        if let Some(name) = needed.find_map(|n| n.filter(|n| !stored.contains(n))) {
            return Err(Refusal::MissingSecret(SecretKind::Preshared, name.clone()));
        }
        let stored = router.secrets(SecretKind::Login).stored;
        if let Some(name) = document.config.logins().find(|n| !stored.contains(n)) {
            return Err(Refusal::MissingSecret(SecretKind::Login, name.clone()));
        }
        let baseline = router.health();
        let trial = Trial::new(&context, seconds, document.hash, baseline);
        // First this: if we fail in between, somebody has to know that there is a trial.
        router.remember(trial.remember(&mut [0; SAVED]));
        let applied = router.apply(&document, bytes, seconds);
        let answer = Applied {
            generation: document.generation,
            hash: HashText(document.hash),
            seconds,
        };
        if let Err(why) = applied {
            self.restore(router);
            return Err(why);
        }
        self.trial = Some(trial);
        self.changed = true;
        Ok(Answer::json(200, &answer))
    }
}

/// Takes what the first block lacks. Returns whether it is complete.
fn fill(block: &mut Block, filled: &mut usize, data: &mut &[u8]) -> bool {
    let place = block.get_mut(*filled..).unwrap_or_default();
    let count = place.len().min(data.len());
    let part = data.split_off(..count).unwrap_or_default();
    place.iter_mut().zip(part).for_each(|(o, b)| *o = *b);
    *filled = filled.saturating_add(count);
    *filled >= BLOCK
}

/// Adds a part of a body to those before it. Returns whether that was the last one.
fn collect(
    buffer: &mut [u8],
    received: &mut usize,
    len: usize,
    data: &[u8],
) -> Result<bool, Refusal> {
    let end = received.checked_add(data.len()).filter(|end| *end <= len);
    let place = end.and_then(|end| buffer.get_mut(*received..end));
    place.ok_or(Refusal::WrongLength)?.copy_from_slice(data);
    *received = end.unwrap_or(len);
    Ok(*received == len)
}

/// An empty object, as every answer is JSON.
#[derive(serde::Serialize)]
struct Done {}

pub fn fits(len: usize, room: usize) -> Result<(), Refusal> {
    (len <= room).then_some(()).ok_or(Refusal::NoMemory)
}

/// All leases, one in a line. The memory is taken at once, or it would be moved again
/// and again.
fn leases(room: usize, router: &mut impl Router) -> Result<Answer, Refusal> {
    let mut count = 0usize;
    router.leases(&mut |_| count = count.saturating_add(1));
    let len = count.saturating_add(1).saturating_mul(LEASE_MAX);
    fits(len, room)?;
    let mut body = Vec::with_capacity(len);
    router.leases(&mut |lease| {
        let text = serde_json::to_vec(lease).unwrap_or_default();
        let before: &[u8] = if body.is_empty() { b"[\n" } else { b",\n" };
        if body.len().saturating_add(text.len()).saturating_add(8) < len {
            body.extend_from_slice(before);
            body.extend_from_slice(&text);
        }
    });
    body.extend_from_slice(if body.is_empty() { b"[]\n" } else { b"\n]\n" });
    let mut answer = Answer::text(body);
    answer.json = true;
    Ok(answer)
}
