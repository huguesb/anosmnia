use core::fmt::Write;

use config::{Document, MAX_DOCUMENT, Role};
use heapless::String;
use store::Block;
use tcp::Rank;
use zeroize::Zeroize;

use crate::message::{Health, Preshared, PresharedChange, Refusal, Reply, Request, Status};
use crate::secure::{Channel, Listener, MESSAGE1};
use crate::trial::Trial;
use crate::{MAX_DATA, MAX_FRAME};

/// A client must finish the handshake and send its first request in this time.
const HANDSHAKE_MS: u64 = 5_000;
const IDLE_MS: u64 = 60_000;
/// A new system resets itself after this long without `FlashConfirm`.
const SYSTEM_TRIAL_MS: u64 = 600_000;
/// Limits for the time a config runs without being confirmed, in seconds.
const TRIAL_SECONDS: core::ops::RangeInclusive<u16> = 10..=600;

/// Part of something longer: its total length, and how much was copied.
type Part = Option<(u32, usize)>;

/// The rest of the router reports why in its log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Failed;

/// What the protocol needs from the rest of the router.
pub trait Router {
    /// `Status::config` and `system_on_trial` are filled in by the server.
    fn status(&mut self) -> Status;
    fn health(&mut self) -> Health;
    /// Copies log text from this byte on into `out`.
    fn logs(&mut self, offset: u32, out: &mut [u8]) -> Part;

    /// Copies the list of leases from this byte on into `out`.
    fn leases(&mut self, offset: u32, out: &mut [u8]) -> Part;

    /// The role of a key in the running config.
    fn role(&mut self, key: &[u8; 32]) -> Option<Role>;
    /// The generation of the stored config; 0 if there is none.
    fn generation(&mut self) -> u32;
    /// Copies the stored config document from this byte on into `out`.
    fn config(&mut self, offset: u32, out: &mut [u8]) -> Part;
    /// Runs a config without storing it. `bytes` is the whole document. After
    /// an error, `restore` follows.
    fn apply(&mut self, document: &Document<'_>, bytes: &[u8]) -> Result<(), Failed>;
    /// Stores the document that is running now.
    fn store(&mut self, document: &[u8]) -> Result<(), Refusal>;
    /// Runs the config that is stored.
    fn restore(&mut self);

    /// Which preshared keys are stored.
    fn preshared(&mut self) -> Preshared;
    /// Afterwards it is stored for good.
    fn change_preshared(&mut self, change: PresharedChange<'_>) -> Result<(), Refusal>;

    /// These follow `image::BootState` and `image::Update`.
    fn flash_begin(&mut self, header: &Block, allow_older: bool) -> Result<(), Refusal>;
    fn flash_data(&mut self, data: &[u8]) -> Result<(), Refusal>;
    fn flash_finish(&mut self) -> Result<(), Refusal>;
    fn flash_confirm(&mut self) -> Result<(), Refusal>;
}

/// What to do after passing in received bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Step {
    /// Input bytes consumed. Pass in the rest again after sending the reply.
    pub used: usize,
    /// Bytes of the output buffer to send.
    pub reply: usize,
    /// Close the connection after sending.
    pub close: bool,
    /// Restart the router after sending.
    pub reboot: bool,
}

/// The router's side of the protocol for up to `N` connections. It is large,
/// since it holds a complete config document: keep it in static memory.
pub struct Server<L: Listener, const N: usize> {
    listener: L,
    sessions: [Option<Session<L::Channel>>; N],
    last_id: u32,
    core: Core,
}

struct Session<C> {
    id: u32,
    rank: Rank,
    peer: Option<Peer<C>>,
    deadline_ms: u64,
    frame: [u8; MAX_FRAME],
    filled: usize,
}

struct Peer<C> {
    channel: C,
    key: [u8; 32],
}

struct Core {
    upload: Upload,
    /// The document being sent, or the one on trial.
    document: [u8; MAX_DOCUMENT],
    trial: Option<(Trial, usize)>,
    /// When the running system gives up waiting to be confirmed.
    system_deadline_ms: Option<u64>,
    scratch: [u8; MAX_DATA],
}

/// What a client is sending. It ends with the client's connection.
#[derive(Clone, Copy, PartialEq)]
enum Upload {
    None,
    Config {
        client: u32,
        len: usize,
        received: usize,
    },
    Image {
        client: u32,
    },
}

impl Upload {
    fn client(&self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::Config { client, .. } | Self::Image { client } => Some(*client),
        }
    }
}

impl<L: Listener, const N: usize> Server<L, N> {
    /// `system_on_trial` says whether the loader started an unconfirmed image.
    pub fn new(now_ms: u64, listener: L, system_on_trial: bool) -> Self {
        Self {
            listener,
            sessions: [const { None }; N],
            last_id: 0,
            core: Core {
                upload: Upload::None,
                document: [0; MAX_DOCUMENT],
                trial: None,
                system_deadline_ms: system_on_trial
                    .then_some(now_ms.saturating_add(SYSTEM_TRIAL_MS)),
                scratch: [0; MAX_DATA],
            },
        }
    }

    /// A client connected. Returns the number to use for it, or `None` to
    /// close the connection. Clients that have not proven who they are make
    /// room for new ones, and then those who may only read.
    pub fn connect(&mut self, now_ms: u64) -> Option<u32> {
        let place = match self.sessions.iter().position(Option::is_none) {
            Some(free) => free,
            None => {
                let sessions = self.sessions.iter().enumerate();
                let sessions = sessions.filter_map(|(i, s)| Some((i, s.as_ref()?)));
                let weak = sessions.filter(|(_, s)| s.rank < Rank::Essential);
                weak.min_by_key(|(_, s)| (s.rank, s.deadline_ms))?.0
            }
        };
        self.last_id = self.last_id.checked_add(1)?;
        *self.sessions.get_mut(place)? = Some(Session {
            id: self.last_id,
            rank: Rank::New,
            peer: None,
            deadline_ms: now_ms.saturating_add(HANDSHAKE_MS),
            frame: [0; MAX_FRAME],
            filled: 0,
        });
        Some(self.last_id)
    }

    /// What a connection is worth, or `None` if it is to be closed.
    pub fn rank(&self, id: u32) -> Option<Rank> {
        let session = self.sessions.iter().flatten().find(|s| s.id == id);
        session.map(|s| s.rank)
    }

    /// Readers get half of the places. One more takes that of the reader who has
    /// been silent for the longest time.
    fn limit_readers(&mut self, newest: u32) {
        let readers = || {
            let sessions = self.sessions.iter().flatten();
            sessions.filter(|s| s.rank == Rank::Useful)
        };
        if readers().count() > (N / 2).max(1)
            && let Some(silent) = readers()
                .filter(|s| s.id != newest)
                .min_by_key(|s| s.deadline_ms)
        {
            self.disconnect(silent.id);
        }
    }

    /// Whether to keep a connection open. Check it after `poll` and `connect`.
    pub fn is_open(&self, id: u32) -> bool {
        self.sessions.iter().flatten().any(|s| s.id == id)
    }

    pub fn disconnect(&mut self, id: u32) {
        for session in &mut self.sessions {
            if session.as_ref().is_some_and(|s| s.id == id) {
                *session = None;
            }
        }
        if self.core.upload.client() == Some(id) {
            self.core.upload = Upload::None;
        }
    }

    /// When `poll` has something to do next.
    pub fn next_poll(&self) -> Option<u64> {
        let sessions = self.sessions.iter().flatten().map(|s| s.deadline_ms);
        let trial = self.core.trial.as_ref().map(|(t, _)| t.deadline_ms());
        sessions
            .chain(trial)
            .chain(self.core.system_deadline_ms)
            .min()
    }

    /// Ends what has run out of time. Returns true if the router must restart.
    pub fn poll(&mut self, now_ms: u64, router: &mut impl Router) -> bool {
        let late = |s: &&Session<L::Channel>| now_ms >= s.deadline_ms;
        while let Some(id) = self.sessions.iter().flatten().find(late).map(|s| s.id) {
            self.disconnect(id);
        }
        if self
            .core
            .trial
            .as_ref()
            .is_some_and(|(t, _)| t.expired(now_ms))
        {
            self.core.trial = None;
            router.restore();
        }
        self.core.system_deadline_ms.is_some_and(|at| now_ms >= at)
    }

    /// Handles bytes from a client. `out` must hold [`MAX_FRAME`] bytes.
    pub fn receive(
        &mut self,
        id: u32,
        now_ms: u64,
        input: &[u8],
        router: &mut impl Router,
        out: &mut [u8],
    ) -> Step {
        let step = self.step(id, now_ms, input, router, out);
        let step = step.unwrap_or(Step {
            close: true,
            ..Step::default()
        });
        if step.close {
            self.disconnect(id);
        }
        self.limit_readers(id);
        step
    }

    /// `None` closes the connection without a word.
    fn step(
        &mut self,
        id: u32,
        now_ms: u64,
        input: &[u8],
        router: &mut impl Router,
        out: &mut [u8],
    ) -> Option<Step> {
        let session = self.sessions.iter_mut().flatten().find(|s| s.id == id)?;
        let mut used = 0;
        let len = loop {
            let need = match session.frame.first_chunk::<2>() {
                Some(len) if session.filled >= 2 => usize::from(u16::from_le_bytes(*len)),
                _ => 0,
            };
            let end = need.checked_add(2)?;
            if session.filled == end && need > 0 {
                break need;
            }
            // A frame of length 0 or beyond the limit ends the connection.
            let space = session
                .frame
                .get_mut(session.filled..end)
                .filter(|s| !s.is_empty())?;
            let rest = input.get(used..)?;
            let count = space.len().min(rest.len());
            if count == 0 {
                return Some(Step {
                    used,
                    ..Step::default()
                });
            }
            space.iter_mut().zip(rest).for_each(|(o, b)| *o = *b);
            session.filled = session.filled.checked_add(count)?;
            used = used.checked_add(count)?;
        };
        session.filled = 0;
        let frame = session.frame.get_mut(2..)?.get_mut(..len)?;
        let (length_out, body) = out.split_first_chunk_mut::<2>()?;

        let mut reboot = false;
        let reply = if let Some(peer) = &mut session.peer {
            let message = peer.channel.open(frame)?;
            let role = router.role(&peer.key)?;
            // A request has arrived, so the handshake was no recording.
            session.rank = match role {
                Role::Read => Rank::Useful,
                Role::Admin => Rank::Essential,
            };
            session.deadline_ms = now_ms.saturating_add(IDLE_MS);
            let reply = match postcard::take_from_bytes::<Request>(message) {
                Ok((request, [])) if request.role() > role => Reply::Refused(Refusal::Denied),
                Ok((request, [])) => {
                    reboot = request == Request::Reboot;
                    let result = self.core.handle(id, self.last_id, now_ms, request, router);
                    result.unwrap_or_else(Reply::Refused)
                }
                _ => Reply::Refused(Refusal::Malformed),
            };
            let plain = postcard::to_slice(&reply, body).ok()?.len();
            // The request may have had a secret in it.
            session.frame.zeroize();
            peer.channel.seal(body, plain)?
        } else {
            // Do not spend time on what cannot be one. There is only one attempt for
            // each connection.
            (frame.len() == MESSAGE1).then_some(())?;
            let router = core::cell::RefCell::new(router);
            let known = |key: &[u8; 32]| router.borrow_mut().role(key).is_some();
            let (channel, key, len) = self.listener.accept(frame, known, body)?;
            session.peer = Some(Peer { channel, key });
            session.rank = Rank::Answered;
            len
        };
        *length_out = u16::try_from(reply).ok()?.to_le_bytes();
        Some(Step {
            used,
            reply: reply.checked_add(2)?,
            close: false,
            reboot,
        })
    }
}

impl Core {
    fn handle(
        &mut self,
        client: u32,
        last_client: u32,
        now_ms: u64,
        request: Request<'_>,
        router: &mut impl Router,
    ) -> Result<Reply<'_>, Refusal> {
        match request {
            Request::Status => {
                let mut status = router.status();
                status.system_on_trial = self.system_deadline_ms.is_some();
                status.config.generation = router.generation();
                let trial = self.trial.as_ref();
                status.config.trial = trial.map(|(t, _)| t.status(now_ms, &status.health));
                return Ok(Reply::Status(status));
            }
            Request::Logs { offset } => {
                let part = router.logs(offset, &mut self.scratch);
                return self.data(part);
            }
            Request::Leases { offset } => {
                let part = router.leases(offset, &mut self.scratch);
                return self.data(part);
            }
            Request::ConfigRead { offset } => {
                let part = match &self.trial {
                    Some((_, len)) => copy_part(&self.document, *len, offset, &mut self.scratch),
                    None => router.config(offset, &mut self.scratch),
                };
                return self.data(part);
            }

            Request::ConfigBegin { base, len } => {
                self.ready(client)?;
                let generation = router.generation();
                if base != generation {
                    return Err(Refusal::Outdated { generation });
                }
                let len = usize::try_from(len).map_err(|_| Refusal::WrongLength)?;
                if len > MAX_DOCUMENT {
                    return Err(Refusal::WrongLength);
                }
                self.upload = Upload::Config {
                    client,
                    len,
                    received: 0,
                };
            }
            Request::ConfigData(data) => self.config_data(client, data)?,
            Request::ConfigApply { seconds } => {
                let seconds = self.config_apply(client, last_client, now_ms, seconds, router)?;
                return Ok(Reply::Applied { seconds });
            }
            Request::ConfigConfirm { hash, force } => {
                let (trial, len) = self.trial.as_ref().ok_or(Refusal::NoTrial)?;
                trial.confirm(now_ms, client, &hash, &router.health(), force)?;
                let document = self.document.get(..*len).ok_or(Refusal::WrongLength)?;
                let stored = router.store(document);
                self.trial = None;
                if let Err(refusal) = stored {
                    // Run whatever can be read back, so that a restart changes
                    // nothing.
                    router.restore();
                    return Err(refusal);
                }
            }
            Request::ConfigRevert => {
                self.trial.take().ok_or(Refusal::NoTrial)?;
                router.restore();
            }

            Request::FlashBegin {
                header,
                allow_older,
            } => {
                self.ready(client)?;
                let header = header.try_into().map_err(|_| Refusal::Malformed)?;
                router.flash_begin(header, allow_older)?;
                self.upload = Upload::Image { client };
            }
            Request::FlashData(data) => {
                self.sending_image(client)?;
                router
                    .flash_data(data)
                    .inspect_err(|_| self.upload = Upload::None)?;
            }
            Request::FlashFinish => {
                self.sending_image(client)?;
                self.upload = Upload::None;
                router.flash_finish()?;
            }
            Request::FlashConfirm => {
                self.system_deadline_ms.ok_or(Refusal::NoTrial)?;
                router.flash_confirm()?;
                self.system_deadline_ms = None;
            }
            Request::Reboot => {}

            Request::Preshared(change) => router.change_preshared(change)?,
        }
        Ok(Reply::Done)
    }

    fn data(&self, part: Part) -> Result<Reply<'_>, Refusal> {
        let (total, len) = part.ok_or(Refusal::Storage)?;
        let bytes = self.scratch.get(..len).ok_or(Refusal::Storage)?;
        Ok(Reply::Data { total, bytes })
    }

    /// Whether a client may start to send a config or image. One client can
    /// start over, but not interrupt another.
    fn ready(&self, client: u32) -> Result<(), Refusal> {
        if self.system_deadline_ms.is_some() {
            return Err(Refusal::SystemOnTrial);
        }
        let other = self.upload.client().is_some_and(|c| c != client);
        if self.trial.is_some() || other {
            return Err(Refusal::Busy);
        }
        Ok(())
    }

    fn sending_image(&self, client: u32) -> Result<(), Refusal> {
        let ok = self.upload == Upload::Image { client };
        ok.then_some(()).ok_or(Refusal::WrongLength)
    }

    fn config_data(&mut self, client: u32, data: &[u8]) -> Result<(), Refusal> {
        let Upload::Config {
            client: sender,
            len,
            received,
        } = &mut self.upload
        else {
            return Err(Refusal::WrongLength);
        };
        let end = received.checked_add(data.len()).filter(|end| end <= len);
        let end = end
            .filter(|_| *sender == client)
            .ok_or(Refusal::WrongLength)?;
        let space = self.document.get_mut(*received..end);
        space.ok_or(Refusal::WrongLength)?.copy_from_slice(data);
        *received = end;
        Ok(())
    }

    fn config_apply(
        &mut self,
        client: u32,
        last_client: u32,
        now_ms: u64,
        seconds: Option<u16>,
        router: &mut impl Router,
    ) -> Result<u16, Refusal> {
        let len = match self.upload {
            Upload::Config {
                client: sender,
                len,
                received,
            } if sender == client && received == len => len,
            _ => return Err(Refusal::WrongLength),
        };
        self.upload = Upload::None;
        let bytes = self.document.get(..len).ok_or(Refusal::WrongLength)?;
        let document = Document::parse(bytes).map_err(|error| {
            let mut text = String::new();
            let _ = write!(text, "{error}"); // cut off if it is too long
            Refusal::Invalid(text)
        })?;
        let generation = router.generation();
        if Some(document.generation) != generation.checked_add(1) {
            return Err(Refusal::Outdated { generation });
        }
        let seconds = seconds
            .unwrap_or(document.config.admin.confirm_secs)
            .clamp(*TRIAL_SECONDS.start(), *TRIAL_SECONDS.end());
        let tunnel = document.config.tunnel.as_ref();
        let mut needed = tunnel.into_iter().flat_map(|t| t.preshared_keys());
        let stored = router.preshared().stored;
        if let Some(name) = needed.find_map(|n| n.filter(|n| !stored.contains(n))) {
            return Err(Refusal::MissingKey(name.clone()));
        }
        let baseline = router.health();
        if router.apply(&document, bytes).is_err() {
            router.restore();
            return Err(Refusal::NotApplied);
        }
        let trial = Trial::new(now_ms, seconds, document.hash, baseline, last_client);
        self.trial = Some((trial, len));
        Ok(seconds)
    }
}

fn copy_part(from: &[u8], len: usize, offset: u32, out: &mut [u8]) -> Part {
    let rest = from.get(..len)?.get(usize::try_from(offset).ok()?..)?;
    let count = rest.len().min(out.len());
    out.iter_mut().zip(rest).for_each(|(o, b)| *o = *b);
    Some((u32::try_from(len).ok()?, count))
}
