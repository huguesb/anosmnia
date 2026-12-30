use alloc::vec::Vec;
use core::mem::take;
use core::net::Ipv4Addr;

use config::{Name, Role};
use tcp::Rank;
use tls::{HostKeys, Provider};
use zeroize::Zeroizing;

use crate::access::Access;
use crate::http::{self, Answer, CONTINUE, MAX_HEAD, Request};
use crate::message::{Connected, Problem, Refusal};
use crate::work::{Context, Router, Work};

/// A client must prove who he is in this time.
const HANDSHAKE_MS: u64 = 5_000;
const IDLE_MS: u64 = 60_000;
/// Time for all of an image or of an administrator's blocklists, for any other body, and for an answer. Only
/// one client at a time can send a body, and one whose key was removed still gets his last
/// answer.
const IMAGE_MS: u64 = 600_000;
/// Time for blocklists from somebody who may do nothing else.
const LISTS_MS: u64 = 120_000;
const BODY_MS: u64 = 60_000;
const ANSWER_MS: u64 = 120_000;

/// Someone who was silent for this long gets a line in the log when he comes back. curl
/// makes a connection for each request, and a line for each would push out the others.
const AWAY_MS: u64 = 600_000;

/// Data in one record.
const PIECE: usize = 4096;
/// The most that one step sends: a record, and one that says that nothing follows.
pub const MAX_OUT: usize = PIECE + 64;

/// Memory for the answers that are being sent. Those who may only read get half of it.
const ANSWERS_MAX: usize = 400 << 10;

/// What to do after a step.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Step {
    /// Input bytes consumed.
    pub used: usize,
    /// Bytes of the output buffer to send.
    pub reply: usize,
    /// Close the connection after sending.
    pub close: bool,
    /// Restart the router after sending.
    pub reboot: bool,
    /// What the client is worth, also if this was his last step. `None` if unknown.
    pub rank: Option<Rank>,
}

/// The router's side of the admin interface for up to `N` connections. It is large,
/// since it holds a complete config document, and the connections need a heap.
pub struct Server<const N: usize> {
    provider: Provider,
    keys: HostKeys,
    access: Access,
    tls: Option<tls::Server>,
    sessions: [Option<Session>; N],
    last_id: u32,
    work: Work,
    /// Who was here last, from where and when.
    seen: heapless::Vec<(Name, Ipv4Addr, u64), 8>,
}

struct Session {
    id: u32,
    address: Ipv4Addr,
    since_ms: u64,
    rank: Rank,
    deadline_ms: u64,
    tls: tls::Connection,
    /// Records of the handshake that have to be sent.
    records: Vec<u8>,
    /// What has arrived of the head of a request.
    head: Zeroizing<Vec<u8>>,
    /// The body of a request is arriving. It must be complete at some time. Afterwards
    /// the connection may have to end.
    body: Option<(Then, u64)>,
    answer: Option<Outgoing>,
}

/// An answer on its way.
struct Outgoing {
    head: Vec<u8>,
    body: Vec<u8>,
    sent: usize,
    then: Then,
    /// It must have been taken by then.
    until_ms: u64,
}

/// What follows an answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Then {
    Next,
    Close,
    Reboot,
}

impl Outgoing {
    fn new(now_ms: u64, answer: Answer, then: Then) -> Self {
        Self {
            head: answer.head(then == Then::Close),
            body: answer.body,
            sent: 0,
            then,
            until_ms: now_ms.saturating_add(ANSWER_MS),
        }
    }

    fn size(&self) -> usize {
        self.head.capacity().saturating_add(self.body.capacity())
    }

    /// Copies the next piece. Returns its length, and whether it is the last one.
    fn piece(&mut self, out: &mut [u8; PIECE]) -> (usize, bool) {
        let rest = self.head.iter().chain(&self.body).skip(self.sent);
        let count = out.iter_mut().zip(rest).map(|(o, b)| *o = *b).count();
        self.sent = self.sent.saturating_add(count);
        let all = self.head.len().saturating_add(self.body.len());
        (count, self.sent >= all)
    }
}

impl<const N: usize> Server<N> {
    /// `key` is the router's. `system_on_trial` says whether the loader started an
    /// unconfirmed image. A config that was put on trial before this service failed
    /// stays on trial.
    pub fn new(
        now_ms: u64,
        provider: Provider,
        keys: HostKeys,
        system_on_trial: bool,
        router: &mut impl Router,
    ) -> Self {
        let mut server = Self {
            provider,
            keys,
            access: Access::default(),
            tls: None,
            sessions: [const { None }; N],
            last_id: 0,
            work: Work::new(now_ms, system_on_trial),
            seen: heapless::Vec::new(),
        };
        server.work.resume(router);
        server.renew(router);
        server
    }

    /// Uses the names and keys of the config that runs now.
    fn renew(&mut self, router: &mut impl Router) {
        self.work.changed = false;
        self.access = router.access();
        if let Some(keys) = router.identity() {
            self.keys = keys;
        }
        self.tls = tls::Server::new(
            &self.provider,
            &self.keys,
            &self.access.addresses,
            &self.access.names(),
            &self.access.keys(),
        );
    }

    /// A client connected from this address. Returns the number to use for him, or `None` to
    /// close the connection. Clients that have not proven who they are make
    /// room for new ones, and then those who may only read.
    pub fn connect(&mut self, now_ms: u64, address: Ipv4Addr) -> Option<u32> {
        let place = match self.sessions.iter().position(Option::is_none) {
            Some(free) => free,
            None => {
                let sessions = self.sessions.iter().enumerate();
                let sessions = sessions.filter_map(|(i, s)| Some((i, s.as_ref()?)));
                let weak = sessions.filter(|(_, s)| s.rank < Rank::Essential);
                weak.min_by_key(|(_, s)| (s.rank, s.deadline_ms))?.0
            }
        };
        let slot = self.sessions.get_mut(place)?;
        if let Some(old) = slot.take() {
            self.work.disconnect(old.id);
        }
        self.last_id = self.last_id.checked_add(1)?;
        let tls = self.tls.as_ref()?;
        let (tls, fits) = erase::within(place, || tls.accept());
        *slot = Some(Session {
            id: self.last_id,
            address,
            since_ms: now_ms,
            rank: Rank::New,
            deadline_ms: now_ms.saturating_add(HANDSHAKE_MS),
            tls: tls.filter(|_| fits)?,
            records: Vec::new(),
            head: Zeroizing::default(),
            body: None,
            answer: None,
        });
        Some(self.last_id)
    }

    /// Where bodies arrive.
    #[cfg(test)]
    pub fn buffer(&self) -> &[u8] {
        &self.work.buffer
    }

    fn session(&self, id: u32) -> Option<&Session> {
        self.sessions.iter().flatten().find(|s| s.id == id)
    }

    /// What a connection is worth, or `None` if it is to be closed.
    pub fn rank(&self, id: u32) -> Option<Rank> {
        self.session(id).map(|s| s.rank)
    }

    /// Whether to keep a connection open. Check it after `poll` and `connect`.
    pub fn is_open(&self, id: u32) -> bool {
        self.session(id).is_some()
    }

    /// Whether a step without input would send something.
    pub fn has_output(&self, id: u32) -> bool {
        let session = self.session(id);
        session.is_some_and(Session::has_output)
    }

    /// Everyone who has proven a key.
    fn clients(&self, now_ms: u64) -> heapless::Vec<Connected, 8> {
        let sessions = self.sessions.iter().flatten();
        let known = sessions.filter_map(|s| {
            let who = self.access.who(s.tls.client()?)?;
            let seconds = now_ms.saturating_sub(s.since_ms) / 1000;
            Some(Connected {
                name: who.name.clone(),
                role: who.role,
                address: s.address,
                seconds: u32::try_from(seconds).unwrap_or(u32::MAX),
            })
        });
        known.take(8).collect()
    }

    /// Someone is here. Tells the log if that is news.
    fn greet(&mut self, now_ms: u64, id: u32, router: &mut impl Router) {
        let Some(session) = self.session(id) else {
            return;
        };
        let address = session.address;
        let Some(who) = session.tls.client().and_then(|k| self.access.who(k)) else {
            return;
        };
        let known = |(n, a, _): &&mut (Name, Ipv4Addr, u64)| *n == who.name && *a == address;
        if let Some((.., seen)) = self.seen.iter_mut().find(known) {
            let away = now_ms.saturating_sub(*seen);
            *seen = now_ms;
            if away < AWAY_MS {
                return;
            }
        } else {
            let entry = (who.name.clone(), address, now_ms);
            if let Err(entry) = self.seen.push(entry)
                && let Some(oldest) = self.seen.iter_mut().min_by_key(|(.., seen)| *seen)
            {
                *oldest = entry;
            }
        }
        let role = who.role.name();
        router.log(format_args!(
            "{} ({role}) is here, from {address}",
            who.name
        ));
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

    pub fn disconnect(&mut self, id: u32) {
        for session in &mut self.sessions {
            session.take_if(|s| s.id == id);
        }
        self.work.disconnect(id);
    }

    /// Someone whose time is over, or whose key is not in the config any more. He still
    /// gets the answer that he has asked for.
    fn over(&self, now_ms: u64) -> Option<u32> {
        let mut sessions = self.sessions.iter().flatten();
        let over = sessions.find(|s| {
            let removed = s.tls.client().is_some_and(|k| self.access.who(k).is_none());
            now_ms >= s.deadline_ms || (removed && !s.has_output())
        });
        over.map(|s| s.id)
    }

    /// When `poll` has something to do next.
    pub fn next_poll(&self) -> Option<u64> {
        let sessions = self.sessions.iter().flatten().map(|s| s.deadline_ms);
        sessions.chain(self.work.next_poll()).min()
    }

    /// Ends what has run out of time. Returns true if the router must restart.
    pub fn poll(&mut self, now_ms: u64, router: &mut impl Router) -> bool {
        while let Some(id) = self.over(now_ms) {
            self.disconnect(id);
        }
        let restart = self.work.poll(now_ms, router);
        if self.work.changed {
            self.renew(router);
        }
        restart
    }

    /// Sends the next part of what is waiting, or else handles bytes from a client: at
    /// most one request, or the work of one handshake. `out` must hold [`MAX_OUT`]
    /// bytes.
    pub fn step(
        &mut self,
        id: u32,
        now_ms: u64,
        input: &[u8],
        router: &mut impl Router,
        out: &mut [u8],
    ) -> Step {
        // Until he has proven who he is, nobody gets more than his part of the memory.
        let place = self.sessions.iter().position(|s| {
            let s = s.as_ref();
            s.is_some_and(|s| s.id == id && s.rank == Rank::New)
        });
        let step = match place {
            Some(place) => {
                let act = || self.advance(id, now_ms, input, router, out);
                let (step, fits) = erase::within(place, act);
                step.filter(|_| fits)
            }
            None => self.advance(id, now_ms, input, router, out),
        };
        let mut step = step.unwrap_or(Step {
            close: true,
            ..Step::default()
        });
        step.rank = self.rank(id);
        if step.rank > Some(Rank::New) && step.used > 0 {
            self.greet(now_ms, id, router);
        }
        if step.close {
            self.disconnect(id);
        }
        self.limit_readers(id);
        if self.work.changed {
            self.renew(router);
        }
        step
    }

    /// `None` closes the connection without a word.
    fn advance(
        &mut self,
        id: u32,
        now_ms: u64,
        input: &[u8],
        router: &mut impl Router,
        out: &mut [u8],
    ) -> Option<Step> {
        let answers = self.sessions.iter().flatten();
        let in_use = answers
            .filter_map(|s| s.answer.as_ref())
            .fold(0, |sum: usize, a| sum.saturating_add(a.size()));
        let session = self.sessions.iter_mut().flatten().find(|s| s.id == id)?;
        if let Some(step) = session.send(out)? {
            if session.rank > Rank::New {
                session.prolong(now_ms);
            }
            return Some(step);
        }

        // There may be a secret in it.
        let mut data = Zeroizing::new(Vec::new());
        let (used, result) = session.tls.receive(input, &mut session.records, &mut data);
        if result.is_err() {
            let step = session.send(out)?.unwrap_or_default();
            return Some(Step {
                used,
                close: true,
                ..step
            });
        }
        // Only now, as this client may have proven its key a moment ago.
        let clients = self.clients(now_ms);
        let session = self.sessions.iter_mut().flatten().find(|s| s.id == id)?;
        if let Some(key) = session.tls.client() {
            // It may have been removed from the config since.
            let who = self.access.who(key)?;
            // His first request may have come with the end of the login.
            erase::trust();
            session.rank = match who.role {
                Role::Read | Role::Lists => Rank::Useful,
                Role::Admin => Rank::Essential,
            };
            if used > 0 {
                session.prolong(now_ms);
            }
            let limit = match who.role {
                Role::Read | Role::Lists => ANSWERS_MAX / 2,
                Role::Admin => ANSWERS_MAX,
            };
            let context = Context {
                now_ms,
                who,
                address: session.address,
                clients: &clients,
                client: id,
                newest: self.last_id,
                room: limit.saturating_sub(in_use),
            };
            if !data.is_empty() {
                let is_host = |host: &str| self.access.is_host(host);
                session.hear(context, &data, is_host, &mut self.work, router);
            }
        }
        let step = session.send(out)?.unwrap_or_default();
        let ended = session.tls.has_ended() && session.answer.is_none();
        Some(Step {
            used,
            close: step.close || ended,
            ..step
        })
    }
}

impl Session {
    /// The client is still there. What he is doing has to end all the same.
    fn prolong(&mut self, now_ms: u64) {
        let body = self.body.map(|(_, until)| until);
        let answer = self.answer.as_ref().map(|a| a.until_ms);
        let ends = body.into_iter().chain(answer);
        self.deadline_ms = ends.fold(now_ms.saturating_add(IDLE_MS), u64::min);
    }

    fn has_output(&self) -> bool {
        !self.records.is_empty() || self.answer.is_some()
    }

    /// Sends the next part of what is waiting. `Some(None)` if there is nothing.
    fn send(&mut self, out: &mut [u8]) -> Option<Option<Step>> {
        if !self.records.is_empty() {
            let count = self.records.len().min(out.len());
            for (to, from) in out.iter_mut().zip(self.records.drain(..count)) {
                *to = from;
            }
            if self.records.is_empty() {
                // The answer to a hybrid login is long, and later ones do not come this way.
                self.records = Vec::new();
            }
            return Some(Some(Step {
                reply: count,
                ..Step::default()
            }));
        }
        let Some(answer) = &mut self.answer else {
            return Some(None);
        };
        let mut piece = [0; PIECE];
        let (len, last) = answer.piece(&mut piece);
        let then = if last { answer.then } else { Then::Next };
        if last {
            self.answer = None;
        }
        let mut reply = self.tls.send(piece.get(..len)?, out).ok()?;
        if then == Then::Close {
            let end = self.tls.close(out.get_mut(reply..)?).ok()?;
            reply = reply.checked_add(end)?;
        }
        Some(Some(Step {
            used: 0,
            reply,
            close: then == Then::Close,
            reboot: then == Then::Reboot,
            rank: None,
        }))
    }

    /// Takes data from a client who has proven who he is. Leaves the answer, if it is
    /// time for one.
    fn hear(
        &mut self,
        context: Context<'_>,
        data: &[u8],
        is_host: impl Fn(&str) -> bool,
        work: &mut Work,
        router: &mut impl Router,
    ) {
        let now_ms = context.now_ms;
        let (result, then) = if let Some((then, _)) = self.body {
            let (client, role) = (context.client, context.who.role);
            if work.is_interrupted(client) {
                return self.refuse(now_ms, &Refusal::Busy, Then::Close);
            }
            // His role may be another one since the request began.
            if !work.may_send(client, role) {
                work.disconnect(client);
                return self.refuse(now_ms, &Refusal::Denied, Then::Close);
            }
            (work.receive(context, data, router), then)
        } else {
            self.head.extend_from_slice(data);
            let head = take(&mut self.head);
            let Some((head, rest)) = http::head_len(&head).and_then(|n| head.split_at_checked(n))
            else {
                if head.len() < MAX_HEAD {
                    self.head = head;
                } else {
                    self.refuse(now_ms, &Refusal::LongHead, Then::Close);
                }
                return;
            };
            let (request, length, waits, then) = match admit(head, rest, context.who.role, is_host)
            {
                Ok(admitted) => admitted,
                Err((refusal, then)) => return self.refuse(now_ms, &refusal, then),
            };
            if let Some(change) = request.change() {
                router.log(format_args!("{} asks to {change}", context.who.name));
            }
            if request.has_body() {
                if let Err(refusal) = work.begin(context.client, context.who.role, &request, length)
                {
                    return self.refuse(now_ms, &refusal, Then::Close);
                }
                let time = match request {
                    Request::PushLists { .. } if context.who.role != Role::Admin => LISTS_MS,
                    Request::Install { .. } | Request::PushLists { .. } => IMAGE_MS,
                    _ => BODY_MS,
                };
                self.body = Some((then, now_ms.saturating_add(time)));
                if waits && rest.is_empty() {
                    self.answer = Some(Outgoing {
                        head: CONTINUE.to_vec(),
                        body: Vec::new(),
                        sent: 0,
                        then: Then::Next,
                        until_ms: now_ms.saturating_add(ANSWER_MS),
                    });
                    return;
                }
                (work.receive(context, rest, router), then)
            } else {
                let result = work.handle(context, &request, router);
                let then = if request == Request::Reboot && result.is_ok() {
                    Then::Reboot
                } else {
                    then
                };
                (result.map(Some), then)
            }
        };
        match result {
            Ok(Some(answer)) => {
                self.body = None;
                self.answer = Some(Outgoing::new(now_ms, answer, then));
            }
            Ok(None) => {}
            // More of the body may follow, which nobody would read.
            Err(refusal) if self.body.is_some() => self.refuse(now_ms, &refusal, Then::Close),
            Err(refusal) => self.refuse(now_ms, &refusal, then),
        }
    }

    fn refuse(&mut self, now_ms: u64, refusal: &Refusal, then: Then) {
        let mut error = alloc::string::String::new();
        let _ = core::fmt::write(&mut error, format_args!("{refusal}"));
        let answer = Answer::json(refusal.code(), &Problem { error });
        self.body = None;
        self.answer = Some(Outgoing::new(now_ms, answer, then));
    }
}

/// Checks all that can be said about a request before its body. `rest` is what came
/// with the head. Returns the request, the length of the body, whether the client waits
/// for permission, and what follows the answer.
fn admit(
    head: &[u8],
    rest: &[u8],
    role: Role,
    is_host: impl Fn(&str) -> bool,
) -> Result<(Request, usize, bool, Then), (Refusal, Then)> {
    if head.len() > MAX_HEAD {
        return Err((Refusal::LongHead, Then::Close));
    }
    let head = http::parse(head).map_err(|refusal| (refusal, Then::Close))?;
    let length = head.length.unwrap_or(0);
    let then = if head.close || length > 0 || !rest.is_empty() {
        Then::Close
    } else {
        Then::Next
    };
    let check = || {
        if !is_host(head.host) {
            return Err(Refusal::UnknownHost);
        }
        let request = http::route(&head)?;
        if !request.allows(role) {
            return Err(Refusal::Denied);
        }
        if request.has_body() && head.length.is_none() {
            return Err(Refusal::NoLength);
        }
        // More than the request says would be the next one. Nobody needs that.
        if rest.len() > length || (length > 0 && !request.has_body()) {
            return Err(Refusal::Malformed);
        }
        Ok(request)
    };
    let request = check().map_err(|refusal| (refusal, then))?;
    let then = if head.close { Then::Close } else { Then::Next };
    Ok((request, length, head.waits, then))
}
