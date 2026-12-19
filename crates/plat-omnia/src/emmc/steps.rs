//! The same transfers in steps that never wait for the card, one block at a time.
//!
//! A step takes some microseconds, or some tens of them if it moves the block. In
//! between, a write keeps the card busy for about half a millisecond, sometimes
//! for much longer.

use store::{Block, Request, StepDev};

use super::*;

/// The answer to a command takes about 3 microseconds, so it is worth waiting for.
const ANSWER_US: u64 = 10;
#[cfg(not(feature = "emmc-write"))]
const WRITE_LIMIT_US: u64 = DATA_LIMIT_US;

/// What happens to a request, in this order. Those from `Stop` on bring the bus
/// back to rest after a fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Count,
    Command,
    Data,
    End,
    Settle,
    Reset,
    Stop,
    ResetAgain,
    /// The first status still reports the errors before it.
    Forget,
    Rest,
}

pub(super) struct Job {
    request: Request,
    phase: Phase,
    /// Since when.
    since: u64,
    /// When this phase has sent its command, or started its reset.
    sent: Option<u64>,
    attempt: u32,
    fault: Error,
}

impl Job {
    pub(super) const NONE: Self = Self {
        request: Request::Flush,
        phase: Phase::Count,
        since: 0,
        sent: None,
        attempt: 1,
        fault: Error::Timeout(""),
    };
}

impl<H: Host> Emmc<H> {
    fn enter(&mut self, phase: Phase) {
        self.job.phase = phase;
        self.job.since = self.host.now_us();
        self.job.sent = None;
    }

    /// Sends a command, unless that is done, and looks for the answer.
    fn ask(&mut self, command: Command) -> Poll<Result<[u32; 4], Error>> {
        if self.job.sent.is_none() {
            if !self.issue(command) {
                return Poll::Pending;
            }
            self.job.sent = Some(self.host.now_us());
        }
        self.answer(command)
    }

    fn reset_lines(&mut self) -> Poll<Result<(), Error>> {
        let clock = self.host.read(CLOCK);
        if self.job.sent.is_none() {
            self.host.write(CLOCK, clock | RESET_LINES);
            self.job.sent = Some(self.host.now_us());
        } else if clock & RESET_LINES == 0 {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }

    /// Asks once whether the card accepts a transfer. If not, the next call asks
    /// again.
    fn is_ready(&mut self) -> Poll<Result<(), Error>> {
        let [status, ..] = ready!(self.ask(Command::Status)?);
        if accepts_transfer(status) {
            return Poll::Ready(Ok(()));
        }
        self.job.sent = None;
        Poll::Pending
    }

    /// Tries to complete the current phase.
    fn step(&mut self, transfer: Command, block: &mut Block) -> Poll<Result<(), Error>> {
        let reads = matches!(transfer, Command::Read { .. });
        match self.job.phase {
            Phase::Count => {
                let reliable = !reads && self.info.reliable_writes;
                let count = Command::BlockCount {
                    blocks: 1,
                    reliable,
                };
                self.ask(count).map_ok(|_| ())
            }
            Phase::Command => self.ask(transfer).map_ok(|_| ()),
            Phase::Data if reads => {
                ready!(self.buffer(PRESENT_READ_READY)?);
                self.take_block(block);
                Poll::Ready(Ok(()))
            }
            #[cfg(feature = "emmc-write")]
            Phase::Data => {
                ready!(self.buffer(PRESENT_WRITE_READY)?);
                self.put_block(block);
                Poll::Ready(Ok(()))
            }
            #[cfg(not(feature = "emmc-write"))]
            Phase::Data => Poll::Ready(Err(Error::ReadOnly)),
            Phase::End => self.event(STATUS_TRANSFER_DONE),
            Phase::Settle | Phase::Rest => self.is_ready(),
            Phase::Reset | Phase::ResetAgain => self.reset_lines(),
            // The card refuses this if it has already ended the transfer.
            Phase::Stop => self.ask(Command::Stop).map(|_| Ok(())),
            Phase::Forget => self.ask(Command::Status).map(|_| Ok(())),
        }
    }

    /// How long the current phase may take, and what to call it.
    fn limit(&self) -> (u64, &'static str) {
        let writes = matches!(self.job.request, Request::Write(_));
        match self.job.phase {
            Phase::Count | Phase::Command | Phase::Forget => (REGISTER_LIMIT_US, "command"),
            Phase::Data => (DATA_LIMIT_US, "data"),
            Phase::End if writes => (WRITE_LIMIT_US, "end of write"),
            Phase::End => (DATA_LIMIT_US, "end of read"),
            Phase::Settle => (WRITE_LIMIT_US, "card ready"),
            Phase::Reset | Phase::ResetAgain => (REGISTER_LIMIT_US, "bus reset"),
            Phase::Stop | Phase::Rest => (DATA_LIMIT_US, "card ready"),
        }
    }
}

impl<H: Host> StepDev for Emmc<H> {
    type Error = Error;

    fn start(&mut self, request: Request) {
        self.job = Job {
            request,
            ..Job::NONE
        };
        self.enter(Phase::Count);
    }

    fn poll(&mut self, block: &mut Block) -> Poll<Result<(), Error>> {
        let (first, transfer) = match self.job.request {
            // The card's write cache is off.
            Request::Flush => return Poll::Ready(Ok(())),
            Request::Read(first) => (first, Command::Read { first, blocks: 1 }),
            #[cfg(feature = "emmc-write")]
            Request::Write(first) => (first, Command::Write { first, blocks: 1 }),
            #[cfg(not(feature = "emmc-write"))]
            Request::Write(_) => return Poll::Ready(Err(Error::ReadOnly)),
        };
        self.check_range(first, BLOCK)?;
        loop {
            let result = match self.step(transfer, block) {
                Poll::Ready(result) => result,
                Poll::Pending => {
                    let now = self.host.now_us();
                    if self.job.sent.is_some_and(|sent| now - sent < ANSWER_US) {
                        continue;
                    }
                    let (limit, what) = self.limit();
                    if now - self.job.since < limit {
                        return Poll::Pending;
                    }
                    Err(Error::Timeout(what))
                }
            };
            let next = match (self.job.phase, result) {
                (Phase::Count, Ok(())) => Phase::Command,
                (Phase::Command, Ok(())) => Phase::Data,
                (Phase::Data, Ok(())) => Phase::End,
                (Phase::End, Ok(())) if matches!(transfer, Command::Read { .. }) => {
                    return Poll::Ready(Ok(()));
                }
                (Phase::End, Ok(())) => Phase::Settle,
                (Phase::Settle, Ok(())) => return Poll::Ready(Ok(())),
                (
                    Phase::Count | Phase::Command | Phase::Data | Phase::End | Phase::Settle,
                    Err(error),
                ) => {
                    self.note(error);
                    self.job.fault = error;
                    Phase::Reset
                }
                (Phase::Reset, Ok(())) => Phase::Stop,
                (Phase::Stop, _) => Phase::ResetAgain,
                (Phase::ResetAgain, Ok(())) => Phase::Forget,
                (Phase::Forget, _) => Phase::Rest,
                (Phase::Rest, Ok(())) if self.job.attempt < ATTEMPTS => {
                    self.job.attempt += 1;
                    Phase::Count
                }
                (Phase::Reset | Phase::ResetAgain | Phase::Rest, _) => {
                    return Poll::Ready(Err(self.job.fault));
                }
            };
            self.enter(next);
        }
    }
}
