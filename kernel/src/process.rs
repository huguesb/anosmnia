//! Processes, the scheduler and system calls.
//!
//! The kernel is a single event loop on the first core. It runs with interrupts
//! masked on one stack: every entry from user mode does a bounded amount of
//! work, then `Kernel::schedule` picks who runs next. There is no nesting and
//! no blocking inside the kernel, hence no locks either.

use crate::mem::Space;
use crate::net::Host;
use crate::platform;
use crate::queue::Queue;
use crate::services::{Port, QUEUES, SERVICES, Service};
use abi::image::STACK_TOP;
use abi::{Error, MAX_LOG, MAX_RUN_MS, sys};
use arch_armv7::{cpu, mmu};

/// Budgets are granted anew at this interval.
const PERIOD_US: u64 = 100_000;
/// Longest time a process runs before the scheduler looks again.
const SLICE_US: u64 = 2_000;
const FIRST_RESTART_MS: u64 = 100;
const LAST_RESTART_MS: u64 = 30_000;
/// Running this long makes earlier failures irrelevant.
const STABLE_US: u64 = 60_000_000;
/// A ready process that has not run for this long means the scheduler is broken.
const STARVED_US: u64 = 5_000_000;
/// Memory cleared per round, so that a restart does not hold up others.
const CLEAR_STEP: usize = 64 << 10;
const LOG_BURST: u32 = 4096;
const LOG_PER_PERIOD: u32 = 1024 * PERIOD_US as u32 / 1_000_000;

/// CPSR for user mode: ARM state, FIQ masked, interrupts enabled.
const USER_CPSR: u32 = 0x50;

/// The registers of a user program, in the order boot.s saves them.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Frame {
    pub r: [u32; 13],
    pub sp: u32,
    pub lr: u32,
    pub pc: u32,
    pub cpsr: u32,
}

/// Why the kernel was entered; the numbers are used in boot.s.
#[derive(Clone, Copy, Debug)]
pub enum Trap {
    Undefined,
    Call,
    Fetch,
    Data,
    Interrupt,
}

impl Trap {
    pub fn from_vector(kind: u32) -> Self {
        match kind {
            1 => Trap::Undefined,
            2 => Trap::Call,
            3 => Trap::Fetch,
            4 => Trap::Data,
            _ => Trap::Interrupt,
        }
    }
}

enum State {
    /// Memory is cleared up to the given offset.
    Starting(usize),
    Ready,
    /// Waiting for one of the ports in the mask, or for the deadline.
    Waiting(u32, u64),
    /// To be started at the given time.
    Failed(u64),
    /// The image cannot run. Never started.
    Unusable,
}

enum Failure<'a> {
    Exit(&'a [u8]),
    Fault(Trap),
    Hung,
    Forbidden(&'static str),
}

struct Process {
    service: &'static Service,
    /// Address space number, also its tag in the TLB.
    asid: u8,
    space: Option<Space>,
    state: State,
    frame: Frame,
    /// CPU time used in this period.
    used: u32,
    /// CPU time used since the last `wait`.
    run: u32,
    last_ran: u64,
    started: u64,
    /// Failures since it last ran stably.
    failures: u32,
    log_credit: u32,
    log_dropped: u32,
}

impl Process {
    fn new(index: usize, space: Result<Space, &'static str>) -> Self {
        let service = &SERVICES[index];
        if let Err(reason) = space {
            log!("service {} cannot run: {reason}", service.name);
        }
        let space = space.ok();
        Self {
            service,
            asid: index as u8 + 1,
            state: if space.is_some() {
                State::Starting(0)
            } else {
                State::Unusable
            },
            space,
            frame: Frame::default(),
            used: 0,
            run: 0,
            last_ran: 0,
            started: 0,
            failures: 0,
            log_credit: LOG_BURST,
            log_dropped: 0,
        }
    }

    /// Clear the next part of the memory, and become ready after the last.
    fn start_step(&mut self, done: usize, now: u64) {
        let Some(space) = &mut self.space else { return };
        let end = (done + CLEAR_STEP).min(space.ram.len());
        space.ram[done..end].fill(0);
        if end < space.ram.len() {
            self.state = State::Starting(end);
            return;
        }
        space.stack.fill(0);
        space.ram[..space.data.len()].copy_from_slice(space.data);
        let mut r = [0; 13];
        r[0] = (space.ram_base() + space.heap) as u32;
        r[1] = (space.ram.len() - space.heap) as u32;
        r[2] = self.service.arg;
        self.frame = Frame {
            r,
            sp: STACK_TOP as u32,
            lr: 0,
            pc: space.entry as u32,
            cpsr: USER_CPSR,
        };
        self.state = State::Ready;
        self.run = 0;
        self.started = now;
        self.last_ran = now;
    }

    fn fail(&mut self, failure: Failure, now: u64) {
        if now - self.started > STABLE_US {
            self.failures = 0;
        }
        let delay = (FIRST_RESTART_MS << self.failures.min(16)).min(LAST_RESTART_MS);
        self.failures += 1;
        self.state = State::Failed(now + delay * 1000);

        let name = self.service.name;
        let f = &self.frame;
        match failure {
            Failure::Exit(reason) => {
                crate::log::service_line(name, reason);
                log!("service {name} failed: exit");
            }
            Failure::Hung => {
                log!("service {name} failed: hung at pc={:#010x}", f.pc);
            }
            Failure::Forbidden(what) => {
                log!("service {name} failed: forbidden {what}, pc={:#010x}", f.pc);
            }
            Failure::Fault(trap) => {
                log!("service {name} failed: {}", Fault::current(trap, f.pc));
                log!("  pc={:#010x} lr={:#010x} sp={:#010x}", f.pc, f.lr, f.sp);
                // Repeated failures are usually the same one.
                if self.failures <= 2 {
                    log!("  r0-r5  {:08x?}", &f.r[..6]);
                    log!("  r6-r12 {:08x?}", &f.r[6..]);
                }
            }
        }
        log!(
            "service {name} restarts in {delay} ms (failure {})",
            self.failures
        );
    }
}

/// A fault as described by the CPU's fault registers.
pub struct Fault {
    trap: Trap,
    status: u32,
    addr: u32,
}

impl Fault {
    /// Read the registers that belong to `trap`, right after it happened.
    pub fn current(trap: Trap, pc: u32) -> Self {
        let (status, addr) = match trap {
            Trap::Data => (cpu::dfsr(), cpu::dfar()),
            Trap::Fetch => (cpu::ifsr(), cpu::ifar()),
            _ => (0, pc),
        };
        Self { trap, status, addr }
    }

    pub fn addr(&self) -> usize {
        self.addr as usize
    }

    /// An error reported by a device some time after the access. It does not
    /// belong to the code that happens to be running.
    fn is_asynchronous(&self) -> bool {
        matches!(self.trap, Trap::Data) && self.status & 0x40f == 0x406
    }
}

impl core::fmt::Display for Fault {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let action = match self.trap {
            Trap::Undefined => return write!(f, "undefined instruction at {:#010x}", self.addr),
            Trap::Data if self.status & 1 << 11 != 0 => "writing",
            Trap::Data => "reading",
            Trap::Fetch => "executing",
            other => return write!(f, "unexpected {other:?}"),
        };
        let name = mmu::fault_name(self.status);
        write!(f, "{name}, {action} {:#010x}", self.addr)
    }
}

/// What a system call leaves behind.
enum Outcome {
    /// Continue the caller with this in r0.
    Return(u32),
    /// The registers and state are already set.
    Done,
}

pub struct Kernel {
    processes: [Process; SERVICES.len()],
    queues: [Queue; QUEUES.len()],
    net: Host,
    /// The process whose registers are in the CPU.
    current: Option<usize>,
    /// Since when CPU time has not been charged.
    uncharged: u64,
    period_end: u64,
    next_check: u64,
}

impl Kernel {
    pub fn new(
        spaces: [Result<Space, &'static str>; SERVICES.len()],
        queues: [Queue; QUEUES.len()],
        net: Host,
    ) -> Self {
        let mut i = 0;
        let now = platform::now_us();
        Self {
            processes: spaces.map(|space| {
                i += 1;
                Process::new(i - 1, space)
            }),
            queues,
            net,
            current: None,
            uncharged: now,
            period_end: now + PERIOD_US,
            next_check: now,
        }
    }

    /// Handle an entry from user mode. On return, `frame` holds the registers
    /// of whoever runs next.
    pub fn trap(&mut self, frame: &mut Frame, trap: Trap) {
        let current = self.current.expect("trap without a process");
        self.processes[current].frame = *frame;
        match trap {
            Trap::Call => self.call(current),
            Trap::Interrupt => self.interrupts(),
            Trap::Undefined | Trap::Fetch | Trap::Data => {
                let fault = Fault::current(trap, frame.pc);
                if fault.is_asynchronous() {
                    log!("asynchronous external abort, status {:#x}", fault.status);
                } else {
                    let now = platform::now_us();
                    self.processes[current].fail(Failure::Fault(trap), now);
                }
            }
        }
        self.schedule(frame);
    }

    fn interrupts(&mut self) {
        while let Some(taken) = platform::GIC.take() {
            if taken.irq() == platform::TIMER_IRQ {
                platform::timer_stop();
            } else {
                self.net.interrupt(taken.irq());
            }
            platform::GIC.end(taken);
        }
    }

    /// Choose the next process, sleeping while there is none.
    pub fn schedule(&mut self, frame: &mut Frame) {
        loop {
            let now = platform::now_us();
            self.charge(now);
            let event = self.housekeeping(now);
            if let Some(next) = self.pick() {
                let p = &mut self.processes[next];
                let left = u64::from(p.service.cpu_us.saturating_sub(p.used));
                let slice = if left > 0 {
                    left.min(SLICE_US)
                } else {
                    SLICE_US
                };
                platform::timer_start(event.min(now + slice).saturating_sub(now));
                p.last_ran = now;
                *frame = p.frame;
                if self.current != Some(next)
                    && let Some(space) = &p.space
                {
                    // SAFETY: the table was built for this process and the
                    // number belongs to it alone.
                    unsafe { cpu::switch_user(space.table, p.asid) };
                }
                self.current = Some(next);
                #[cfg(feature = "selftest")]
                crate::selftest::run(now);
                return;
            }
            self.current = None;
            if event > now {
                platform::timer_start(event - now);
                cpu::wait_for_interrupt();
            }
            self.interrupts();
        }
    }

    /// Add the time since the last call to the account of the current process.
    /// That includes the kernel's work on its behalf.
    fn charge(&mut self, now: u64) {
        let spent = (now - self.uncharged) as u32;
        self.uncharged = now;
        let Some(p) = self.current.map(|i| &mut self.processes[i]) else {
            return;
        };
        p.used = p.used.saturating_add(spent);
        p.run = p.run.saturating_add(spent);
        if matches!(p.state, State::Ready) && p.run > MAX_RUN_MS * 1000 {
            p.fail(Failure::Hung, now);
        }
    }

    /// Everything that is due now. Returns when to come back at the latest.
    fn housekeeping(&mut self, now: u64) -> u64 {
        if now >= self.period_end {
            self.period_end = now + PERIOD_US;
            for p in &mut self.processes {
                p.used = 0;
                p.log_credit = (p.log_credit + LOG_PER_PERIOD).min(LOG_BURST);
            }
        }
        let mut event = self.period_end;

        event = event.min(self.net.poll(now, &mut self.queues));

        let mut cleared = false;
        for p in &mut self.processes {
            match p.state {
                // One step per round, whoever's turn it is.
                State::Starting(_) if cleared => {}
                State::Starting(done) => {
                    cleared = true;
                    if done == 0 {
                        // What was sent to its previous life is lost.
                        for port in p.service.ports {
                            if let Port::Recv(q) = port {
                                self.queues[*q].clear();
                            }
                        }
                    }
                    p.start_step(done, now);
                    // Leave time for others in between.
                    event = event.min(now + 50);
                }
                State::Waiting(mask, deadline) => {
                    let ready = ready_ports(p.service, &self.queues, mask);
                    if ready != 0 || deadline <= now {
                        p.frame.r[0] = ready;
                        p.state = State::Ready;
                        p.last_ran = now;
                    } else {
                        event = event.min(deadline);
                    }
                }
                State::Failed(until) if until <= now => {
                    p.state = State::Starting(0);
                    event = now;
                }
                State::Failed(until) => event = event.min(until),
                State::Ready | State::Unusable => {}
            }
        }

        if now >= self.next_check {
            self.next_check = now + 1_000_000;
            self.check(now);
        }
        event = event.min(self.next_check);

        #[cfg(feature = "dev")]
        crate::log::watch_console();
        if crate::log::flush() {
            event = event.min(now + 1_000);
        }
        event
    }

    /// Once a second: report drops, and service the watchdog if all is well.
    fn check(&mut self, now: u64) {
        for p in &mut self.processes {
            let dropped = core::mem::take(&mut p.log_dropped);
            if dropped > 0 {
                log!("service {}: {dropped} log lines dropped", p.service.name);
            }
        }
        for (i, q) in self.queues.iter_mut().enumerate() {
            let refused = core::mem::take(&mut q.refused);
            if refused > 0 {
                log!("queue {i}: full, refused {refused} messages");
            }
        }
        let starved = self
            .processes
            .iter()
            .find(|p| matches!(p.state, State::Ready) && now - p.last_ran > STARVED_US);
        if let Some(p) = starved {
            log!(
                "service {} gets no CPU time, watchdog not serviced",
                p.service.name
            );
        } else if !self.net.is_alive() {
            log!("second core is stuck, watchdog not serviced");
        } else {
            platform::watchdog_service();
        }
    }

    /// The ready process that has used the least CPU time in this period, those
    /// within their budget first. A process that wakes up rarely thus runs
    /// before one that is always busy.
    fn pick(&self) -> Option<usize> {
        self.processes
            .iter()
            .enumerate()
            .filter(|(_, p)| matches!(p.state, State::Ready))
            .min_by_key(|(_, p)| (p.used >= p.service.cpu_us, p.used))
            .map(|(i, _)| i)
    }

    fn call(&mut self, current: usize) {
        let now = platform::now_us();
        let p = &mut self.processes[current];
        match system_call(p, &mut self.queues, now) {
            Ok(Outcome::Return(value)) => p.frame.r[0] = value,
            Ok(Outcome::Done) => {}
            Err(what) => p.fail(Failure::Forbidden(what), now),
        }
    }
}

/// Carry out the system call in `p.frame`. An error means that the service did
/// something it has no right to.
fn system_call(
    p: &mut Process,
    queues: &mut [Queue; QUEUES.len()],
    now: u64,
) -> Result<Outcome, &'static str> {
    const BAD_POINTER: &str = "pointer";
    let [a0, a1, a2, a3] = [p.frame.r[0], p.frame.r[1], p.frame.r[2], p.frame.r[3]];
    let space = p.space.as_mut().ok_or("call without memory")?;
    let port = p.service.ports.get(a0 as usize).copied();
    let error = |e: Error| Ok(Outcome::Return(e as i32 as u32));

    match p.frame.r[12] {
        sys::LOG => {
            let len = a1.min(MAX_LOG as u32);
            let text = space.readable(a0, len).ok_or(BAD_POINTER)?;
            // The line's prefix counts too, so that empty lines are not free.
            let cost = len + 32;
            if p.log_credit >= cost {
                p.log_credit -= cost;
                crate::log::service_line(p.service.name, text);
            } else {
                p.log_dropped += 1;
            }
            Ok(Outcome::Return(0))
        }
        sys::NOW => {
            p.frame.r[0] = now as u32;
            p.frame.r[1] = (now >> 32) as u32;
            Ok(Outcome::Done)
        }
        sys::WAIT => {
            let known = p.service.ports.len() as u32;
            if a0.checked_shr(known).unwrap_or(0) != 0 {
                return Err("port");
            }
            // The scheduler checks whether it is ready already.
            p.state = State::Waiting(a0, u64::from(a3) << 32 | u64::from(a2));
            p.run = 0;
            Ok(Outcome::Done)
        }
        sys::SEND => {
            let Some(Port::Send(q)) = port else {
                return Err("port");
            };
            let message = space.readable(a1, a2).ok_or(BAD_POINTER)?;
            match queues[q].push(message) {
                Ok(()) => Ok(Outcome::Return(0)),
                Err(e) => error(e),
            }
        }
        sys::RECV => {
            let Some(Port::Recv(q)) = port else {
                return Err("port");
            };
            let buffer = space.writable(a1, a2).ok_or(BAD_POINTER)?;
            let queue = &mut queues[q];
            let Some(message) = queue.front() else {
                return error(Error::Empty);
            };
            let len = message.len();
            let fits = buffer
                .get_mut(..len)
                .map(|b| b.copy_from_slice(message))
                .is_some();
            queue.pop();
            if fits {
                Ok(Outcome::Return(len as u32))
            } else {
                error(Error::TooLong)
            }
        }
        sys::EXIT => {
            // The text must not be borrowed from the process while it is
            // marked as failed, so it is copied.
            let mut reason = [0; MAX_LOG];
            let len = a1.min(MAX_LOG as u32);
            let text = space.readable(a0, len).ok_or(BAD_POINTER)?;
            reason[..text.len()].copy_from_slice(text);
            p.fail(Failure::Exit(&reason[..len as usize]), now);
            Ok(Outcome::Done)
        }
        sys::REBOOT if p.service.reboot => {
            crate::log::emergency(format_args!("restart requested by {}", p.service.name));
            platform::reset()
        }
        _ => Err("system call"),
    }
}

/// The ports in `mask` that can be used without `Full` or `Empty`.
fn ready_ports(service: &Service, queues: &[Queue; QUEUES.len()], mask: u32) -> u32 {
    let mut ready = 0;
    for (i, port) in service.ports.iter().enumerate() {
        let bit = 1 << i;
        let usable = match *port {
            Port::Recv(q) => !queues[q].is_empty(),
            Port::Send(q) => !queues[q].is_full(),
        };
        if mask & bit != 0 && usable {
            ready |= bit;
        }
    }
    ready
}
