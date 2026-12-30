//! Processes, the scheduler and system calls.
//!
//! The kernel is a single event loop on the first core. It runs with interrupts
//! masked on one stack: every entry from user mode does a bounded amount of
//! work, then `Kernel::schedule` picks who runs next. There is no nesting and
//! no blocking inside the kernel, hence no locks either.

use crate::config::Store;
use crate::mem::Space;
use crate::net::Host;
use crate::platform;
use crate::queue::Queue;
use crate::random::{self, Seeder};
use crate::services::{Port, QUEUES, SERVICES, Service, TURN_US};
use crate::storage::{Keeper, Key, Well};
use abi::image::STACK_TOP;
use abi::time::Clock;
use abi::{
    ConfigChange, Error, Lease, MAX_LOG, MAX_RANDOM, REASON_LEN, ServiceState, ServiceStatus,
    Uplink, sys,
};
use arch_armv7::{cpu, mmu};
use core::fmt::Write;
use storage::Area;
use storage::keyring::Kind;

/// The most CPU time between two waits. The tests have services that hang, and
/// use much less so that they can run often.
const MAX_RUN_US: u32 = if cfg!(feature = "selftest") {
    200_000
} else {
    abi::MAX_RUN_MS * 1000
};
/// Budgets are granted anew at this interval.
const PERIOD_US: u64 = 100_000;
/// Most that a system call costs its caller for the housekeeping it leads to.
/// The rest is work that happened to be due, such as a batch of frames.
const CALL_US: u64 = 20;
const FIRST_RESTART_MS: u64 = 100;
const LAST_RESTART_MS: u64 = 30_000;
/// Running this long makes earlier failures irrelevant.
const STABLE_US: u64 = 60_000_000;
/// A ready process that has not run for this long means the scheduler is broken.
const STARVED_US: u64 = 5_000_000;
/// With this many failures, the saved state may be the reason.
const DISCARD_AFTER: u32 = 3;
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

/// Text about the last failure; what does not fit is cut off.
struct Reason([u8; REASON_LEN], usize);

impl Reason {
    fn as_str(&self) -> &str {
        str::from_utf8(&self.0[..self.1]).unwrap_or("?")
    }
}

impl Write for Reason {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes().take(REASON_LEN - self.1) {
            // It may come from the service.
            self.0[self.1] = if matches!(b, b' '..=b'~') { b } else { b'?' };
            self.1 += 1;
        }
        Ok(())
    }
}

struct Process {
    service: &'static Service,
    /// Address space number, also its tag in the TLB.
    asid: u8,
    space: Option<Space>,
    state: State,
    /// Whether its next wait ends at once, because something has changed since it last looked.
    woken: bool,
    frame: Frame,
    /// CPU time used in this period.
    used: u32,
    /// CPU time used since boot.
    used_ever: u64,
    /// CPU time used since the last `wait`.
    run: u32,
    /// The most of that since somebody asked on the console.
    #[cfg(feature = "dev")]
    longest: u32,
    /// Place in the line of ready processes; the lowest number is first.
    ticket: u64,
    /// CPU time used since it got its ticket.
    turn: u32,
    last_ran: u64,
    started: u64,
    /// Failures since it last ran stably.
    failures: u32,
    failures_ever: u32,
    log_credit: u32,
    log_dropped: u32,
    published: u32,
    counts: [u32; abi::COUNTS],
    reason: Reason,
    /// What the service wants to find after a restart, and its length.
    saved: (&'static mut [u8], usize),
    /// It is kept, but the service does not get it, because it may be the reason for the
    /// failures.
    withheld: bool,
    /// Whether that still has to be handed to the storage.
    unstored: bool,
    #[cfg(feature = "dev")]
    busy: Option<Busy>,
}

/// What a service got that a command on the console keeps busy.
#[cfg(feature = "dev")]
struct Busy {
    /// Whole periods. The one in which it began is not one.
    periods: Option<u32>,
    /// The least CPU time it had in one.
    least_us: u64,
    /// All that it had used when this period began. Not the count that the budget goes by,
    /// which would hide a fault in that.
    before_us: u64,
}

impl Process {
    fn new(
        index: usize,
        space: Result<Space, &'static str>,
        saved: &'static mut [u8],
        keeper: &Keeper,
    ) -> Self {
        let service = &SERVICES[index];
        // From before the router was restarted.
        let stored = service.stored.map_or(&[][..], |area| keeper.saved(area));
        let len = saved.get_mut(..stored.len()).map_or(0, |to| {
            to.copy_from_slice(stored);
            stored.len()
        });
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
            woken: false,
            frame: Frame::default(),
            used: 0,
            used_ever: 0,
            run: 0,
            #[cfg(feature = "dev")]
            longest: 0,
            ticket: 0,
            turn: 0,
            last_ran: 0,
            started: 0,
            failures: 0,
            failures_ever: 0,
            log_credit: LOG_BURST,
            log_dropped: 0,
            published: 0,
            counts: [0; abi::COUNTS],
            reason: Reason([0; REASON_LEN], 0),
            saved: (saved, len),
            withheld: false,
            unstored: false,
            #[cfg(feature = "dev")]
            busy: None,
        }
    }

    /// Go to the end of the line.
    fn queue_up(&mut self, tickets: &mut u64) {
        *tickets += 1;
        self.ticket = *tickets;
        self.turn = 0;
    }

    fn status(&self, now: u64) -> ServiceStatus {
        let mut name = [0; 16];
        name.iter_mut()
            .zip(self.service.name.bytes())
            .for_each(|(to, b)| *to = b);
        ServiceStatus {
            name,
            state: match self.state {
                State::Failed(_) => ServiceState::Failed,
                State::Unusable => ServiceState::Unusable,
                _ => ServiceState::Running,
            },
            failures: self.failures_ever,
            running_secs: ((now - self.started) / 1_000_000) as u32,
            published: self.published,
            reason: self.reason.0,
            cpu_us: self.used_ever,
            memory: (self.service.ram + self.service.stack) as u32,
            counts: self.counts,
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
        #[cfg(feature = "dev")]
        {
            self.busy = None;
        }
        self.state = State::Ready;
        self.counts = [0; abi::COUNTS];
        self.run = 0;
        self.started = now;
        self.last_ran = now;
    }

    /// Send it to a loop without an end, until it counts as hung.
    #[cfg(feature = "dev")]
    fn keep_busy(&mut self) {
        let running = matches!(self.state, State::Ready | State::Waiting(..));
        if let (true, Some(space)) = (running, &self.space) {
            self.frame.pc = space.entry as u32 + abi::BUSY_LOOP;
            self.state = State::Ready;
            self.busy = Some(Busy {
                periods: None,
                least_us: u64::MAX,
                before_us: 0,
            });
        }
    }

    fn fail(&mut self, failure: Failure, now: u64) {
        #[cfg(feature = "dev")]
        if let Some(busy) = self.busy.take() {
            log!(
                "service {} was busy: at least {} of {} us in each of {} periods",
                self.service.name,
                busy.least_us,
                self.service.cpu_us,
                busy.periods.unwrap_or(0)
            );
        }
        if now - self.started > STABLE_US {
            self.failures = 0;
            self.withheld = false;
        }
        let delay = (FIRST_RESTART_MS << self.failures.min(16)).min(LAST_RESTART_MS);
        self.failures += 1;
        self.failures_ever = self.failures_ever.wrapping_add(1);
        self.published = 0;
        // The state may be the reason. The time mark cannot be, and without it
        // the tunnels would not come up.
        if self.failures >= DISCARD_AFTER {
            match self.service.stored {
                Some(Area::TimeMark) => {}
                // Whoever can make the service fail must not get rid of the leases that way.
                // If it fails without them too, they are not the reason.
                Some(Area::Leases) => self.withheld = !self.withheld,
                _ => self.saved.1 = 0,
            }
        }
        self.state = State::Failed(now + delay * 1000);

        let name = self.service.name;
        let pc = self.frame.pc;
        self.reason = Reason([0; REASON_LEN], 0);
        let _ = match failure {
            Failure::Exit(reason) => {
                crate::log::service_line(name, reason);
                log!("service {name} failed: exit");
                let text = str::from_utf8(reason).unwrap_or("exit");
                self.reason.write_str(text)
            }
            Failure::Hung => write!(self.reason, "hung at pc={pc:#010x}"),
            Failure::Forbidden(what) => write!(self.reason, "forbidden {what}, pc={pc:#010x}"),
            Failure::Fault(trap) => {
                // No other registers: they could hold keys.
                let fault = Fault::current(trap, pc);
                write!(self.reason, "{fault}, pc={pc:#010x}")
            }
        };
        if !matches!(failure, Failure::Exit(_)) {
            log!("service {name} failed: {}", self.reason.as_str());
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
    store: Store,
    seeder: Seeder,
    keeper: Keeper,
    /// The time of day. It outlives its service.
    clock: Option<Clock>,
    /// The process whose registers are in the CPU.
    current: Option<usize>,
    /// Whether that process entered the kernel by a system call.
    called: bool,
    /// Since when CPU time has not been charged.
    uncharged: u64,
    period_end: u64,
    next_check: u64,
    /// Number of the last ticket handed out.
    tickets: u64,
}

impl Kernel {
    pub fn new(
        spaces: [Result<Space, &'static str>; SERVICES.len()],
        mut saved: &'static mut [u8],
        queues: [Queue; QUEUES.len()],
        mut net: Host,
        store: Store,
        seeder: Seeder,
        mut keeper: Keeper,
    ) -> Self {
        keeper.use_tunnel_key(store.own_key(Key::Tunnel));
        net.set_leases(dhcp::server::saved_leases(keeper.saved(Area::Leases)));
        let mut i = 0;
        let now = platform::now_us();
        Self {
            processes: spaces.map(|space| {
                i += 1;
                let saved = saved.split_off_mut(..SERVICES[i - 1].saved);
                Process::new(
                    i - 1,
                    space,
                    saved.expect("sized for all services"),
                    &keeper,
                )
            }),
            queues,
            net,
            store,
            seeder,
            keeper,
            clock: None,
            current: None,
            called: false,
            uncharged: now,
            period_end: now + PERIOD_US,
            next_check: now,
            tickets: 0,
        }
    }

    /// Handle an entry from user mode. On return, `frame` holds the registers
    /// of whoever runs next.
    pub fn trap(&mut self, frame: &mut Frame, trap: Trap) {
        if matches!(trap, Trap::Call) && frame.r[12] == sys::NOW {
            // Services ask often, and nothing else can come of it. The timer still runs, and
            // what is due waits for it as if the service had not called. The time that this
            // takes is charged with the rest of the service's turn.
            let now = platform::now_us();
            (frame.r[0], frame.r[1]) = (now as u32, (now >> 32) as u32);
            return;
        }
        self.called = matches!(trap, Trap::Call);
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
                // Turns the line off, so this loop ends even if one is stuck.
                self.net.interrupt(taken.irq());
            }
            platform::GIC.end(taken);
        }
    }

    /// Choose the next process, sleeping while there is none.
    pub fn schedule(&mut self, frame: &mut Frame) {
        loop {
            let start = platform::now_us();
            self.charge(start - self.uncharged);
            let event = self.housekeeping(start);
            // Housekeeping is the kernel's own time, except for what a system
            // call causes. Else calls would be a way around the budget.
            let now = platform::now_us();
            if core::mem::take(&mut self.called) {
                self.charge((now - start).min(CALL_US));
            }
            self.uncharged = now;
            if let Some(next) = self.pick() {
                let p = &mut self.processes[next];
                let turn = TURN_US.saturating_sub(p.turn);
                let left = match p.service.cpu_us.saturating_sub(p.used) {
                    0 => turn,
                    budget => budget.min(turn),
                };
                let end = event.min(now + u64::from(left));
                platform::timer_start(end.saturating_sub(now));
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
                self.net.idle(now);
            }
            self.interrupts();
        }
    }

    /// Add CPU time to the account of the current process.
    fn charge(&mut self, spent: u64) {
        let Some(p) = self.current.map(|i| &mut self.processes[i]) else {
            return;
        };
        p.used_ever += spent;
        let spent = u32::try_from(spent).unwrap_or(u32::MAX);
        p.used = p.used.saturating_add(spent);
        p.run = p.run.saturating_add(spent);
        #[cfg(feature = "dev")]
        {
            p.longest = p.longest.max(p.run);
        }
        p.turn = p.turn.saturating_add(spent);
        if p.turn >= TURN_US {
            p.queue_up(&mut self.tickets);
        }
    }

    /// Everything that is due now. Returns when to come back at the latest.
    fn housekeeping(&mut self, now: u64) -> u64 {
        if now >= self.period_end {
            self.period_end = now + PERIOD_US;
            for p in &mut self.processes {
                #[cfg(feature = "dev")]
                if let Some(busy) = &mut p.busy {
                    if busy.periods.is_some() {
                        busy.least_us = busy.least_us.min(p.used_ever - busy.before_us);
                    }
                    busy.before_us = p.used_ever;
                    busy.periods = Some(busy.periods.map_or(0, |n| n + 1));
                }
                p.used = 0;
                p.log_credit = (p.log_credit + LOG_PER_PERIOD).min(LOG_BURST);
            }
        }
        let mut event = self.period_end;

        if self.seeder.next <= now && self.seeder.poll(now) {
            self.net.randomness_ready();
        }
        event = event.min(self.seeder.next);
        event = event.min(self.net.poll(now, &mut self.queues));
        if self.net.wan_link_changed() {
            // The DHCP client would otherwise notice only at its next look.
            self.wake(|s| s.lease || s.uplink);
        }

        let mut cleared = false;
        for p in &mut self.processes {
            match p.state {
                // One step per round, whoever's turn it is.
                State::Starting(_) if cleared => {}
                State::Starting(done) => {
                    cleared = true;
                    if done == 0 {
                        // What was sent to its previous life is lost. What that
                        // life sent stays: it belongs to the receivers.
                        for port in p.service.ports {
                            if let Port::Recv(q) = port {
                                self.queues[*q].clear();
                            }
                        }
                    }
                    p.start_step(done, now);
                    p.queue_up(&mut self.tickets);
                    // Leave time for others in between.
                    event = event.min(now + 50);
                }
                State::Waiting(mask, deadline) => {
                    let ready = ready_ports(p.service, &self.queues, mask);
                    if ready != 0 || deadline <= now {
                        p.frame.r[0] = ready;
                        p.state = State::Ready;
                        p.last_ran = now;
                        p.queue_up(&mut self.tickets);
                    } else {
                        event = event.min(deadline);
                    }
                }
                State::Failed(until) if until <= now => {
                    p.state = State::Starting(0);
                    event = now;
                }
                State::Failed(until) => event = event.min(until),
                State::Ready if p.run > MAX_RUN_US => {
                    p.fail(Failure::Hung, now);
                    event = now;
                }
                State::Ready | State::Unusable => {}
            }
        }

        // One failure does not end the trial of a config, and does not make it longer.
        let gone = |p: &Process| match p.state {
            State::Failed(_) => p.service.admin && p.failures >= DISCARD_AFTER,
            State::Unusable => p.service.admin,
            _ => false,
        };
        let on_trial = self.store.is_on_trial();
        if on_trial && (self.store.is_overdue(now) || self.processes.iter().any(gone)) {
            log!("config: nobody has ended the trial");
            self.store.restore(&mut self.net, &mut self.keeper);
        }
        if self.store.take_changed() {
            // Going back may have cost the WAN's address. The DHCP client has to ask
            // for another.
            let lost = self.net.status().lease.is_none();
            for p in &mut self.processes {
                // The one for IPv6 may have to begin or to stop.
                let affected = p.service.configured || p.service.lease && lost || p.service.uplink;
                if affected && !matches!(p.state, State::Unusable) {
                    p.published = 0;
                    p.state = State::Starting(0);
                }
            }
            self.keeper.lists().touch();
            self.keeper.use_tunnel_key(self.store.own_key(Key::Tunnel));
            event = now;
        }
        for p in &mut self.processes {
            if p.unstored
                && let Some(area) = p.service.stored
            {
                p.unstored = !self.keeper.save(area, &p.saved.0[..p.saved.1]);
            }
        }
        self.store.settle(&mut self.keeper);
        event = event.min(self.keeper.poll(now));
        if self.keeper.lists().is_stale() {
            let wanted = self.store.blocked_categories();
            if self.keeper.lists().refresh(wanted, now) {
                self.net.lists_changed();
            }
        }

        if now >= self.next_check {
            self.next_check = now + 1_000_000;
            self.check(now);
        }
        event = event.min(self.next_check);

        #[cfg(feature = "dev")]
        if crate::log::watch_console(|line| {
            if line == "reboot" {
                self.keeper
                    .restart(format_args!("requested on the console"));
            }
            if line == "cut" {
                platform::reset(); // as sudden as a loss of power
            }
            if line == "time lists" {
                self.keeper.lists().measure();
            }
            if line == "hang" {
                log!("hanging in the next packet for a tunnel");
                while crate::log::flush() {} // nothing prints it afterwards
                crate::net::HANG_IN_JOB.store(true, core::sync::atomic::Ordering::Relaxed);
            }
            let relaxed = core::sync::atomic::Ordering::Relaxed;
            if line == "pause" {
                crate::net::PAUSE.store(true, relaxed);
            }
            if line == "watch" {
                log!("watching the ports");
                crate::net::WATCH_PORTS.store(true, relaxed);
            }
            // For a network without time servers.
            if let Some(Ok(seconds)) = line.strip_prefix("clock ").map(str::parse::<u32>) {
                let started_us = (u64::from(seconds) * 1_000_000).saturating_sub(now);
                self.clock = Some(Clock {
                    started_us,
                    error_us: 1_000_000,
                    set_us: now,
                    // Not from servers: the LAN does not get it.
                    stratum: 0,
                    reference: [0; 4],
                });
                log!("the clock is set");
            }
            for p in &mut self.processes {
                match line.strip_suffix(p.service.name) {
                    Some("usage ") => log!(
                        "service {} used {} us, at most {} us without a wait, and counts {:?}",
                        p.service.name,
                        p.used_ever,
                        core::mem::take(&mut p.longest),
                        p.counts
                    ),
                    Some("stop ") => p.fail(Failure::Exit(b"stopped on the console"), now),
                    Some("busy ") => p.keep_busy(),
                    _ => {}
                }
                if line == "busy" {
                    p.keep_busy(); // all of them
                }
                if line == "stacks"
                    && let Some(space) = &p.space
                {
                    // It was all zeros at the start.
                    let free = space.stack.iter().take_while(|b| **b == 0).count();
                    let (all, name) = (space.stack.len(), p.service.name);
                    log!("stack of {name}: {free} of {all} never used");
                }
            }
            self.keeper.command(line);
        }) {
            event = event.min(now + 1_000); // there may be more
        }
        if crate::log::flush() {
            event = event.min(now + 1_000);
        }
        event
    }

    /// Once a second: report drops, and service the watchdog if all is well.
    fn check(&mut self, now: u64) {
        let fails = |p: &Process| matches!(p.state, State::Failed(_) | State::Unusable);
        let mut admin = self.processes.iter().filter(|p| p.service.admin);
        let well = Well {
            all: !self.processes.iter().any(fails),
            admin: !admin.any(fails),
        };
        self.keeper.check(now, well);
        self.keeper.lists().touch(); // the time of a category may be over
        if self.keeper.look_after_blocks(now) {
            self.net.set_blocked(self.keeper.blocks());
        }
        let blocks = self.keeper.blocks();
        self.net.look_after_hosts(now, blocks, &mut self.queues);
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

    /// The ready process that is first in line, those within their budget before
    /// all others. A process keeps its place until it has had its turn or waits,
    /// so when one wakes up, each of the others runs for at most one turn before
    /// it. Being interrupted does not cost a process its place, or others could
    /// cut its turns short by waking up often.
    fn pick(&self) -> Option<usize> {
        self.processes
            .iter()
            .enumerate()
            .filter(|(_, p)| matches!(p.state, State::Ready))
            .min_by_key(|(_, p)| (p.used >= p.service.cpu_us, p.ticket))
            .map(|(i, _)| i)
    }

    fn call(&mut self, current: usize) {
        let now = platform::now_us();
        let frame = &self.processes[current].frame;
        let number = frame.r[12];
        let status = match number {
            sys::SERVICE => self.processes.get(frame.r[0] as usize),
            _ => None,
        };
        let status = status.map(|p| p.status(now));
        let p = &mut self.processes[current];
        match system_call(
            p,
            &mut self.queues,
            &mut self.net,
            &mut self.store,
            &mut self.keeper,
            &mut self.clock,
            status,
            now,
        ) {
            Ok(Outcome::Return(value)) => p.frame.r[0] = value,
            Ok(Outcome::Done) => {}
            Err(what) => p.fail(Failure::Forbidden(what), now),
        }
        if matches!(number, sys::SET_LEASE | sys::SET_UPLINK | sys::SET_CLOCK) {
            // Handshakes depend on all of them, and should not have to wait for the next look.
            self.wake(|s| s.tunnel);
        }
    }

    /// End the waits of the services that are picked, now or at their next one.
    fn wake(&mut self, which: impl Fn(&Service) -> bool) {
        for p in self.processes.iter_mut().filter(|p| which(p.service)) {
            match &mut p.state {
                State::Waiting(_, deadline) => *deadline = 0,
                // It may have looked just before.
                _ => p.woken = true,
            }
        }
    }
}

/// Carry out the system call in `p.frame`. An error means that the service did
/// something it has no right to.
#[allow(clippy::too_many_arguments)]
fn system_call(
    p: &mut Process,
    queues: &mut [Queue; QUEUES.len()],
    net: &mut Host,
    store: &mut Store,
    keeper: &mut Keeper,
    clock: &mut Option<Clock>,
    status: Option<ServiceStatus>,
    now: u64,
) -> Result<Outcome, &'static str> {
    const BAD_POINTER: &str = "pointer";
    let [a0, a1, a2, a3] = [p.frame.r[0], p.frame.r[1], p.frame.r[2], p.frame.r[3]];
    let space = p.space.as_mut().ok_or("call without memory")?;
    let port = p.service.ports.get(a0 as usize).copied();
    let error = |e: Error| Ok(Outcome::Return(e as i32 as u32));
    let done = |result: Result<(), Error>| {
        let code = result.map_or_else(|e| e as i32 as u32, |()| 0);
        Ok(Outcome::Return(code))
    };

    let number = p.frame.r[12];
    match number {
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
        sys::WAIT => {
            let known = p.service.ports.len() as u32;
            if a0.checked_shr(known).unwrap_or(0) != 0 {
                return Err("port");
            }
            // The scheduler checks whether it is ready already.
            let deadline = match core::mem::take(&mut p.woken) {
                true => 0,
                false => u64::from(a3) << 32 | u64::from(a2),
            };
            p.state = State::Waiting(a0, deadline);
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
            keeper.restart(format_args!("requested by {}", p.service.name))
        }
        sys::RANDOM => {
            if a1 > MAX_RANDOM as u32 {
                return Err("length");
            }
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            done(random::fill(out).then_some(()).ok_or(Error::Unavailable))
        }
        sys::SET_LEASE if p.service.lease => {
            let lease = match a0 {
                0 => None,
                _ => {
                    let bytes = space.readable(a0, a1).ok_or(BAD_POINTER)?;
                    Some(Lease::decode(bytes.try_into().map_err(|_| "length")?))
                }
            };
            done(net.set_lease(lease))
        }
        sys::SET_UPLINK if p.service.uplink => {
            let bytes = space.readable(a0, a1).ok_or(BAD_POINTER)?;
            let uplink = Uplink::decode(bytes.try_into().map_err(|_| "length")?);
            done(net.set_uplink(uplink))
        }
        sys::SET_CLOCK if p.service.clock => {
            let bytes = space.readable(a0, a1).ok_or(BAD_POINTER)?;
            let new = Clock::decode(bytes.try_into().map_err(|_| "length")?);
            if !new.is_plausible(now) {
                return error(Error::Refused);
            }
            *clock = Some(new);
            Ok(Outcome::Return(0))
        }
        sys::CLOCK => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            let out: &mut [u8; abi::time::CLOCK_LEN] = out.try_into().map_err(|_| "length")?;
            done(clock.map(|c| *out = c.encode()).ok_or(Error::Empty))
        }
        sys::NETWORK => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            let status = net.status().encode();
            let out: &mut [u8; abi::NETWORK_LEN] = out.try_into().map_err(|_| "length")?;
            *out = status;
            Ok(Outcome::Return(0))
        }
        sys::SERVICE => {
            let out = space.writable(a1, a2).ok_or(BAD_POINTER)?;
            let out: &mut [u8; abi::SERVICE_LEN] = out.try_into().map_err(|_| "length")?;
            let status = status.map(|s| *out = s.encode());
            done(status.ok_or(Error::Empty))
        }
        sys::PUBLISH => {
            p.published = a0;
            Ok(Outcome::Return(0))
        }
        sys::COUNT => {
            let bytes = space.readable(a0, a1).ok_or(BAD_POINTER)?;
            let numbers: &[[u8; 4]; abi::COUNTS] = match bytes.as_chunks() {
                (numbers, []) => numbers.try_into().map_err(|_| "length")?,
                _ => return Err("length"),
            };
            p.counts = numbers.map(u32::from_le_bytes);
            Ok(Outcome::Return(0))
        }
        sys::SAVE => {
            let state = space.readable(a0, a1).ok_or(BAD_POINTER)?;
            if p.withheld && now - p.started <= STABLE_US {
                // What it has now does not replace the rest before it runs stably.
                net.set_leases(dhcp::server::saved_leases(state));
                return Ok(Outcome::Return(0));
            }
            p.withheld = false;
            let (room, len) = &mut p.saved;
            let is_new = *state != room[..*len];
            let to = room.get_mut(..state.len()).ok_or("length")?;
            to.copy_from_slice(state);
            *len = state.len();
            p.unstored |= is_new;
            if is_new && p.service.stored == Some(Area::Leases) {
                net.set_leases(dhcp::server::saved_leases(state));
            }
            let safe = p.service.stored.is_none_or(|a| keeper.is_safe(a, state));
            Ok(Outcome::Return(safe.into()))
        }
        sys::SAVED => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            let len = if p.withheld { 0 } else { p.saved.1 };
            copy_out(&p.saved.0[..len], out)
        }
        sys::REMEMBER if p.service.tunnel => {
            let addresses = space.readable(a0, a1).ok_or(BAD_POINTER)?;
            let taken = keeper.save(Area::Addresses, addresses);
            Ok(Outcome::Return(taken.into()))
        }
        sys::REMEMBERED if p.service.tunnel => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            // They may be the reason why the service fails.
            let trusted = p.failures < DISCARD_AFTER;
            copy_out(
                if trusted {
                    keeper.saved(Area::Addresses)
                } else {
                    &[]
                },
                out,
            )
        }
        sys::TUNNEL_COMMAND if p.service.tunnel => {
            let command = space.readable(a0, a1).ok_or(BAD_POINTER)?;
            done(net.tunnel_command(now, command))
        }
        sys::TUNNEL_REPORT if p.service.tunnel || p.service.admin || p.service.watch => {
            let out = space.writable(a1, a2).ok_or(BAD_POINTER)?;
            let out: &mut [u8; wg::REPORT_LEN] = out.try_into().map_err(|_| "length")?;
            let report = net.tunnel_report(now, a0).map(|r| *out = r);
            done(report.ok_or(Error::Empty))
        }
        sys::CONFIG => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            copy_out(store.running(), out)
        }
        sys::STAGE_CONFIG if p.service.admin => {
            let part = space.readable(a1, a2).ok_or(BAD_POINTER)?;
            done(store.stage(a0 as usize, part))
        }
        sys::CHANGE_CONFIG if p.service.admin => done(match a0 {
            n if n == ConfigChange::Run as u32 => store.run(a1 as usize, a2, now, net, keeper),
            n if n == ConfigChange::Keep as u32 => store.keep(keeper),
            _ => {
                store.restore(net, keeper);
                Ok(())
            }
        }),
        sys::SYSTEM => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            let out: &mut [u8; abi::SYSTEM_LEN] = out.try_into().map_err(|_| "length")?;
            let system = abi::System {
                config_on_trial: store.is_on_trial(),
                config_is_older_form: store.is_older_form(),
                ..keeper.system()
            };
            *out = system.encode();
            Ok(Outcome::Return(0))
        }
        sys::UPDATE if p.service.admin => {
            let data = space.readable(a1, a2).ok_or(BAD_POINTER)?;
            let (answer, taken) = keeper.update(a0, data);
            p.frame.r[0] = answer as u32;
            p.frame.r[1] = taken as u32;
            Ok(Outcome::Done)
        }
        sys::KEY if let Some(which) = p.service.key => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            let out: &mut [u8; 32] = out.try_into().map_err(|_| "length")?;
            let name = store.own_key(which);
            done(keeper.key(which, name.as_ref()).map(|key| *out = *key))
        }
        sys::PRESHARED_KEY if p.service.tunnel => {
            let name = space.readable(a0, a1).ok_or(BAD_POINTER)?;
            let key = keeper.secret(Kind::Preshared, name);
            let out = space.writable(a2, a3).ok_or(BAD_POINTER)?;
            (out.len() == Kind::Preshared.secret())
                .then_some(())
                .ok_or("length")?;
            done(key.map(|key| out.copy_from_slice(key)))
        }
        // The service has no say in which one it gets.
        sys::LOGIN if p.service.login => {
            let name = store.login().ok_or(Error::Empty);
            let login = name.and_then(|name| keeper.secret(Kind::Login, name.as_bytes()));
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            (out.len() == Kind::Login.secret())
                .then_some(())
                .ok_or("length")?;
            done(login.map(|login| out.copy_from_slice(login)))
        }
        sys::PRESHARED_NAMES | sys::LOGIN_NAMES | sys::TUNNEL_KEY_NAMES | sys::ROUTER_KEY_NAMES
            if p.service.admin =>
        {
            let kind = match number {
                sys::PRESHARED_NAMES => Kind::Preshared,
                sys::LOGIN_NAMES => Kind::Login,
                sys::TUNNEL_KEY_NAMES => Kind::Tunnel,
                _ => Kind::Router,
            };
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            let out: &mut [u8; abi::SECRET_NAMES_LEN] = out.try_into().map_err(|_| "length")?;
            *out = keeper.secret_names(kind).encode();
            Ok(Outcome::Return(0))
        }
        sys::CHANGE_PRESHARED
        | sys::CHANGE_LOGIN
        | sys::CHANGE_TUNNEL_KEY
        | sys::CHANGE_ROUTER_KEY
            if p.service.admin =>
        {
            let kind = match number {
                sys::CHANGE_PRESHARED => Kind::Preshared,
                sys::CHANGE_LOGIN => Kind::Login,
                sys::CHANGE_TUNNEL_KEY => Kind::Tunnel,
                _ => Kind::Router,
            };
            let name = space.readable(a1, a2).ok_or(BAD_POINTER)?;
            let secret = space.readable(a3, kind.secret() as u32);
            let secret = secret.ok_or(BAD_POINTER)?;
            let answer = keeper.change_secret(kind, a0, name, secret, store.uses(kind, name));
            Ok(Outcome::Return(answer as u32))
        }
        sys::COUNTERS if p.service.admin || p.service.watch => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            let bytes = net.counters(keeper.counters()).map(u64::to_le_bytes);
            let bytes = bytes.as_flattened();
            (out.len() == bytes.len()).then_some(()).ok_or("length")?;
            out.copy_from_slice(bytes);
            Ok(Outcome::Return(0))
        }
        sys::HOST if p.service.admin || p.service.watch => {
            let out = space.writable(a1, a2).ok_or(BAD_POINTER)?;
            let out: &mut [u8; hosts::Report::LEN] = out.try_into().map_err(|_| "length")?;
            let report = net.host(a0 as usize).map(|r| *out = r.encode());
            done(report.ok_or(Error::Empty))
        }
        sys::BLOCKS if p.service.admin => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            copy_out(&keeper.blocks().encode(), out)
        }
        sys::CHANGE_BLOCK if p.service.admin => {
            let command = space.readable(a0, a1).ok_or(BAD_POINTER)?;
            let command = hosts::Command::decode(command);
            let own = |b: &hosts::Block| net.is_own(b.mac);
            done(match command {
                Some(hosts::Command::Block(b)) if own(&b) => Err(Error::Refused),
                Some(command) => keeper.change_block(command).map(|()| {
                    net.set_blocked(keeper.blocks());
                }),
                None => Err(Error::Refused),
            })
        }
        sys::BLOCKS_STORED if p.service.admin => done(keeper.blocks_stored()),
        sys::LISTED if p.service.names || p.service.admin => {
            let value = space.readable(a1, a2).ok_or(BAD_POINTER)?;
            let (all, blocked) = keeper.lists().look_up(a0, value)?;
            Ok(Outcome::Return(u32::from_le_bytes([all, blocked, 0, 0])))
        }
        sys::LISTS if p.service.admin || p.service.watch => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            let out: &mut [u8; abi::LISTS_LEN] = out.try_into().map_err(|_| "length")?;
            *out = keeper
                .lists_status(store.blocked_categories(), now)
                .encode();
            Ok(Outcome::Return(0))
        }
        sys::CHANGE_LISTS if p.service.admin => {
            let data = space.readable(a1, a2).ok_or(BAD_POINTER)?;
            let answer = keeper.change_lists(a0, data, now);
            Ok(Outcome::Return((answer as u8).into()))
        }
        sys::SWITCH_LISTS if p.service.admin => done(keeper.lists().switch(a0, a1, now)),
        sys::READ_LOG if p.service.admin => {
            let out = space.writable(a0, a1).ok_or(BAD_POINTER)?;
            Ok(Outcome::Return(crate::log::copy(out) as u32))
        }
        _ => Err("system call"),
    }
}

/// For calls that return bytes: their number, or what is wrong.
fn copy_out(from: &[u8], out: &mut [u8]) -> Result<Outcome, &'static str> {
    let value = match out.get_mut(..from.len()) {
        _ if from.is_empty() => Error::Empty as i32,
        Some(out) => {
            out.copy_from_slice(from);
            from.len() as i32
        }
        None => Error::TooLong as i32,
    };
    Ok(Outcome::Return(value as u32))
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
