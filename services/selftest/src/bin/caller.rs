//! Makes system calls that it may make, with any arguments, as fast as it can. Its
//! pointers are always its own, but at the edge of what that means. So it never fails,
//! and neither does the kernel. Only with the argument 1 it breaks that rule as well.
#![no_std]
#![no_main]

use abi::{Env, sys};
use core::arch::asm;
use hosts::{Block, Command, Text};

abi::entry!(main);

const TEXT: u32 = 0x1_0000;
const STACK_TOP: u32 = abi::image::STACK_TOP as u32;
const PAGE: u32 = 4096;
/// The stack below that is in use. Calls may write to what is under it.
const STACK: u32 = 8 << 10;
/// `wg::REPORT_LEN` and `wg::COMMAND_LEN`.
const REPORT: u32 = 64;
const COMMAND: u32 = 104;

struct Random(u32);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    fn below(&mut self, n: u32) -> u32 {
        (self.next() >> 8) % n.max(1)
    }

    fn pick(&mut self, from: &[u32]) -> u32 {
        from[self.below(from.len() as u32) as usize]
    }
}

fn call(number: u32, args: [u32; 4]) -> (u32, u32) {
    let (a, b);
    // SAFETY: none. The kernel must only touch what these arguments allow, and that is
    // the buffer below or memory that nobody uses.
    unsafe {
        asm!("svc #0", in("r12") number, inout("r0") args[0] => a,
             inout("r1") args[1] => b, in("r2") args[2], in("r3") args[3]);
    }
    (a, b)
}

struct Caller<'m> {
    random: Random,
    buffer: &'m mut [u8],
    /// The end of our memory above the text.
    ram_end: u32,
    wild: bool,
    /// The calls that have worked, a bit for each.
    worked: u64,
}

impl Caller<'_> {
    /// Somewhere to write to.
    fn out(&mut self, len: u32) -> u32 {
        let start = self.buffer.as_ptr() as u32;
        let room = self.buffer.len() as u32 - len;
        match self.random.below(8) {
            // Up to the last byte.
            0 => self.ram_end - len,
            1 if len <= STACK / 4 => STACK_TOP - 2 * STACK,
            2 if len == 0 => self.random.next(),
            _ => start + self.random.below(room + 1),
        }
    }

    /// Something to read, with random contents now and then.
    fn input(&mut self, len: u32) -> u32 {
        match self.random.below(16) {
            0 if len <= PAGE => TEXT,
            1 if len <= STACK / 4 => STACK_TOP - len,
            _ => {
                let at = self.out(len);
                let start = self.buffer.as_ptr() as u32;
                if let Some(from) = at.checked_sub(start)
                    && let Some(part) = self.buffer.get_mut(from as usize..(from + len) as usize)
                {
                    for b in part.iter_mut().take(100) {
                        *b = self.random.next() as u8 & [0xff, 3][usize::from(*b & 1)];
                    }
                }
                at
            }
        }
    }

    /// One of few names of a key, so that some of them exist.
    fn name(&mut self) -> u32 {
        self.buffer[0] = b'a' + self.random.below(6) as u8;
        self.buffer.as_ptr() as u32
    }

    fn len(&mut self) -> u32 {
        let most = self.buffer.len() as u32;
        let n = self.random.below(128);
        self.random.pick(&[
            0, 1, n, 13, 14, 20, 60, 64, 128, 199, 200, 201, 256, 512, 1513, 1514, 1515, 4096, most,
        ])
    }

    fn step(&mut self) {
        let any = self.random.next();
        let small = self.random.below(9);
        let number = self.random.below(sys::SET_UPLINK + 1);
        let len = self.len();
        let args = match number {
            sys::EXIT | sys::REBOOT => return,
            // Only the wild one may, since a lost address restarts who may.
            sys::SET_LEASE | sys::SET_UPLINK if !self.wild => return,
            // It has fewer rights. Those that it lacks would end it at once.
            sys::STAGE_CONFIG
            | sys::CHANGE_CONFIG
            | sys::UPDATE
            | sys::KEY
            | sys::PRESHARED_NAMES
            | sys::CHANGE_PRESHARED
            | sys::LOGIN
            | sys::LOGIN_NAMES
            | sys::CHANGE_LOGIN
            | sys::TUNNEL_KEY_NAMES
            | sys::CHANGE_TUNNEL_KEY
            | sys::ROUTER_KEY_NAMES
            | sys::CHANGE_ROUTER_KEY
            | sys::READ_LOG
            | sys::COUNTERS
            | sys::HOST
            | sys::BLOCKS
            | sys::CHANGE_BLOCK
            | sys::BLOCKS_STORED
            | sys::SET_CLOCK
            | sys::LISTS
            | sys::CHANGE_LISTS
            | sys::SWITCH_LISTS
                if self.wild =>
            {
                return;
            }
            // There is a limit for the log, and we have something to say.
            sys::LOG if !any.is_multiple_of(256) => return,
            sys::WAIT => {
                // Never for long.
                let until = abi::now_us() + u64::from(self.random.below(300));
                [any & 0xff, any, until as u32, (until >> 32) as u32]
            }
            sys::SEND => {
                let len = self.random.pick(&[len, 1514, 60]);
                [4 + small % 4, self.input(len), len, any]
            }
            sys::RECV => [small % 4, self.out(len), len, any],
            sys::RANDOM => [self.out(len.min(256)), len.min(256), any, any],
            sys::SET_LEASE if any & 3 == 0 => [0, any, any, any],
            sys::SET_LEASE => {
                let len = abi::Lease::LEN as u32;
                [self.input(len), len, any, any]
            }
            sys::SET_UPLINK => {
                let len = abi::Uplink::LEN as u32;
                [self.input(len), len, any, any]
            }
            sys::NETWORK => [
                self.out(abi::NETWORK_LEN as u32),
                abi::NETWORK_LEN as u32,
                0,
                0,
            ],
            sys::SERVICE => {
                let n = self.random.pick(&[small, any]);
                [
                    n,
                    self.out(abi::SERVICE_LEN as u32),
                    abi::SERVICE_LEN as u32,
                    any,
                ]
            }
            sys::TUNNEL_COMMAND => {
                let len = self.random.pick(&[len, COMMAND, COMMAND, COMMAND]);
                let at = self.input(len);
                [at, len, any, any]
            }
            sys::TUNNEL_REPORT => {
                let n = self.random.pick(&[small, any]);
                [n, self.out(REPORT), REPORT, any]
            }
            sys::SAVE => {
                let len = len.min(256);
                [self.input(len), len, any, any]
            }
            sys::STAGE_CONFIG => {
                let at = self.random.pick(&[0, 0, 16, 65_535, 65_536, any, u32::MAX]);
                [at, self.input(len), len, any]
            }
            sys::CHANGE_CONFIG => {
                let what = self.random.pick(&[0, 0, 0, 1, 2, any]);
                let len = self
                    .random
                    .pick(&[len, self.buffer.len() as u32, any, 65_537]);
                [what, len, any, any]
            }
            sys::SYSTEM => [
                self.out(abi::SYSTEM_LEN as u32),
                abi::SYSTEM_LEN as u32,
                any,
                any,
            ],
            sys::UPDATE => {
                let len = self.random.pick(&[len, 512, 512]);
                [self.random.pick(&[small, any]), self.input(len), len, any]
            }
            sys::KEY => [self.out(32), 32, any, any],
            sys::PRESHARED_KEY if any & 1 != 0 => [self.name(), 1, self.out(32), 32],
            sys::PRESHARED_KEY => [self.input(len), len, self.out(32), 32],
            sys::LOGIN => [
                self.out(abi::LOGIN_LEN as u32),
                abi::LOGIN_LEN as u32,
                any,
                any,
            ],
            sys::PRESHARED_NAMES
            | sys::LOGIN_NAMES
            | sys::TUNNEL_KEY_NAMES
            | sys::ROUTER_KEY_NAMES => [
                self.out(abi::SECRET_NAMES_LEN as u32),
                abi::SECRET_NAMES_LEN as u32,
                any,
                any,
            ],
            sys::CHANGE_PRESHARED
            | sys::CHANGE_LOGIN
            | sys::CHANGE_TUNNEL_KEY
            | sys::CHANGE_ROUTER_KEY
                if any & 3 > 1 =>
            {
                let name = self.name();
                let what = self.random.pick(&[0, 0, 1, 3]);
                [what, name, 1, name]
            }
            // The ones that the config names. Without that tunnel key, KEY never works.
            sys::CHANGE_LOGIN | sys::CHANGE_TUNNEL_KEY if any & 3 == 1 => {
                let name = match number {
                    sys::CHANGE_LOGIN => "metrics-1",
                    _ => "a-tunnel-1",
                };
                let what = self.random.pick(&[0, 0, 1, 3]);
                [what, name.as_ptr() as u32, name.len() as u32, self.name()]
            }
            sys::CHANGE_PRESHARED
            | sys::CHANGE_LOGIN
            | sys::CHANGE_TUNNEL_KEY
            | sys::CHANGE_ROUTER_KEY => {
                let len = self.random.pick(&[len, 5, 6]);
                [
                    self.random.pick(&[small, any]),
                    self.input(len),
                    len,
                    self.input(abi::LOGIN_LEN as u32),
                ]
            }
            sys::COUNTERS => {
                let len = 8 * abi::COUNTERS.len() as u32;
                [self.out(len), len, any, any]
            }
            sys::HOST => {
                let len = hosts::Report::LEN as u32;
                let n = self.random.pick(&[small, 256, 320, 321, any]);
                [n, self.out(len), len, any]
            }
            sys::CHANGE_BLOCK if any & 3 != 0 => {
                // Of few hosts, so that some are blocked already.
                let mac = [2, 0, 0, 0, 1, small as u8];
                let command = match any & 4 {
                    0 => Command::Unblock(mac),
                    _ => Command::Block(Block {
                        mac,
                        left: (any & 8 != 0).then_some(self.random.below(20)),
                        age: 0,
                        by: Text::new(),
                        name: Text::new(),
                    }),
                };
                let command = command.encode();
                self.buffer[..command.len()].copy_from_slice(&command);
                [self.buffer.as_ptr() as u32, command.len() as u32, any, any]
            }
            sys::CHANGE_BLOCK => {
                let len = self.random.pick(&[len, Command::LEN as u32]);
                [self.input(len), len, any, any]
            }
            sys::SET_CLOCK => {
                let len = abi::time::CLOCK_LEN as u32;
                [self.input(len), len, any, any]
            }
            sys::CLOCK => {
                let len = abi::time::CLOCK_LEN as u32;
                [self.out(len), len, any, any]
            }
            sys::COUNT => {
                let len = 4 * abi::COUNTS as u32;
                [self.input(len), len, any, any]
            }
            sys::LISTED => {
                let what = any & 1;
                let len = if what == 0 { len.min(255) } else { 4 };
                [what, self.input(len), len, any]
            }
            sys::LISTS => {
                let len = abi::LISTS_LEN as u32;
                [self.out(len), len, any, any]
            }
            sys::CHANGE_LISTS => {
                let len = self.random.pick(&[len, 512]);
                [self.random.pick(&[small, any]), self.input(len), len, any]
            }
            sys::SWITCH_LISTS => [self.random.pick(&[small, 255, any]), any, any, any],
            sys::NOW | sys::PUBLISH => [any; 4],
            sys::LOG => [self.input(len), len, any, any],
            // Those that fill what they get as far as they can.
            _ => [self.out(len), len, any, any],
        };
        self.call(number, args);
    }

    fn call(&mut self, number: u32, args: [u32; 4]) -> u32 {
        let (result, _) = call(number, args);
        let good = match number {
            sys::UPDATE
            | sys::CHANGE_PRESHARED
            | sys::CHANGE_LOGIN
            | sys::CHANGE_TUNNEL_KEY
            | sys::CHANGE_ROUTER_KEY => result <= 1,
            _ => result as i32 >= 0,
        };
        self.worked |= u64::from(good) << number;
        result
    }

    /// Runs the config that runs already, which goes through all of its checks.
    fn config(&mut self) {
        let at = self.buffer.as_ptr() as u32;
        let len = self.call(sys::CONFIG, [at, self.buffer.len() as u32, 0, 0]);
        if len as usize > self.buffer.len() {
            return;
        }
        if self.random.below(4) == 0 {
            let place = self.random.below(len) as usize;
            self.buffer[place] ^= 1 << self.random.below(8);
        }
        self.call(sys::STAGE_CONFIG, [0, at, len, 0]);
        let hold = self.random.below(100);
        self.call(sys::CHANGE_CONFIG, [0, len, hold, 0]);
        if self.random.below(4) == 0 {
            // Storing takes a while.
            for _ in 0..20 {
                self.call(sys::CHANGE_CONFIG, [1, 0, 0, 0]);
                abi::sleep_ms(1);
            }
        }
    }
}

fn main(env: Env) -> ! {
    let mut seed = [0; 4];
    while abi::random(&mut seed).is_err() {
        abi::sleep_ms(10);
    }
    let seed = u32::from_le_bytes(seed) | 1;
    let ram_end = env.heap.as_ptr_range().end as u32;
    // The rest stays free for writes up to the end.
    let (buffer, _) = env.heap.split_at_mut(66 << 10);
    let mut c = Caller {
        random: Random(seed),
        buffer,
        ram_end,
        wild: env.arg == 1,
        worked: 0,
    };
    abi::log!("starts with {seed}");
    let mut count = 0u32;
    loop {
        c.step();
        count = count.wrapping_add(1);
        if count.is_multiple_of(1000) && !c.wild {
            c.config();
        }
        if count.is_multiple_of(50_000) {
            abi::log!("calls={count} worked={:#x}", c.worked);
        }
        if c.wild && c.random.below(3000) == 0 {
            // Anything at all.
            let [a, b, d, e] = [0; 4].map(|_| {
                let r = c.random.next();
                c.random.pick(&[
                    r,
                    0,
                    1,
                    TEXT,
                    ram_end,
                    ram_end - 1,
                    STACK_TOP - 1,
                    STACK_TOP,
                    0x8000_0000,
                    u32::MAX,
                    u32::MAX - 63,
                ])
            });
            call(c.random.below(40), [a, b, d, e]);
        }
    }
}
