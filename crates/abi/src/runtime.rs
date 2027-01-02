//! The user-mode side: start-up, panics and system call wrappers.

use crate::time::{CLOCK_LEN, Clock};
use crate::{
    COUNTERS, COUNTS, ConfigChange, Error, LISTS_LEN, LOGIN_LEN, Lease, Listed, Lists,
    ListsArrival, ListsStep, MAX_LOG, MAX_RANDOM, NETWORK_LEN, Network, SECRET_NAMES_LEN,
    SERVICE_LEN, SYSTEM_LEN, SecretAnswer, SecretChange, SecretNames, ServiceStatus, System,
    UpdateAnswer, UpdateStep, Uplink, sys,
};
use core::arch::{asm, global_asm};
use core::fmt::{self, Write};

// The kernel enters here with the stack pointer set and the arguments of
// `__service_main`: heap start, heap length, and the argument from the service table.
// Nothing leads to the endless loop at BUSY_LOOP, except a kernel for tests.
global_asm!(
    ".section .text._start, \"ax\"",
    #[cfg(target_arch = "arm")]
    ".arm",
    ".global _start",
    "_start: bl __service_main",
    "udf #0",
    "b .",
);

/// What a service is given when it starts.
pub struct Env {
    /// The memory budget left over after static data. Zeroed at every start.
    pub heap: &'static mut [u8],
    /// The argument from the kernel's service table.
    pub arg: u32,
}

impl Env {
    /// Used by [`entry!`](crate::entry).
    ///
    /// # Safety
    /// Must be called once, with the values the kernel passed at entry.
    #[doc(hidden)]
    pub unsafe fn from_kernel(heap: *mut u8, len: usize, arg: u32) -> Self {
        // SAFETY: the kernel passes the unused part of this process's own,
        // zeroed memory, and nothing else refers to it.
        let heap = unsafe { core::slice::from_raw_parts_mut(heap, len) };
        Self { heap, arg }
    }
}

/// Declare the service's main function, of type `fn(Env) -> !`.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        extern "C" fn __service_main(heap: *mut u8, len: usize, arg: u32) -> ! {
            let main: fn($crate::Env) -> ! = $main;
            // SAFETY: called once by `_start` with the kernel's values.
            main(unsafe { $crate::Env::from_kernel(heap, len, arg) })
        }
    };
}

/// Make any system call. The memory of a service is below 32 MiB, so an address has 32 bits
/// on every CPU.
///
/// # Safety
/// Pointers among the arguments must be valid for what the call does with them.
#[inline(always)]
pub unsafe fn call(number: u32, a: [u32; 4]) -> (u32, u32) {
    let (r0, r1);
    // SAFETY: the kernel only changes r0, r1 and memory the caller passed.
    #[cfg(target_arch = "arm")]
    unsafe {
        asm!(
            "svc #0",
            in("r12") number,
            inlateout("r0") a[0] => r0,
            inlateout("r1") a[1] => r1,
            in("r2") a[2],
            in("r3") a[3],
            options(nostack, preserves_flags),
        );
    }
    // SAFETY: as above. The kernel looks at half of each register.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "svc #0",
            in("w8") number,
            inlateout("w0") a[0] => r0,
            inlateout("w1") a[1] => r1,
            in("w2") a[2],
            in("w3") a[3],
            options(nostack, preserves_flags),
        );
    }
    (r0, r1)
}

fn result(r0: u32) -> Result<usize, Error> {
    match r0 as i32 {
        -1 => Err(Error::Full),
        -2 => Err(Error::Empty),
        -3 => Err(Error::TooLong),
        -4 => Err(Error::Unavailable),
        -5 => Err(Error::Refused),
        -6 => Err(Error::Pending),
        -7 => Err(Error::PeerKey),
        _ => Ok(r0 as usize),
    }
}

/// A queue end this service owns. The number is the position in the port list
/// of its entry in the kernel's service table, which also fixes the direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Port(pub u8);

impl Port {
    /// The bit for this port in the masks of [`wait`].
    pub const fn mask(self) -> u32 {
        1 << self.0
    }
}

/// Microseconds since boot. Never goes back.
pub fn now_us() -> u64 {
    // SAFETY: no pointers involved.
    let (lo, hi) = unsafe { call(sys::NOW, [0; 4]) };
    u64::from(hi) << 32 | u64::from(lo)
}

/// Milliseconds since boot. Never goes back.
pub fn now_ms() -> u64 {
    now_us() / 1000
}

/// Sleep until one of the ports in `mask` is ready or the time `deadline_ms` is
/// reached. `None` waits without limit; a deadline in the past only yields the
/// CPU. Returns the ready ports, or 0 when the deadline passed first.
///
/// A receiving port is ready when it holds a message, a sending one when it has
/// a free slot.
pub fn wait(mask: u32, deadline_ms: impl Into<Option<u64>>) -> u32 {
    let us = deadline_ms
        .into()
        .map_or(u64::MAX, |ms: u64| ms.saturating_mul(1000));
    // SAFETY: no pointers involved.
    unsafe { call(sys::WAIT, [mask, 0, us as u32, (us >> 32) as u32]) }.0
}

/// Sleep for a time, ignoring all ports.
pub fn sleep_ms(ms: u64) {
    wait(0, now_ms().saturating_add(ms));
}

/// Put a copy of `message` into a queue. Never blocks.
pub fn send(port: Port, message: &[u8]) -> Result<(), Error> {
    let args = [
        u32::from(port.0),
        message.as_ptr() as u32,
        message.len() as u32,
        0,
    ];
    // SAFETY: the kernel only reads the message.
    result(unsafe { call(sys::SEND, args) }.0).map(|_| ())
}

/// Take the oldest message out of a queue. Never blocks. Returns the part of
/// `buffer` that was filled.
pub fn recv(port: Port, buffer: &mut [u8]) -> Result<&mut [u8], Error> {
    let args = [
        u32::from(port.0),
        buffer.as_mut_ptr() as u32,
        buffer.len() as u32,
        0,
    ];
    // SAFETY: the kernel writes at most `buffer.len()` bytes into `buffer`.
    let len = result(unsafe { call(sys::RECV, args) }.0)?;
    Ok(&mut buffer[..len])
}

/// Stop this service and report `reason`. The kernel starts it again later.
pub fn exit(reason: &str) -> ! {
    // SAFETY: the kernel only reads the text, and does not return.
    unsafe {
        call(
            sys::EXIT,
            [reason.as_ptr() as u32, reason.len() as u32, 0, 0],
        )
    };
    unreachable!()
}

/// Restart the router. Only for services with that permission.
pub fn reboot() -> ! {
    // SAFETY: no pointers involved.
    unsafe { call(sys::REBOOT, [0; 4]) };
    unreachable!()
}

/// Have the kernel fill `out`, whose length is part of the call's contract.
fn fetch(number: u32, first: Option<u32>, out: &mut [u8]) -> Result<(), Error> {
    let (at, len) = (out.as_mut_ptr() as u32, out.len() as u32);
    let args = match first {
        Some(n) => [n, at, len, 0],
        None => [at, len, 0, 0],
    };
    // SAFETY: the kernel writes at most `len` bytes at `at`.
    result(unsafe { call(number, args) }.0).map(|_| ())
}

/// Fill `out` with random bytes that are fit for keys.
pub fn random(out: &mut [u8]) -> Result<(), Error> {
    out.chunks_mut(MAX_RANDOM)
        .try_for_each(|part| fetch(sys::RANDOM, None, part))
}

/// Change the router's WAN address, or remove it. Only for the service with
/// that permission.
pub fn set_lease(lease: Option<&Lease>) -> Result<(), Error> {
    let bytes = lease.map(Lease::encode);
    let args = match &bytes {
        Some(b) => [b.as_ptr() as u32, b.len() as u32, 0, 0],
        None => [0; 4],
    };
    // SAFETY: the kernel only reads the bytes.
    result(unsafe { call(sys::SET_LEASE, args) }.0).map(|_| ())
}

/// Say what the provider has given us for IPv6. Only for the service with that permission.
pub fn set_uplink(uplink: &Uplink) -> Result<(), Error> {
    let bytes = uplink.encode();
    let args = [bytes.as_ptr() as u32, bytes.len() as u32, 0, 0];
    // SAFETY: the kernel only reads the bytes.
    result(unsafe { call(sys::SET_UPLINK, args) }.0).map(|_| ())
}

/// Tell everyone the time of day. Only for the service with that permission.
pub fn set_clock(clock: &Clock) -> Result<(), Error> {
    let bytes = clock.encode();
    let args = [bytes.as_ptr() as u32, bytes.len() as u32, 0, 0];
    // SAFETY: the kernel only reads the bytes.
    result(unsafe { call(sys::SET_CLOCK, args) }.0).map(|_| ())
}

/// The time of day, if somebody has set it since the start. It is good for people and
/// logs. Nothing may depend on it, as it can be missing or wrong.
pub fn clock() -> Option<Clock> {
    let mut bytes = [0; CLOCK_LEN];
    fetch(sys::CLOCK, None, &mut bytes).ok()?;
    Some(Clock::decode(&bytes))
}

/// State of the network.
pub fn network() -> Network {
    let mut bytes = [0; NETWORK_LEN];
    // Cannot fail: everyone may ask.
    let _ = fetch(sys::NETWORK, None, &mut bytes);
    Network::decode(&bytes)
}

/// The values that belong to [`COUNTERS`]. Only for the admin and telemetry services.
pub fn counters() -> [u64; COUNTERS.len()] {
    let mut bytes = [[0; 8]; COUNTERS.len()];
    let _ = fetch(sys::COUNTERS, None, bytes.as_flattened_mut());
    bytes.map(u64::from_le_bytes)
}

/// State of the service with this number, counting from zero.
pub fn service(number: u32) -> Option<ServiceStatus> {
    let mut bytes = [0; SERVICE_LEN];
    fetch(sys::SERVICE, Some(number), &mut bytes).ok()?;
    Some(ServiceStatus::decode(&bytes))
}

/// Let others see a number in the [`ServiceStatus`] of this service.
pub fn publish(number: u32) {
    // SAFETY: no pointers involved.
    unsafe { call(sys::PUBLISH, [number, 0, 0, 0]) };
}

/// The same for several numbers.
pub fn count(numbers: &[u32; COUNTS]) {
    let bytes = numbers.map(u32::to_le_bytes);
    let bytes = bytes.as_flattened();
    // SAFETY: the kernel only reads the bytes.
    unsafe {
        call(
            sys::COUNT,
            [bytes.as_ptr() as u32, bytes.len() as u32, 0, 0],
        )
    };
}

/// Have the kernel keep `state` for this service when it is restarted. It
/// replaces what was saved before, and may not exceed the size in the service
/// table.
///
/// For some services the state is also written to the disk, after a while. Returns
/// whether that is done; to ask again, save the same state again. A disk that does
/// not work also counts as done, because waiting would not help.
pub fn save(state: &[u8]) -> bool {
    let args = [state.as_ptr() as u32, state.len() as u32, 0, 0];
    // SAFETY: the kernel only reads the bytes.
    unsafe { call(sys::SAVE, args) }.0 != 0
}

/// Read back what an earlier life of this service has saved. Empty if there is
/// nothing, or if it exceeds `out`.
pub fn saved(out: &mut [u8]) -> &[u8] {
    let args = [out.as_mut_ptr() as u32, out.len() as u32, 0, 0];
    // SAFETY: the kernel writes at most `out.len()` bytes into `out`.
    let len = result(unsafe { call(sys::SAVED, args) }.0).unwrap_or(0);
    &out[..len]
}

/// Have the kernel store where the other ends of the tunnels are. It keeps that for the
/// next start of this service at once, but writes it to the disk only now and then, or
/// before a planned restart. Returns false if it is busy with that: then try
/// again later. Only for the tunnel service.
pub fn remember(addresses: &[u8]) -> bool {
    let args = [addresses.as_ptr() as u32, addresses.len() as u32, 0, 0];
    // SAFETY: the kernel only reads the bytes.
    unsafe { call(sys::REMEMBER, args) }.0 != 0
}

/// Read that back, possibly after a restart of the router. Empty if there is nothing,
/// if it exceeds `out`, or if this service has failed again and again since.
pub fn remembered(out: &mut [u8]) -> &[u8] {
    let args = [out.as_mut_ptr() as u32, out.len() as u32, 0, 0];
    // SAFETY: the kernel writes at most `out.len()` bytes into `out`.
    let len = result(unsafe { call(sys::REMEMBERED, args) }.0).unwrap_or(0);
    &out[..len]
}

/// Read what is known about the host on the LAN in place `n`, as an encoded
/// `hosts::Report`, for which `out` must have the right length. Returns whether there is
/// one. Only for the admin and telemetry services, and the following three only for the
/// admin service.
pub fn host(n: usize, out: &mut [u8]) -> bool {
    let args = [n as u32, out.as_mut_ptr() as u32, out.len() as u32, 0];
    // SAFETY: the kernel writes `out.len()` bytes into `out`.
    unsafe { call(sys::HOST, args) }.0 == 0
}

/// Read the list of blocked hosts, as encoded `hosts::Blocks`. Empty if it exceeds `out`.
pub fn blocks(out: &mut [u8]) -> &[u8] {
    let args = [out.as_mut_ptr() as u32, out.len() as u32, 0, 0];
    // SAFETY: the kernel writes at most `out.len()` bytes into `out`.
    let len = result(unsafe { call(sys::BLOCKS, args) }.0).unwrap_or(0);
    &out[..len]
}

/// Carry out an encoded `hosts::Command`. It takes effect at once. `Refused`: the address
/// or time is not valid. `Full`: too many are blocked. `Empty`: this one is not blocked.
pub fn change_block(command: &[u8]) -> Result<(), Error> {
    let args = [command.as_ptr() as u32, command.len() as u32, 0, 0];
    // SAFETY: the kernel only reads the bytes.
    result(unsafe { call(sys::CHANGE_BLOCK, args) }.0).map(|_| ())
}

/// Whether the last change is on the disk. `Pending`: ask again. `Unavailable`: the disk
/// does not work, so the change is lost with the next restart.
pub fn blocks_stored() -> Result<(), Error> {
    // SAFETY: the call takes no arguments.
    result(unsafe { call(sys::BLOCKS_STORED, [0; 4]) }.0).map(|_| ())
}

/// Read the config document that is running. Returns its length, or `None` if
/// there is none or `out` is too short; `config::MAX_DOCUMENT` suffices.
pub fn config(out: &mut [u8]) -> Option<usize> {
    let args = [out.as_mut_ptr() as u32, out.len() as u32, 0, 0];
    // SAFETY: the kernel writes at most `out.len()` bytes into `out`.
    result(unsafe { call(sys::CONFIG, args) }.0).ok()
}

/// Hand over part of a new config document. Only for the admin service.
pub fn stage_config(offset: usize, part: &[u8]) -> Result<(), Error> {
    let args = [offset as u32, part.as_ptr() as u32, part.len() as u32, 0];
    // SAFETY: the kernel only reads the part.
    result(unsafe { call(sys::STAGE_CONFIG, args) }.0).map(|_| ())
}

/// Run the document that was handed over, which has `len` bytes, for so many seconds.
/// Only for the admin service.
pub fn run_config(len: usize, seconds: u16) -> Result<(), Error> {
    let args = [ConfigChange::Run as u32, len as u32, seconds.into(), 0];
    // SAFETY: no pointers involved.
    result(unsafe { call(sys::CHANGE_CONFIG, args) }.0).map(|_| ())
}

/// End the time that a config runs on trial, with [`ConfigChange::Keep`] or
/// [`ConfigChange::Restore`]. Only for the admin service.
pub fn change_config(change: ConfigChange) -> Result<(), Error> {
    // SAFETY: no pointers involved.
    result(unsafe { call(sys::CHANGE_CONFIG, [change as u32, 0, 0, 0]) }.0).map(|_| ())
}

/// The running system and its storage.
pub fn system() -> System {
    let mut bytes = [0; SYSTEM_LEN];
    // Cannot fail: every service may ask, and the length is right.
    let _ = fetch(sys::SYSTEM, None, &mut bytes);
    System::decode(&bytes)
}

/// Fetch the private key that belongs to this service. `Pending` means that the
/// router is making its keys, which happens at its first start, and `Unavailable`
/// that it has none. If the config names one that is not stored, it is `Empty`. Only for
/// services with that permission.
pub fn key(out: &mut [u8; 32]) -> Result<(), Error> {
    fetch(sys::KEY, None, out)
}

/// Fetch the preshared key with this name. `Empty` means that there is none, and
/// `Unavailable` that the router cannot read its keys. Only for the tunnel service.
pub fn preshared_key(name: &str, out: &mut [u8; 32]) -> Result<(), Error> {
    let to = out.as_mut_ptr() as u32;
    let args = [name.as_ptr() as u32, name.len() as u32, to, 32];
    // SAFETY: the kernel reads the name and writes at most 32 bytes at `to`.
    result(unsafe { call(sys::PRESHARED_KEY, args) }.0).map(|_| ())
}

/// Which preshared keys there are. Only for the admin service.
pub fn preshared() -> SecretNames {
    secret_names(sys::PRESHARED_NAMES)
}

/// The same for the logins.
pub fn logins() -> SecretNames {
    secret_names(sys::LOGIN_NAMES)
}

/// The same for the private keys that an administrator has brought for the tunnels.
pub fn tunnel_keys() -> SecretNames {
    secret_names(sys::TUNNEL_KEY_NAMES)
}

/// The same for those of the admin interface.
pub fn router_keys() -> SecretNames {
    secret_names(sys::ROUTER_KEY_NAMES)
}

fn secret_names(number: u32) -> SecretNames {
    let mut bytes = [0; SECRET_NAMES_LEN];
    // Cannot fail: the length is right.
    let _ = fetch(number, None, &mut bytes);
    SecretNames::decode(&bytes)
}

/// Fetch the login that the running config names. `Empty` means that it names none, or
/// that there is none with this name, and `Unavailable` that the router cannot read them.
/// Only for the telemetry service.
pub fn login(out: &mut [u8; LOGIN_LEN]) -> Result<(), Error> {
    fetch(sys::LOGIN, None, out)
}

/// Change the preshared keys; `key` is only used to add one. Only for the admin
/// service.
pub fn change_preshared(change: SecretChange, name: &str, key: &[u8; 32]) -> SecretAnswer {
    change_key(sys::CHANGE_PRESHARED, change, name, key)
}

/// The same for the private keys for the tunnels.
pub fn change_tunnel_key(change: SecretChange, name: &str, key: &[u8; 32]) -> SecretAnswer {
    change_key(sys::CHANGE_TUNNEL_KEY, change, name, key)
}

/// The same for those of the admin interface.
pub fn change_router_key(change: SecretChange, name: &str, key: &[u8; 32]) -> SecretAnswer {
    change_key(sys::CHANGE_ROUTER_KEY, change, name, key)
}

fn change_key(number: u32, change: SecretChange, name: &str, key: &[u8; 32]) -> SecretAnswer {
    let (name, len) = (name.as_ptr() as u32, name.len() as u32);
    let args = [change as u32, name, len, key.as_ptr() as u32];
    // SAFETY: the kernel only reads the name and the key.
    SecretAnswer::from_number(unsafe { call(number, args) }.0)
}

/// The same for the logins.
pub fn change_login(change: SecretChange, name: &str, login: &[u8; LOGIN_LEN]) -> SecretAnswer {
    let (name, len) = (name.as_ptr() as u32, name.len() as u32);
    let args = [change as u32, name, len, login.as_ptr() as u32];
    // SAFETY: the kernel only reads the name and the login.
    SecretAnswer::from_number(unsafe { call(sys::CHANGE_LOGIN, args) }.0)
}

/// Carry out a step of an update. Also returns how many bytes of `data` were
/// taken. Only for the admin service.
pub fn update(step: UpdateStep, data: &[u8]) -> (UpdateAnswer, usize) {
    let args = [step as u32, data.as_ptr() as u32, data.len() as u32, 0];
    // SAFETY: the kernel only reads the data.
    let (answer, taken) = unsafe { call(sys::UPDATE, args) };
    (UpdateAnswer::from_number(answer), taken as usize)
}

/// Whether a name is on a blocklist, as in a DNS message and in lower case, or an address.
/// Returns its categories, and those of them that are blocked now. Only for the DNS and
/// admin services.
pub fn listed(what: Listed, value: &[u8]) -> (u8, u8) {
    let args = [what as u32, value.as_ptr() as u32, value.len() as u32, 0];
    // SAFETY: the kernel only reads the value.
    let [all, blocked, ..] = unsafe { call(sys::LISTED, args) }.0.to_le_bytes();
    (all, blocked)
}

/// The blocklists in use. Only for the admin and telemetry services.
pub fn lists() -> Lists {
    let mut bytes = [0; LISTS_LEN];
    // Cannot fail: the length is right.
    let _ = fetch(sys::LISTS, None, &mut bytes);
    Lists::decode(&bytes)
}

/// Carry out a step of bringing new blocklists. Only for the admin service, as is the
/// next.
pub fn change_lists(step: ListsStep, data: &[u8]) -> ListsArrival {
    let args = [step as u32, data.as_ptr() as u32, data.len() as u32, 0];
    // SAFETY: the kernel only reads the data.
    ListsArrival::from_number(unsafe { call(sys::CHANGE_LISTS, args) }.0 as u8)
}

/// Do not block a category for so many seconds, or none of them. With 0 seconds, block it
/// again.
pub fn switch_lists(category: Option<u8>, seconds: u32) -> Result<(), Error> {
    let category = category.unwrap_or(u8::MAX).into();
    // SAFETY: no pointers involved.
    result(unsafe { call(sys::SWITCH_LISTS, [category, seconds, 0, 0]) }.0).map(|_| ())
}

/// Copy the end of the log, as much as fits. Only for the admin service.
pub fn read_log(out: &mut [u8]) -> &[u8] {
    let args = [out.as_mut_ptr() as u32, out.len() as u32, 0, 0];
    // SAFETY: the kernel writes at most `out.len()` bytes into `out`.
    let len = result(unsafe { call(sys::READ_LOG, args) }.0).unwrap_or(0);
    &out[..len]
}

/// Copies the log from byte `from` on, or from the oldest one that is still there, behind the
/// 8 bytes with that place, which is returned with the text. Only for the services that send and show it.
pub fn follow_log(from: u64, out: &mut [u8]) -> (u64, &[u8]) {
    let (low, high) = (from as u32, (from >> 32) as u32);
    let args = [out.as_mut_ptr() as u32, out.len() as u32, low, high];
    // SAFETY: the kernel writes at most `out.len()` bytes into `out`.
    let len = result(unsafe { call(sys::FOLLOW_LOG, args) }.0).unwrap_or(0);
    let Some((at, text)) = out.split_first_chunk::<8>() else {
        return (from, &[]);
    };
    (u64::from_le_bytes(*at), text.get(..len).unwrap_or_default())
}

/// Carry out an encoded `wg::Command`. Only for the tunnel service.
pub fn tunnel_command(command: &[u8]) -> Result<(), Error> {
    let args = [command.as_ptr() as u32, command.len() as u32, 0, 0];
    // SAFETY: the kernel only reads the command.
    result(unsafe { call(sys::TUNNEL_COMMAND, args) }.0).map(|_| ())
}

/// Read an encoded `wg::PeerReport` about a peer. Only for the tunnel,
/// admin and telemetry services.
pub fn tunnel_report(peer: u8, out: &mut [u8]) -> Result<(), Error> {
    fetch(sys::TUNNEL_REPORT, Some(peer.into()), out)
}

/// Text formatted on the stack; what does not fit is cut off.
struct Line {
    buf: [u8; MAX_LOG],
    len: usize,
}

impl Line {
    fn new(args: fmt::Arguments) -> Self {
        let mut line = Self {
            buf: [0; MAX_LOG],
            len: 0,
        };
        let _ = line.write_fmt(args);
        line
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = &mut self.buf[self.len..];
        let n = s.len().min(room.len());
        room[..n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Used by [`log!`](crate::log) and [`warn!`](crate::warn).
#[doc(hidden)]
pub fn log_args(args: fmt::Arguments, warning: bool) {
    let line = Line::new(args);
    // SAFETY: the kernel only reads the text.
    unsafe {
        call(
            sys::LOG,
            [line.buf.as_ptr() as u32, line.len as u32, warning.into(), 0],
        )
    };
}

/// Write one line to the kernel log, prefixed with the time and the service's
/// name. Each service may log about 1 KiB per second, with bursts of 4 KiB;
/// lines beyond that are dropped and counted.
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => { $crate::log_args(format_args!($($arg)*), false) };
}

/// The same for what somebody should look at.
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { $crate::log_args(format_args!($($arg)*), true) };
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let line = Line::new(format_args!("{info}"));
    // SAFETY: the kernel only reads the text, and does not return.
    unsafe {
        call(
            sys::EXIT,
            [line.as_bytes().as_ptr() as u32, line.len as u32, 0, 0],
        )
    };
    loop {}
}
