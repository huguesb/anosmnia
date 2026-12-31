//! Builds the router from its settings, in static memory.

use crate::random;
use crate::sync::Once;
#[cfg(target_arch = "arm")]
use aead::Neon as Cipher;
#[cfg(target_arch = "aarch64")]
use aead::Portable as Cipher;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use fw::Firewall;
use router::{Flows6, JOBS, Jobs, PEERS, Path6, Queues, Router, Settings, Tunnel};
use wg::PeerRoutes;

/// Connections at a time, 144 bytes each.
const FLOWS: usize = 16 << 10;
const LINES: usize = FLOWS / 2;
/// Most packet buffers that the router keeps: in the shaper, for tunnels, and
/// one for each neighbour of either family, and on their way through the cipher.
pub const MAX_HELD: usize = 1024 + 2 * 16 + 4 * (256 + route::MORE_WAITING) + JOBS;

pub type Tunnels = router::Tunnels<Cipher>;
pub type Path = Router<'static, Cipher, FLOWS, LINES>;
pub type Helper = router::Helper<'static, Cipher>;

static TABLE: Once<fw::Table<FLOWS, LINES>> = Once::new(fw::Table::new());
/// The tunnels in use, and a place to build others.
static TUNNELS: [Place; 2] = [const { Place(UnsafeCell::new(MaybeUninit::uninit())) }; 2];
static CREW: Once<Jobs<Cipher>> = Once::new(Jobs::new());
static QUEUES: Once<Queues> = Once::new(Queues::new());
static PATH: Once<MaybeUninit<Path>> = Once::new(MaybeUninit::uninit());
/// Not zeroed at boot: there is no more room in front of the packet buffers.
#[unsafe(link_section = ".late")]
static TABLE6: Once<MaybeUninit<Flows6>> = Once::new(MaybeUninit::uninit());
static PATH6: Once<MaybeUninit<Path6>> = Once::new(MaybeUninit::uninit());

struct Place(UnsafeCell<MaybeUninit<Tunnels>>);
// SAFETY: `make_tunnels` leaves it to its caller that nobody else uses it.
unsafe impl Sync for Place {}

/// Build tunnels in one of the two places.
///
/// # Safety
/// No reference to what was there may be used any more.
pub unsafe fn make_tunnels(tunnel: &Tunnel, place: usize) -> Option<&'static Tunnels> {
    // The tunnel service supplies the endpoints.
    let peer = |allowed, allowed6| PeerRoutes {
        allowed,
        allowed6,
        endpoint: None,
        persistent_keepalive: KEEPALIVE_S,
    };
    let peers: [_; PEERS] = [
        peer(&tunnel.hub, &tunnel.hub6),
        peer(&tunnel.site, &tunnel.site6),
    ];
    // SAFETY: start-up has switched NEON on for the kernel alone, the MMU is on,
    // alignment checks are off, and the kernel is never interrupted or
    // preempted. Its stacks are large.
    #[cfg(target_arch = "arm")]
    let cipher = unsafe { Cipher::new() };
    #[cfg(target_arch = "aarch64")]
    let cipher = Cipher;
    let made = Tunnels::new(cipher, tunnel.mtu, &peers)
        .inspect_err(|e| log!("config: tunnels: {e:?}"))
        .ok()?;
    // SAFETY: the caller promises that this is the only reference.
    Some(unsafe { (*TUNNELS[place].0.get()).write(made) })
}

/// Erase the keys of tunnels that are no longer in use.
///
/// # Safety
/// There must be tunnels in that place, and no reference to them may be used
/// any more.
pub unsafe fn drop_tunnels(place: usize) {
    // SAFETY: promised by the caller.
    unsafe { (*TUNNELS[place].0.get()).assume_init_drop() };
}

/// Build the router.
///
/// # Safety
/// Must be called at most once.
#[expect(
    clippy::mut_from_ref,
    reason = "it is a place of its own, not from `tunnels`"
)]
pub unsafe fn make(
    settings: &Settings,
    macs: [[u8; 6]; 2],
    tunnels: Option<&'static Tunnels>,
    hosts: &'static hosts::Table,
) -> Option<&'static mut Path> {
    // SAFETY: called once.
    let (table, crew, queues, path) =
        unsafe { (TABLE.take(), CREW.take(), QUEUES.take(), PATH.take()) };
    // SAFETY: as above.
    let (table6, path6) = unsafe { (TABLE6.take(), PATH6.take()) };
    // SAFETY: an empty table is all zeros, which a test of the firewall checks. It is
    // too large to be built on the stack.
    let table6 = unsafe {
        table6.as_mut_ptr().write_bytes(0, 1);
        table6.assume_init_mut()
    };
    // Without random numbers the router still works, but others could guess
    // ports and slow it down with chosen addresses. It gets a new key when there
    // are some.
    let key = firewall_key().unwrap_or([crate::platform::now_us() as u32, 0]);
    let Some(mut router) = Router::new(
        Firewall::new(table, key),
        macs,
        settings,
        tunnels,
        crew,
        queues,
        hosts::Watch::new(hosts, key),
    ) else {
        log!("config: the router cannot use it");
        return None;
    };
    if !router.set_path6(path6.write(Path6::new(table6, key, macs)), settings) {
        log!("config: the router cannot use its part for IPv6");
    }
    Some(path.write(router))
}

/// A key for the firewall, if there are random numbers.
pub fn firewall_key() -> Option<[u32; 2]> {
    let mut key = [[0; 4]; 2];
    random::fill(key.as_flattened_mut()).then(|| key.map(u32::from_le_bytes))
}

/// Keeps the way through a firewall on the path open, and lets each side
/// notice when the other has moved.
const KEEPALIVE_S: u16 = 25;
