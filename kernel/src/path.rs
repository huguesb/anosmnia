//! Builds the router from its settings, in static memory.

use crate::random;
use crate::sync::Once;
use aead::Neon;
use core::mem::MaybeUninit;
use fw::Firewall;
use router::{PEERS, Router, Settings};
use wg::PeerRoutes;

/// Connections at a time, 144 bytes each.
const FLOWS: usize = 16 << 10;
const LINES: usize = FLOWS / 2;
/// Most packet buffers that the router keeps: in the shaper, for tunnels, and
/// one for each neighbour.
pub const MAX_HELD: usize = 1024 + 2 * 16 + 2 * 256;

pub type Tunnels = router::Tunnels<Neon>;
pub type Path = Router<'static, Neon, FLOWS, LINES>;

static TABLE: Once<fw::Table<FLOWS, LINES>> = Once::new(fw::Table::new());
static TUNNELS: Once<MaybeUninit<Tunnels>> = Once::new(MaybeUninit::uninit());
static PATH: Once<MaybeUninit<Path>> = Once::new(MaybeUninit::uninit());

/// Build the router and, if the settings have any, its tunnels.
///
/// # Safety
/// Must be called at most once.
pub unsafe fn make(
    settings: &Settings,
    macs: [[u8; 6]; 2],
) -> Option<(&'static mut Path, Option<&'static Tunnels>)> {
    // SAFETY: called once.
    let (table, tunnels, path) = unsafe { (TABLE.take(), TUNNELS.take(), PATH.take()) };
    let tunnels = match &settings.tunnel {
        Some(t) => {
            // The tunnel service supplies the endpoints.
            let peer = |allowed| PeerRoutes {
                allowed,
                endpoint: None,
                persistent_keepalive: KEEPALIVE_S,
            };
            let peers: [_; PEERS] = [peer(&t.hub), peer(&t.site)];
            // SAFETY: boot.s has switched NEON on for the kernel alone, the
            // MMU is on, alignment checks are off, and the kernel is never
            // interrupted or preempted. Its stacks are large.
            let cipher = unsafe { Neon::new() };
            let made = Tunnels::new(cipher, t.mtu, &peers)
                .inspect_err(|e| log!("config: tunnels: {e:?}"))
                .ok()?;
            Some(&*tunnels.write(made))
        }
        None => None,
    };
    let mut key = [0; 8];
    if !random::fill(&mut key) {
        // The router still works, but others could guess ports and slow it down
        // with chosen addresses.
        log!("random numbers: none for the firewall");
        key = crate::platform::now_us().to_le_bytes();
    }
    let [a, b, c, d, e, f, g, h] = key;
    let key = [[a, b, c, d], [e, f, g, h]].map(u32::from_le_bytes);
    let Some(router) = Router::new(Firewall::new(table, key), macs, settings, tunnels) else {
        log!("config: the router cannot use it");
        return None;
    };
    Some((path.write(router), tunnels))
}

/// Keeps the way through a firewall on the path open, and lets each side
/// notice when the other has moved.
const KEEPALIVE_S: u16 = 25;
