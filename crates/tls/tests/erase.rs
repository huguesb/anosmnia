//! What the handshake leaves in memory that is used again for something else, with the
//! heap of the admin service.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};

use erase::Erasing;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

std::thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static FREED: RefCell<Vec<Vec<u8>>> = const { RefCell::new(vec![]) };
}

struct Watching;

// SAFETY: all of it is done by the system's allocator.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as promised by the caller. Zeros, so that all of it may be read.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        if WATCHING.replace(false) {
            // SAFETY: it belongs to the caller until now, and has no gaps of ours.
            let bytes = unsafe { std::slice::from_raw_parts(at, layout.size()) };
            FREED.with_borrow_mut(|freed| freed.push(bytes.to_vec()));
            WATCHING.set(true);
        }
        // SAFETY: as promised by the caller.
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Erasing<Watching> = Erasing(Watching);

/// The keys of a connection follow from these secrets, those of the client included.
#[test]
fn secrets_of_the_key_schedule_are_erased() {
    let provider = tls::provider(|out| out.fill(7));
    let suite = provider.cipher_suites[0].tls13().unwrap();
    let secret = [5; 64];
    let mut mac = Hmac::<Sha256>::new_from_slice(&[0; 32]).unwrap();
    mac.update(&secret);
    let extracted: [u8; 32] = mac.finalize().into_bytes().into();

    WATCHING.set(true);
    let expander = suite.hkdf_provider.extract_from_secret(None, &secret);
    let block = expander.expand_block(&[b"label"]);
    drop(expander);
    WATCHING.set(false);

    let freed = FREED.take();
    let found = |what: &[u8]| {
        let has = |block: &&Vec<u8>| block.windows(what.len()).any(|w| w == what);
        freed.iter().filter(has).count()
    };
    assert!(freed.len() > 1);
    assert_eq!(found(block.as_ref()), 0, "what was derived");
    assert_eq!(found(&extracted), 0, "the secret that all keys follow from");
}

/// Also what a growing vector leaves behind, and everything else.
#[test]
fn all_that_is_freed_is_erased() {
    WATCHING.set(true);
    let mut grown = vec![5u8; 100];
    grown.reserve_exact(1000);
    drop(grown);
    drop(Box::new([5u8; 333]));
    WATCHING.set(false);
    let freed = FREED.take();
    assert_eq!(
        freed.iter().map(Vec::len).collect::<Vec<_>>(),
        [100, 1100, 333]
    );
    assert!(freed.iter().flatten().all(|b| *b == 0));
}
