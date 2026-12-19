//! Uses up its heap, which is of the same kind as the one of the admin service. That
//! must end this service, and nothing else.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;

use abi::Env;
use linked_list_allocator::LockedHeap;

abi::entry!(main);

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

fn main(env: Env) -> ! {
    abi::sleep_ms(50);
    let heap = env.heap;
    // SAFETY: nobody else has this memory, now or later, and this happens once.
    unsafe { ALLOCATOR.lock().init(heap.as_mut_ptr(), heap.len()) };
    let mut all = Vec::new();
    loop {
        all.push(Vec::<u8>::with_capacity(1000));
        if all.len() % 8 == 0 {
            abi::log!("{} pieces", all.len());
        }
    }
}
