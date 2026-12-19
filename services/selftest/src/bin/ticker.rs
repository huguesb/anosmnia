//! Wakes up every 10 ms and reports how late it was. Run next to misbehaving
//! services, it shows whether they disturb anyone else.
#![no_std]
#![no_main]

use abi::Env;

abi::entry!(main);

const PERIOD_MS: u64 = 10;

fn main(_env: Env) -> ! {
    let mut next = abi::now_ms() + PERIOD_MS;
    let (mut wakes, mut worst, mut total) = (0u32, 0u64, 0u32);
    loop {
        abi::wait(0, next);
        worst = worst.max(abi::now_us().saturating_sub(next * 1000));
        wakes += 1;
        if wakes == 100 {
            total += wakes;
            abi::log!("wakes={total} worst_late_us={worst}");
            (wakes, worst) = (0, 0);
        }
        next += PERIOD_MS;
    }
}
