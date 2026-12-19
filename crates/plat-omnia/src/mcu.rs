//! The board's microcontroller. Used only for its random number generator.
use crate::i2c::{I2c, I2cError};
use crate::timer;

const MUX: u8 = 0x70;
const MCU: u8 = 0x2a;
/// Selects the bus behind the multiplexer that the MCU is on.
const MUX_CHANNEL_0: u8 = 0x08;

const GET_STATUS: u8 = 0x01;
const GET_FEATURES: u8 = 0x10;
const COLLECT_ENTROPY: u8 = 0x28;
const HAS_FEATURES: u16 = 1 << 2;
const HAS_GENERATOR: u16 = 1 << 13;
/// Bytes the MCU hands out at once.
const BLOCK: usize = 64;
const LIMIT_US: u64 = 2_000_000;

/// Fill `out` from the hardware random number generator. This takes some
/// milliseconds, and longer if the generator has to collect more first.
///
/// Fails if the MCU's firmware has no generator, or if it gives too little. The
/// contents of `out` are then of no use.
pub fn entropy(i2c: &mut I2c, out: &mut [u8]) -> Result<(), I2cError> {
    i2c.transfer(MUX, &[MUX_CHANNEL_0], &mut [])?;
    let mut word = [0; 2];
    i2c.transfer(MCU, &[GET_STATUS], &mut word)?;
    if u16::from_le_bytes(word) & HAS_FEATURES == 0 {
        return Err(I2cError);
    }
    i2c.transfer(MCU, &[GET_FEATURES], &mut word)?;
    if u16::from_le_bytes(word) & HAS_GENERATOR == 0 {
        return Err(I2cError);
    }
    let start = timer::now_us();
    let mut have = 0;
    while have < out.len() {
        if timer::now_us() - start > LIMIT_US {
            return Err(I2cError);
        }
        // The number of bytes that are valid, then the bytes.
        let mut reply = [0; 1 + BLOCK];
        i2c.transfer(MCU, &[COLLECT_ENTROPY], &mut reply)?;
        let n = usize::from(reply[0]).min(BLOCK).min(out.len() - have);
        if n == 0 {
            timer::delay_us(1000);
        }
        out[have..have + n].copy_from_slice(&reply[1..1 + n]);
        have += n;
    }
    // A generator or bus that is stuck gives the same byte again and again.
    let stuck = out.iter().all(|b| Some(b) == out.first());
    if stuck { Err(I2cError) } else { Ok(()) }
}
