//! The board's microcontroller. Used only for its random number generator.
use crate::i2c::{I2c, I2cError};

const MUX: u8 = 0x70;
const MCU: u8 = 0x2a;
/// Selects the bus behind the multiplexer that the MCU is on.
const MUX_CHANNEL_0: u8 = 0x08;

const GET_STATUS: u8 = 0x01;
const GET_FEATURES: u8 = 0x10;
const COLLECT_ENTROPY: u8 = 0x28;
const HAS_FEATURES: u16 = 1 << 2;
const HAS_GENERATOR: u16 = 1 << 13;
/// Random bytes that the MCU hands out at once.
pub const ENTROPY_LEN: usize = 64;

/// Take random bytes from the hardware generator into `out`. Returns false if
/// it has not collected enough yet: that takes about five seconds, from the last
/// time that somebody took them. The boot loader usually does so just before it
/// starts us.
///
/// The bytes come from the noise of an analogue converter. The MCU removes bias
/// and checks the numbers of ones and changes, so they need no more than hashing.
///
/// This takes about 7 ms. It fails if the MCU's firmware has no generator.
pub fn entropy(i2c: &mut I2c, out: &mut [u8; ENTROPY_LEN]) -> Result<bool, I2cError> {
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
    // The number of bytes that are valid, then the bytes. They must be read in
    // one go, since the MCU forgets them after the transfer.
    let mut reply = [0; 1 + ENTROPY_LEN];
    i2c.transfer(MCU, &[COLLECT_ENTROPY], &mut reply)?;
    let [count, bytes @ ..] = &reply;
    if usize::from(*count) != ENTROPY_LEN {
        return Ok(false);
    }
    // A bus that is stuck gives the same byte again and again.
    if bytes.iter().all(|b| *b == bytes[0]) {
        return Err(I2cError);
    }
    out.copy_from_slice(bytes);
    Ok(true)
}
