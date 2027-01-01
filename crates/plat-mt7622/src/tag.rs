//! The four bytes behind the source address, on the link between the switch and the SoC.
//!
//! The switch puts them into each frame for us and says there where it came in. A sender
//! cannot: what looks like that in his frame stays behind the switch's own, as any type of
//! payload would.

use hal::Buf;

pub const LEN: usize = 4;
const ADDRESSES: usize = 12;
/// The shortest frame without checksum. The switch does not fill up what gets too short by
/// taking the tag out.
const SHORTEST: usize = 60;
/// In the first byte: the frame has a VLAN tag as well, whose type gave way to ours.
const VLAN: u8 = 1;
const SERVICE_VLAN: u8 = 2;

/// The port where the frame came in. `None`: this is no frame of the switch.
pub fn port(frame: &[u8]) -> Option<u8> {
    let [.., kind, port, _, _] = frame.first_chunk::<{ ADDRESSES + LEN }>()?;
    (*kind <= SERVICE_VLAN).then_some(port & 7)
}

/// Takes the tag off. Returns the port. `None`: this is no frame of the switch.
pub fn take(frame: &mut Buf) -> Option<u8> {
    let head = frame.first_chunk_mut::<{ ADDRESSES + LEN }>()?;
    let [.., kind, port, _, _] = *head;
    let port = port & 7;
    match kind {
        0 => {
            head.copy_within(..ADDRESSES, LEN);
            frame.trim_front(LEN)?;
        }
        VLAN => [head[12], head[13]] = [0x81, 0x00],
        SERVICE_VLAN => [head[12], head[13]] = [0x88, 0xa8],
        _ => return None,
    }
    Some(port)
}

/// Adds a tag that sends the frame out of these ports, one bit each. With no port, the switch
/// looks for the destination. `None`: the frame is no frame, or has no room.
pub fn put(frame: &mut Buf, ports: u8) -> Option<()> {
    let len = frame.len();
    let kind = match frame.get(ADDRESSES..ADDRESSES + 2)? {
        [0x81, 0x00] => VLAN,
        [0x88, 0xa8] => SERVICE_VLAN,
        _ => 0,
    };
    if len < SHORTEST {
        frame.set_len(SHORTEST)?;
        frame.get_mut(len..)?.fill(0);
    }
    if kind == 0 {
        frame.grow_front(LEN)?;
        frame.copy_within(LEN..LEN + ADDRESSES, 0);
        frame.get_mut(ADDRESSES + 2..ADDRESSES + LEN)?.fill(0);
    }
    frame
        .get_mut(ADDRESSES..ADDRESSES + 2)?
        .copy_from_slice(&[kind, ports]);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hal::{Pool, PoolMemory};

    fn frame(bytes: &[u8]) -> Buf {
        let memory = Box::leak(Box::new(PoolMemory::<1>::new()));
        // SAFETY: fresh memory, filled once.
        let pool: &'static Pool<1> = unsafe {
            let pool = Box::leak(Box::new(Pool::new(memory)));
            pool.fill();
            pool
        };
        let mut buf = pool.alloc(0).unwrap();
        buf.set_len(bytes.len()).unwrap();
        buf.copy_from_slice(bytes);
        buf
    }

    fn ethernet(kind: &[u8], payload: usize) -> Vec<u8> {
        let mut all: Vec<u8> = (1..=12).collect();
        all.extend_from_slice(kind);
        all.resize(all.len() + payload, 0x55);
        all
    }

    /// What the switch makes of a frame that came in at a port.
    fn mark(plain: &[u8], port: u8) -> Vec<u8> {
        let mut all = plain.to_vec();
        match plain[12..14] {
            [0x81, 0] => all[12..14].copy_from_slice(&[1, port]),
            [0x88, 0xa8] => all[12..14].copy_from_slice(&[2, port]),
            _ => drop(all.splice(12..12, [0, port, 0, 0])),
        }
        all
    }

    const KINDS: [&[u8]; 5] = [
        &[8, 0],
        &[0x81, 0, 0x20, 7, 8, 0],
        &[0x88, 0xa8, 0, 9, 0x81, 0, 0, 1, 8, 0],
        // As somebody would write it who wants to be at port 3.
        &[0, 3, 0, 0, 8, 0],
        &[1, 3, 0, 0, 8, 0],
    ];

    #[test]
    fn frames_come_out_as_they_went_in_with_the_true_port() {
        for kind in KINDS {
            for port in 0..5 {
                let plain = ethernet(kind, 80);
                let mut buf = frame(&mark(&plain, port));
                assert_eq!(super::port(&buf), Some(port));
                assert_eq!(take(&mut buf), Some(port));
                assert_eq!(*buf, *plain);
                assert_eq!(put(&mut buf, 1 << port), Some(()));
                assert_eq!(*buf, *mark(&plain, 1 << port));
            }
        }
    }

    #[test]
    fn short_frames_are_filled_up_with_zeroes() {
        for kind in KINDS {
            let plain = ethernet(kind, 1);
            let mut buf = frame(&[0xee; 200]);
            buf.set_len(plain.len()).unwrap();
            buf.copy_from_slice(&plain);
            put(&mut buf, 16).unwrap();
            let mut long = plain.clone();
            long.resize(60, 0);
            assert_eq!(*buf, *mark(&long, 16));
        }
    }

    #[test]
    fn what_is_no_frame_is_refused() {
        for len in 0..16 {
            let mut buf = frame(&vec![0; len]);
            assert_eq!((port(&buf), take(&mut buf)), (None, None));
        }
        for len in 0..14 {
            assert_eq!(put(&mut frame(&vec![0; len]), 1), None);
        }
        assert_eq!(
            take(&mut frame(&mark(&ethernet(&[8, 0], 60), 3)[1..])),
            None
        );
    }
}
