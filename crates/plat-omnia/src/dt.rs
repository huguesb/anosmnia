//! MAC addresses from the device tree that U-Boot passes on.
//!
//! `crates/fdt` only looks at children of the root, and these are deeper.

/// The `local-mac-address` of the node called `node`, such as
/// `ethernet@34000`, at any depth. Refuses multicast and all-zero addresses.
pub fn mac_address(blob: &[u8], node: &str) -> Option<[u8; 6]> {
    let at = |field| usize::try_from(be32(blob, field)?).ok();
    if be32(blob, 0)? != 0xd00d_feed {
        return None;
    }
    let structure = blob.get(at(8)?..)?;
    let strings = blob.get(at(12)?..)?;

    let mut off = 0usize;
    let mut inside = false;
    loop {
        let token = be32(structure, off)?;
        off = off.checked_add(4)?;
        match token {
            1 => {
                let name = cstr(structure, off)?;
                inside = name == node.as_bytes();
                off = off
                    .checked_add(name.len() + 1)?
                    .checked_next_multiple_of(4)?;
            }
            2 => inside = false,
            3 => {
                let len = usize::try_from(be32(structure, off)?).ok()?;
                let name = usize::try_from(be32(structure, off.checked_add(4)?)?).ok()?;
                let start = off.checked_add(8)?;
                let end = start.checked_add(len)?;
                let value = structure.get(start..end)?;
                off = end.checked_next_multiple_of(4)?;
                if inside && cstr(strings, name)? == b"local-mac-address" {
                    let mac: [u8; 6] = value.try_into().ok()?;
                    return (mac[0] & 1 == 0 && mac != [0; 6]).then_some(mac);
                }
            }
            4 => {}
            _ => return None,
        }
    }
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes(s.try_into().ok()?))
}

fn cstr(b: &[u8], off: usize) -> Option<&[u8]> {
    let s = b.get(off..)?;
    s.get(..s.iter().position(|&c| c == 0)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tree with `/soc/ethernet@34000` holding the given property value.
    fn tree(value: &[u8]) -> Vec<u8> {
        let mut s = Vec::new();
        let word = |s: &mut Vec<u8>, v: u32| s.extend(v.to_be_bytes());
        let begin = |s: &mut Vec<u8>, name: &str| {
            s.extend(1u32.to_be_bytes());
            s.extend(name.as_bytes());
            s.push(0);
            s.resize(s.len().next_multiple_of(4), 0);
        };
        begin(&mut s, "");
        begin(&mut s, "soc");
        begin(&mut s, "ethernet@34000");
        word(&mut s, 3);
        word(&mut s, value.len() as u32);
        word(&mut s, 0);
        s.extend(value);
        s.resize(s.len().next_multiple_of(4), 0);
        for t in [2, 2, 2, 9] {
            word(&mut s, t);
        }
        let mut blob = Vec::new();
        for v in [
            0xd00d_feed,
            0,
            40,
            40 + s.len() as u32,
            0,
            17,
            16,
            0,
            18,
            s.len() as u32,
        ] {
            word(&mut blob, v);
        }
        blob.extend(s);
        blob.extend(b"local-mac-address\0");
        blob
    }

    #[test]
    fn finds_a_nested_address() {
        let mac = [2, 0, 0, 1, 2, 3];
        assert_eq!(mac_address(&tree(&mac), "ethernet@34000"), Some(mac));
        assert_eq!(mac_address(&tree(&mac), "ethernet@30000"), None);
    }

    #[test]
    fn refuses_bad_values_and_never_panics() {
        for bad in [&[0; 6][..], &[1, 0, 0, 0, 0, 1], &[2, 0, 0], &[]] {
            assert_eq!(mac_address(&tree(bad), "ethernet@34000"), None);
        }
        let good = tree(&[2, 0, 0, 1, 2, 3]);
        for cut in 0..good.len() {
            let _ = mac_address(&good[..cut], "ethernet@34000");
        }
    }
}
