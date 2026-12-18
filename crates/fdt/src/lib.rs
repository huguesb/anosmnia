//! Minimal, bounds-checked flattened device tree reader.
//!
//! Every access goes through checked slice reads: a malformed blob yields
//! `None`, never a panic.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

const MAGIC: u32 = 0xd00d_feed;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;

/// Size of the header prefix needed to learn the total size of a blob.
pub const HEADER_LEN: usize = 40;

fn be32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes(s.try_into().ok()?))
}

fn cstr(b: &[u8], off: usize) -> Option<&[u8]> {
    let s = b.get(off..)?;
    s.get(..s.iter().position(|&c| c == 0)?)
}

/// Total blob size, if `header` starts with a valid FDT header.
pub fn total_size(header: &[u8]) -> Option<usize> {
    (be32(header, 0)? == MAGIC).then_some(())?;
    usize::try_from(be32(header, 4)?).ok()
}

pub struct Fdt<'a> {
    structure: &'a [u8],
    strings: &'a [u8],
}

impl<'a> Fdt<'a> {
    pub fn new(blob: &'a [u8]) -> Option<Self> {
        let blob = blob.get(..total_size(blob)?)?;
        let at = |field| usize::try_from(be32(blob, field)?).ok();
        let (struct_off, strings_off) = (at(8)?, at(12)?);
        let (strings_len, struct_len) = (at(32)?, at(36)?);
        Some(Self {
            structure: blob.get(struct_off..struct_off.checked_add(struct_len)?)?,
            strings: blob.get(strings_off..strings_off.checked_add(strings_len)?)?,
        })
    }

    /// First property `name` of a direct child of the root whose node name,
    /// without its unit address, is `node`. An empty `node` means the root.
    pub fn prop(&self, node: &str, name: &str) -> Option<&'a [u8]> {
        let mut off = 0usize;
        let mut depth = 0usize;
        let mut matched = false;
        loop {
            let token = be32(self.structure, off)?;
            off = off.checked_add(4)?;
            match token {
                BEGIN_NODE => {
                    let full = cstr(self.structure, off)?;
                    off = off
                        .checked_add(full.len() + 1)?
                        .checked_next_multiple_of(4)?;
                    depth += 1;
                    let base = full.split(|&c| c == b'@').next()?;
                    matched = match depth {
                        1 => node.is_empty(),
                        2 => !node.is_empty() && base == node.as_bytes(),
                        _ => false,
                    };
                }
                END_NODE => {
                    depth = depth.checked_sub(1)?;
                    matched = false;
                }
                PROP => {
                    let len = usize::try_from(be32(self.structure, off)?).ok()?;
                    let name_off =
                        usize::try_from(be32(self.structure, off.checked_add(4)?)?).ok()?;
                    let start = off.checked_add(8)?;
                    let end = start.checked_add(len)?;
                    let value = self.structure.get(start..end)?;
                    off = end.checked_next_multiple_of(4)?;
                    if matched && cstr(self.strings, name_off)? == name.as_bytes() {
                        return Some(value);
                    }
                }
                NOP => {}
                _ => return None,
            }
        }
    }

    /// A string property, without its terminator.
    pub fn prop_str(&self, node: &str, name: &str) -> Option<&'a str> {
        core::str::from_utf8(cstr(self.prop(node, name)?, 0)?).ok()
    }

    /// First `(base, size)` pair of `/memory`, honouring the root cell sizes.
    pub fn memory(&self) -> Option<(u64, u64)> {
        let cells = |name, default| match self.prop("", name) {
            Some(v) => be32(v, 0),
            None => Some(default),
        };
        let (ac, sc) = (cells("#address-cells", 2)?, cells("#size-cells", 1)?);
        let reg = self.prop("memory", "reg")?;
        let read = |off: usize, n: u32| match n {
            1 => be32(reg, off).map(u64::from),
            2 => Some(u64::from(be32(reg, off)?) << 32 | u64::from(be32(reg, off + 4)?)),
            _ => None,
        };
        Some((read(0, ac)?, read(4 * ac as usize, sc)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let strings = b"#address-cells\0#size-cells\0model\0reg\0";
        let mut s = Vec::new();
        let w = |s: &mut Vec<u8>, v: u32| s.extend(v.to_be_bytes());
        let name = |s: &mut Vec<u8>, n: &str| {
            w(s, BEGIN_NODE);
            s.extend(n.as_bytes());
            s.push(0);
            s.resize(s.len().next_multiple_of(4), 0);
        };
        let prop = |s: &mut Vec<u8>, off: u32, v: &[u8]| {
            w(s, PROP);
            w(s, v.len() as u32);
            w(s, off);
            s.extend(v);
            s.resize(s.len().next_multiple_of(4), 0);
        };
        name(&mut s, "");
        prop(&mut s, 0, &1u32.to_be_bytes());
        prop(&mut s, 15, &1u32.to_be_bytes());
        prop(&mut s, 27, b"Test board\0");
        name(&mut s, "soc");
        name(&mut s, "memory@99");
        prop(&mut s, 33, &[0xff; 8]); // not a child of the root: must be ignored
        w(&mut s, END_NODE);
        w(&mut s, END_NODE);
        name(&mut s, "memory@0");
        prop(&mut s, 33, &[0, 0, 0, 0, 0x80, 0, 0, 0]);
        w(&mut s, END_NODE);
        w(&mut s, END_NODE);
        w(&mut s, 9);

        let total = 40 + s.len() + strings.len();
        let mut b = Vec::new();
        for v in [
            MAGIC,
            total as u32,
            40,
            (40 + s.len()) as u32,
            0,
            17,
            16,
            0,
            strings.len() as u32,
            s.len() as u32,
        ] {
            w(&mut b, v);
        }
        b.extend(s);
        b.extend(strings);
        b
    }

    #[test]
    fn reads_model_and_memory() {
        let b = sample();
        let f = Fdt::new(&b).unwrap();
        assert_eq!(f.prop_str("", "model"), Some("Test board"));
        assert_eq!(f.memory(), Some((0, 0x8000_0000)));
        assert_eq!(f.prop("", "absent"), None);
    }

    #[test]
    fn corrupt_input_never_panics() {
        let good = sample();
        for len in 0..good.len() {
            assert!(Fdt::new(&good[..len]).is_none());
        }
        for i in 0..good.len() {
            for v in [0, 1, 0x7f, 0xff] {
                let mut b = good.clone();
                b[i] = v;
                if let Some(f) = Fdt::new(&b) {
                    let _ = (f.prop_str("", "model"), f.memory());
                }
            }
        }
    }
}
