//! Small formats: what the loader and the kernel read from a disk, from U-Boot and
//! from processes.
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::LazyLock;

use abi::image::{BASE, STACK_TOP};
use image::{BootState, Claim, HEADER, Header, Reject, SigningKey, Started, Trust, Version};
use layout::Layout;
use peerlookup::Addresses;
use storage::keyring::{self, Keyring, Kind, Refused};
use store::BLOCK;

use crate::input::{Input, random};

#[path = "../../kernel/src/space.rs"]
#[allow(dead_code)]
mod space;

static SIGNED: LazyLock<([u8; HEADER], Trust)> = LazyLock::new(|| {
    let key = SigningKey::from_seeds(&[1; 32], &[1; 32]);
    let platform = image::platform("test").unwrap();
    let trust = Trust {
        platform,
        keys: [key.id(), [0; 32]],
    };
    let header = key.sign(platform, Version::default(), b"payload", &[0; 32]);
    (header.unwrap(), trust)
});

/// Changes any number of bytes.
fn change(i: &mut Input, bytes: &mut [u8]) {
    while !i.is_empty() {
        let at = usize::from(i.u16()) % bytes.len();
        bytes[at] = i.u8();
    }
}

fn partitions(i: &mut Input) {
    let mut block = [0; BLOCK];
    block[510..].copy_from_slice(&[0x55, 0xaa]);
    let sizes = [
        0,
        1,
        layout::BLOCKS,
        layout::LEAST,
        layout::LEAST - 1,
        0x8000_0000,
        u32::MAX,
    ];
    for n in 0..4 {
        let at = 446 + 16 * n;
        block[at + 4] = i.pick(&[layout::KIND, 0x83, 0]);
        let first = i.pick(&[0, 1, 2048, u32::MAX - layout::BLOCKS, u32::MAX]);
        let first = first.wrapping_add(i.below(4) as u32);
        block[at + 8..at + 12].copy_from_slice(&first.to_le_bytes());
        block[at + 12..at + 16].copy_from_slice(&i.pick(&sizes).to_le_bytes());
    }
    change(i, &mut block);
    let Some(l) = Layout::find(&block) else {
        return;
    };
    let all = layout::partitions(&block).unwrap();
    let regions = [
        l.boot_state,
        l.preshared,
        l.secrets,
        l.config,
        l.time_mark,
        l.leases,
        l.older_config,
        l.logins,
        l.tunnel_keys,
        l.router_keys,
        l.slot_a,
        l.slot_b,
    ];
    let mut end = 0;
    for r in regions.into_iter().chain(l.lists) {
        assert!(r.first > 0 && u64::from(r.first) >= end, "they overlap");
        end = u64::from(r.first) + u64::from(r.blocks);
        let inside = all.iter().filter(|p| p.kind == layout::KIND).any(|p| {
            let (from, len) = (u64::from(p.region.first), u64::from(p.region.blocks));
            u64::from(r.first) >= from && end <= from + len
        });
        assert!(inside, "outside our partition");
    }
}

fn header(i: &mut Input) {
    let (good, trust) = &*SIGNED;
    let mut head = *good;
    // Half of the time without the first block, or the rest would hardly ever be reached.
    let from = if i.u8() & 1 == 0 { 0 } else { BLOCK };
    change(i, &mut head[from..]);
    let (first, proof) = head.split_first_chunk().unwrap();
    let _ = Header::parse(first);
    let prove = |claim: Claim| claim.prove(proof.try_into().unwrap());
    let result = Claim::check(first, trust).and_then(prove);
    assert_eq!(result.is_ok(), head == *good);
    if from != 0 && head != *good {
        assert_eq!(result.unwrap_err(), Reject::WrongSignature);
    }
}

fn boot_state(i: &mut Input) {
    let bytes = i.0;
    if let Some(state) = BootState::decode(bytes) {
        assert_eq!(BootState::decode(&state.encode()), Some(state));
    }
    let word = i.u32();
    if let Some(started) = Started::decode(word) {
        assert_eq!(started.encode(), word);
    }
}

/// Keys that are added and removed, beside a map.
fn keys(i: &mut Input) {
    let first = i.u8();
    let kind = Kind::ALL[usize::from(first & 3)];
    if first < 60 {
        let mut bytes = Keyring::new(kind).bytes().to_vec();
        change(i, &mut bytes);
        let names = keyring::names(kind, &bytes).map(|n| n.copied().collect::<Vec<_>>());
        assert_eq!(names.is_some(), Keyring::parse(kind, &bytes).is_some());
        for name in names.into_iter().flatten() {
            let name = name.split(|b| *b == 0).next().unwrap();
            let _ = keyring::find(kind, &bytes, name);
        }
        return;
    }
    let mut ring = Keyring::new(kind);
    let mut model = BTreeMap::new();
    while !i.is_empty() {
        let op = i.u8();
        let len = i.pick(&[1usize, 1, 2, 0, 31, 32, 33]);
        let name = vec![op >> 3; len];
        let good = (1..=32).contains(&len) && op >> 3 != 0;
        if op & 1 == 0 {
            let key = vec![i.u8() % 3; kind.secret()];
            let result = ring.add(&name, &key);
            match result {
                Ok(()) => assert!(*model.entry(name).or_insert_with(|| key.clone()) == key && good),
                Err(Refused::Exists) => assert_ne!(model[&name], key),
                Err(Refused::Full) => assert!(model.len() >= 4 && !model.contains_key(&name)),
                Err(Refused::NoSecret) => assert_eq!(key[0], 0),
                Err(e) => assert!(!good, "{e:?}"),
            }
        } else {
            let known = model.remove(&name).is_some();
            assert_eq!(ring.remove(&name).is_ok(), known);
        }
        assert_eq!(
            keyring::names(kind, ring.bytes()).unwrap().count(),
            model.len()
        );
        for (name, key) in &model {
            assert_eq!(keyring::find(kind, ring.bytes(), name), Some(&key[..]));
        }
    }
}

/// A device tree of any shape.
fn tree(i: &mut Input) {
    let strings = b"#address-cells\0#size-cells\0model\0reg\0";
    let mut s: Vec<u8> = vec![];
    while i.0.len() > 8 && s.len() < 4000 {
        match i.u8() % 8 {
            0..3 => {
                s.extend(1u32.to_be_bytes());
                s.extend(i.pick(&[&b""[..], b"memory", b"memory@0", b"soc@1", b"memory@"]));
                s.push(0);
                s.resize(s.len().next_multiple_of(4), 0);
            }
            3..6 => {
                let len = i.pick(&[4usize, 8, 16, 0, 3]);
                let value: Vec<u8> = (0..len).map(|_| i.u8() & 0x83).collect();
                s.extend(3u32.to_be_bytes());
                let len = if i.u8() < 250 { len as u32 } else { u32::MAX };
                s.extend(len.to_be_bytes());
                let name = i.pick(&[0u32, 15, 27, 33, 38, 39, u32::MAX]);
                s.extend(name.to_be_bytes());
                s.extend(value);
                s.resize(s.len().next_multiple_of(4), 0);
            }
            6 => s.extend(2u32.to_be_bytes()),
            _ => s.extend(i.pick(&[4u32, 9, 5, 0]).to_be_bytes()),
        }
    }
    s.extend(9u32.to_be_bytes());
    let total = (40 + s.len() + strings.len()) as u32;
    let sizes = (strings.len() as u32, s.len() as u32);
    let fields = [
        0xd00d_feed,
        total,
        40,
        40 + sizes.1,
        0,
        17,
        16,
        0,
        sizes.0,
        sizes.1,
    ];
    let mut blob: Vec<u8> = fields.iter().flat_map(|f| f.to_be_bytes()).collect();
    blob.extend(s);
    blob.extend(strings);
    i.damage(&mut blob);
    if let Some(f) = fdt::Fdt::new(&blob) {
        let _ = (f.memory(), f.prop_str("", "model"), f.prop("memory", "reg"));
    }
}

/// Pointers of a process, against a map of its bytes.
fn pointers(i: &mut Input) {
    let sizes = [0, 1, 4096, 8192, 5000];
    let (image, ram, stack) = (i.pick(&sizes), i.pick(&sizes), i.pick(&sizes));
    // Constant memory, so that nothing has to be leaked.
    static IMAGE: [u8; 8192] = [1; 8192];
    let (mut ram_bytes, mut stack_bytes) = (vec![2; ram], vec![3; stack]);
    // SAFETY: both live until the end of this function, after the last use of the
    // space, and nothing else uses them before.
    let (ram_ref, stack_ref) = unsafe {
        let a: &'static mut [u8] = std::slice::from_raw_parts_mut(ram_bytes.as_mut_ptr(), ram);
        let b: &'static mut [u8] = std::slice::from_raw_parts_mut(stack_bytes.as_mut_ptr(), stack);
        (a, b)
    };
    let mut space = space::Space {
        table: 0,
        entry: BASE,
        image: &IMAGE[..image],
        data: &[],
        ram: ram_ref,
        stack: stack_ref,
        heap: 0,
    };
    let kind = |at: u64| match at {
        a if (BASE as u64..(BASE + image) as u64).contains(&a) => 1,
        a if ((BASE + image) as u64..(BASE + image + ram) as u64).contains(&a) => 2,
        a if ((STACK_TOP - stack) as u64..STACK_TOP as u64).contains(&a) => 3,
        _ => 0,
    };
    while !i.is_empty() {
        let places = [
            0,
            BASE,
            BASE + image,
            BASE + image + ram,
            STACK_TOP - stack,
            STACK_TOP,
            u32::MAX as usize,
            0x8000_0000,
        ];
        let near =
            |i: &mut Input| i.pick(&[0u32, 1, 2, 100, 4095, 4096, 5000, u32::MAX, u32::MAX - 1]);
        let addr = (i.pick(&places) as u32).wrapping_add(near(i));
        let len = match i.u8() {
            0..200 => near(i),
            _ => i.pick(&[
                u32::MAX,
                0x8000_0000,
                0u32.wrapping_sub(addr),
                STACK_TOP as u32,
            ]),
        };
        let kinds = || {
            let ends =
                [0, 1, 2].map(|n| u64::from(addr) + u64::from(len).saturating_sub(1) * n / 2);
            let first = kind(ends[0]);
            // The areas are whole, so the first and the last byte say it all.
            (first == kind(ends[2]) && u64::from(len) <= 8192).then_some(first)
        };
        let may = kinds().unwrap_or(0);
        let read = space.readable(addr, len).map(<[u8]>::to_vec);
        let written = space.writable(addr, len).map(|w| w.to_vec());
        if len == 0 {
            assert!(read.is_some() && written.is_some());
            continue;
        }
        assert_eq!(read.is_some(), may != 0, "{addr:#x} {len:#x}");
        assert_eq!(written.is_some(), may > 1, "{addr:#x} {len:#x}");
        for bytes in [read, written].into_iter().flatten() {
            assert!(bytes.len() == len as usize && bytes.iter().all(|b| *b == may));
        }
    }
}

/// The last addresses of the peers, beside a list.
fn addresses(i: &mut Input) {
    let mut bytes = Addresses::default().encode().to_vec();
    let len = usize::from(i.u8());
    bytes.resize(len.max(1), 0);
    bytes[0] = i.u8() % 3;
    for b in &mut bytes[1..] {
        *b = i.u8();
    }
    let mut a = Addresses::decode(&bytes);
    assert_eq!(Addresses::decode(&a.encode()), a);
    // The first version has only IPv4.
    let size = if bytes[0] == 1 { 38 } else { 50 };
    let known = [0, 1].map(|n| {
        let entry = bytes.get(1 + size * n..1 + size * (n + 1))?;
        a.get(n, entry[..32].try_into().unwrap())
    });
    for (n, at) in known.into_iter().enumerate() {
        let Some(at) = at else { continue };
        assert!(bytes[0] != 0 && at.port() != 0, "{at}");
        let good = match at.ip() {
            IpAddr::V4(ip) => {
                !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast())
            }
            IpAddr::V6(ip) => bytes[0] == 2 && ip.segments()[0] >> 13 == 1,
        };
        assert!(good, "{at}");
        assert_eq!(
            a.get(n, &[0xee; 32]).is_some(),
            bytes[1 + size * n..].starts_with(&[0xee; 32])
        );
        for to in ["192.0.2.1:7", "[2001:db8::1]:7"].map(|t| t.parse().unwrap()) {
            assert!(a.set(n, [5; 32], to) && !a.set(n, [5; 32], to));
            assert_eq!(a.get(n, &[5; 32]), Some(to));
            assert_eq!(Addresses::decode(&a.encode()), a);
        }
    }
}

/// What processes and the kernel tell each other. The other side may be hostile.
fn messages(i: &mut Input) {
    macro_rules! again {
        ($t:ty) => {{
            let first = <$t>::decode(&i.array());
            let bytes = first.encode();
            assert_eq!(<$t>::decode(&bytes).encode(), bytes);
        }};
    }
    match i.u8() % 7 {
        0 => again!(abi::Lease),
        1 => again!(abi::Network),
        2 => again!(abi::ServiceStatus),
        3 => again!(abi::SecretNames),
        4 => {
            let first = wg::Command::decode(&i.array());
            if let Some(c) = first {
                let bytes = c.encode();
                let again = wg::Command::decode(&bytes).unwrap().encode();
                assert_eq!(*again, *bytes);
            }
        }
        5 => {
            if let Some(r) = wg::PeerReport::decode(&i.array()) {
                assert_eq!(wg::PeerReport::decode(&r.encode()), Some(r));
            }
        }
        _ => again!(abi::System),
    }
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let parts = [
        partitions, header, boot_state, keys, tree, pointers, messages, addresses,
    ];
    parts[i.below(parts.len())](&mut i);
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = random(240, 100);
    for (n, s) in all.iter_mut().enumerate() {
        s[0] = (n % 8) as u8;
    }
    // One that changes nothing.
    all.push(vec![1]);
    all
}
