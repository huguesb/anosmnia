//! Strangers against the heap that the router gives the admin service, with its allocator.
//! They show as many certificates as they may, and hold back the signature. The numbers are
//! those of the router when this is built for ARM.
mod fake;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use admin::*;
use erase::Regions;
use fake::*;
use linked_list_allocator::LockedHeap;
use tls::client::rustls::client::ResolvesClientCert;
use tls::client::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tls::client::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tls::client::rustls::sign::CertifiedKey;
use tls::client::rustls::*;

std::thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static FULL: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}
/// Pointers are larger here than on the router.
const HERE: usize = HEAP * size_of::<usize>() / 4;
static INNER: Regions<LockedHeap, 8> =
    Regions::new(LockedHeap::empty(), [const { LockedHeap::empty() }; 8]);
#[repr(align(4096))]
struct Memory(std::cell::UnsafeCell<[u8; HERE]>);
// SAFETY: only the allocator uses it.
unsafe impl Sync for Memory {}
static MEMORY: Memory = Memory(std::cell::UnsafeCell::new([0; HERE]));

struct Limited;
// SAFETY: done by one of two allocators, and freed by the same.
unsafe impl GlobalAlloc for Limited {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.get() {
            // SAFETY: as promised by the caller.
            let at = unsafe { INNER.alloc(layout) };
            PEAK.set(PEAK.get().max(used()));
            if !at.is_null() {
                return at;
            }
            if FULL.get() == 0 {
                FULL.set(layout.size());
            }
        }
        // SAFETY: as promised by the caller.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        let start = MEMORY.0.get() as usize;
        // SAFETY: as promised by the caller.
        match (start..start + HERE).contains(&(at as usize)) {
            true => unsafe { INNER.dealloc(at, layout) },
            false => unsafe { System.dealloc(at, layout) },
        }
    }
}
#[global_allocator]
static ALLOCATOR: Limited = Limited;

fn counted<T>(act: impl FnOnce() -> T) -> T {
    COUNTING.set(true);
    let result = act();
    COUNTING.set(false);
    result
}

/// Gives the allocator its memory, all of it free. The tests take turns: each has it until it
/// drops what this returns.
fn start() -> std::sync::MutexGuard<'static, ()> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: nobody else uses it, and one test runs at a time.
    let memory = unsafe { &mut *MEMORY.0.get() };
    let each = STRANGER_HEAP * size_of::<usize>() / 4;
    INNER.init(memory, each, |heap, memory| {
        // SAFETY: as above.
        unsafe {
            *heap.lock() = linked_list_allocator::Heap::empty();
            heap.lock().init(memory.as_mut_ptr(), memory.len());
        }
    });
    turn
}

fn used() -> usize {
    let heaps = INNER.each.iter().chain([&INNER.common]);
    heaps.map(|h| h.lock().used()).sum()
}

/// Any router will do, and it shows many certificates.
#[derive(Debug)]
struct Greedy(Arc<CertifiedKey>);
impl ResolvesClientCert for Greedy {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}
impl ServerCertVerifier for Greedy {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::Unknown(0xfe44)]
    }
}

/// `size` is that of all other certificates, of `each` bytes.
fn stranger(size: usize, each: usize) -> ClientConnection {
    let key = secret(STRANGER);
    let mut chain = vec![key.certificate("x", &[], &[])];
    let first = chain[0].len() + 5;
    chain.extend(vec![
        CertificateDer::from(vec![7; each]);
        (size - first) / (each + 5)
    ]);
    let own = Greedy(Arc::new(CertifiedKey::new(chain, Arc::new(key))));
    let own = Arc::new(own);
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(own.clone())
        .with_client_cert_resolver(own);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.enable_sni = false;
    // The first record ends in the signature, which is held back.
    config.max_fragment_size = Some(size + 4 + 4 + 20 + 5);
    let name = ServerName::try_from("router").unwrap();
    let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
    client.set_buffer_limit(None);
    client
}

#[test]
fn strangers_with_many_certificates() {
    let _turn = start();
    let mut router = Fake::default();
    let (p, key) = (provider(), host_keys(ROUTER));
    let mut server: Box<Server<8>> =
        Box::new(counted(|| Server::new(0, p, key, false, &mut router)));
    let idle = used();
    // The first two fit into what the router takes, and the last does not.
    for (size, each, fits) in [
        (tls::FIRST_INPUT - 150, 0, true),
        (tls::FIRST_INPUT - 150, 1, true),
        (tls::FIRST_INPUT + 1000, 0, false),
    ] {
        PEAK.set(0);
        let ids: Vec<_> = (0..8)
            .map(|n| {
                let address = std::net::Ipv4Addr::from(0x0a01_0014 + n / 4);
                let id = counted(|| server.connect(0, address)).unwrap();
                let mut client = stranger(size, each);
                let mut input = output(&mut client);
                loop {
                    let mut out = [0; MAX_OUT];
                    let step = counted(|| server.step(id, 0, &input, &mut router, &mut out));
                    input.drain(..step.used);
                    let mut answer = &out[..step.reply];
                    while !answer.is_empty() {
                        client.read_tls(&mut answer).unwrap();
                        client.process_new_packets().unwrap();
                    }
                    if step.used == 0 && step.reply == 0 {
                        break;
                    }
                }
                // All records but the last, which has the signature.
                let flight = output(&mut client);
                let mut ends = vec![0];
                while *ends.last().unwrap() < flight.len() {
                    let at = *ends.last().unwrap();
                    let len = u16::from_be_bytes([flight[at + 3], flight[at + 4]]);
                    ends.push(at + 5 + usize::from(len));
                }
                let mut rest = &flight[..ends[ends.len() - 2]];
                let mut closed = false;
                while !rest.is_empty() && !closed {
                    let part = &rest[..rest.len().min(8192)];
                    let step = counted(|| server.step(id, 0, part, &mut router, &mut [0; MAX_OUT]));
                    rest = &rest[step.used..];
                    closed = step.close;
                }
                // Even less may fill his part of the memory, which ends the connection too.
                assert!(closed || fits, "{size} bytes, {each} in each");
                id
            })
            .collect();
        println!("{size} bytes, {each} in each: {} of {HERE}", PEAK.get());
        assert_eq!(FULL.get(), 0, "the heap is full");
        assert!(PEAK.get() < HERE * 7 / 10);
        ids.into_iter()
            .for_each(|id| counted(|| server.disconnect(id)));
        assert_eq!(used(), idle);
    }
}

/// A hello with one extension full of the smallest entries, cut off somewhere.
fn hello(kind: u16, entry: &[u8], size: usize, cut: usize) -> Vec<u8> {
    let mut list = entry.repeat(size / entry.len());
    list.splice(0..0, (list.len() as u16).to_be_bytes());
    let mut extensions = vec![0, 43, 0, 3, 2, 3, 4];
    extensions.extend(kind.to_be_bytes());
    extensions.extend((list.len() as u16).to_be_bytes());
    extensions.extend(list);
    let mut body = [&[3, 3][..], &[1; 32], &[0, 0, 2, 0x13, 3, 1, 0]].concat();
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut record = vec![22, 3, 1];
    record.extend((body.len() as u16 + 4).to_be_bytes());
    record.extend([1, 0]);
    record.extend((body.len() as u16).to_be_bytes());
    record.extend(body);
    record.truncate(record.len().saturating_sub(cut).max(1));
    record
}

/// Strangers come, send parts of messages of all sizes and go, in any order. That leaves
/// holes, but only in their own parts of the memory.
#[test]
fn strangers_who_leave_holes() {
    let _turn = start();
    let mut router = Fake {
        leases: 1024,
        log: vec![b'x'; 64 << 10],
        ..Fake::default()
    };
    let (p, key) = (provider(), host_keys(ROUTER));
    let mut server: Box<Server<8>> =
        Box::new(counted(|| Server::new(0, p, key, false, &mut router)));
    let mut state = 1u64;
    let mut below = move |n: usize| {
        state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        (state >> 33) as usize % n
    };
    let mut ids: [Option<u32>; 8] = [None; 8];
    let idle = INNER.common.lock().used();
    let hole = largest_hole();
    for round in 0..3000 {
        let n = below(8);
        if let Some(id) = ids[n].take() {
            counted(|| server.disconnect(id));
        }
        let address = std::net::Ipv4Addr::from(0x0a01_0014 + n as u32);
        let id = counted(|| server.connect(0, address)).unwrap();
        ids[n] = Some(id);
        let input = match below(20).saturating_sub(9) {
            0 => {
                let mut client = stranger(tls::FIRST_INPUT - 150, below(3));
                let mut input = output(&mut client);
                let mut out = [0; MAX_OUT];
                let step = counted(|| server.step(id, 0, &input, &mut router, &mut out));
                input.clear();
                let mut answer = &out[..step.reply];
                while !answer.is_empty() {
                    client.read_tls(&mut answer).unwrap();
                    let _ = client.process_new_packets();
                }
                let flight = output(&mut client);
                flight[..flight.len().saturating_sub(below(400))].to_vec()
            }
            kind => {
                let (kind, entry) = [
                    (51, &[0x11, 0xec, 0, 1, 7][..]),
                    (16, &[1, b'x']),
                    (10, &[0x12, 0x34]),
                    (13, &[0x12, 0x34]),
                    (0, &[0, 0, 1, b'a']),
                ][kind % 5];
                let size = 10 + below(7000);
                hello(kind, entry, size, [0, 1, below(size)][below(3)])
            }
        };
        for part in input.chunks(1 + below(8000)) {
            let step = counted(|| server.step(id, 0, part, &mut router, &mut [0; MAX_OUT]));
            if step.close {
                ids[n] = None;
                break;
            }
        }
        assert_eq!(INNER.common.lock().used(), idle, "in round {round}");
        assert_eq!(
            FULL.get(),
            0,
            "no room for that many bytes in round {round}"
        );
    }
    // Those who are left do not keep an administrator from a login and his largest answer.
    counted(|| server.disconnect(ids[0].take().unwrap_or(0)));
    let id = counted(|| server.connect(0, [10, 1, 0, 9].into())).unwrap();
    let mut client = client(ADMIN);
    let request = b"GET /leases HTTP/1.1\r\nHost: router\r\n\r\n";
    std::io::Write::write_all(&mut client.writer(), request).unwrap();
    let mut input = vec![];
    let mut answered = 0;
    loop {
        input.extend(output(&mut client));
        let mut out = [0; MAX_OUT];
        let step = counted(|| server.step(id, 0, &input, &mut router, &mut out));
        assert!(!step.close);
        input.drain(..step.used);
        answered += step.reply;
        let mut answer = &out[..step.reply];
        while !answer.is_empty() {
            client.read_tls(&mut answer).unwrap();
            client.process_new_packets().unwrap();
        }
        let _ = std::io::Read::read_to_end(&mut client.reader(), &mut vec![]);
        if step.used == 0 && step.reply == 0 && !client.wants_write() {
            break;
        }
    }
    assert_eq!(server.rank(id), Some(tcp::Rank::Essential));
    assert!(answered > 50_000, "{answered}");
    counted(|| server.disconnect(id));
    // They have left nothing where the others' memory is, and no holes.
    assert_eq!(largest_hole(), hole);
}

fn largest_hole() -> usize {
    let (mut fits, mut not) = (0, HERE);
    while not - fits > 1024 {
        let size = fits.midpoint(not);
        let layout = Layout::from_size_align(size, 8).unwrap();
        // SAFETY: given back at once.
        let at = unsafe { INNER.common.alloc(layout) };
        if at.is_null() {
            not = size;
        } else {
            // SAFETY: as above.
            unsafe { INNER.common.dealloc(at, layout) };
            fits = size;
        }
    }
    fits
}

/// More than his part: the connection ends, and the others go on.
#[test]
fn a_stranger_who_needs_too_much() {
    let _turn = start();
    let mut router = Fake::default();
    let (p, key) = (provider(), host_keys(ROUTER));
    let mut server: Box<Server<8>> =
        Box::new(counted(|| Server::new(0, p, key, false, &mut router)));
    let idle = used();
    let ids = [(); 2].map(|()| counted(|| server.connect(0, [10, 1, 0, 20].into())).unwrap());
    // Somebody has nearly all of it.
    let layout =
        Layout::from_size_align(STRANGER_HEAP * size_of::<usize>() / 4 - 20_000, 8).unwrap();
    let (at, _) = erase::within(0, || unsafe { INNER.alloc(layout) });
    let hello = output(&mut client(ADMIN));
    let mut step = |id| counted(|| server.step(id, 0, &hello, &mut router, &mut [0; MAX_OUT]));
    assert!(step(ids[0]).close && !step(ids[1]).close);
    // SAFETY: from above.
    unsafe { INNER.dealloc(at, layout) };
    counted(|| server.disconnect(ids[1]));
    assert_eq!((used(), FULL.get()), (idle, 0));
}

/// What a login needs of a stranger's part.
#[test]
fn a_login_fits() {
    let _turn = start();
    let mut router = Fake::default();
    let (p, key) = (provider(), host_keys(ROUTER));
    let mut server: Box<Server<8>> =
        Box::new(counted(|| Server::new(0, p, key, false, &mut router)));
    let idle = used();
    let id = counted(|| server.connect(0, [10, 1, 0, 9].into())).unwrap();
    let mut client = client(ADMIN);
    PEAK.set(0);
    while server.rank(id) == Some(tcp::Rank::New) {
        let mut input = output(&mut client);
        let mut out = [0; MAX_OUT];
        loop {
            let step = counted(|| server.step(id, 0, &input, &mut router, &mut out));
            input.drain(..step.used);
            let mut answer = &out[..step.reply];
            while !answer.is_empty() {
                client.read_tls(&mut answer).unwrap();
                client.process_new_packets().unwrap();
            }
            if step.used == 0 && step.reply == 0 {
                break;
            }
        }
    }
    // The same as on the router only when this is built for ARM.
    let (login, part) = (PEAK.get() - idle, STRANGER_HEAP * size_of::<usize>() / 4);
    println!("a login: {login} of {part}");
    assert!(login < part * 3 / 4);
}
