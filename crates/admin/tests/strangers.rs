//! Strangers against the heap that the router gives the admin service, with its allocator.
//! They show as many certificates as they may, and hold back the signature. The numbers are
//! those of the router when this is built for ARM.
mod fake;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use admin::*;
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
static INNER: LockedHeap = LockedHeap::empty();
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
            PEAK.set(PEAK.get().max(INNER.lock().used()));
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
    // SAFETY: nobody else uses it.
    unsafe { INNER.lock().init(MEMORY.0.get().cast(), HERE) };
    let mut router = Fake::default();
    let (p, key) = (provider(), host_keys(ROUTER));
    let mut server: Box<Server<8>> =
        Box::new(counted(|| Server::new(0, p, key, false, &mut router)));
    let idle = INNER.lock().used();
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
                assert_eq!(closed, !fits, "{size} bytes, {each} in each");
                id
            })
            .collect();
        println!("{size} bytes, {each} in each: {} of {HERE}", PEAK.get());
        assert_eq!(FULL.get(), 0, "the heap is full");
        assert!(PEAK.get() < HERE * 7 / 10);
        ids.into_iter()
            .for_each(|id| counted(|| server.disconnect(id)));
        assert_eq!(INNER.lock().used(), idle);
    }
}
