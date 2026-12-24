//! The TLS server from the first byte. Whoever is let in has proven a key that is
//! known, whatever he sends, and what arrives is what a client has sent.
use std::io::{Read, Write};
use std::sync::{Arc, LazyLock};

use ::tls::client::rustls::client::ResolvesClientCert;
use ::tls::client::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use ::tls::client::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use ::tls::client::rustls::sign::CertifiedKey;
use ::tls::client::rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme, version,
};
use ::tls::{Connection, HostKeys, MAX_INPUT, PrivateKey, Provider, Server, provider};

use crate::input::{Input, random as seeds_of};

fn random(out: &mut [u8]) {
    std::thread_local!(static STATE: std::cell::Cell<u64> = const { std::cell::Cell::new(1) });
    for byte in out {
        let next = STATE
            .get()
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(11);
        STATE.set(next);
        *byte = (next >> 56) as u8;
    }
}

struct Fixed {
    provider: Provider,
    server: Server,
    /// Three known ones and a stranger's.
    keys: [PrivateKey; 4],
}

static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
    let provider = provider(random);
    let keys = [
        PrivateKey::ed25519(&[1; 32]),
        PrivateKey::p256(&[2; 32]).unwrap(),
        PrivateKey::hybrid(&[4; 64]),
        PrivateKey::ed25519(&[3; 32]),
    ];
    let known = [0, 1, 2].map(|n: usize| keys[n].public().id());
    let own = HostKeys::derive(&[9; 32]);
    let address = "10.1.0.1".parse().unwrap();
    Fixed {
        server: Server::new(&provider, &own, &[address], &["router"], &known).unwrap(),
        provider,
        keys,
    }
});

/// A client that shows any certificate.
#[derive(Debug)]
struct Any(Arc<CertifiedKey>, SignatureScheme);

impl ResolvesClientCert for Any {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

impl ServerCertVerifier for Any {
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
        Ok(HandshakeSignatureValid::assertion())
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
        vec![self.1]
    }
}

/// Passes bytes to the server as they come from TCP.
fn give(
    server: &mut Connection,
    bytes: &[u8],
    piece: usize,
    data: &mut Vec<u8>,
) -> (bool, Vec<u8>) {
    let mut out = vec![];
    for part in bytes.chunks(piece) {
        let mut rest = part;
        while !rest.is_empty() {
            let (used, result) = server.receive(rest, &mut out, data);
            assert!(used <= rest.len() && out.len() < 100_000);
            if result.is_err() {
                return (false, out);
            }
            assert!(used > 0, "it does not go on");
            rest = &rest[used..];
        }
    }
    (true, out)
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let mode = i.u8();
    let mut server = FIXED.server.accept().unwrap();
    let piece = [1, 100, 700, MAX_INPUT][usize::from(mode >> 6)];
    let mut got = vec![];
    if mode & 7 == 0 {
        // Anything, but often with the start of a record.
        while !i.is_empty() {
            let len = usize::from(i.u16()) % 6000;
            let mut record = vec![22, 3, 3, (len >> 8) as u8, len as u8];
            record.extend(i.bytes(len));
            i.damage(&mut record);
            if !give(&mut server, &record, piece, &mut got).0 {
                break;
            }
        }
        assert!(server.client().is_none() && got.is_empty());
        return;
    }

    let signer = i.below(4);
    let shown = i.below(4);
    let mut certificate = FIXED.keys[shown].certificate("omniactl", &[], &[]).to_vec();
    if mode & 7 == 1 {
        i.damage(&mut certificate);
    }
    let own = CertifiedKey::new(
        vec![certificate.into()],
        Arc::new(FIXED.keys[signer].clone()),
    );
    let any = Arc::new(Any(
        Arc::new(own),
        // The hybrid one, or that for curl.
        match mode & 32 {
            0 => SignatureScheme::Unknown(0xfe44),
            _ => SignatureScheme::ECDSA_NISTP384_SHA384,
        },
    ));
    let mut config = ClientConfig::builder_with_provider(FIXED.provider.clone())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(any.clone())
        .with_client_cert_resolver(any);
    if mode & 8 == 0 {
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    config.enable_sni = mode & 16 != 0;
    let name = ServerName::try_from("router").unwrap();
    let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
    client.set_buffer_limit(None);

    let mut sent = vec![];
    let mut clean = mode & 7 != 1;
    let mut closed = false;
    for _ in 0..12 {
        let mut bytes = vec![];
        while client.wants_write() {
            client.write_tls(&mut bytes).unwrap();
        }
        let before = bytes.clone();
        if mode & 7 == 2 {
            i.damage(&mut bytes);
        }
        clean &= before == bytes;
        let (good, answer) = give(&mut server, &bytes, piece, &mut got);
        if let Some(who) = server.client() {
            assert_eq!(*who, FIXED.keys[signer].public().id(), "not his key");
            assert!(signer < 3 && (shown == signer || !clean), "a stranger");
        } else {
            assert!(got.is_empty(), "data from someone unknown");
        }
        assert!(sent.starts_with(&got), "that was not sent");
        let mut answer = &answer[..];
        let mut alive = good;
        while alive && !answer.is_empty() {
            client.read_tls(&mut answer).unwrap();
            alive = client.process_new_packets().is_ok();
        }
        if !alive {
            break;
        }
        if clean && !client.is_handshaking() && server.client().is_some() {
            assert_eq!(got.len(), sent.len(), "something is missing");
        }
        if client.is_handshaking() || i.is_empty() || closed {
            continue;
        }
        match i.u8() {
            0..200 => {
                let data = vec![i.u8(); i.pick(&[0, 1, 100, 5000, 40_000])];
                client.writer().write_all(&data).unwrap();
                sent.extend(data);
            }
            200..230 => {
                let _ = client.refresh_traffic_keys();
            }
            230..240 => {
                client.send_close_notify();
                closed = true;
            }
            _ if server.client().is_none() => {}
            _ => {
                let mut out = [0; 5000];
                let len = server
                    .send(&vec![1; usize::from(i.u16()) % 4096], &mut out)
                    .unwrap();
                let mut answer = &out[..len];
                while !answer.is_empty() {
                    client.read_tls(&mut answer).unwrap();
                    client.process_new_packets().unwrap();
                    let _ = client.reader().read_to_end(&mut vec![]);
                }
            }
        }
    }
    if clean && signer == shown && signer < 3 && mode & 8 == 0 {
        assert!(server.client().is_some(), "a known client was refused");
    }
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = seeds_of(60, 60);
    for (n, s) in all.iter_mut().enumerate() {
        s[0] = s[0] & 0xc0 | [3, 1, 2, 0][n % 4];
        s[2] = s[1];
    }
    all
}
