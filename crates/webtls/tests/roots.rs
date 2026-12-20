//! The roots of Let's Encrypt, with certificates that its own test servers have shown on
//! 2026-12-20. They are the ones that somebody with a usual certificate gets.

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use webtls::{Authority, Untrusted, check};

/// 2026-12-20.
const NOW: u64 = 1_797_750_000;

fn chain(name: &str) -> (String, Vec<CertificateDer<'static>>) {
    let path = format!("{}/tests/chains/{name}.pem", env!("CARGO_MANIFEST_DIR"));
    let chain = CertificateDer::pem_file_iter(path).unwrap();
    let chain = chain.map(|c| c.unwrap()).collect();
    (format!("valid.{name}.test-certs.letsencrypt.org"), chain)
}

/// Each of the four roots alone is enough for the servers under it. A server may send
/// the newer root with a signature of an older one, and then either will do.
#[test]
fn each_root_of_lets_encrypt_vouches_for_its_servers() {
    let all = Authority::Isrg.roots();
    for (name, roots) in [
        ("x1", [0, 3]),
        ("x2", [1, 2]),
        ("ye", [2, 2]),
        ("yr", [3, 3]),
    ] {
        let (host, chain) = chain(name);
        assert_eq!(Authority::Isrg.check(&host, &chain, NOW), Ok(()), "{name}");
        for (i, root) in all.iter().enumerate() {
            let expected = match roots.contains(&i) {
                true => Ok(()),
                false => Err(Untrusted::OtherAuthority),
            };
            assert_eq!(check(&[root], &host, &chain, NOW), expected, "{name} {i}");
        }
        let (other, later) = ("a.example", NOW + 30 * 86_400);
        let check = |host, time| Authority::Isrg.check(host, &chain, time);
        assert_eq!(check(other, NOW), Err(Untrusted::OtherName));
        assert_eq!(check(&host, later), Err(Untrusted::Expired));
    }
}
