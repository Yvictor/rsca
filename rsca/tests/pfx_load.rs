//! PFX loading and signing under OpenSSL 3.
//!
//! Fixtures in `tests/fixtures` hold a throwaway self-signed key (CN
//! `A123456789-00-00`, password `A123456789`), generated with:
//!
//! ```sh
//! openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem \
//!     -days 7300 -subj "/C=TW/O=rsca-test/CN=A123456789-00-00"
//! # legacy: RC2-40 cert bag, 3DES key bag, SHA1 MAC
//! openssl pkcs12 -export -inkey key.pem -in cert.pem -name rsca-test \
//!     -out legacy_rc2_3des.pfx -passout pass:A123456789 \
//!     -certpbe PBE-SHA1-RC2-40 -keypbe PBE-SHA1-3DES
//! # modern: PBES2 / PBKDF2 / AES-256-CBC, SHA256 MAC
//! openssl pkcs12 -export -inkey key.pem -in cert.pem -name rsca-test \
//!     -out modern_aes256.pfx -passout pass:A123456789 \
//!     -certpbe AES-256-CBC -keypbe AES-256-CBC -macalg sha256
//! ```

use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::{X509NameBuilder, X509};
use rsca::{init_openssl, load_cert, sign, SignType, TWCAError, TWCA};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const PASSWORD: &str = "A123456789";

fn fixture(name: &str) -> String {
    format!("{FIXTURES}/{name}")
}

fn check_load_and_sign(path: &str) {
    let ca = TWCA::new(path, PASSWORD, "127.0.0.1").expect("pfx should load");
    assert_eq!(ca.get_cert_person_id().unwrap(), "A123456789");
    assert!(ca.get_expire_time().is_ok());
    assert!(!ca.sign("test").unwrap().is_empty());
    for (st, prefix) in [(SignType::Pkcs1, "pkcs1."), (SignType::Pkcs7, "pkcs7.")] {
        let s = ca.uni_sign("test", st).unwrap();
        assert!(s.starts_with(prefix), "{s}");
        assert_eq!(s.split('.').count(), 4);
    }
}

#[test]
fn init_openssl_is_idempotent() {
    for _ in 0..3 {
        init_openssl().unwrap();
    }
    let handles: Vec<_> = (0..8).map(|_| std::thread::spawn(init_openssl)).collect();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

#[test]
fn legacy_rc2_3des_pfx_loads_and_signs() {
    check_load_and_sign(&fixture("legacy_rc2_3des.pfx"));
}

#[test]
fn modern_aes256_pfx_loads_and_signs() {
    check_load_and_sign(&fixture("modern_aes256.pfx"));
}

#[test]
fn wrong_password_is_ca_password_error() {
    for name in ["legacy_rc2_3des.pfx", "modern_aes256.pfx"] {
        let err = TWCA::new(&fixture(name), "wrong_password", "127.0.0.1").unwrap_err();
        assert!(
            matches!(err, TWCAError::CaPasswordError { .. }),
            "{name}: expected CaPasswordError, got {err:?}"
        );
    }
}

#[test]
fn legacy_pfx_via_load_cert_and_sign() {
    let der = std::fs::read(fixture("legacy_rc2_3des.pfx")).unwrap();
    let parsed = load_cert(&der, PASSWORD).expect("load_cert should parse legacy pfx");
    assert!(sign(parsed, b"1234567890").is_some());
    assert!(load_cert(&der, "wrong_password").is_none());
}

/// Build PFX files in-process with OpenSSL 3 itself (defaults and the legacy
/// RC2-40/3DES algorithms) and round-trip them through `TWCA::new`.
#[test]
fn openssl3_built_pfx_roundtrip() {
    init_openssl().unwrap();
    let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "A123456789-00-00")
        .unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&pkey).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    b.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = b.build();

    let dir = std::env::temp_dir().join(format!("rsca-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let modern = Pkcs12::builder()
        .name("rsca-test")
        .pkey(&pkey)
        .cert(&cert)
        .build2(PASSWORD)
        .unwrap();
    let legacy = Pkcs12::builder()
        .name("rsca-test")
        .pkey(&pkey)
        .cert(&cert)
        .key_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
        .cert_algorithm(Nid::PBE_WITHSHA1AND40BITRC2_CBC)
        .mac_md(MessageDigest::sha1())
        .build2(PASSWORD)
        .unwrap();

    for (file, p12) in [("modern.pfx", modern), ("legacy.pfx", legacy)] {
        let path = dir.join(file);
        std::fs::write(&path, p12.to_der().unwrap()).unwrap();
        let path = path.to_str().unwrap();
        check_load_and_sign(path);
        let err = TWCA::new(path, "wrong_password", "127.0.0.1").unwrap_err();
        assert!(matches!(err, TWCAError::CaPasswordError { .. }), "{err:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
