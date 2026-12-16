//! The legacy PFX must load without the caller ever calling `rsca::init_openssl()`:
//! `TWCA::new` loads the providers lazily. Keep this file to a single test so
//! nothing else in this process loads the legacy provider first.

use rsca::{SignType, TWCA};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

#[test]
fn legacy_pfx_loads_without_explicit_init() {
    let path = format!("{FIXTURES}/legacy_rc2_3des.pfx");
    let ca = TWCA::new(&path, "A123456789", "127.0.0.1").expect("legacy pfx should load lazily");
    assert_eq!(ca.get_cert_person_id().unwrap(), "A123456789");
    assert!(ca
        .uni_sign("test", SignType::Pkcs7)
        .unwrap()
        .starts_with("pkcs7."));
}
