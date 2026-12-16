use base64::{engine::general_purpose as b64, Engine as _};
use coarsetime::Clock;
use itoa;
use openssl::asn1::Asn1Time;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs12::{ParsedPkcs12_2, Pkcs12};
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private};
use openssl::provider::Provider;
use openssl::sign::Signer;
use openssl::stack::Stack;
use openssl::x509::X509;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use snafu::prelude::Snafu;
use snafu::{OptionExt, ResultExt};
use speedate::DateTime;
use std::sync::OnceLock;
use std::time::SystemTimeError;
use tracing::{debug, info};
// use tracing_subscriber;

// --- New functions for isolated benchmarking ---
#[inline(never)]
pub fn get_timestamp_coarse() -> u64 {
    Clock::now_since_epoch().as_secs()
}

#[inline(never)]
pub fn get_timestamp_system() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
// --- End of new functions ---

/// Providers kept alive for the whole process. Dropping a `Provider` unloads it,
/// so they live in a static and are never dropped.
struct LoadedProviders {
    _default: Provider,
    _legacy: Provider,
}

static PROVIDERS: OnceLock<Result<LoadedProviders, ErrorStack>> = OnceLock::new();

/// Initialize OpenSSL for rsca: load the `default` and `legacy` providers into
/// the default library context, once per process.
///
/// OpenSSL 3 moved RC2-40 / 3DES (used by old TWCA PFX files) into the legacy
/// provider. rsca calls this automatically before parsing a PFX, so calling it
/// is optional; embedders may call it early (e.g. at app start) to surface a
/// provider problem before the first CA load. Safe to call many times and from
/// many threads; only the first call does the work and its result is cached.
pub fn init_openssl() -> Result<(), TWCAError> {
    let res = PROVIDERS.get_or_init(|| {
        let default = Provider::try_load(None, "default", true)?;
        let legacy = Provider::try_load(None, "legacy", true)?;
        debug!("openssl default and legacy providers loaded");
        Ok(LoadedProviders {
            _default: default,
            _legacy: legacy,
        })
    });
    match res {
        Ok(_) => Ok(()),
        Err(e) => Err(TWCAError::ProviderLoadError { source: e.clone() }),
    }
}

#[derive(Debug, Snafu)]
pub enum TWCAError {
    #[snafu(display("Ca Path Not Found {path}"))]
    PathNotFound { path: String },
    #[snafu(display("OpenSSL Error {}", source))]
    OpensslError { source: ErrorStack },
    #[snafu(display("SystemTime Error {}", source))]
    SystemTime { source: SystemTimeError },
    #[snafu(display("Datetime Parse Error {error}"))]
    DatetimeParse { error: String },
    #[snafu(display("ReadFile Error {}", source))]
    ReadFile { source: std::io::Error },
    #[snafu(display("Ca Password Incorrect {}", source))]
    CaPasswordError { source: ErrorStack },
    #[snafu(display("OpenSSL Provider Load Error {}", source))]
    ProviderLoadError { source: ErrorStack },
    #[snafu(display("Cert Not Found"))]
    CertNotFound {},
    #[snafu(display("PKey Not Found"))]
    PKeyNotFound {},
    #[snafu(display("Cert CN Not Found"))]
    CertCNNotFound {},
    #[snafu(display("Cert Person ID Not Found"))]
    CertPersonIdNotFound {},
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SignType {
    Pkcs1,
    Pkcs7,
}

#[derive(Debug)]
pub struct TWCA {
    cert: X509,
    pkey: PKey<Private>,
    fix_content: String,
    cert_base64_cache: String,
}

fn get_cert_person_id(cert: &X509) -> Result<String, TWCAError> {
    let sub = cert.subject_name();
    match sub.entries_by_nid(Nid::COMMONNAME).nth(0) {
        Some(cn) => {
            let cn = cn
                .data()
                .to_string()
                .context(OpensslSnafu {})?
                .split("-")
                .nth(0)
                .context(CertCNNotFoundSnafu {})?
                .to_string();
            Ok(cn)
        }
        None => Err(TWCAError::CertPersonIdNotFound {}),
    }
}

impl TWCA {
    pub fn new(path: &str, password: &str, ip: &str) -> Result<Self, TWCAError> {
        // Load providers first so a missing legacy provider is reported as
        // ProviderLoadError, never misreported as CaPasswordError below.
        init_openssl()?;
        let der = std::fs::read(path).context(ReadFileSnafu {})?;
        let p12 = Pkcs12::from_der(&der).context(OpensslSnafu {})?;
        let parsed_p12 = p12.parse2(&password).context(CaPasswordSnafu {})?;
        let cert = parsed_p12.cert.context(CertNotFoundSnafu {})?;
        let pkey = parsed_p12.pkey.context(PKeyNotFoundSnafu {})?;
        let person_id = get_cert_person_id(&cert)?;
        let fix_content = format!("{}{}", person_id, ip);
        let cert_base64_cache = b64::STANDARD.encode(cert.to_der().context(OpensslSnafu {})?);

        Ok(TWCA {
            cert,
            pkey,
            fix_content,
            cert_base64_cache,
        })
    }

    pub fn get_cert_person_id(&self) -> Result<String, TWCAError> {
        get_cert_person_id(&self.cert)
    }

    pub fn get_expire_time(&self) -> Result<DateTime, TWCAError> {
        // let t = self.cert.not_after();
        let t = Asn1Time::from_unix(0)
            .context(OpensslSnafu {})?
            .diff(self.cert.not_after())
            .context(OpensslSnafu {})?;
        match DateTime::from_timestamp(t.days as i64 * 86400 + t.secs as i64, 0) {
            Ok(dt) => Ok(dt),
            Err(e) => Err(TWCAError::DatetimeParse {
                error: e.to_string(),
            }),
        }
    }

    pub fn _sign(&self, data: &[u8]) -> Result<String, TWCAError> {
        debug!("new stack");
        let certs = Stack::new().context(OpensslSnafu {})?;
        debug!("sign");
        let sign = Pkcs7::sign(&self.cert, &self.pkey, &certs, &data, Pkcs7Flags::BINARY)
            .context(OpensslSnafu {})?;
        debug!("signed done to pem");
        let der = sign.to_pem().context(OpensslSnafu {})?;
        debug!("to pem done");
        let ss: Vec<&str> = std::str::from_utf8(&der).unwrap().split("\n").collect();
        debug!("split");
        let s = ss.get(1..ss.len() - 2).unwrap().join("");
        debug!("done");
        Ok(s)
    }

    pub fn get_quote_sign(&self, plain_text: &str) -> Result<String, TWCAError> {
        Ok(utf8_percent_encode(&self._sign(&plain_text.as_bytes())?, NON_ALPHANUMERIC).to_string())
    }

    pub fn sign(&self, plain_text: &str) -> Result<String, TWCAError> {
        debug!("now");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .context(SystemTimeSnafu {})?;
        debug!("get now done.");
        self.get_quote_sign(&format!(
            "{}{}{}",
            self.fix_content,
            plain_text,
            now.as_secs()
        ))
    }

    /// Get base64 encoded certificate
    pub fn get_cert_base64(&self) -> Result<&str, TWCAError> {
        Ok(&self.cert_base64_cache)
    }

    /// PKCS1 signature with base64 encoded data and certificate
    pub fn sign_pkcs1(&self, plain_text: &str) -> Result<String, TWCAError> {
        info!("pkcs1 signing");
        // let now_secs = get_timestamp_system();
        let now_secs = get_timestamp_coarse();

        // Use itoa to format timestamp on the stack, avoiding heap allocation.
        let mut buffer = itoa::Buffer::new();
        let now_secs_str = buffer.format(now_secs);

        // Prepare data for base64 encoding (still needs one allocation here)
        let data = [
            self.fix_content.as_bytes(),
            plain_text.as_bytes(),
            now_secs_str.as_bytes(),
        ]
        .concat();
        // Strategy 2: Update signer in chunks to avoid intermediate allocation for data_to_sign
        let mut signer = Signer::new(MessageDigest::sha1(), &self.pkey).context(OpensslSnafu {})?;
        signer.update(&data).context(OpensslSnafu {})?;
        // signer.update(self.fix_content.as_bytes()).context(OpensslSnafu {})?;
        // signer.update(plain_text.as_bytes()).context(OpensslSnafu {})?;
        // signer.update(now_secs_str.as_bytes()).context(OpensslSnafu {})?;
        let signature = signer.sign_to_vec().context(OpensslSnafu {})?;
        let signature_base64 = b64::STANDARD.encode(&signature);
        let data_base64 = b64::STANDARD.encode(&data);

        // This uses the cache from Strategy 1
        let cert_base64 = self.get_cert_base64()?;

        // Strategy 3: Pre-allocate the final string
        let total_len =
            "pkcs1.".len() + signature_base64.len() + 1 + data_base64.len() + 1 + cert_base64.len();
        let mut result = String::with_capacity(total_len);
        result.push_str("pkcs1.");
        result.push_str(&signature_base64);
        result.push('.');
        result.push_str(&data_base64);
        result.push('.');
        result.push_str(cert_base64);

        info!("pkcs1 signing done");
        Ok(result)
    }

    /// PKCS7 signature with unified output format
    pub fn sign_pkcs7(&self, plain_text: &str) -> Result<String, TWCAError> {
        info!("pkcs7 signing");
        let now_secs = get_timestamp_coarse();

        let mut buffer = itoa::Buffer::new();
        let now_secs_str = buffer.format(now_secs);

        // 準備數據
        let data = [
            self.fix_content.as_bytes(),
            plain_text.as_bytes(),
            now_secs_str.as_bytes(),
        ]
        .concat();

        // PKCS7 簽名
        let certs = Stack::new().context(OpensslSnafu {})?;
        let sign = Pkcs7::sign(&self.cert, &self.pkey, &certs, &data, Pkcs7Flags::BINARY)
            .context(OpensslSnafu {})?;
        let signature = sign.to_der().context(OpensslSnafu {})?;
        let signature_base64 = b64::STANDARD.encode(&signature);
        let data_base64 = b64::STANDARD.encode(&data);
        let cert_base64 = self.get_cert_base64()?;

        // 統一格式輸出
        let total_len =
            "pkcs7.".len() + signature_base64.len() + 1 + data_base64.len() + 1 + cert_base64.len();
        let mut result = String::with_capacity(total_len);
        result.push_str("pkcs7.");
        result.push_str(&signature_base64);
        result.push('.');
        result.push_str(&data_base64);
        result.push('.');
        result.push_str(cert_base64);

        info!("pkcs7 signing done");
        Ok(result)
    }

    /// Unified sign function supporting both PKCS1 and PKCS7
    pub fn uni_sign(&self, plain_text: &str, sign_type: SignType) -> Result<String, TWCAError> {
        match sign_type {
            SignType::Pkcs1 => self.sign_pkcs1(plain_text),
            SignType::Pkcs7 => self.sign_pkcs7(plain_text),
        }
    }
}
pub fn load_cert(der: &[u8], password: &str) -> Option<ParsedPkcs12_2> {
    if let Err(e) = init_openssl() {
        println!("Error: {}", e);
        return None;
    }
    let res = Pkcs12::from_der(&der);
    match res {
        Ok(pkcs12) => {
            let res_pkcs12 = pkcs12.parse2(&password);
            match res_pkcs12 {
                Ok(parsed) => {
                    // println!("Parsed: {:?}", parsed.pkey);
                    Some(parsed)
                }
                Err(e) => {
                    println!("Error: {}", e);
                    None
                }
            }
        }
        Err(e) => {
            println!("Error: {}", e);
            None
        }
    }
}

pub fn sign(pkcs12: ParsedPkcs12_2, data: &[u8]) -> Option<String> {
    let certs = Stack::new().unwrap();
    let cert = pkcs12.cert.unwrap();
    // let issuer_name = format!("{:?}", cert.issuer_name());
    // println!("{}", issuer_name);
    println!("{:?}", cert);
    // cert.subject_name().
    // let a = cert.not_after();
    // certs.push(cert.to_owned()).unwrap();
    let sign = Pkcs7::sign(
        &cert,
        &pkcs12.pkey.unwrap(),
        &certs,
        // &pkcs12.ca.unwrap(),
        &data,
        Pkcs7Flags::BINARY,
    );
    match sign {
        Ok(signed) => {
            let der = signed.to_pem().unwrap();
            // let s =general_purpose::URL_SAFE_NO_PAD.encode(&der);
            let ss: Vec<&str> = std::str::from_utf8(&der).unwrap().split("\n").collect();
            let s = ss.get(1..ss.len() - 2).unwrap().join("");
            Some(s)
        }
        Err(e) => {
            println!("Error: {}", e);
            None
        }
    }
}

pub fn add(left: usize, right: usize) -> usize {
    left + right
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    #[ignore = "needs a real PFX via PFX_PATH / PFX_PASSWORD"]
    fn it_works() {
        let path = std::env::var("PFX_PATH").unwrap_or(String::from("Sinopac.pfx"));
        let password = std::env::var("PFX_PASSWORD").unwrap_or(String::from(""));
        let ca = TWCA::new(&path, &password, "127.0.0.1").unwrap();
        println!("{:?}", ca);
        let person_id = ca.get_cert_person_id().unwrap();
        println!("{}", person_id);
        let expire_time = ca.get_expire_time().unwrap();
        println!("{}", expire_time.to_string());
        let signed = ca._sign(b"test").unwrap();
        println!("{}", signed);

        // Test sign_pkcs7
        let pkcs7_result = ca.sign_pkcs7("test").unwrap();
        println!("PKCS7 result: {}", pkcs7_result);
        assert!(pkcs7_result.starts_with("pkcs7."));
        let parts: Vec<&str> = pkcs7_result.split('.').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "pkcs7");

        // Test uni_sign with Pkcs1
        let uni_pkcs1 = ca.uni_sign("test", SignType::Pkcs1).unwrap();
        println!("uni_sign Pkcs1: {}", uni_pkcs1);
        assert!(uni_pkcs1.starts_with("pkcs1."));

        // Test uni_sign with Pkcs7
        let uni_pkcs7 = ca.uni_sign("test", SignType::Pkcs7).unwrap();
        println!("uni_sign Pkcs7: {}", uni_pkcs7);
        assert!(uni_pkcs7.starts_with("pkcs7."));

        // Verify uni_sign produces same format as direct methods
        let direct_pkcs1 = ca.sign_pkcs1("test_direct").unwrap();
        let uni_pkcs1_direct = ca.uni_sign("test_direct", SignType::Pkcs1).unwrap();
        // Both should start with pkcs1. and have 4 parts
        assert!(direct_pkcs1.starts_with("pkcs1."));
        assert!(uni_pkcs1_direct.starts_with("pkcs1."));

        // let der = std::fs::read("Sinopac.pfx").unwrap();
        // let cert = load_cert(&der, &password);
        // // println!("{:?}", cert);
        // assert!(cert.is_some());
        // match cert {
        //     Some(cert) => {
        //         assert!(cert.pkey.is_some());
        //         assert!(cert.cert.is_some());
        //         // assert!(cert.ca.is_some());
        //         let data = b"1234567890";
        //         let sign_data = sign(cert, data);
        //         assert!(sign_data.is_some());
        //         // let signed = sign_data.unwrap();
        //         // println!("{:?}", signed.to_der());
        //     }
        //     None => {
        //         panic!("cert is None")
        //     }
        // }
        // let data = b"1234567890";
        // let sign_data = sign(cert.unwrap(), data);
        // assert!(sign_data.is_some());
    }
}
