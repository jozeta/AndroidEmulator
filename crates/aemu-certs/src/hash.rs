//! Android's cacerts file names: OpenSSL's `subject_hash_old`.

use md5::{Digest, Md5};

use crate::CertError;

/// OpenSSL's `X509_subject_name_hash_old` of a DER certificate, as the 8
/// lower-hex digits Android uses for `<hash>.0` in `cacerts`: the MD5 of the
/// DER-encoded subject, its first 4 bytes read little-endian.
pub fn subject_hash_old(der: &[u8]) -> Result<String, CertError> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| CertError::Parse("Not a valid certificate".into()))?;
    if !rest.is_empty() {
        return Err(CertError::Parse(
            "Unexpected data after the certificate".into(),
        ));
    }
    let digest = Md5::digest(cert.tbs_certificate.subject.as_raw());
    let word = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    Ok(format!("{word:08x}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CA made with `openssl req -x509` (subject
    /// `/C=SE/O=AndroidEmulator test fixture/CN=AndroidEmulator CA (Fixture) 0123abcd`).
    const FIXTURE: &str = include_str!("../tests/data/fixture-ca.crt");
    /// `openssl x509 -in fixture-ca.crt -noout -subject_hash_old` (OpenSSL
    /// 4.1 and LibreSSL 3.3 agree).
    const FIXTURE_HASH: &str = "92fe6ff2";

    fn fixture_der() -> Vec<u8> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(FIXTURE.as_bytes()).unwrap();
        pem.contents
    }

    #[test]
    fn subject_hash_old_matches_openssl() {
        assert_eq!(subject_hash_old(&fixture_der()).unwrap(), FIXTURE_HASH);
    }

    #[test]
    fn garbage_is_a_parse_error() {
        assert!(matches!(
            subject_hash_old(b"not a certificate"),
            Err(CertError::Parse(_))
        ));
        let mut der = fixture_der();
        der.push(0);
        assert!(matches!(subject_hash_old(&der), Err(CertError::Parse(_))));
        assert!(matches!(subject_hash_old(&[]), Err(CertError::Parse(_))));
    }
}
