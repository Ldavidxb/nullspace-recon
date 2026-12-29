//! Server credentials: PEM loading, private keys and CertificateVerify
//! signatures (RFC 8446 §4.2.3, §4.4.3), plus client certificate validation.

use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, KeyUsage};

use crate::error::{AlertDescription, Error, Result};

/// SignatureScheme code points this implementation can produce or verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum SignatureScheme {
    EcdsaSecp256r1Sha256 = 0x0403,
    EcdsaSecp384r1Sha384 = 0x0503,
    RsaPssRsaeSha256 = 0x0804,
    RsaPssRsaeSha384 = 0x0805,
    RsaPssRsaeSha512 = 0x0806,
    Ed25519 = 0x0807,
}

impl SignatureScheme {
    /// Schemes accepted from clients, in preference order.
    pub(crate) const VERIFIABLE: [SignatureScheme; 6] = [
        SignatureScheme::Ed25519,
        SignatureScheme::EcdsaSecp256r1Sha256,
        SignatureScheme::EcdsaSecp384r1Sha384,
        SignatureScheme::RsaPssRsaeSha256,
        SignatureScheme::RsaPssRsaeSha384,
        SignatureScheme::RsaPssRsaeSha512,
    ];

    pub fn id(self) -> u16 {
        self as u16
    }
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        Self::VERIFIABLE.into_iter().find(|s| s.id() == id)
    }
    fn verifier(self) -> &'static dyn SignatureVerificationAlgorithm {
        use webpki::ring as alg;
        match self {
            SignatureScheme::EcdsaSecp256r1Sha256 => alg::ECDSA_P256_SHA256,
            SignatureScheme::EcdsaSecp384r1Sha384 => alg::ECDSA_P384_SHA384,
            SignatureScheme::RsaPssRsaeSha256 => alg::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            SignatureScheme::RsaPssRsaeSha384 => alg::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            SignatureScheme::RsaPssRsaeSha512 => alg::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            SignatureScheme::Ed25519 => alg::ED25519,
        }
    }
}

enum KeyKind {
    EcdsaP256(EcdsaKeyPair),
    EcdsaP384(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(ring::rsa::KeyPair),
}

/// A private key usable for the server's CertificateVerify.
pub struct SigningKey(KeyKind);

impl SigningKey {
    /// Load a DER private key: PKCS#8 (ECDSA P-256/P-384, Ed25519, RSA),
    /// PKCS#1 (`RSA PRIVATE KEY`) or SEC1 (`EC PRIVATE KEY`).
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let rng = ring::rand::SystemRandom::new();
        let p256 = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let p384 = &signature::ECDSA_P384_SHA384_ASN1_SIGNING;
        if let Ok(k) = EcdsaKeyPair::from_pkcs8(p256, der, &rng) {
            return Ok(SigningKey(KeyKind::EcdsaP256(k)));
        }
        if let Ok(k) = EcdsaKeyPair::from_pkcs8(p384, der, &rng) {
            return Ok(SigningKey(KeyKind::EcdsaP384(k)));
        }
        if let Ok(k) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
            return Ok(SigningKey(KeyKind::Ed25519(k)));
        }
        if let Ok(k) = ring::rsa::KeyPair::from_pkcs8(der) {
            return Ok(SigningKey(KeyKind::Rsa(k)));
        }
        if let Ok(k) = ring::rsa::KeyPair::from_der(der) {
            return Ok(SigningKey(KeyKind::Rsa(k)));
        }
        // SEC1: wrap into PKCS#8 for each curve we support.
        const P256_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        const P384_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        if let Ok(k) = EcdsaKeyPair::from_pkcs8(p256, &sec1_to_pkcs8(der, P256_OID), &rng) {
            return Ok(SigningKey(KeyKind::EcdsaP256(k)));
        }
        if let Ok(k) = EcdsaKeyPair::from_pkcs8(p384, &sec1_to_pkcs8(der, P384_OID), &rng) {
            return Ok(SigningKey(KeyKind::EcdsaP384(k)));
        }
        Err(Error::Config(
            "unsupported or malformed private key (expected ECDSA P-256/P-384, Ed25519 or RSA)"
                .into(),
        ))
    }

    /// Schemes this key can sign with, in preference order.
    pub fn schemes(&self) -> &'static [SignatureScheme] {
        match &self.0 {
            KeyKind::EcdsaP256(_) => &[SignatureScheme::EcdsaSecp256r1Sha256],
            KeyKind::EcdsaP384(_) => &[SignatureScheme::EcdsaSecp384r1Sha384],
            KeyKind::Ed25519(_) => &[SignatureScheme::Ed25519],
            KeyKind::Rsa(_) => &[
                SignatureScheme::RsaPssRsaeSha256,
                SignatureScheme::RsaPssRsaeSha384,
                SignatureScheme::RsaPssRsaeSha512,
            ],
        }
    }

    pub(crate) fn sign(&self, scheme: SignatureScheme, msg: &[u8]) -> Result<Vec<u8>> {
        let rng = ring::rand::SystemRandom::new();
        let fail = |_| Error::internal("signing failed");
        match (&self.0, scheme) {
            (KeyKind::EcdsaP256(k), SignatureScheme::EcdsaSecp256r1Sha256)
            | (KeyKind::EcdsaP384(k), SignatureScheme::EcdsaSecp384r1Sha384) => {
                Ok(k.sign(&rng, msg).map_err(fail)?.as_ref().to_vec())
            }
            (KeyKind::Ed25519(k), SignatureScheme::Ed25519) => Ok(k.sign(msg).as_ref().to_vec()),
            (KeyKind::Rsa(k), s) => {
                let enc: &dyn signature::RsaEncoding = match s {
                    SignatureScheme::RsaPssRsaeSha256 => &signature::RSA_PSS_SHA256,
                    SignatureScheme::RsaPssRsaeSha384 => &signature::RSA_PSS_SHA384,
                    SignatureScheme::RsaPssRsaeSha512 => &signature::RSA_PSS_SHA512,
                    _ => return Err(Error::internal("scheme does not match key")),
                };
                let mut sig = vec![0u8; k.public().modulus_len()];
                k.sign(enc, &rng, msg, &mut sig).map_err(fail)?;
                Ok(sig)
            }
            _ => Err(Error::internal("scheme does not match key")),
        }
    }
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn sec1_to_pkcs8(sec1: &[u8], curve_oid: &[u8]) -> Vec<u8> {
    const EC_PUBLIC_KEY_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let mut body = vec![0x02, 0x01, 0x00]; // version 0
    body.extend(der_tlv(0x30, &[EC_PUBLIC_KEY_OID, curve_oid].concat()));
    body.extend(der_tlv(0x04, sec1));
    der_tlv(0x30, &body)
}

/// A certificate chain (leaf first, DER) with its private key.
pub struct CertifiedKey {
    pub(crate) chain: Vec<Vec<u8>>,
    pub(crate) key: SigningKey,
    pub(crate) ocsp: Option<Vec<u8>>,
    /// DNS names (exact or `*.wildcard`) this credential is selected for.
    /// Empty means "usable for any name".
    pub(crate) names: Vec<String>,
}

impl CertifiedKey {
    /// Build from a DER chain and key. Fails if the private key does not
    /// match the leaf certificate's public key.
    pub fn new(chain: Vec<Vec<u8>>, key: SigningKey) -> Result<Self> {
        let leaf = chain
            .first()
            .ok_or_else(|| Error::Config("empty certificate chain".into()))?;
        let probe = b"nullspace-tls13 key/certificate consistency check";
        let scheme = key.schemes()[0];
        let sig = key.sign(scheme, probe)?;
        let der = CertificateDer::from(leaf.as_slice());
        let ee = EndEntityCert::try_from(&der)
            .map_err(|e| Error::Config(format!("cannot parse leaf certificate: {e:?}")))?;
        ee.verify_signature(scheme.verifier(), probe, &sig)
            .map_err(|_| Error::Config("private key does not match the leaf certificate".into()))?;
        Ok(CertifiedKey {
            chain,
            key,
            ocsp: None,
            names: Vec::new(),
        })
    }

    /// Build from PEM text: one or more `CERTIFICATE` blocks (leaf first)
    /// and one private key block.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let chain = certs_from_pem(cert_pem)?;
        let key = pem_blocks(key_pem)?
            .into_iter()
            .find(|(label, _)| label.ends_with("PRIVATE KEY"))
            .ok_or_else(|| Error::Config("no private key found in PEM".into()))?;
        if key.0 == "ENCRYPTED PRIVATE KEY" {
            return Err(Error::Config(
                "encrypted private keys are not supported".into(),
            ));
        }
        Self::new(chain, SigningKey::from_der(&key.1)?)
    }

    /// Restrict this credential to the given SNI names (`example.com`,
    /// `*.example.com`). Credentials without names serve as fallbacks.
    pub fn for_names<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.names = names
            .into_iter()
            .map(|n| n.into().to_ascii_lowercase())
            .collect();
        self
    }

    /// Attach a DER OCSP response to staple (RFC 6066 §8) when clients ask.
    pub fn with_ocsp_response(mut self, response: Vec<u8>) -> Self {
        self.ocsp = Some(response);
        self
    }

    pub(crate) fn matches_name(&self, sni: &str) -> bool {
        self.names.iter().any(|n| match n.strip_prefix("*.") {
            Some(suffix) => sni
                .split_once('.')
                .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
            None => n == sni,
        })
    }
}

/// Decode every `CERTIFICATE` block of a PEM file.
pub fn certs_from_pem(pem: &str) -> Result<Vec<Vec<u8>>> {
    let certs: Vec<Vec<u8>> = pem_blocks(pem)?
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| der)
        .collect();
    if certs.is_empty() {
        return Err(Error::Config("no certificate found in PEM".into()));
    }
    Ok(certs)
}

fn pem_blocks(pem: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in pem.lines() {
        let line = line.trim();
        if let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            current = Some((label.to_string(), String::new()));
        } else if let Some(label) = line
            .strip_prefix("-----END ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            match current.take() {
                Some((open, b64)) if open == label => out.push((open, base64_decode(&b64)?)),
                _ => return Err(Error::Config("mismatched PEM markers".into())),
            }
        } else if let Some((_, b64)) = current.as_mut() {
            b64.push_str(line);
        }
    }
    if current.is_some() {
        return Err(Error::Config("unterminated PEM block".into()));
    }
    Ok(out)
}

fn base64_decode(s: &str) -> Result<Vec<u8>> {
    let bad = || Error::Config("invalid base64 in PEM".into());
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(bad()),
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits >= 6 {
        return Err(bad());
    }
    Ok(out)
}

/// Validates client certificate chains against a set of trusted roots
/// (path building, validity period, key usage and `clientAuth` EKU via
/// webpki). Revocation is not checked.
pub struct ClientCertVerifier {
    roots: Vec<CertificateDer<'static>>,
}

impl ClientCertVerifier {
    /// `roots` are DER-encoded trust anchor certificates.
    pub fn new(roots: Vec<Vec<u8>>) -> Result<Self> {
        if roots.is_empty() {
            return Err(Error::Config(
                "client verifier needs at least one root".into(),
            ));
        }
        let roots: Vec<CertificateDer<'static>> =
            roots.into_iter().map(CertificateDer::from).collect();
        for r in &roots {
            webpki::anchor_from_trusted_cert(r)
                .map_err(|e| Error::Config(format!("invalid trust anchor: {e:?}")))?;
        }
        Ok(ClientCertVerifier { roots })
    }

    pub fn from_pem(roots_pem: &str) -> Result<Self> {
        Self::new(certs_from_pem(roots_pem)?)
    }

    /// Verify `chain` (leaf first) and the CertificateVerify signature made
    /// over `message` with `scheme`.
    pub(crate) fn verify(
        &self,
        chain: &[Vec<u8>],
        scheme: SignatureScheme,
        message: &[u8],
        sig: &[u8],
    ) -> Result<()> {
        let anchors: Vec<TrustAnchor<'_>> = self
            .roots
            .iter()
            .filter_map(|r| webpki::anchor_from_trusted_cert(r).ok())
            .collect();
        let leaf = CertificateDer::from(chain[0].as_slice());
        let intermediates: Vec<CertificateDer<'_>> = chain[1..]
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        let ee = EndEntityCert::try_from(&leaf)
            .map_err(|e| cert_error(e, "cannot parse client certificate"))?;
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &intermediates,
            UnixTime::now(),
            KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|e| cert_error(e, "client certificate rejected"))?;
        ee.verify_signature(scheme.verifier(), message, sig)
            .map_err(|_| {
                Error::proto(
                    AlertDescription::DecryptError,
                    "client CertificateVerify signature is invalid",
                )
            })
    }
}

fn cert_error(e: webpki::Error, what: &str) -> Error {
    use webpki::Error as E;
    let alert = match e {
        E::CertExpired { .. } | E::CertNotValidYet { .. } => AlertDescription::CertificateExpired,
        E::UnknownIssuer => AlertDescription::UnknownCa,
        E::CertRevoked => AlertDescription::CertificateRevoked,
        E::UnsupportedSignatureAlgorithmContext(_)
        | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_)
        | E::UnsupportedCertVersion => AlertDescription::UnsupportedCertificate,
        _ => AlertDescription::BadCertificate,
    };
    Error::proto(alert, format!("{what}: {e:?}"))
}

/// The octets signed by CertificateVerify (RFC 8446 §4.4.3).
pub(crate) fn verify_content(client: bool, transcript_hash: &[u8]) -> Vec<u8> {
    let mut m = vec![0x20u8; 64];
    m.extend_from_slice(if client {
        b"TLS 1.3, client CertificateVerify"
    } else {
        b"TLS 1.3, server CertificateVerify"
    });
    m.push(0);
    m.extend_from_slice(transcript_hash);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG8h").unwrap(), b"hello!");
        assert_eq!(base64_decode("aA==").unwrap(), b"h");
        assert!(base64_decode("a$").is_err());
        assert!(base64_decode("a").is_err());
    }

    #[test]
    fn pem_marker_mismatch() {
        assert!(pem_blocks("-----BEGIN A-----\nAAAA\n-----END B-----\n").is_err());
        assert!(pem_blocks("-----BEGIN A-----\nAAAA\n").is_err());
        assert_eq!(pem_blocks("junk\n").unwrap().len(), 0);
    }
}
