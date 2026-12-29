//! Cipher suites, hashing, HKDF and the TLS 1.3 key schedule primitives
//! (RFC 8446 §7.1), built on ring's HMAC and AEAD.

use ring::{aead, digest, hmac};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub(crate) type Secret = Zeroizing<Vec<u8>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    pub(crate) fn len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }
    fn digest(self) -> &'static digest::Algorithm {
        match self {
            HashAlg::Sha256 => &digest::SHA256,
            HashAlg::Sha384 => &digest::SHA384,
        }
    }
    fn hmac(self) -> hmac::Algorithm {
        match self {
            HashAlg::Sha256 => hmac::HMAC_SHA256,
            HashAlg::Sha384 => hmac::HMAC_SHA384,
        }
    }
    pub(crate) fn hash(self, data: &[u8]) -> Vec<u8> {
        digest::digest(self.digest(), data).as_ref().to_vec()
    }
    pub(crate) fn hmac_sign(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(self.hmac(), key), data)
            .as_ref()
            .to_vec()
    }
    /// Constant-time HMAC verification.
    pub(crate) fn hmac_verify(self, key: &[u8], data: &[u8], tag: &[u8]) -> bool {
        hmac::verify(&hmac::Key::new(self.hmac(), key), data, tag).is_ok()
    }
}

/// The TLS 1.3 cipher suites (RFC 8446 §B.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum CipherSuite {
    Aes128GcmSha256 = 0x1301,
    Aes256GcmSha384 = 0x1302,
    Chacha20Poly1305Sha256 = 0x1303,
}

impl CipherSuite {
    pub const ALL: [CipherSuite; 3] = [
        CipherSuite::Aes256GcmSha384,
        CipherSuite::Aes128GcmSha256,
        CipherSuite::Chacha20Poly1305Sha256,
    ];

    pub fn id(self) -> u16 {
        self as u16
    }
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == id)
    }
    pub fn hash(self) -> HashAlg {
        match self {
            CipherSuite::Aes256GcmSha384 => HashAlg::Sha384,
            _ => HashAlg::Sha256,
        }
    }
    fn aead(self) -> &'static aead::Algorithm {
        match self {
            CipherSuite::Aes128GcmSha256 => &aead::AES_128_GCM,
            CipherSuite::Aes256GcmSha384 => &aead::AES_256_GCM,
            CipherSuite::Chacha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }
    /// Records after which the sender must have rotated its key
    /// (RFC 8446 §5.5). We rotate well before the AES-GCM limit of 2^24.5.
    pub(crate) fn key_update_threshold(self) -> u64 {
        match self {
            CipherSuite::Chacha20Poly1305Sha256 => 1 << 40,
            _ => 1 << 23,
        }
    }
    /// The IANA name, e.g. `TLS_AES_128_GCM_SHA256`.
    pub fn name(self) -> &'static str {
        match self {
            CipherSuite::Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            CipherSuite::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            CipherSuite::Chacha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }
}

/// Running hash of the handshake transcript.
#[derive(Clone)]
pub(crate) struct Transcript {
    alg: HashAlg,
    ctx: digest::Context,
}

impl Transcript {
    pub fn new(alg: HashAlg) -> Self {
        Transcript {
            alg,
            ctx: digest::Context::new(alg.digest()),
        }
    }
    pub fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }
    pub fn hash(&self) -> Vec<u8> {
        self.ctx.clone().finish().as_ref().to_vec()
    }
    /// Replace the transcript so far by the synthetic `message_hash` message,
    /// as required after a HelloRetryRequest (RFC 8446 §4.4.1).
    pub fn rollup_for_hrr(&mut self) {
        let h = self.hash();
        let mut ctx = digest::Context::new(self.alg.digest());
        ctx.update(&[254, 0, 0, h.len() as u8]);
        ctx.update(&h);
        self.ctx = ctx;
    }
}

pub(crate) fn hkdf_extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Secret {
    Zeroizing::new(alg.hmac_sign(salt, ikm))
}

fn hkdf_expand(alg: HashAlg, prk: &[u8], info: &[u8], len: usize) -> Secret {
    let key = hmac::Key::new(alg.hmac(), prk);
    let mut out = Zeroizing::new(Vec::with_capacity(len + alg.len()));
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&prev);
        ctx.update(info);
        ctx.update(&[counter]);
        prev = ctx.sign().as_ref().to_vec();
        out.extend_from_slice(&prev);
        counter += 1;
    }
    out.truncate(len);
    out
}

/// HKDF-Expand-Label (RFC 8446 §7.1).
pub(crate) fn expand_label(
    alg: HashAlg,
    secret: &[u8],
    label: &str,
    context: &[u8],
    len: usize,
) -> Secret {
    let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(alg, secret, &info, len)
}

/// Derive-Secret, taking the already-computed transcript hash.
pub(crate) fn derive_secret(alg: HashAlg, secret: &[u8], label: &str, th: &[u8]) -> Secret {
    expand_label(alg, secret, label, th, alg.len())
}

/// The Finished MAC over a transcript hash, keyed from a traffic secret.
pub(crate) fn finished_mac(alg: HashAlg, base: &[u8], th: &[u8]) -> Vec<u8> {
    let key = expand_label(alg, base, "finished", &[], alg.len());
    alg.hmac_sign(&key, th)
}

pub(crate) fn finished_verify(alg: HashAlg, base: &[u8], th: &[u8], mac: &[u8]) -> bool {
    let key = expand_label(alg, base, "finished", &[], alg.len());
    alg.hmac_verify(&key, th, mac)
}

/// One direction of record protection (RFC 8446 §5.2–5.3).
pub(crate) struct RecordKeys {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

pub(crate) const TAG_LEN: usize = 16;

impl RecordKeys {
    pub fn new(suite: CipherSuite, traffic_secret: &[u8]) -> Self {
        let alg = suite.aead();
        let key = expand_label(suite.hash(), traffic_secret, "key", &[], alg.key_len());
        let ivv = expand_label(suite.hash(), traffic_secret, "iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&ivv);
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(alg, &key).expect("key length matches algorithm"),
        );
        RecordKeys { key, iv, seq: 0 }
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    fn next_nonce(&mut self) -> Result<aead::Nonce> {
        if self.seq == u64::MAX {
            return Err(Error::internal("record sequence number exhausted"));
        }
        let mut n = self.iv;
        for (b, s) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *b ^= s;
        }
        self.seq += 1;
        Ok(aead::Nonce::assume_unique_for_key(n))
    }

    /// Encrypt `buf` (TLSInnerPlaintext) in place, appending the tag.
    pub fn seal(&mut self, header: [u8; 5], buf: &mut Vec<u8>) -> Result<()> {
        let nonce = self.next_nonce()?;
        self.key
            .seal_in_place_append_tag(nonce, aead::Aad::from(header), buf)
            .map_err(|_| Error::internal("AEAD seal failed"))
    }

    /// Decrypt in place and return the TLSInnerPlaintext length. The sequence
    /// number only advances on success, so undecryptable (skipped early data)
    /// records do not desynchronise the nonce.
    pub fn open(&mut self, header: [u8; 5], buf: &mut [u8]) -> Option<usize> {
        let saved = self.seq;
        let nonce = self.next_nonce().ok()?;
        match self.key.open_in_place(nonce, aead::Aad::from(header), buf) {
            Ok(pt) => Some(pt.len()),
            Err(_) => {
                self.seq = saved;
                None
            }
        }
    }
}

/// Standalone AEAD used to protect session tickets.
pub(crate) fn ticket_aead(key: &[u8; 32]) -> aead::LessSafeKey {
    aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key).expect("32-byte key"),
    )
}

pub(crate) fn random_bytes(out: &mut [u8]) -> Result<()> {
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new()
        .fill(out)
        .map_err(|_| Error::internal("system RNG failure"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 5869 Appendix A.1 (HKDF-SHA256).
    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0b; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(HashAlg::Sha256, &salt, &ikm);
        assert_eq!(
            prk.to_vec(),
            hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let okm = hkdf_expand(HashAlg::Sha256, &prk, &info, 42);
        assert_eq!(
            okm.to_vec(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
    }

    // RFC 8448 §3 "Simple 1-RTT Handshake": early secret and the secret
    // derived from it for the handshake stage.
    #[test]
    fn key_schedule_rfc8448() {
        let zeros = [0u8; 32];
        let early = hkdf_extract(HashAlg::Sha256, &zeros, &zeros);
        assert_eq!(
            early.to_vec(),
            hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
        );
        let empty = HashAlg::Sha256.hash(b"");
        let derived = derive_secret(HashAlg::Sha256, &early, "derived", &empty);
        assert_eq!(
            derived.to_vec(),
            hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
        );
    }

    #[test]
    fn record_keys_roundtrip_and_tamper() {
        for suite in CipherSuite::ALL {
            let secret = vec![7u8; suite.hash().len()];
            let mut w = RecordKeys::new(suite, &secret);
            let mut r = RecordKeys::new(suite, &secret);
            let hdr = [23, 3, 3, 0, 22];
            let mut buf = b"hello\x17".to_vec();
            w.seal(hdr, &mut buf).unwrap();
            let mut bad = buf.clone();
            bad[0] ^= 1;
            assert!(r.open(hdr, &mut bad).is_none());
            assert_eq!(r.seq(), 0);
            assert_eq!(r.open(hdr, &mut buf), Some(6));
            assert_eq!(&buf[..6], b"hello\x17");
        }
    }
}
