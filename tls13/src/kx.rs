//! (EC)DHE key exchange groups (RFC 8446 §4.2.7–4.2.8).

use ring::agreement;
use zeroize::Zeroizing;

use crate::crypto::Secret;
use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum NamedGroup {
    Secp256r1 = 0x0017,
    Secp384r1 = 0x0018,
    X25519 = 0x001d,
}

impl NamedGroup {
    pub const ALL: [NamedGroup; 3] = [
        NamedGroup::X25519,
        NamedGroup::Secp256r1,
        NamedGroup::Secp384r1,
    ];

    pub fn id(self) -> u16 {
        self as u16
    }
    fn alg(self) -> &'static agreement::Algorithm {
        match self {
            NamedGroup::X25519 => &agreement::X25519,
            NamedGroup::Secp256r1 => &agreement::ECDH_P256,
            NamedGroup::Secp384r1 => &agreement::ECDH_P384,
        }
    }
    fn share_len(self) -> usize {
        match self {
            NamedGroup::X25519 => 32,
            NamedGroup::Secp256r1 => 65,
            NamedGroup::Secp384r1 => 97,
        }
    }

    /// Generate an ephemeral key, and complete the exchange against the
    /// client's share. Returns `(server_share, shared_secret)`.
    ///
    /// ring validates that NIST points are on the curve and rejects an
    /// all-zero X25519 output, as RFC 8446 §4.2.8.2 and §7.4.2 require.
    pub(crate) fn exchange(self, client_share: &[u8]) -> Result<(Vec<u8>, Secret)> {
        if client_share.len() != self.share_len() {
            return Err(Error::illegal("key share has wrong length for its group"));
        }
        let rng = ring::rand::SystemRandom::new();
        let sk = agreement::EphemeralPrivateKey::generate(self.alg(), &rng)
            .map_err(|_| Error::internal("ephemeral key generation failed"))?;
        let pk = sk
            .compute_public_key()
            .map_err(|_| Error::internal("ephemeral key generation failed"))?;
        let peer = agreement::UnparsedPublicKey::new(self.alg(), client_share);
        let shared = agreement::agree_ephemeral(sk, &peer, |s| Zeroizing::new(s.to_vec()))
            .map_err(|_| Error::illegal("invalid key share"))?;
        Ok((pk.as_ref().to_vec(), shared))
    }
}
