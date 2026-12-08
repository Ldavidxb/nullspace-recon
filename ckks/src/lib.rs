//! Leveled CKKS homomorphic encryption over an RNS modulus chain of 64-bit
//! NTT-friendly primes.
//!
//! Status: milestone 1 (core scheme). Not audited; see README.md.

pub mod arith;
pub mod bigint;
pub mod context;
pub mod encoder;
pub mod encryption;
pub mod evaluator;
pub mod keys;
pub mod ntt;
pub mod params;
pub mod prime;
pub mod rns;
pub mod sampling;

pub use context::{CkksContext, Plaintext};
pub use encoder::Complex;
pub use encryption::{Ciphertext, Decryptor, Encryptor};
pub use evaluator::Evaluator;
pub use keys::{GaloisKeys, KeyGenerator, PublicKey, RelinKey, SecretKey};
pub use params::{CkksParams, ParamError, Security};
pub use sampling::Sampler;

pub mod decrypt_policy;
pub use decrypt_policy::{DecryptionPolicy, DecryptError, decrypt_shared, decrypt_owner_only};



#[cfg(feature = "python")]
mod python;

#[cfg(feature = "serde")]
pub mod serial;
