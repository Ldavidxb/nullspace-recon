//! PyO3 Python bindings for CipherMorph Inference.
//!
//! Exposes the CKKS engine to Python as a native extension module.
//! Requires: `cargo build --release --features python`
//!
//! Python usage:
//! ```python
//! from ciphermorph_core import CipherMorphSession
//!
//! session = CipherMorphSession(depth=3)
//! ct = session.encrypt([1.0, 2.0, 3.0])
//! ct_sum = session.add(ct, ct)
//! result = session.decrypt_owner(ct_sum)
//! # result ≈ [2.0, 4.0, 6.0]
//! ```

#![cfg(feature = "python")]

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use pyo3::exceptions::{PyValueError, PyRuntimeError};

use crate::context::CkksContext;
use crate::params::CkksParams;
use crate::keys::{KeyGenerator, PublicKey, SecretKey, RelinKey, GaloisKeys};
use crate::encryption::{Ciphertext, Encryptor};
use crate::evaluator::Evaluator;
use crate::sampling::Sampler;
use crate::decrypt_policy::{self, DecryptionPolicy};

// Re-use serde for ciphertext transport
use crate::serial;

/// A complete CipherMorph CKKS session: context + keys + evaluator.
///
/// The session owns the CKKS context, public key, secret key, relinearization
/// key, and Galois keys. It provides encrypt/compute/decrypt operations.
#[pyclass]
pub struct CipherMorphSession {
    ctx: CkksContext,
    pk: PublicKey,
    sk: SecretKey,
    rlk: RelinKey,
    gk: GaloisKeys,
    policy: DecryptionPolicy,
}

/// Opaque wrapper around a serialized Ciphertext for Python transport.
#[pyclass]
pub struct PyCiphertext {
    bytes: Vec<u8>,
}

#[pymethods]
impl CipherMorphSession {
    /// Create a new CipherMorph session.
    ///
    /// `depth`: multiplicative depth (3 for N=8192, 7 for N=16384).
    /// `max_decrypt_queries`: query budget for IND-CPA-D hardened decrypt_shared.
    #[new]
    #[pyo3(signature = (depth=3, max_decrypt_queries=1024))]
    pub fn new(depth: u8, max_decrypt_queries: u64) -> PyResult<Self> {
        let params = match depth {
            3 => CkksParams::n8192_depth3(),
            7 => CkksParams::n16384_depth7(),
            _ => return Err(PyValueError::new_err(
                "depth must be 3 (N=8192) or 7 (N=16384)"
            )),
        };
        let ctx = CkksContext::new(params)
            .map_err(|e| PyValueError::new_err(format!("param error: {e}")))?;
        let mut kg = KeyGenerator::new(&ctx);
        let pk = kg.public_key();
        let sk = kg.secret_key().clone();
        let rlk = kg.relin_key();
        let gk = kg.galois_keys(&[1, 2, 4, 8, 16, 32, 64, -1], true);
        let policy = DecryptionPolicy::new(
            max_decrypt_queries,
            15.0,  // noise_bound_log2 (conservative for depth ≤ 3)
            40.0,  // 40-bit statistical security
            depth as usize,
        );
        Ok(Self { ctx, pk, sk, rlk, gk, policy })
    }

    /// Encrypt a list of real values into a ciphertext.
    ///
    /// Returns a PyCiphertext (serialized bytes internally).
    pub fn encrypt(&self, values: Vec<f64>) -> PyResult<PyCiphertext> {
        let pt = self.ctx.encode_real(&values, self.ctx.default_scale(), self.ctx.max_level);
        let pk = self.pk.clone();
        let mut enc = Encryptor::new(&self.ctx, pk);
        let ct = enc.encrypt(&pt);
        let bytes = serial::serialize_ciphertext(&ct)
            .map_err(|e| PyRuntimeError::new_err(format!("serialize: {e}")))?;
        Ok(PyCiphertext { bytes })
    }

    /// Add two ciphertexts homomorphically.
    pub fn add(&self, a: &PyCiphertext, b: &PyCiphertext) -> PyResult<PyCiphertext> {
        let ct_a = self.deser_ct(&a.bytes)?;
        let ct_b = self.deser_ct(&b.bytes)?;
        let ev = Evaluator::new(&self.ctx);
        let result = ev.add(&ct_a, &ct_b);
        self.ser_ct(&result)
    }

    /// Subtract ciphertext b from ciphertext a.
    pub fn sub(&self, a: &PyCiphertext, b: &PyCiphertext) -> PyResult<PyCiphertext> {
        let ct_a = self.deser_ct(&a.bytes)?;
        let ct_b = self.deser_ct(&b.bytes)?;
        let ev = Evaluator::new(&self.ctx);
        let result = ev.sub(&ct_a, &ct_b);
        self.ser_ct(&result)
    }

    /// Multiply two ciphertexts with relinearization and rescale.
    pub fn multiply(&self, a: &PyCiphertext, b: &PyCiphertext) -> PyResult<PyCiphertext> {
        let ct_a = self.deser_ct(&a.bytes)?;
        let ct_b = self.deser_ct(&b.bytes)?;
        let ev = Evaluator::new(&self.ctx);
        let result = ev.mul_relin_rescale(&ct_a, &ct_b, &self.rlk);
        self.ser_ct(&result)
    }

    /// Multiply a ciphertext by plaintext weights (no depth consumed after rescale).
    pub fn multiply_plain(&self, ct: &PyCiphertext, weights: Vec<f64>) -> PyResult<PyCiphertext> {
        let ct_in = self.deser_ct(&ct.bytes)?;
        let pt = self.ctx.encode_real(&weights, self.ctx.default_scale(), ct_in.level);
        let ev = Evaluator::new(&self.ctx);
        let result = ev.rescale(&ev.mul_plain(&ct_in, &pt));
        self.ser_ct(&result)
    }

    /// Rotate slots left by `steps` (negative = right).
    pub fn rotate(&self, ct: &PyCiphertext, steps: isize) -> PyResult<PyCiphertext> {
        let ct_in = self.deser_ct(&ct.bytes)?;
        let ev = Evaluator::new(&self.ctx);
        let result = ev.rotate(&ct_in, steps, &self.gk);
        self.ser_ct(&result)
    }

    /// Decrypt for single-owner local use (exact, no flooding).
    ///
    /// **SECURITY**: Never expose these values to any other party.
    /// For API/shared outputs, use `decrypt_shared`.
    pub fn decrypt_owner(&self, ct: &PyCiphertext) -> PyResult<Vec<f64>> {
        let ct_in = self.deser_ct(&ct.bytes)?;
        Ok(decrypt_policy::decrypt_owner_only(&self.ctx, &self.sk, &ct_in))
    }

    /// IND-CPA-D hardened decrypt for shared/API outputs.
    ///
    /// Uses query-budgeted slot-domain Gaussian flooding.
    /// Returns flooded real slot values.
    pub fn decrypt_shared(&self, ct: &PyCiphertext) -> PyResult<Vec<f64>> {
        let ct_in = self.deser_ct(&ct.bytes)?;
        let mut sampler = Sampler::new();
        decrypt_policy::decrypt_shared(&self.ctx, &self.sk, &ct_in, &self.policy, &mut sampler)
            .map_err(|e| PyRuntimeError::new_err(format!("{e}")))
    }

    /// Export the ciphertext as raw bytes for transport/storage.
    pub fn ct_to_bytes<'py>(&self, py: Python<'py>, ct: &PyCiphertext) -> Bound<'py, PyBytes> {
        PyBytes::new_bound(py, &ct.bytes)
    }

    /// Import a ciphertext from bytes.
    pub fn ct_from_bytes(&self, bytes: &[u8]) -> PyResult<PyCiphertext> {
        // Validate by deserializing
        let _ = self.deser_ct(bytes)?;
        Ok(PyCiphertext { bytes: bytes.to_vec() })
    }

    /// Number of complex slots (N/2).
    #[getter]
    pub fn slots(&self) -> usize {
        self.ctx.slots
    }

    /// Ring degree N.
    #[getter]
    pub fn n(&self) -> usize {
        self.ctx.n
    }

    /// Maximum multiplicative depth L.
    #[getter]
    pub fn max_level(&self) -> usize {
        self.ctx.max_level
    }

    /// Remaining IND-CPA-D decryption queries.
    #[getter]
    pub fn decrypt_queries_remaining(&self) -> u64 {
        self.policy.queries_remaining()
    }
}

impl CipherMorphSession {
    fn deser_ct(&self, bytes: &[u8]) -> PyResult<Ciphertext> {
        serial::deserialize_ciphertext(bytes, &self.ctx.params)
            .map_err(|e| PyValueError::new_err(format!("invalid ciphertext: {e}")))
    }

    fn ser_ct(&self, ct: &Ciphertext) -> PyResult<PyCiphertext> {
        let bytes = serial::serialize_ciphertext(ct)
            .map_err(|e| PyRuntimeError::new_err(format!("serialize: {e}")))?;
        Ok(PyCiphertext { bytes })
    }
}

/// Python module initialization.
#[pymodule]
fn ciphermorph_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CipherMorphSession>()?;
    m.add_class::<PyCiphertext>()?;
    Ok(())
}
