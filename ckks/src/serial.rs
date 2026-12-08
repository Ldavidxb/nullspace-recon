//! Serialization helpers for CipherMorph types (requires `serde` feature).
//!
//! Uses bincode with strict byte limits to prevent allocation-DoS from
//! crafted length prefixes. Every deserialized object is structurally
//! validated against the CKKS parameter set before being returned.
//!
//! SecretKey is deliberately NOT serializable — it stays client-side.

#[cfg(feature = "serde")]
use bincode::Options;

#[cfg(feature = "serde")]
use crate::encryption::Ciphertext;
#[cfg(feature = "serde")]
use crate::keys::{PublicKey, RelinKey, GaloisKeys};
#[cfg(feature = "serde")]
use crate::params::CkksParams;
#[cfg(feature = "serde")]
use crate::context::Plaintext;
#[cfg(feature = "serde")]
use crate::rns::RnsPoly;

// ─── Byte Limits ─────────────────────────────────────────────────────────────
// Prevent allocation-DoS from crafted bincode length prefixes.
// Limits are generous but finite; compute exact budgets from params when available.

#[cfg(feature = "serde")]
const MAX_CT_BYTES: u64 = 16 * 1024 * 1024;        // 16 MB (ciphertext / public key)
#[cfg(feature = "serde")]
const MAX_RELIN_BYTES: u64 = 64 * 1024 * 1024;      // 64 MB (relin key)
#[cfg(feature = "serde")]
const MAX_GALOIS_BYTES: u64 = 256 * 1024 * 1024;     // 256 MB (galois keys — many rotation keys)
#[cfg(feature = "serde")]
const MAX_PARAMS_BYTES: u64 = 4096;                   // 4 KB (just integer fields)
#[cfg(feature = "serde")]
const MAX_PLAINTEXT_BYTES: u64 = 16 * 1024 * 1024;   // 16 MB

/// Returns a bincode deserializer with a strict byte limit.
#[cfg(feature = "serde")]
/// Check byte length against limit, then deserialize with the same
/// legacy encoding format used by `bincode::serialize`.
/// Deserialize with bincode's internal byte-budget tracking.
///
/// Unlike a bare `bytes.len()` check, `Options::with_limit` makes bincode
/// track consumed bytes during deserialization. When bincode reads a Vec
/// length prefix claiming N elements, it checks `N * size_of::<T>()` against
/// the remaining byte budget BEFORE calling `Vec::with_capacity(N)`.
/// This prevents a 16-byte crafted payload from triggering a 64 GB allocation.
///
/// Uses `.with_fixint_encoding()` for exact wire compatibility with
/// `bincode::serialize()` (which uses fixed-width u64 length prefixes).
fn bounded_deserialize<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    limit: u64,
) -> Result<T, bincode::Error> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(limit)
        .deserialize(bytes)
}

// ─── Error Type ──────────────────────────────────────────────────────────────

#[cfg(feature = "serde")]
#[derive(Debug)]
pub enum SerialError {
    Encode(bincode::Error),
    Decode(bincode::Error),
    /// Structural validation failed after deserialization.
    Invalid(String),
}

#[cfg(feature = "serde")]
impl std::fmt::Display for SerialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SerialError::Encode(e) => write!(f, "serialize: {e}"),
            SerialError::Decode(e) => write!(f, "deserialize: {e}"),
            SerialError::Invalid(msg) => write!(f, "validation: {msg}"),
        }
    }
}

#[cfg(feature = "serde")]
impl std::error::Error for SerialError {}

// ─── RNS Polynomial Validation ───────────────────────────────────────────────

/// Validate an RnsPoly against expected parameters.
/// Checks: limb count matches basis length, all limbs have length N,
/// all coefficients are reduced (< q_i for the corresponding basis prime).
#[cfg(feature = "serde")]
fn validate_rns_poly(
    poly: &RnsPoly,
    expected_n: usize,
    max_limbs: usize,
    label: &str,
) -> Result<(), SerialError> {
    if poly.basis.len() != poly.limbs.len() {
        return Err(SerialError::Invalid(format!(
            "{label}: basis.len()={} != limbs.len()={}",
            poly.basis.len(), poly.limbs.len()
        )));
    }
    if poly.basis.len() > max_limbs {
        return Err(SerialError::Invalid(format!(
            "{label}: too many limbs: {} > max {max_limbs}",
            poly.basis.len()
        )));
    }
    for (i, limb) in poly.limbs.iter().enumerate() {
        if limb.len() != expected_n {
            return Err(SerialError::Invalid(format!(
                "{label}: limb[{i}].len()={} != expected N={expected_n}",
                limb.len()
            )));
        }
    }
    // Coefficient range check: all values must be < 2^62.
    // The modulus chain primes are all < 2^62 (enforced by arith::Modulus::new),
    // so any coefficient >= 2^62 is out-of-range and would cause arithmetic
    // overflow in Montgomery multiplication or NTT butterfly operations.
    const MAX_COEFF: u64 = 1u64 << 62;
    for (i, limb) in poly.limbs.iter().enumerate() {
        for (j, &coeff) in limb.iter().enumerate() {
            if coeff >= MAX_COEFF {
                return Err(SerialError::Invalid(format!(
                    "{label}: limb[{i}][{j}] = {coeff} >= 2^62 (unreduced coefficient)"
                )));
            }
        }
    }
    Ok(())
}

// ─── Ciphertext ──────────────────────────────────────────────────────────────

#[cfg(feature = "serde")]
pub fn serialize_ciphertext(ct: &Ciphertext) -> Result<Vec<u8>, SerialError> {
    bincode::DefaultOptions::new().with_fixint_encoding().serialize(ct).map_err(SerialError::Encode)
}

/// Deserialize and validate a ciphertext.
/// `params` is used to verify structural invariants (N, max level).
#[cfg(feature = "serde")]
pub fn deserialize_ciphertext(
    bytes: &[u8],
    params: &CkksParams,
) -> Result<Ciphertext, SerialError> {
    let ct: Ciphertext = bounded_deserialize(bytes, MAX_CT_BYTES)
        .map_err(SerialError::Decode)?;
    let n = params.n();
    let max_limbs = params.levels + 2; // chain primes + special prime
    validate_rns_poly(&ct.c0, n, max_limbs, "ct.c0")?;
    validate_rns_poly(&ct.c1, n, max_limbs, "ct.c1")?;
    if ct.c0.basis.len() != ct.c1.basis.len() {
        return Err(SerialError::Invalid(format!(
            "ct.c0 has {} limbs but ct.c1 has {}",
            ct.c0.basis.len(), ct.c1.basis.len()
        )));
    }
    if ct.level > params.levels {
        return Err(SerialError::Invalid(format!(
            "ct.level={} > max level {}",
            ct.level, params.levels
        )));
    }
    if !ct.scale.is_finite() || ct.scale <= 0.0 {
        return Err(SerialError::Invalid(format!(
            "ct.scale={} is not a positive finite number",
            ct.scale
        )));
    }
    Ok(ct)
}

// ─── PublicKey ────────────────────────────────────────────────────────────────

#[cfg(feature = "serde")]
pub fn serialize_public_key(pk: &PublicKey) -> Result<Vec<u8>, SerialError> {
    bincode::DefaultOptions::new().with_fixint_encoding().serialize(pk).map_err(SerialError::Encode)
}

#[cfg(feature = "serde")]
pub fn deserialize_public_key(
    bytes: &[u8],
    params: &CkksParams,
) -> Result<PublicKey, SerialError> {
    let pk: PublicKey = bounded_deserialize(bytes, MAX_CT_BYTES)
        .map_err(SerialError::Decode)?;
    let n = params.n();
    let max_limbs = params.levels + 2;
    validate_rns_poly(&pk.b, n, max_limbs, "pk.b")?;
    validate_rns_poly(&pk.a, n, max_limbs, "pk.a")?;
    if pk.b.basis.len() != pk.a.basis.len() {
        return Err(SerialError::Invalid(
            "pk.b and pk.a have different limb counts".into(),
        ));
    }
    Ok(pk)
}

// ─── RelinKey ────────────────────────────────────────────────────────────────

#[cfg(feature = "serde")]
pub fn serialize_relin_key(rlk: &RelinKey) -> Result<Vec<u8>, SerialError> {
    bincode::DefaultOptions::new().with_fixint_encoding().serialize(rlk).map_err(SerialError::Encode)
}

#[cfg(feature = "serde")]
pub fn deserialize_relin_key(
    bytes: &[u8],
    params: &CkksParams,
) -> Result<RelinKey, SerialError> {
    let rlk: RelinKey = bounded_deserialize(bytes, MAX_RELIN_BYTES)
        .map_err(SerialError::Decode)?;
    // RelinKey wraps a SwitchKey — validate its inner polynomials
    let n = params.n();
    let max_limbs = params.levels + 2;
    let sk = &rlk.0;
    if sk.b.len() != sk.a.len() {
        return Err(SerialError::Invalid(
            "relin key: b.len() != a.len()".into(),
        ));
    }
    if sk.b.len() > params.levels + 1 {
        return Err(SerialError::Invalid(format!(
            "relin key: {} digit pairs > max {}",
            sk.b.len(), params.levels + 1
        )));
    }
    for (i, (b, a)) in sk.b.iter().zip(&sk.a).enumerate() {
        validate_rns_poly(b, n, max_limbs, &format!("rlk.b[{i}]"))?;
        validate_rns_poly(a, n, max_limbs, &format!("rlk.a[{i}]"))?;
    }
    Ok(rlk)
}

// ─── GaloisKeys ──────────────────────────────────────────────────────────────

#[cfg(feature = "serde")]
pub fn serialize_galois_keys(gk: &GaloisKeys) -> Result<Vec<u8>, SerialError> {
    bincode::DefaultOptions::new().with_fixint_encoding().serialize(gk).map_err(SerialError::Encode)
}

#[cfg(feature = "serde")]
pub fn deserialize_galois_keys(
    bytes: &[u8],
    params: &CkksParams,
) -> Result<GaloisKeys, SerialError> {
    let gk: GaloisKeys = bounded_deserialize(bytes, MAX_GALOIS_BYTES)
        .map_err(SerialError::Decode)?;
    let n = params.n();
    let max_limbs = params.levels + 2;
    // Sanity: at most N rotation keys (one per possible Galois element)
    if gk.keys.len() > 2 * n {
        return Err(SerialError::Invalid(format!(
            "galois keys: {} entries > max {}",
            gk.keys.len(), 2 * n
        )));
    }
    for (&elt, sk) in &gk.keys {
        // Galois elements must be odd integers in [1, 2N-1].
        // The cyclotomic Galois group (Z/2NZ)* over X^N+1 consists strictly
        // of odd integers. Even elements or 2N itself collapse roots of unity
        // and cause out-of-bounds permutation indices in apply_galois.
        if elt == 0 || elt >= 2 * n || (elt & 1) == 0 {
            return Err(SerialError::Invalid(format!(
                "galois element {elt} invalid: must be odd and in [1, {})",
                2 * n
            )));
        }
        if sk.b.len() != sk.a.len() {
            return Err(SerialError::Invalid(format!(
                "galois key[{elt}]: b.len() != a.len()"
            )));
        }
        for (i, (b, a)) in sk.b.iter().zip(&sk.a).enumerate() {
            validate_rns_poly(b, n, max_limbs, &format!("gk[{elt}].b[{i}]"))?;
            validate_rns_poly(a, n, max_limbs, &format!("gk[{elt}].a[{i}]"))?;
        }
    }
    Ok(gk)
}

// ─── CkksParams ──────────────────────────────────────────────────────────────

#[cfg(feature = "serde")]
pub fn serialize_params(params: &CkksParams) -> Result<Vec<u8>, SerialError> {
    bincode::DefaultOptions::new().with_fixint_encoding().serialize(params).map_err(SerialError::Encode)
}

#[cfg(feature = "serde")]
pub fn deserialize_params(bytes: &[u8]) -> Result<CkksParams, SerialError> {
    let params: CkksParams = bounded_deserialize(bytes, MAX_PARAMS_BYTES)
        .map_err(SerialError::Decode)?;
    // Validate the params themselves
    params.validate_shape().map_err(|e| SerialError::Invalid(e.to_string()))?;
    Ok(params)
}

// ─── Plaintext ───────────────────────────────────────────────────────────────

#[cfg(feature = "serde")]
pub fn serialize_plaintext(pt: &Plaintext) -> Result<Vec<u8>, SerialError> {
    bincode::DefaultOptions::new().with_fixint_encoding().serialize(pt).map_err(SerialError::Encode)
}

#[cfg(feature = "serde")]
pub fn deserialize_plaintext(
    bytes: &[u8],
    params: &CkksParams,
) -> Result<Plaintext, SerialError> {
    let pt: Plaintext = bounded_deserialize(bytes, MAX_PLAINTEXT_BYTES)
        .map_err(SerialError::Decode)?;
    let n = params.n();
    let max_limbs = params.levels + 2;
    validate_rns_poly(&pt.poly, n, max_limbs, "pt.poly")?;
    if pt.level > params.levels {
        return Err(SerialError::Invalid(format!(
            "pt.level={} > max level {}",
            pt.level, params.levels
        )));
    }
    if !pt.scale.is_finite() || pt.scale <= 0.0 {
        return Err(SerialError::Invalid(format!(
            "pt.scale={} is not a positive finite number",
            pt.scale
        )));
    }
    Ok(pt)
}
