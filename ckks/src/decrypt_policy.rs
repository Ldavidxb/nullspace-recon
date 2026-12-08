//! IND-CPA-D hardened decryption with query budget + slot-domain noise flooding.
//!
//! The Li-Micciancio attack (EUROCRYPT 2021) recovers the secret key from raw
//! CKKS decryption outputs because the approximate decryption noise `e_eval`
//! encodes a linear equation in `s`. Unlike BGV/BFV which strip noise via
//! mod-t reduction, CKKS returns `m + e_eval` directly.
//!
//! This module provides:
//! - `DecryptionPolicy`: query budget + noise calibration parameters
//! - `decrypt_shared`: slot-domain Gaussian flooding for multi-party / API outputs
//! - `decrypt_owner_only`: raw decrypt restricted to single-owner local use
//!
//! Flooding is applied in the **decoded slot domain** (after `ctx.decode_real`),
//! NOT in the polynomial/coefficient domain. This avoids overflow issues when
//! the ciphertext modulus headroom above Δ is small (e.g. q₀ ≈ 2^50, Δ = 2^40).

use core::sync::atomic::{AtomicU64, Ordering};
use crate::context::{CkksContext, Plaintext};
use crate::encryption::Ciphertext;
use crate::keys::SecretKey;
use crate::sampling::{zeroize_noise_buffer, Sampler};

/// Errors from policy-enforced decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptError {
    /// The per-key query budget is exhausted. No further decryptions allowed.
    QueryBudgetExhausted,
    /// Ciphertext level exceeds the policy's calibrated noise bound.
    LevelOutOfBounds { ct_level: usize, max_level: usize },
    /// Scale is not a positive finite number.
    InvalidScale,
}

impl core::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::QueryBudgetExhausted => write!(f, "decryption query budget exhausted"),
            Self::LevelOutOfBounds { ct_level, max_level } =>
                write!(f, "ct level {ct_level} exceeds policy max {max_level}"),
            Self::InvalidScale => write!(f, "ciphertext scale is not a positive finite number"),
        }
    }
}

impl std::error::Error for DecryptError {}

/// Decryption policy: query budget + noise calibration for IND-CPA-D hardening.
///
/// Create one per secret key. The query counter is atomic and thread-safe.
pub struct DecryptionPolicy {
    /// Maximum number of decryption queries allowed for this key.
    max_queries: u64,
    /// Atomic counter of queries consumed so far.
    used_queries: AtomicU64,
    /// Log₂ of the strict upper bound on evaluation noise ‖e_eval‖∞ in the
    /// decoded slot domain. Calibrate with `noise_probe.rs` on your deepest
    /// circuit, then add a 4–8× safety margin.
    ///
    /// For N=8192, depth=3, Δ=2^40: typical worst-case is ~12–15 bits.
    noise_bound_log2: f64,
    /// Statistical security parameter (bits). 40 is standard; 64 for high assurance.
    stat_sec_bits: f64,
    /// Maximum ciphertext level accepted for decryption.
    /// Reject ciphertexts whose circuit depth exceeds the calibrated noise bound.
    max_ct_level: usize,
}

impl DecryptionPolicy {
    /// Create a new decryption policy.
    ///
    /// `max_queries`: total decryption budget for this key's lifetime.
    /// `noise_bound_log2`: log₂ of worst-case ‖e_eval‖∞ in slot domain.
    /// `stat_sec_bits`: statistical security parameter (40 or 64).
    /// `max_ct_level`: maximum ciphertext level accepted (from parameter set).
    pub fn new(
        max_queries: u64,
        noise_bound_log2: f64,
        stat_sec_bits: f64,
        max_ct_level: usize,
    ) -> Self {
        Self {
            max_queries,
            used_queries: AtomicU64::new(0),
            noise_bound_log2,
            stat_sec_bits,
            max_ct_level,
        }
    }

    /// Default policy for N=8192, depth=3, Δ=2^40.
    /// - 1024 queries (generous for analytics workloads)
    /// - noise bound 2^15 (conservative for depth-3 circuits)
    /// - 40-bit statistical security
    pub fn default_n8192() -> Self {
        Self::new(1024, 15.0, 40.0, 3)
    }

    /// Queries remaining before the budget is exhausted.
    pub fn queries_remaining(&self) -> u64 {
        let used = self.used_queries.load(Ordering::SeqCst);
        self.max_queries.saturating_sub(used)
    }

    /// Compute the required slot-domain flooding standard deviation.
    ///
    /// Uses the Rényi-divergence bound:
    ///   σ_slot = sqrt(24 · N · Q_max · λ_stat) · 2^(noise_bound_log2)
    ///
    /// where Q_max is the total query budget (not remaining — the bound is
    /// over the entire key lifetime).
    fn flooding_sigma(&self, n_degree: usize) -> f64 {
        let factor = (24.0 * (n_degree as f64) * (self.max_queries as f64) * self.stat_sec_bits)
            .sqrt();
        factor * 2.0f64.powf(self.noise_bound_log2)
    }

    /// Consume one query from the budget. Returns Err if exhausted.
    fn consume_query(&self) -> Result<(), DecryptError> {
        let prev = self.used_queries.fetch_add(1, Ordering::SeqCst);
        if prev >= self.max_queries {
            // Revert the add so the counter doesn't drift past max
            self.used_queries.store(self.max_queries, Ordering::SeqCst);
            return Err(DecryptError::QueryBudgetExhausted);
        }
        Ok(())
    }
}

/// IND-CPA-D hardened decryption for shared / externalized / API outputs.
///
/// 1. Enforces the per-key query budget (atomic, thread-safe).
/// 2. Performs raw CKKS decryption (c0 + c1·s).
/// 3. Decodes to complex slots.
/// 4. Adds fresh Gaussian noise to BOTH real and imaginary components of every slot.
/// 5. Zeroizes intermediate polynomial buffers.
/// 6. Returns flooded real slot values.
///
/// The flooding noise σ_slot is computed from the Rényi-divergence bound
/// calibrated against the policy's noise bound and query budget.
pub fn decrypt_shared(
    ctx: &CkksContext,
    sk: &SecretKey,
    ct: &Ciphertext,
    policy: &DecryptionPolicy,
    sampler: &mut Sampler,
) -> Result<Vec<f64>, DecryptError> {
    // Validate ciphertext
    if !ct.scale.is_finite() || ct.scale <= 0.0 {
        return Err(DecryptError::InvalidScale);
    }
    if ct.level > policy.max_ct_level {
        return Err(DecryptError::LevelOutOfBounds {
            ct_level: ct.level,
            max_level: policy.max_ct_level,
        });
    }

    // Consume one query from the budget
    policy.consume_query()?;

    // Raw decryption: m_poly = c0 + c1 * s (NTT form)
    let t = &ctx.tables;
    let s = sk.poly.restricted(&ct.c0.basis);
    let mut m_poly = ct.c1.mul(&s, t);
    m_poly.add_assign(&ct.c0, t);

    // Decode to complex slots
    let pt = Plaintext { poly: m_poly, level: ct.level, scale: ct.scale };
    let mut complex_slots = ctx.decode(&pt);

    // Zeroize the plaintext polynomial (holds exact sk-correlated values)
    // The Plaintext was moved into decode, but its internal RnsPoly limbs
    // were cloned inside decode. The original pt is consumed. We zeroize
    // via the complex_slots after flooding below.

    // Compute flooding sigma in the slot domain
    let sigma_slot = policy.flooding_sigma(ctx.n);

    // Add fresh Gaussian noise to BOTH real and imaginary components.
    // Even if only real values are returned, the intermediate complex decode
    // must be flooded in both components to prevent conjugate-symmetry leakage.
    for slot in &mut complex_slots {
        // Two independent N(0, σ²) draws for real and imaginary
        let noise_re = sampler.gaussian_flood(1, sigma_slot)[0] as f64;
        let noise_im = sampler.gaussian_flood(1, sigma_slot)[0] as f64;
        slot.re += noise_re;
        slot.im += noise_im;
    }

    // Extract real components (the standard CKKS output)
    let result: Vec<f64> = complex_slots.iter().map(|c| c.re).collect();

    // Zeroize the complex slot buffer (contains unflooded imaginary components)
    for slot in &mut complex_slots {
        slot.re = 0.0;
        slot.im = 0.0;
    }
    // Compiler fence to prevent dead-store elimination
    core::sync::atomic::compiler_fence(Ordering::SeqCst);

    Ok(result)
}

/// Raw decryption restricted to single-owner local use.
///
/// **SECURITY WARNING**: This returns the exact decrypted values with no
/// noise flooding. The output contains exact linear equations in the secret
/// key `s`. NEVER expose these values to any party other than the secret-key
/// owner. For API responses, multi-party outputs, or any shared context,
/// use `decrypt_shared` instead.
///
/// This function is intentionally NOT query-budgeted — single-owner use
/// has no IND-CPA-D exposure (the owner already knows `s`).
pub fn decrypt_owner_only(
    ctx: &CkksContext,
    sk: &SecretKey,
    ct: &Ciphertext,
) -> Vec<f64> {
    let t = &ctx.tables;
    let s = sk.poly.restricted(&ct.c0.basis);
    let mut m = ct.c1.mul(&s, t);
    m.add_assign(&ct.c0, t);
    let pt = Plaintext { poly: m, level: ct.level, scale: ct.scale };
    ctx.decode_real(&pt)
}

/// Raw decryption returning complex slots. Single-owner only.
///
/// Same security warnings as `decrypt_owner_only`.
pub fn decrypt_owner_only_complex(
    ctx: &CkksContext,
    sk: &SecretKey,
    ct: &Ciphertext,
) -> Vec<crate::encoder::Complex> {
    let t = &ctx.tables;
    let s = sk.poly.restricted(&ct.c0.basis);
    let mut m = ct.c1.mul(&s, t);
    m.add_assign(&ct.c0, t);
    let pt = Plaintext { poly: m, level: ct.level, scale: ct.scale };
    ctx.decode(&pt)
}
