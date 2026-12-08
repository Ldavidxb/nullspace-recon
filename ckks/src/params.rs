//! CKKS parameter sets and security validation.

use std::fmt;

/// Security policy applied when building a context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Security {
    /// Reject parameters exceeding the HomomorphicEncryption.org standard
    /// bound for 128-bit classical security with a ternary secret.
    Hes128,
    /// Accept anything. For unit tests and experiments only.
    InsecureForTesting,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CkksParams {
    /// Ring degree `N = 2^log_n`; `N/2` complex slots.
    pub log_n: u32,
    /// Bit size of the base prime `q_0` (holds the final result).
    pub q0_bits: u32,
    /// Bit size of each rescaling prime; also the default scale `Δ = 2^scale_bits`.
    pub scale_bits: u32,
    /// Number of rescaling primes = multiplicative depth `L`.
    pub levels: usize,
    /// Bit size of the special prime `P` used in key switching.
    pub special_bits: u32,
    pub security: Security,
}

/// Maximum `log2(Q·P)` for 128-bit classical security, ternary secret,
/// σ = 3.2 (HomomorphicEncryption.org security standard, Table 1).
pub fn max_log_qp_128(log_n: u32) -> Option<u32> {
    match log_n {
        10 => Some(27),
        11 => Some(54),
        12 => Some(109),
        13 => Some(218),
        14 => Some(438),
        15 => Some(881),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum ParamError {
    InvalidDegree(u32),
    InvalidBits(&'static str, u32),
    Insecure { log_n: u32, log_qp: f64, max: Option<u32> },
}

impl fmt::Display for ParamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParamError::InvalidDegree(d) => write!(f, "log_n = {d} is out of range (1..=16)"),
            ParamError::InvalidBits(what, b) => write!(f, "{what} = {b} bits is out of range"),
            ParamError::Insecure { log_n, log_qp, max } => match max {
                Some(m) => write!(
                    f,
                    "log2(QP) = {log_qp:.1} exceeds the 128-bit bound of {m} for N = 2^{log_n}"
                ),
                None => write!(f, "no 128-bit security bound known for N = 2^{log_n}"),
            },
        }
    }
}

impl std::error::Error for ParamError {}

impl CkksParams {
    /// N = 8192, depth 3, Δ = 2^40, log2(QP) ≈ 216. 128-bit secure.
    pub fn n8192_depth3() -> Self {
        Self { log_n: 13, q0_bits: 50, scale_bits: 40, levels: 3, special_bits: 46, security: Security::Hes128 }
    }

    /// N = 16384, depth 7, Δ = 2^40, log2(QP) ≈ 400. 128-bit secure.
    pub fn n16384_depth7() -> Self {
        Self { log_n: 14, q0_bits: 60, scale_bits: 40, levels: 7, special_bits: 60, security: Security::Hes128 }
    }

    pub fn n(&self) -> usize {
        1 << self.log_n
    }

    pub(crate) fn validate_shape(&self) -> Result<(), ParamError> {
        if !(1..=16).contains(&self.log_n) {
            return Err(ParamError::InvalidDegree(self.log_n));
        }
        let min_bits = self.log_n + 3;
        if !(min_bits..=61).contains(&self.q0_bits) {
            return Err(ParamError::InvalidBits("q0_bits", self.q0_bits));
        }
        if self.levels > 0 && !(min_bits..=60).contains(&self.scale_bits) {
            return Err(ParamError::InvalidBits("scale_bits", self.scale_bits));
        }
        if !(min_bits..=61).contains(&self.special_bits) {
            return Err(ParamError::InvalidBits("special_bits", self.special_bits));
        }
        Ok(())
    }

    pub(crate) fn check_security(&self, log_qp: f64) -> Result<(), ParamError> {
        if self.security == Security::InsecureForTesting {
            return Ok(());
        }
        let max = max_log_qp_128(self.log_n);
        match max {
            Some(m) if log_qp <= m as f64 => Ok(()),
            _ => Err(ParamError::Insecure { log_n: self.log_n, log_qp, max }),
        }
    }
}
