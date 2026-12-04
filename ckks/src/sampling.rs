//! Randomness for key generation and encryption (ChaCha20 CSPRNG).
//!
//! NOTE: the Gaussian sampler below is rounded Box–Muller with tail
//! rejection. It is adequate for correctness work but is **not**
//! constant-time and has not been analysed for statistical distance.

use crate::ntt::NttTable;
use crate::rns::RnsPoly;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

/// Standard deviation of the error distribution (HE standard default).
pub const ERROR_STD_DEV: f64 = 3.2;
/// Tail cut: samples beyond 6σ are rejected.
pub const ERROR_BOUND: f64 = 6.0 * ERROR_STD_DEV;

pub struct Sampler {
    rng: ChaCha20Rng,
}

impl Sampler {
    /// Seeded from operating-system entropy.
    pub fn new() -> Self {
        Self { rng: ChaCha20Rng::from_entropy() }
    }

    /// Deterministic sampler. **Insecure** — tests and reproducible benchmarks only.
    pub fn from_seed_insecure(seed: u64) -> Self {
        Self { rng: ChaCha20Rng::seed_from_u64(seed) }
    }

    /// Uniform ternary coefficients in {-1, 0, 1}.
    pub fn ternary(&mut self, n: usize) -> Vec<i64> {
        (0..n).map(|_| self.rng.gen_range(-1i64..=1)).collect()
    }

    /// Rounded Gaussian with σ = 3.2, tail-cut at 6σ.
    pub fn gaussian(&mut self, n: usize) -> Vec<i64> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let u1: f64 = 1.0 - self.rng.gen::<f64>(); // (0, 1]
            let u2: f64 = self.rng.gen::<f64>();
            let r = (-2.0 * u1.ln()).sqrt() * ERROR_STD_DEV;
            let theta = std::f64::consts::TAU * u2;
            for z in [r * theta.cos(), r * theta.sin()] {
                if z.abs() <= ERROR_BOUND && out.len() < n {
                    out.push(z.round() as i64);
                }
            }
        }
        out
    }

    /// Uniform polynomial, sampled directly in NTT form (the NTT is a
    /// bijection, so this is uniform in either representation).
    pub fn uniform(&mut self, n: usize, basis: Vec<usize>, tables: &[NttTable]) -> RnsPoly {
        let limbs = basis
            .iter()
            .map(|&t| {
                let q = tables[t].modulus.value();
                (0..n).map(|_| self.rng.gen_range(0..q)).collect()
            })
            .collect();
        RnsPoly { basis, limbs, ntt_form: true }
    }
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaussian_moments() {
        let mut s = Sampler::from_seed_insecure(11);
        let xs = s.gaussian(200_000);
        let mean = xs.iter().sum::<i64>() as f64 / xs.len() as f64;
        let var = xs.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / xs.len() as f64;
        assert!(mean.abs() < 0.05, "mean {mean}");
        // Rounding adds 1/12 to the variance.
        assert!((var - (ERROR_STD_DEV.powi(2) + 1.0 / 12.0)).abs() < 0.2, "var {var}");
        assert!(xs.iter().all(|&x| (x as f64).abs() <= ERROR_BOUND + 0.5));
    }

    #[test]
    fn ternary_range() {
        let mut s = Sampler::from_seed_insecure(12);
        let t = s.ternary(10_000);
        assert!(t.iter().all(|&x| (-1..=1).contains(&x)));
        for v in -1..=1 {
            let c = t.iter().filter(|&&x| x == v).count();
            assert!((3000..3700).contains(&c));
        }
    }
}
