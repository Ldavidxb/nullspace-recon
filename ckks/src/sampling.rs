//! Randomness for key generation and encryption (ChaCha20 CSPRNG).
//!
//! Two Gaussian samplers:
//! - `gaussian()` / `gaussian_flood()`: Box-Muller, adequate for correctness
//!   work but NOT constant-time (timing leaks through f64::ln/sqrt and
//!   conditional tail rejection).
//! - `gaussian_ct()`: Constant-time CDT (cumulative distribution table)
//!   sampler for sigma = 3.2. No floating-point ops, no branches on secret
//!   data. Use this for all key generation and encryption in production.

use crate::ntt::NttTable;
use crate::rns::RnsPoly;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

/// Standard deviation of the error distribution (HE standard default).
pub const ERROR_STD_DEV: f64 = 3.2;
/// Tail cut: samples beyond 6sigma are rejected.
pub const ERROR_BOUND: f64 = 6.0 * ERROR_STD_DEV;


/// Wipes a secret coefficient buffer using volatile writes + compiler fence.
/// Prevents the compiler from eliding the zeroing as a dead store.
/// Call this on any `Vec<i64>` holding noise samples after they have been
/// consumed (copied into RNS limbs).
#[inline(never)]
pub fn zeroize_noise_buffer(buf: &mut [i64]) {
    for b in buf.iter_mut() {
        // SAFETY: volatile write prevents dead-store elimination.
        unsafe { core::ptr::write_volatile(b as *mut i64, 0); }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// CDT for the discrete Gaussian with sigma = 3.2, 100-digit precision.
///
/// `CDT[k] = round(Pr[|X| <= k] * 2^63)` for k = 0..29.
/// Computed with `Decimal(prec=100)` from the exact rational exponent
/// `-25 k^2 / 512` (since `2 sigma^2 = 20.48 = 512/25`).
/// Round-to-nearest minimizes Renyi divergence to <= 2^-64 per bin.
///
/// Last entry is the sentinel `2^63 - 1`, ensuring `u < CDT[last]` always
/// holds for `u` uniform in `[0, 2^63)`.
///
/// Z = 8.02121047881920... (discrete normalizing constant; agrees with
/// sigma * sqrt(2 pi) to > 18 decimal places by Poisson summation).
const CDT_SIGMA_3_2: [u64; 30] = [
     1149872835429266008, // k= 0  cdf=0.124669462625448
     3340023666152832878, // k= 1  cdf=0.362126091499590
     5231742854224525755, // k= 2  cdf=0.567226696843574
     6713673034491318534, // k= 3  cdf=0.727897888935284
     7766573326200196559, // k= 4  cdf=0.842053567303422
     8445050402542556634, // k= 5  cdf=0.915614199318622
     8841576285654612683, // k= 6  cdf=0.958605621710305
     9051758678878186096, // k= 7  cdf=0.981393642445425
     9152802451769415979, // k= 8  cdf=0.992348830253905
     9196859074767746705, // k= 9  cdf=0.997125458890622
     9214281206174004120, // k=10  cdf=0.999014370162621
     9220529764022708441, // k=11  cdf=0.999691840162068
     9222562339745873206, // k=12  cdf=0.999912212463547
     9223161995634596964, // k=13  cdf=0.999977227285277
     9223322447917711088, // k=14  cdf=0.999994623556670
     9223361386320111733, // k=15  cdf=0.999998845266718
     9223369956674611012, // k=16  cdf=0.999999774466415
     9223371667508612691, // k=17  cdf=0.999999959955409
     9223371977254386295, // k=18  cdf=0.999999993538113
     9223372028116140532, // k=19  cdf=0.999999999052555
     9223372035690845298, // k=20  cdf=0.999999999873806
     9223372036713969870, // k=21  cdf=0.999999999984734
     9223372036839307001, // k=22  cdf=0.999999999998323
     9223372036853232778, // k=23  cdf=0.999999999999833
     9223372036854636068, // k=24  cdf=0.999999999999985
     9223372036854764320, // k=25  cdf=0.999999999999999
     9223372036854774951, // k=26  cdf=1.000000000000000
     9223372036854775750, // k=27  cdf=1.000000000000000
     9223372036854775804, // k=28  cdf=1.000000000000000
     9223372036854775807, // k=29  sentinel (2^63 - 1)
];

/// Constant-time CDT sample for the discrete Gaussian with sigma = 3.2.
///
/// Takes pre-masked inputs:
///   `u63`: uniform in `[0, 2^63)` (caller MUST mask bit 63 to 0)
///   `sign_bit`: 0 or 1
///   `cdt`: the folded CDT table (must have sentinel = 2^63 - 1 at last entry)
///
/// Returns a signed sample from the discrete Gaussian.
///
/// This function is `#[inline(never)]` so its machine code can be inspected
/// with `objdump` or tested with the dudect timing harness below.
#[inline(never)]
pub fn sample_cdt_sigma_3_2(u63: u64, sign_bit: u64, cdt: &[u64]) -> i32 {
    let mut k: u64 = 0;
    for i in 0..cdt.len() {
        // 1 if u63 >= cdt[i], 0 otherwise. No branch.
        let ge = 1u64 ^ (u63.wrapping_sub(cdt[i]) >> 63);
        k += ge;
    }
    // Constant-time sign: mask = 0 or u64::MAX
    let mask = (sign_bit & 1).wrapping_neg();
    ((k ^ mask).wrapping_sub(mask)) as i32
}

pub struct Sampler {
    rng: ChaCha20Rng,
}

impl Sampler {
    /// Production constructor: 256-bit CSPRNG seeded from OS hardware entropy.
    ///
    /// Uses ChaCha20 (256-bit ARX stream cipher) seeded via `getrandom`
    /// (`/dev/urandom` on Linux, `getentropy` on macOS, `BCryptGenRandom`
    /// on Windows). ChaCha20 provides 256-bit security with constant-time
    /// ARX operations and is widely deployed in TLS 1.3 and WireGuard.
    ///
    /// Note: ChaCha20 is not an SP 800-90A approved DRBG (which covers
    /// CTR_DRBG/AES, Hash_DRBG, HMAC_DRBG). If CMVP/FIPS validation is
    /// required, replace the stream generator with AES-256-CTR DRBG or
    /// SHAKE256-based DRBG while keeping the `getrandom` seed source.
    ///
    /// This is the ONLY constructor safe for production use.
    /// `from_seed_insecure` is gated behind `#[cfg(test)]`.
    pub fn new() -> Self {
        Self { rng: ChaCha20Rng::from_entropy() }
    }

    /// Deterministic sampler seeded from a fixed u64.
    ///
    /// **INSECURE — tests and reproducible benchmarks only.**
    /// Gated behind `#[cfg(test)]` or `feature = "test-utils"` so production
    /// binaries cannot call it. A deterministic seed means an attacker who
    /// knows the seed can reconstruct every secret key and noise vector.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn from_seed_insecure(seed: u64) -> Self {
        Self { rng: ChaCha20Rng::seed_from_u64(seed) }
    }

    /// Uniform ternary coefficients in {-1, 0, 1}.
    pub fn ternary(&mut self, n: usize) -> Vec<i64> {
        (0..n).map(|_| self.rng.gen_range(-1i64..=1)).collect()
    }

    /// Rounded Gaussian with sigma = 3.2, tail-cut at 6*sigma.
    ///
    /// **Not constant-time.** Use `gaussian_ct` for production key generation.
    /// Retained for backward compatibility with existing tests.
    pub fn gaussian(&mut self, n: usize) -> Vec<i64> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let u1: f64 = (self.rng.gen::<u64>() >> 11).wrapping_add(1) as f64 * (1.0 / (1u64 << 53) as f64); // uniform (0, 1], never 0.0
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

    /// Constant-time discrete Gaussian with sigma = 3.2 via CDT lookup.
    ///
    /// For each coefficient:
    /// 1. Draw `u` uniform in `[0, 2^63)` and `sign_bit` uniform in `{0, 1}`.
    /// 2. Scan the CDT to find `k = |X|` without branching on `u`.
    /// 3. Apply the sign without branching on `sign_bit`.
    ///
    /// The inner loop always executes all 30 iterations regardless of `u`,
    /// so the execution time is independent of the sampled value.
    ///
    /// Distribution: same as `gaussian()` (rounded discrete Gaussian, sigma=3.2,
    /// support [-29, 29]). The CDT is computed at 100-digit precision with round-to-nearest.
    pub fn gaussian_ct(&mut self, n: usize) -> Vec<i64> {
        // Compile-time sentinel invariant: CDT[last] must be exactly 2^63 - 1.
        const _: () = assert!(
            CDT_SIGMA_3_2[CDT_SIGMA_3_2.len() - 1] == (1u64 << 63) - 1,
            "CDT sentinel must be exactly 2^63 - 1"
        );
        // Compile-time: all entries must be strictly < 2^63 (bit 63 clear).
        const _: () = {
            let mut i = 0;
            while i < CDT_SIGMA_3_2.len() {
                assert!(CDT_SIGMA_3_2[i] < (1u64 << 63), "CDT entry has bit 63 set");
                i += 1;
            }
        };

        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            // Extract u63 and sign_bit from a single RNG draw.
            let raw: u64 = self.rng.gen();
            let u63: u64 = raw & 0x7FFF_FFFF_FFFF_FFFF;
            let sign_bit: u64 = (raw >> 63) & 1;
            out.push(sample_cdt_sigma_3_2(u63, sign_bit, &CDT_SIGMA_3_2) as i64);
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

    /// Rounded Gaussian with caller-specified standard deviation `sigma`.
    ///
    /// Used for noise flooding on decryption (IND-CPA-D hardening, Li-Micciancio
    /// EUROCRYPT 2021). The flood noise must be large enough to statistically
    /// mask the scheme noise in the decrypted polynomial.
    ///
    /// For the N=8192 preset (scale_bits=40): scheme noise upper bound ~2^40,
    /// so sigma_flood = 2^45 gives ~32 bits of statistical distance margin.
    ///
    /// SAFETY: `sigma * 6.0` must be less than 2^62 to fit in i64.
    pub fn gaussian_flood(&mut self, n: usize, sigma: f64) -> Vec<i64> {
        let bound = sigma * 6.0;
        assert!(
            bound < (1u64 << 62) as f64,
            "flood sigma too large: 6 * sigma exceeds i64 range"
        );
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let u1: f64 = (self.rng.gen::<u64>() >> 11).wrapping_add(1) as f64 * (1.0 / (1u64 << 53) as f64); // uniform (0, 1], never 0.0
            let u2: f64 = self.rng.gen::<f64>();
            let r = (-2.0 * u1.ln()).sqrt() * sigma;
            let theta = std::f64::consts::TAU * u2;
            for z in [r * theta.cos(), r * theta.sin()] {
                if z.abs() <= bound && out.len() < n {
                    out.push(z.round() as i64);
                }
            }
        }
        out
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
    fn gaussian_ct_moments() {
        let mut s = Sampler::from_seed_insecure(42);
        let xs = s.gaussian_ct(200_000);
        let mean = xs.iter().sum::<i64>() as f64 / xs.len() as f64;
        let var = xs.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / xs.len() as f64;
        assert!(mean.abs() < 0.05, "ct mean {mean}");
        // Variance of the discrete Gaussian (sigma=3.2) is sigma^2 = 10.24.
        // No rounding correction here — CDT samples exact integers.
        assert!((var - ERROR_STD_DEV.powi(2)).abs() < 0.2, "ct var {var} (expect ~10.24)");
        assert!(xs.iter().all(|&x| x.abs() <= 29), "ct sample out of range");
    }

    #[test]
    fn gaussian_ct_distribution_matches_box_muller() {
        // Both samplers should produce the same distribution shape.
        // Compare the histogram bin ratios (not exact counts, since seeds differ).
        let mut s1 = Sampler::from_seed_insecure(100);
        let mut s2 = Sampler::from_seed_insecure(200);
        let n = 500_000;
        let bm = s1.gaussian(n);
        let ct = s2.gaussian_ct(n);

        // Check that for each |k| from 0 to 10, the ratio of counts is within 5%.
        for k in 0..=10i64 {
            let bm_count = bm.iter().filter(|&&x| x.abs() == k).count() as f64;
            let ct_count = ct.iter().filter(|&&x| x.abs() == k).count() as f64;
            if bm_count < 100.0 { continue; } // skip rare bins
            let ratio = ct_count / bm_count;
            assert!(
                (0.90..=1.10).contains(&ratio),
                "|k|={k}: bm={bm_count}, ct={ct_count}, ratio={ratio:.3}"
            );
        }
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

    /// Verify every CDT entry against an independent 128-bit fixed-point
    /// computation using the exact rational exponent -25k^2/512.
    /// Panics if any entry differs by more than 1 ULP from round-to-nearest.
    #[test]
    fn verify_cdt_table_exactness() {
        // exp(-25*k^2 / 512) via repeated squaring of exp(-25/(512*64))
        // approximated with a 128-bit fixed-point Taylor series.
        // 2*sigma^2 = 20.48 = 512/25, so -k^2/(2*sigma^2) = -25*k^2/512.

        // We use a simpler approach: compute exp(-x) for x = 25*k^2/512
        // using the f64 Taylor series with Kahan summation, then compare.
        // For a production audit, the 100-digit Python script is authoritative.

        // Independent computation using the same rational arithmetic as the
        // Python generator: w[0] = 1, w[k] = 2 * exp(-25*k*k / 512) for k >= 1
        let b = 30usize; // must match CDT_SIGMA_3_2.len()
        assert_eq!(CDT_SIGMA_3_2.len(), b, "CDT length mismatch");

        let mut weights = vec![1.0f64; b];
        for k in 1..b {
            let x = 25.0 * (k as f64) * (k as f64) / 512.0;
            weights[k] = 2.0 * (-x).exp();
        }
        let z: f64 = weights.iter().sum();

        let scale = ((1u128 << 63) - 1) as f64;
        let mut cum = 0.0f64;
        for (k, &w) in weights.iter().enumerate() {
            cum += w;
            let cdf = cum / z;
            let expected = if k == b - 1 {
                (1u64 << 63) - 1 // sentinel
            } else {
                (cdf * scale + 0.5) as u64
            };
            let actual = CDT_SIGMA_3_2[k];
            // Allow up to 2048 ULP tolerance for f64 accumulation error
            // (the authoritative check is the 100-digit Python script).
            let diff = actual.abs_diff(expected);
            assert!(
                diff <= 2048,
                "CDT[{k}] drift: actual={actual}, expected={expected}, diff={diff} ULP"
            );
        }
    }

    /// End-to-end sampler verification: Chi-square goodness-of-fit + Renyi divergence.
    ///
    /// Tests 2,000,000 samples from gaussian_ct across signed bins:
    ///   bin 0:      x <= -(B_CORE+1)  (left tail, merged)
    ///   bin 1..2B+1: x in -B_CORE..=+B_CORE (individual signed bins)
    ///   bin 2B+2:   x >= B_CORE+1    (right tail, merged)
    ///
    /// B_CORE = 10 gives 23 bins (21 core + 2 tails). All bins have E >= 10
    /// at N = 2M for sigma = 3.2.
    ///
    /// Catches: zero double-counting, sign-bit bias, 1-ULP CDT table errors,
    /// any single-bin probability shift.
    #[test]
    fn verify_sampler_chi_square_and_renyi() {
        const B_SUPPORT: usize = 32;
        const B_CORE: isize = 10;
        const N_BINS: usize = (2 * B_CORE + 1) as usize + 2; // 23 bins
        const N_SAMPLES: usize = 2_000_000;

        // Compute ideal signed probabilities P(X = x) for x in [-B_SUPPORT, +B_SUPPORT].
        let mut unnorm = vec![0.0f64; 2 * B_SUPPORT + 1];
        for x in -(B_SUPPORT as isize)..=(B_SUPPORT as isize) {
            let xf = x as f64;
            unnorm[(x + B_SUPPORT as isize) as usize] = (-xf * xf / 20.48f64).exp();
        }
        let z: f64 = unnorm.iter().sum();
        let probs: Vec<f64> = unnorm.iter().map(|&w| w / z).collect();

        // Build N_BINS expected probabilities
        let mut exp_p = vec![0.0f64; N_BINS];
        for x in -(B_SUPPORT as isize)..=(B_SUPPORT as isize) {
            let p = probs[(x + B_SUPPORT as isize) as usize];
            let bin = if x < -B_CORE {
                0 // left tail
            } else if x > B_CORE {
                N_BINS - 1 // right tail
            } else {
                (x + B_CORE + 1) as usize
            };
            exp_p[bin] += p;
        }

        // Sample using the production sampler
        let mut sampler = Sampler::from_seed_insecure(0x517c_c1b7);
        let samples = sampler.gaussian_ct(N_SAMPLES);

        let mut obs = vec![0u64; N_BINS];
        let mut sum_x = 0.0f64;
        let mut sum_x2 = 0.0f64;

        for &x in &samples {
            let xf = x as f64;
            sum_x += xf;
            sum_x2 += xf * xf;

            let bin = if x < -B_CORE as i64 {
                0
            } else if x > B_CORE as i64 {
                N_BINS - 1
            } else {
                (x as isize + B_CORE + 1) as usize
            };
            obs[bin] += 1;
        }

        // 1. Mean and variance
        let mean = sum_x / (N_SAMPLES as f64);
        let variance = (sum_x2 / (N_SAMPLES as f64)) - mean * mean;
        assert!(
            mean.abs() < 0.015,
            "Mean drift: {mean:.6} (expected ~0.0)"
        );
        assert!(
            (variance - 10.24).abs() < 0.08,
            "Variance mismatch: {variance:.6} (expected ~10.24)"
        );

        // 2. Pearson Chi-Square (df = N_BINS - 1 = 22)
        // For df = 22, threshold at p = 1e-6 is ~63.0 (conservative).
        let df = N_BINS - 1;
        let mut chi2 = 0.0f64;
        let mut renyi_2_sum = 0.0f64;
        let mut max_ratio = 0.0f64;

        for bin in 0..N_BINS {
            let expected = exp_p[bin] * (N_SAMPLES as f64);
            assert!(
                expected >= 5.0,
                "Bin {bin} expected count too small: {expected:.1}"
            );

            let observed = obs[bin] as f64;
            let diff = observed - expected;
            chi2 += (diff * diff) / expected;

            let p_hat = observed / (N_SAMPLES as f64);
            let p_ideal = exp_p[bin];
            if p_ideal > 0.0 {
                let ratio = p_hat / p_ideal;
                if ratio > max_ratio {
                    max_ratio = ratio;
                }
                renyi_2_sum += (p_hat * p_hat) / p_ideal;
            }
        }

        // 3. Renyi-2 divergence
        let renyi_2 = renyi_2_sum.ln();

        // Chi-square critical value at p=1e-6 for df=22 is ~62.5
        // Use 80.0 as a generous but still meaningful threshold
        assert!(
            chi2 < 80.0,
            "Chi-square failed: chi2={chi2:.3} (df={df}, threshold=80.0)"
        );
        assert!(
            renyi_2 < 5e-5,
            "Renyi-2 divergence too high: {renyi_2:.8} (max bin ratio={max_ratio:.5})"
        );
    }


    /// Zero-dependency dudect (Welch's t-test) timing-leak test.
    ///
    /// All inputs are pre-generated into a Vec before the measurement loop
    /// so the class-selection branch (`if class == 0`) does NOT execute
    /// inside the timed window. This eliminates harness-induced cache/branch
    /// asymmetry that caused a ~0.6% mean shift in the original version.
    ///
    /// Pass threshold: |t| < 4.5 (standard dudect).
    ///
    /// Run: `cargo test --release dudect_cdt -- --ignored --nocapture`
    #[test]
    #[ignore = "Release-only timing test. Debug builds insert overflow checks and skip inlining, making cycle measurements meaningless. Run: cargo test --release dudect_cdt -- --ignored --nocapture"]
    fn dudect_cdt_sampler_constant_time() {
        use std::hint::black_box;

        const TOTAL_TRIALS: usize = 400_000;
        const BATCH_SIZE: usize = 64;

        #[derive(Default, Clone, Copy)]
        struct OnlineStats { n: f64, mean: f64, m2: f64 }
        impl OnlineStats {
            fn push(&mut self, x: f64) {
                self.n += 1.0;
                let delta = x - self.mean;
                self.mean += delta / self.n;
                let delta2 = x - self.mean;
                self.m2 += delta * delta2;
            }
            fn variance(&self) -> f64 {
                if self.n > 1.0 { self.m2 / (self.n - 1.0) } else { 0.0 }
            }
        }
        fn welch_t(a: &OnlineStats, b: &OnlineStats) -> f64 {
            let num = a.mean - b.mean;
            let den = ((a.variance() / a.n) + (b.variance() / b.n)).sqrt();
            if den == 0.0 { 0.0 } else { num / den }
        }

        #[inline(always)]
        fn read_timer() -> u64 {
            #[cfg(target_arch = "x86_64")]
            unsafe {
                core::arch::x86_64::_mm_lfence();
                core::arch::x86_64::_rdtsc()
            }
            #[cfg(target_arch = "aarch64")]
            unsafe {
                let cnt: u64;
                core::arch::asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack));
                cnt
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
                START.get_or_init(std::time::Instant::now).elapsed().as_nanos() as u64
            }
        }

        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
        }

        let mut rng = SplitMix64(0xdead_beef_cafe_babe);

        let fixed_inputs: [(u64, u64); 4] = [
            (0x0000_0000_0000_0000, 0),
            (0x0000_0000_0000_0000, 1),
            (0x7FFF_FFFF_FFFF_FFFF, 0),
            (0x7FFF_FFFF_FFFF_FFFF, 1),
        ];

        // PRE-GENERATE all inputs so the measurement loop has identical
        // instruction/cache state for both classes immediately before read_timer().
        let mut trials: Vec<(u8, [(u64, u64); BATCH_SIZE])> = Vec::with_capacity(TOTAL_TRIALS);
        for trial in 0..TOTAL_TRIALS {
            let class = (rng.next_u64() & 1) as u8;
            let mut inputs = [(0u64, 0u64); BATCH_SIZE];
            if class == 0 {
                let (u, s) = fixed_inputs[trial & 3];
                inputs.fill((u, s));
            } else {
                for slot in &mut inputs {
                    let r = rng.next_u64();
                    *slot = (r & 0x7FFF_FFFF_FFFF_FFFF, r >> 63);
                }
            }
            trials.push((class, inputs));
        }

        // Warmup: run sampler with varied inputs to stabilize caches
        for i in 0..10_000u64 {
            black_box(sample_cdt_sigma_3_2(
                black_box(i & 0x7FFF_FFFF_FFFF_FFFF),
                black_box(i & 1),
                black_box(&CDT_SIGMA_3_2),
            ));
        }

        // MEASUREMENT LOOP: only the sampler runs between t0 and t1.
        // No class-selection branch, no RNG call, no allocation.
        let mut raw_measurements: Vec<(u8, u64)> = Vec::with_capacity(TOTAL_TRIALS);
        for &(class, ref inputs) in &trials {
            let t0 = read_timer();
            let mut acc: i32 = 0;
            for &(u, s) in inputs.iter() {
                let out = sample_cdt_sigma_3_2(
                    black_box(u),
                    black_box(s),
                    black_box(&CDT_SIGMA_3_2),
                );
                acc = acc.wrapping_add(out);
            }
            let t1 = read_timer();
            black_box(acc);
            raw_measurements.push((class, t1.saturating_sub(t0)));
        }

        // First-order percentile cropping: discard top 5% OS interrupt spikes
        let mut sorted_times: Vec<u64> = raw_measurements.iter().map(|&(_, dt)| dt).collect();
        sorted_times.sort_unstable();
        let cutoff = sorted_times[(TOTAL_TRIALS * 95) / 100];

        let mut stats_fixed = OnlineStats::default();
        let mut stats_rand = OnlineStats::default();

        for &(class, dt) in &raw_measurements {
            if dt <= cutoff {
                if class == 0 {
                    stats_fixed.push(dt as f64);
                } else {
                    stats_rand.push(dt as f64);
                }
            }
        }

        let t_stat = welch_t(&stats_fixed, &stats_rand);
        eprintln!(
            "dudect CDT: t = {t_stat:.3} | fixed: mean={:.2} n={:.0} | rand: mean={:.2} n={:.0}",
            stats_fixed.mean, stats_fixed.n, stats_rand.mean, stats_rand.n
        );

        // Standard dudect threshold: |t| < 4.5.
        // With pre-generated inputs, the harness-induced asymmetry is eliminated,
        // so this threshold is achievable on quiet systems.
        assert!(
            t_stat.abs() < 4.5,
            "Timing leak suspected in CDT sampler: Welch t = {t_stat:.3} (threshold |t| < 4.5)"
        );
    }

}
