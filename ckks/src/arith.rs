//! 64-bit modular arithmetic for word-size NTT primes (`q < 2^62`).
//!
//! * Montgomery multiplication (R = 2^64) with `u128` intermediates for
//!   general products.
//! * Shoup multiplication for products by precomputed constants (NTT twiddles).
//!
//! Neither path uses division at runtime. The final conditional subtractions
//! normally compile to `cmov`, but constant-time behaviour is **not** verified.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Modulus {
    q: u64,
    /// `-q^{-1} mod 2^64`
    neg_qinv: u64,
    /// `R^2 mod q`, `R = 2^64`
    r2: u64,
}

impl Modulus {
    pub fn new(q: u64) -> Self {
        assert!(q >= 3 && q & 1 == 1, "modulus must be odd and >= 3");
        assert!(q < (1u64 << 62), "modulus must be < 2^62");
        // Newton iteration for q^{-1} mod 2^64: q*q ≡ 1 (mod 8) gives 3 bits,
        // each step doubles: 6, 12, 24, 48, 96.
        let mut inv = q;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(q.wrapping_mul(inv)));
        }
        debug_assert_eq!(q.wrapping_mul(inv), 1);
        let r = ((1u128 << 64) % q as u128) as u64;
        let r2 = ((r as u128 * r as u128) % q as u128) as u64;
        Self { q, neg_qinv: inv.wrapping_neg(), r2 }
    }

    #[inline(always)]
    pub fn value(&self) -> u64 {
        self.q
    }

    #[inline(always)]
    pub fn add(&self, a: u64, b: u64) -> u64 {
        let s = a + b;
        if s >= self.q {
            s - self.q
        } else {
            s
        }
    }

    #[inline(always)]
    pub fn sub(&self, a: u64, b: u64) -> u64 {
        if a >= b {
            a - b
        } else {
            a + self.q - b
        }
    }

    #[inline(always)]
    pub fn neg(&self, a: u64) -> u64 {
        if a == 0 {
            0
        } else {
            self.q - a
        }
    }

    /// Montgomery product `a * b * 2^{-64} mod q` for `a, b < q`.
    #[inline(always)]
    pub fn mont_mul(&self, a: u64, b: u64) -> u64 {
        let t = a as u128 * b as u128;
        let m = (t as u64).wrapping_mul(self.neg_qinv);
        // t + m*q < q^2 + 2^64 q < 2^128 because q < 2^62.
        let u = ((t + m as u128 * self.q as u128) >> 64) as u64;
        if u >= self.q {
            u - self.q
        } else {
            u
        }
    }

    #[inline(always)]
    pub fn to_mont(&self, a: u64) -> u64 {
        self.mont_mul(a, self.r2)
    }

    #[inline(always)]
    pub fn from_mont(&self, a: u64) -> u64 {
        self.mont_mul(a, 1)
    }

    /// Plain product `a * b mod q` for `a, b < q` (two Montgomery steps).
    #[inline(always)]
    pub fn mul(&self, a: u64, b: u64) -> u64 {
        self.mont_mul(self.mont_mul(a, b), self.r2)
    }

    pub fn pow(&self, base: u64, mut e: u64) -> u64 {
        let mut b = base % self.q;
        let mut r = 1u64;
        while e > 0 {
            if e & 1 == 1 {
                r = self.mul(r, b);
            }
            b = self.mul(b, b);
            e >>= 1;
        }
        r
    }

    /// Inverse modulo a **prime** `q`.
    pub fn inv(&self, a: u64) -> u64 {
        let a = a % self.q;
        assert!(a != 0, "zero has no inverse");
        self.pow(a, self.q - 2)
    }

    #[inline(always)]
    pub fn reduce(&self, a: u64) -> u64 {
        a % self.q
    }

    #[inline(always)]
    pub fn reduce_i64(&self, a: i64) -> u64 {
        a.rem_euclid(self.q as i64) as u64
    }

    /// Representative in `(-q/2, q/2]`.
    #[inline(always)]
    pub fn center(&self, a: u64) -> i64 {
        if a > self.q / 2 {
            a as i64 - self.q as i64
        } else {
            a as i64
        }
    }

    /// Shoup precomputation `floor(w * 2^64 / q)` for a constant `w < q`.
    pub fn shoup(&self, w: u64) -> u64 {
        (((w as u128) << 64) / self.q as u128) as u64
    }

    /// `a * w mod q` using a Shoup-precomputed `w_shoup`, for `a < q`.
    #[inline(always)]
    pub fn mul_shoup(&self, a: u64, w: u64, w_shoup: u64) -> u64 {
        let hi = ((a as u128 * w_shoup as u128) >> 64) as u64;
        let r = a.wrapping_mul(w).wrapping_sub(hi.wrapping_mul(self.q));
        if r >= self.q {
            r - self.q
        } else {
            r
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn mul_matches_u128_reference() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        for &q in &[3u64, 12289, 1152921504606748673, (1 << 61) - 1, (1u64 << 62) - 57] {
            let m = Modulus::new(q);
            for _ in 0..2000 {
                let a = rng.gen_range(0..q);
                let b = rng.gen_range(0..q);
                let want = ((a as u128 * b as u128) % q as u128) as u64;
                assert_eq!(m.mul(a, b), want);
                let w = m.shoup(b);
                assert_eq!(m.mul_shoup(a, b, w), want);
                assert_eq!(m.from_mont(m.to_mont(a)), a);
                assert_eq!(m.add(a, b), ((a as u128 + b as u128) % q as u128) as u64);
                assert_eq!(m.add(m.sub(a, b), b), a);
            }
        }
    }

    #[test]
    fn inverse_and_center() {
        let m = Modulus::new(1152921504606748673);
        for a in [1u64, 2, 12345, 1152921504606748672] {
            assert_eq!(m.mul(a, m.inv(a)), 1);
        }
        assert_eq!(m.center(m.value() - 1), -1);
        assert_eq!(m.reduce_i64(-1), m.value() - 1);
    }
}
