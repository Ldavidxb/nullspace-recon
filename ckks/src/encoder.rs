//! CKKS canonical-embedding encoder.
//!
//! Maps `N/2` complex slots to a real polynomial in `R[X]/(X^N + 1)` through
//! the inverse of the "special FFT" (evaluation at the primitive 2N-th roots
//! `ζ^{5^j}`), then scales by Δ and rounds. Slot `j` corresponds to the root
//! `ζ^{5^j}`, so the Galois automorphism `X -> X^{5^k}` rotates slots by `k`.

use crate::ntt::bit_reverse;
use std::ops::{Add, Mul, Sub};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Complex {
    pub re: f64,
    pub im: f64,
}

impl Complex {
    pub const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }
    pub fn conj(self) -> Self {
        Self::new(self.re, -self.im)
    }
    pub fn abs(self) -> f64 {
        self.re.hypot(self.im)
    }
}

impl Add for Complex {
    type Output = Self;
    fn add(self, o: Self) -> Self {
        Self::new(self.re + o.re, self.im + o.im)
    }
}
impl Sub for Complex {
    type Output = Self;
    fn sub(self, o: Self) -> Self {
        Self::new(self.re - o.re, self.im - o.im)
    }
}
impl Mul for Complex {
    type Output = Self;
    fn mul(self, o: Self) -> Self {
        Self::new(self.re * o.re - self.im * o.im, self.re * o.im + self.im * o.re)
    }
}

#[derive(Clone, Debug)]
pub struct Encoder {
    n: usize,
    slots: usize,
    m: usize,
    rot_group: Vec<usize>,
    ksi: Vec<Complex>,
}

impl Encoder {
    pub fn new(n: usize) -> Self {
        assert!(n.is_power_of_two() && n >= 2);
        let m = 2 * n;
        let slots = n / 2;
        let mut rot_group = Vec::with_capacity(slots);
        let mut g = 1usize;
        for _ in 0..slots {
            rot_group.push(g);
            g = g * 5 % m;
        }
        let ksi = (0..=m)
            .map(|j| {
                let a = std::f64::consts::TAU * j as f64 / m as f64;
                Complex::new(a.cos(), a.sin())
            })
            .collect();
        Self { n, slots, m, rot_group, ksi }
    }

    pub fn slots(&self) -> usize {
        self.slots
    }

    fn bit_reverse_in_place(&self, v: &mut [Complex]) {
        let bits = v.len().trailing_zeros();
        for i in 0..v.len() {
            let j = bit_reverse(i, bits);
            if i < j {
                v.swap(i, j);
            }
        }
    }

    /// Evaluate at the slot roots (decode direction).
    fn fft_special(&self, v: &mut [Complex]) {
        let size = v.len();
        self.bit_reverse_in_place(v);
        let mut len = 2;
        while len <= size {
            let lenh = len >> 1;
            let lenq = len << 2;
            for i in (0..size).step_by(len) {
                for j in 0..lenh {
                    let idx = (self.rot_group[j] % lenq) * self.m / lenq;
                    let u = v[i + j];
                    let w = v[i + j + lenh] * self.ksi[idx];
                    v[i + j] = u + w;
                    v[i + j + lenh] = u - w;
                }
            }
            len <<= 1;
        }
    }

    /// Inverse of [`fft_special`] (encode direction).
    fn fft_special_inv(&self, v: &mut [Complex]) {
        let size = v.len();
        let mut len = size;
        while len >= 2 {
            let lenh = len >> 1;
            let lenq = len << 2;
            for i in (0..size).step_by(len) {
                for j in 0..lenh {
                    let idx = (lenq - (self.rot_group[j] % lenq)) * self.m / lenq;
                    let u = v[i + j] + v[i + j + lenh];
                    let w = (v[i + j] - v[i + j + lenh]) * self.ksi[idx];
                    v[i + j] = u;
                    v[i + j + lenh] = w;
                }
            }
            len >>= 1;
        }
        self.bit_reverse_in_place(v);
        let inv = 1.0 / size as f64;
        for x in v.iter_mut() {
            x.re *= inv;
            x.im *= inv;
        }
    }

    /// Slots -> scaled integer coefficients. Fewer than `N/2` values are zero-padded.
    pub fn encode_coeffs(&self, values: &[Complex], scale: f64) -> Vec<i64> {
        assert!(values.len() <= self.slots, "at most N/2 = {} slots", self.slots);
        let mut v = vec![Complex::default(); self.slots];
        v[..values.len()].copy_from_slice(values);
        self.fft_special_inv(&mut v);
        let limit = (1u64 << 62) as f64;
        let mut coeffs = vec![0i64; self.n];
        for (i, c) in v.iter().enumerate() {
            let re = (c.re * scale).round();
            let im = (c.im * scale).round();
            assert!(
                re.abs() < limit && im.abs() < limit,
                "value * scale exceeds 2^62; lower the scale or the input magnitude"
            );
            coeffs[i] = re as i64;
            coeffs[i + self.slots] = im as i64;
        }
        coeffs
    }

    /// Centered real coefficients -> slots.
    pub fn decode_coeffs(&self, coeffs: &[f64], scale: f64) -> Vec<Complex> {
        assert_eq!(coeffs.len(), self.n);
        let mut v: Vec<Complex> = (0..self.slots)
            .map(|i| Complex::new(coeffs[i] / scale, coeffs[i + self.slots] / scale))
            .collect();
        self.fft_special(&mut v);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let enc = Encoder::new(1 << 10);
        let vals: Vec<Complex> = (0..enc.slots())
            .map(|i| Complex::new((i as f64 * 0.37).sin(), (i as f64 * 0.11).cos()))
            .collect();
        let scale = 2f64.powi(40);
        let coeffs = enc.encode_coeffs(&vals, scale);
        let back = enc.decode_coeffs(&coeffs.iter().map(|&c| c as f64).collect::<Vec<_>>(), scale);
        let err = vals.iter().zip(&back).map(|(a, b)| (*a - *b).abs()).fold(0.0, f64::max);
        assert!(err < 1e-9, "max error {err}");
    }

    #[test]
    fn polynomial_product_is_slotwise_product() {
        // Negacyclic product of encodings decodes to the slot-wise product.
        let n = 64;
        let enc = Encoder::new(n);
        let a: Vec<Complex> = (0..n / 2).map(|i| Complex::new(i as f64 / 10.0, 0.5)).collect();
        let b: Vec<Complex> = (0..n / 2).map(|i| Complex::new(1.0, -(i as f64) / 20.0)).collect();
        let s = 2f64.powi(20);
        let pa = enc.encode_coeffs(&a, s);
        let pb = enc.encode_coeffs(&b, s);
        let mut pc = vec![0f64; n];
        for i in 0..n {
            for j in 0..n {
                let p = pa[i] as f64 * pb[j] as f64;
                if i + j < n {
                    pc[i + j] += p;
                } else {
                    pc[i + j - n] -= p;
                }
            }
        }
        let c = enc.decode_coeffs(&pc, s * s);
        for i in 0..n / 2 {
            assert!((c[i] - a[i] * b[i]).abs() < 1e-4, "slot {i}");
        }
    }
}
