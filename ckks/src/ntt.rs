//! Negacyclic number-theoretic transform over `Z_q[X]/(X^n + 1)` for 64-bit
//! primes `q ≡ 1 (mod 2n)`.
//!
//! Forward: Cooley–Tukey, natural order in, bit-reversed out.
//! Inverse: Gentleman–Sande, bit-reversed in, natural order out.
//! Twiddles use Shoup multiplication. Unlike the ML-KEM transform (which is
//! incomplete because 3329 has no 512th root of unity), this is a complete
//! NTT: polynomial products are coefficient-wise in the NTT domain.

use crate::arith::Modulus;
use crate::prime::primitive_root_2n;

#[derive(Clone, Debug)]
pub struct NttTable {
    pub modulus: Modulus,
    n: usize,
    psi_rev: Vec<u64>,
    psi_rev_shoup: Vec<u64>,
    ipsi_rev: Vec<u64>,
    ipsi_rev_shoup: Vec<u64>,
    n_inv: u64,
    n_inv_shoup: u64,
}

#[inline]
pub(crate) fn bit_reverse(i: usize, bits: u32) -> usize {
    if bits == 0 {
        0
    } else {
        i.reverse_bits() >> (usize::BITS - bits)
    }
}

impl NttTable {
    pub fn new(q: u64, n: usize) -> Self {
        assert!(n.is_power_of_two() && n >= 2);
        let m = Modulus::new(q);
        let psi = primitive_root_2n(q, 2 * n as u64);
        let ipsi = m.inv(psi);
        let log_n = n.trailing_zeros();
        let mut psi_rev = vec![0u64; n];
        let mut ipsi_rev = vec![0u64; n];
        let (mut pw, mut ipw) = (1u64, 1u64);
        for i in 0..n {
            let r = bit_reverse(i, log_n);
            psi_rev[r] = pw;
            ipsi_rev[r] = ipw;
            pw = m.mul(pw, psi);
            ipw = m.mul(ipw, ipsi);
        }
        let psi_rev_shoup = psi_rev.iter().map(|&w| m.shoup(w)).collect();
        let ipsi_rev_shoup = ipsi_rev.iter().map(|&w| m.shoup(w)).collect();
        let n_inv = m.inv(n as u64);
        Self {
            modulus: m,
            n,
            psi_rev,
            psi_rev_shoup,
            ipsi_rev,
            ipsi_rev_shoup,
            n_inv,
            n_inv_shoup: m.shoup(n_inv),
        }
    }

    pub fn n(&self) -> usize {
        self.n
    }

    pub fn forward(&self, a: &mut [u64]) {
        assert_eq!(a.len(), self.n);
        let q = &self.modulus;
        let n = self.n;
        let mut t = n;
        let mut m = 1;
        while m < n {
            t >>= 1;
            for i in 0..m {
                let j1 = 2 * i * t;
                let w = self.psi_rev[m + i];
                let ws = self.psi_rev_shoup[m + i];
                for j in j1..j1 + t {
                    let u = a[j];
                    let v = q.mul_shoup(a[j + t], w, ws);
                    a[j] = q.add(u, v);
                    a[j + t] = q.sub(u, v);
                }
            }
            m <<= 1;
        }
    }

    pub fn inverse(&self, a: &mut [u64]) {
        assert_eq!(a.len(), self.n);
        let q = &self.modulus;
        let mut t = 1;
        let mut m = self.n;
        while m > 1 {
            let h = m >> 1;
            let mut j1 = 0;
            for i in 0..h {
                let w = self.ipsi_rev[h + i];
                let ws = self.ipsi_rev_shoup[h + i];
                for j in j1..j1 + t {
                    let u = a[j];
                    let v = a[j + t];
                    a[j] = q.add(u, v);
                    a[j + t] = q.mul_shoup(q.sub(u, v), w, ws);
                }
                j1 += 2 * t;
            }
            t <<= 1;
            m = h;
        }
        for x in a.iter_mut() {
            *x = q.mul_shoup(*x, self.n_inv, self.n_inv_shoup);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prime::primes_below;
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    fn schoolbook_negacyclic(a: &[u64], b: &[u64], m: &Modulus) -> Vec<u64> {
        let n = a.len();
        let mut c = vec![0u64; n];
        for i in 0..n {
            for j in 0..n {
                let p = m.mul(a[i], b[j]);
                let k = i + j;
                if k < n {
                    c[k] = m.add(c[k], p);
                } else {
                    c[k - n] = m.sub(c[k - n], p);
                }
            }
        }
        c
    }

    #[test]
    fn roundtrip_and_negacyclic_product() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        for log_n in [1u32, 3, 6, 9] {
            let n = 1usize << log_n;
            for bits in [30u32, 50, 61] {
                let q = primes_below(bits, 2 * n as u64, 1, &[])[0];
                let t = NttTable::new(q, n);
                let m = t.modulus;
                let a: Vec<u64> = (0..n).map(|_| rng.gen_range(0..q)).collect();
                let b: Vec<u64> = (0..n).map(|_| rng.gen_range(0..q)).collect();
                let mut fa = a.clone();
                t.forward(&mut fa);
                let mut back = fa.clone();
                t.inverse(&mut back);
                assert_eq!(back, a, "roundtrip n={n} bits={bits}");
                let mut fb = b.clone();
                t.forward(&mut fb);
                let mut prod: Vec<u64> = fa.iter().zip(&fb).map(|(&x, &y)| m.mul(x, y)).collect();
                t.inverse(&mut prod);
                assert_eq!(prod, schoolbook_negacyclic(&a, &b, &m), "product n={n} bits={bits}");
            }
        }
    }

    #[test]
    fn large_degree_roundtrip() {
        let n = 1 << 14;
        let q = primes_below(60, 2 * n as u64, 1, &[])[0];
        let t = NttTable::new(q, n);
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let a: Vec<u64> = (0..n).map(|_| rng.gen_range(0..q)).collect();
        let mut x = a.clone();
        t.forward(&mut x);
        t.inverse(&mut x);
        assert_eq!(x, a);
    }
}
