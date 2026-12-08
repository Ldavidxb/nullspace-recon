//! Residue-number-system polynomials and CRT reconstruction.
//!
//! A polynomial modulo `Q = q_0 * q_1 * ... * q_k` is stored as one vector of
//! residues per prime ("limb"). `basis` records which global prime (index
//! into the context's table list) each limb belongs to.

use crate::arith::Modulus;
use crate::bigint::BigUint;
use crate::ntt::NttTable;

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RnsPoly {
    pub basis: Vec<usize>,
    pub limbs: Vec<Vec<u64>>,
    pub ntt_form: bool,
}

impl RnsPoly {
    pub fn zero(n: usize, basis: Vec<usize>, ntt_form: bool) -> Self {
        let limbs = vec![vec![0u64; n]; basis.len()];
        Self { basis, limbs, ntt_form }
    }

    pub fn n(&self) -> usize {
        self.limbs.first().map_or(0, |l| l.len())
    }

    /// Lift signed integer coefficients into every limb (coefficient form).
    pub fn from_signed(coeffs: &[i64], basis: Vec<usize>, tables: &[NttTable]) -> Self {
        let limbs = basis
            .iter()
            .map(|&t| {
                let m = tables[t].modulus;
                coeffs.iter().map(|&c| m.reduce_i64(c)).collect()
            })
            .collect();
        Self { basis, limbs, ntt_form: false }
    }

    pub fn to_ntt(&mut self, tables: &[NttTable]) {
        if !self.ntt_form {
            for (limb, &t) in self.limbs.iter_mut().zip(&self.basis) {
                tables[t].forward(limb);
            }
            self.ntt_form = true;
        }
    }

    pub fn to_coeff(&mut self, tables: &[NttTable]) {
        if self.ntt_form {
            for (limb, &t) in self.limbs.iter_mut().zip(&self.basis) {
                tables[t].inverse(limb);
            }
            self.ntt_form = false;
        }
    }

    fn check_compatible(&self, o: &Self) {
        assert_eq!(self.basis, o.basis, "RNS basis mismatch");
        assert_eq!(self.ntt_form, o.ntt_form, "NTT/coefficient form mismatch");
    }

    pub fn add_assign(&mut self, o: &Self, tables: &[NttTable]) {
        self.check_compatible(o);
        for ((a, b), &t) in self.limbs.iter_mut().zip(&o.limbs).zip(&self.basis) {
            let m = tables[t].modulus;
            a.iter_mut().zip(b).for_each(|(x, &y)| *x = m.add(*x, y));
        }
    }

    pub fn sub_assign(&mut self, o: &Self, tables: &[NttTable]) {
        self.check_compatible(o);
        for ((a, b), &t) in self.limbs.iter_mut().zip(&o.limbs).zip(&self.basis) {
            let m = tables[t].modulus;
            a.iter_mut().zip(b).for_each(|(x, &y)| *x = m.sub(*x, y));
        }
    }

    pub fn neg_assign(&mut self, tables: &[NttTable]) {
        for (a, &t) in self.limbs.iter_mut().zip(&self.basis) {
            let m = tables[t].modulus;
            a.iter_mut().for_each(|x| *x = m.neg(*x));
        }
    }

    /// Ring product (both operands must be in NTT form).
    pub fn mul(&self, o: &Self, tables: &[NttTable]) -> Self {
        self.check_compatible(o);
        assert!(self.ntt_form, "ring product requires NTT form");
        let limbs = self
            .limbs
            .iter()
            .zip(&o.limbs)
            .zip(&self.basis)
            .map(|((a, b), &t)| {
                let m = tables[t].modulus;
                a.iter().zip(b).map(|(&x, &y)| m.mul(x, y)).collect()
            })
            .collect();
        Self { basis: self.basis.clone(), limbs, ntt_form: true }
    }

    /// The same polynomial restricted to a subset of its primes.
    pub fn restricted(&self, basis: &[usize]) -> Self {
        let limbs = basis
            .iter()
            .map(|t| {
                let pos = self
                    .basis
                    .iter()
                    .position(|b| b == t)
                    .expect("prime not present in source basis");
                self.limbs[pos].clone()
            })
            .collect();
        Self { basis: basis.to_vec(), limbs, ntt_form: self.ntt_form }
    }

    /// Keep only the first `len` limbs (modulus switching by dropping primes).
    pub fn truncate(&mut self, len: usize) {
        self.basis.truncate(len);
        self.limbs.truncate(len);
    }
}

/// Divide-and-round by the prime of the **last** limb, removing it:
/// `x -> round(x / q_last)` over the remaining primes.
///
/// Used both for CKKS rescaling (dropping `q_l`) and for the ModDown step of
/// key switching (dropping the special prime `P`). `limbs` are in NTT form;
/// `basis[i]` is the table index of `limbs[i]`.
pub(crate) fn divide_round_by_last(limbs: &mut Vec<Vec<u64>>, basis: &[usize], tables: &[NttTable]) {
    let last_idx = *basis.last().unwrap();
    let last_tab = &tables[last_idx];
    let ql = last_tab.modulus;
    let mut last = limbs.pop().unwrap();
    last_tab.inverse(&mut last);
    // Centered representative of x mod q_l, as a signed integer.
    let centered: Vec<i64> = last.iter().map(|&x| ql.center(x)).collect();
    for (limb, &t) in limbs.iter_mut().zip(basis) {
        let m = tables[t].modulus;
        let ql_inv = m.inv(m.reduce(ql.value()));
        let ql_inv_shoup = m.shoup(ql_inv);
        let mut v: Vec<u64> = centered.iter().map(|&c| m.reduce_i64(c)).collect();
        tables[t].forward(&mut v);
        for (x, &y) in limb.iter_mut().zip(&v) {
            *x = m.mul_shoup(m.sub(*x, y), ql_inv, ql_inv_shoup);
        }
    }
}

/// CRT reconstruction via Garner's mixed-radix algorithm.
pub struct CrtComposer {
    moduli: Vec<Modulus>,
    /// `inv[i][j] = q_j^{-1} mod q_i` for `j < i`.
    inv: Vec<Vec<u64>>,
    q: BigUint,
    half_q: BigUint,
}

impl CrtComposer {
    pub fn new(moduli: &[Modulus]) -> Self {
        let inv = (0..moduli.len())
            .map(|i| {
                let qi = moduli[i];
                (0..i).map(|j| qi.inv(qi.reduce(moduli[j].value()))).collect()
            })
            .collect();
        let mut q = BigUint::from_u64(1);
        for m in moduli {
            q.mul_add_small(m.value(), 0);
        }
        let half_q = q.shr1();
        Self { moduli: moduli.to_vec(), inv, q, half_q }
    }

    pub fn modulus(&self) -> &BigUint {
        &self.q
    }

    /// The unique `x in [0, Q)` with `x ≡ residues[i] (mod q_i)`.
    pub fn compose(&self, residues: &[u64]) -> BigUint {
        let k = self.moduli.len();
        assert_eq!(residues.len(), k);
        let mut v = vec![0u64; k];
        for i in 0..k {
            let qi = &self.moduli[i];
            let mut t = qi.reduce(residues[i]);
            for j in 0..i {
                t = qi.mul(qi.sub(t, qi.reduce(v[j])), self.inv[i][j]);
            }
            v[i] = t;
        }
        let mut x = BigUint::zero();
        for i in (0..k).rev() {
            x.mul_add_small(self.moduli[i].value(), v[i]);
        }
        x
    }

    /// Centered representative in `(-Q/2, Q/2]`, converted to `f64`.
    /// Exact up to the final rounding to 53 bits (no cancellation).
    pub fn compose_centered_f64(&self, residues: &[u64]) -> f64 {
        let x = self.compose(residues);
        if x > self.half_q {
            let mut y = self.q.clone();
            y.sub_assign(&x);
            -y.to_f64()
        } else {
            x.to_f64()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prime::{primes_below, primes_near};
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn crt_roundtrip_signed() {
        let ps: Vec<Modulus> = primes_below(60, 1 << 14, 2, &[])
            .into_iter()
            .chain(primes_near(40, 1 << 14, 3, &[]))
            .map(Modulus::new)
            .collect();
        let crt = CrtComposer::new(&ps);
        assert!(crt.modulus().bits() > 230);
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        for _ in 0..1000 {
            let x: i64 = rng.gen_range(-(1i64 << 62)..(1i64 << 62));
            let r: Vec<u64> = ps.iter().map(|m| m.reduce_i64(x)).collect();
            assert_eq!(crt.compose_centered_f64(&r), x as f64);
        }
    }

    #[test]
    fn rescale_divides_and_rounds() {
        let n = 16;
        let qs = primes_below(50, 2 * n as u64, 3, &[]);
        let tables: Vec<NttTable> = qs.iter().map(|&q| NttTable::new(q, n)).collect();
        let ql = qs[2] as i128;
        // x = k * q_l + r with small k and |r| < q_l/2  =>  round(x/q_l) = k.
        let ks: Vec<i64> = (0..n as i64).map(|i| i * 1000 - 7000).collect();
        let rs: Vec<i64> = (0..n as i64).map(|i| (i - 8) * 123456789).collect();
        let xs: Vec<i128> = ks.iter().zip(&rs).map(|(&k, &r)| k as i128 * ql + r as i128).collect();
        let basis = vec![0, 1, 2];
        let mut limbs: Vec<Vec<u64>> = basis
            .iter()
            .map(|&t| {
                let q = qs[t] as i128;
                let mut l: Vec<u64> = xs.iter().map(|&x| x.rem_euclid(q) as u64).collect();
                tables[t].forward(&mut l);
                l
            })
            .collect();
        divide_round_by_last(&mut limbs, &basis, &tables);
        assert_eq!(limbs.len(), 2);
        for (i, limb) in limbs.iter_mut().enumerate() {
            tables[i].inverse(limb);
            let m = tables[i].modulus;
            let got: Vec<i64> = limb.iter().map(|&x| m.center(x)).collect();
            assert_eq!(got, ks);
        }
    }
}
