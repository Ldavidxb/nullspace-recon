//! Homomorphic operations: add, multiply, relinearize, rescale, rotate.

use crate::context::{CkksContext, Plaintext};
use crate::encryption::Ciphertext;
use crate::keys::{automorphism_coeffs, galois_elt_conjugate, galois_elt_for_rotation, GaloisKeys, RelinKey, SwitchKey};
use crate::rns::{divide_round_by_last, RnsPoly};

/// Relative scale mismatch tolerated by additions.
const SCALE_TOLERANCE: f64 = 1e-6;

pub struct Evaluator<'a> {
    ctx: &'a CkksContext,
}

impl<'a> Evaluator<'a> {
    pub fn new(ctx: &'a CkksContext) -> Self {
        Self { ctx }
    }

    fn check_scales(a: f64, b: f64) {
        assert!(
            ((a - b) / a).abs() < SCALE_TOLERANCE,
            "scale mismatch: {a:e} vs {b:e} (rescale or re-encode at the ciphertext's scale)"
        );
    }

    /// Lower a ciphertext to `level` by dropping primes (no rescale).
    pub fn mod_drop(&self, ct: &Ciphertext, level: usize) -> Ciphertext {
        assert!(level <= ct.level);
        let mut out = ct.clone();
        out.c0.truncate(level + 1);
        out.c1.truncate(level + 1);
        out.level = level;
        out
    }

    fn align(&self, a: &Ciphertext, b: &Ciphertext) -> (Ciphertext, Ciphertext) {
        let l = a.level.min(b.level);
        (self.mod_drop(a, l), self.mod_drop(b, l))
    }

    pub fn add(&self, a: &Ciphertext, b: &Ciphertext) -> Ciphertext {
        Self::check_scales(a.scale, b.scale);
        let (mut x, y) = self.align(a, b);
        x.c0.add_assign(&y.c0, &self.ctx.tables);
        x.c1.add_assign(&y.c1, &self.ctx.tables);
        x
    }

    pub fn sub(&self, a: &Ciphertext, b: &Ciphertext) -> Ciphertext {
        Self::check_scales(a.scale, b.scale);
        let (mut x, y) = self.align(a, b);
        x.c0.sub_assign(&y.c0, &self.ctx.tables);
        x.c1.sub_assign(&y.c1, &self.ctx.tables);
        x
    }

    pub fn negate(&self, a: &Ciphertext) -> Ciphertext {
        let mut x = a.clone();
        x.c0.neg_assign(&self.ctx.tables);
        x.c1.neg_assign(&self.ctx.tables);
        x
    }

    fn plain_at(&self, pt: &Plaintext, level: usize) -> RnsPoly {
        assert!(pt.level >= level, "plaintext level {} below ciphertext level {level}", pt.level);
        let mut p = pt.poly.clone();
        p.truncate(level + 1);
        p
    }

    pub fn add_plain(&self, ct: &Ciphertext, pt: &Plaintext) -> Ciphertext {
        Self::check_scales(ct.scale, pt.scale);
        let mut x = ct.clone();
        x.c0.add_assign(&self.plain_at(pt, ct.level), &self.ctx.tables);
        x
    }

    /// Ciphertext × plaintext. Result scale is the product; call [`rescale`].
    pub fn mul_plain(&self, ct: &Ciphertext, pt: &Plaintext) -> Ciphertext {
        let p = self.plain_at(pt, ct.level);
        let t = &self.ctx.tables;
        Ciphertext { c0: ct.c0.mul(&p, t), c1: ct.c1.mul(&p, t), level: ct.level, scale: ct.scale * pt.scale }
    }

    /// Ciphertext × ciphertext with relinearization. Result scale is the
    /// product; call [`rescale`] afterwards.
    pub fn mul(&self, a: &Ciphertext, b: &Ciphertext, rlk: &RelinKey) -> Ciphertext {
        let (x, y) = self.align(a, b);
        let t = &self.ctx.tables;
        let mut d0 = x.c0.mul(&y.c0, t);
        let mut d1 = x.c0.mul(&y.c1, t);
        d1.add_assign(&x.c1.mul(&y.c0, t), t);
        let mut d2 = x.c1.mul(&y.c1, t);
        d2.to_coeff(t);
        let (k0, k1) = self.key_switch(&d2, &rlk.0, x.level);
        d0.add_assign(&k0, t);
        d1.add_assign(&k1, t);
        Ciphertext { c0: d0, c1: d1, level: x.level, scale: x.scale * y.scale }
    }

    pub fn square(&self, a: &Ciphertext, rlk: &RelinKey) -> Ciphertext {
        self.mul(a, a, rlk)
    }

    /// Divide by the last prime `q_level` and drop it: scale /= q_level.
    pub fn rescale(&self, ct: &Ciphertext) -> Ciphertext {
        assert!(ct.level > 0, "no levels left to rescale");
        let t = &self.ctx.tables;
        let q_last = t[ct.level].modulus.value() as f64;
        let mut out = ct.clone();
        for poly in [&mut out.c0, &mut out.c1] {
            let basis = poly.basis.clone();
            divide_round_by_last(&mut poly.limbs, &basis, t);
            poly.basis.pop();
        }
        out.level -= 1;
        out.scale /= q_last;
        out
    }

    pub fn mul_relin_rescale(&self, a: &Ciphertext, b: &Ciphertext, rlk: &RelinKey) -> Ciphertext {
        self.rescale(&self.mul(a, b, rlk))
    }

    /// Rotate slots left by `steps` (negative = right): slot `i` receives slot `i + steps`.
    pub fn rotate(&self, ct: &Ciphertext, steps: isize, gk: &GaloisKeys) -> Ciphertext {
        let g = galois_elt_for_rotation(self.ctx, steps);
        if g == 1 {
            return ct.clone();
        }
        self.apply_galois(ct, g, gk)
    }

    /// Complex-conjugate every slot.
    pub fn conjugate(&self, ct: &Ciphertext, gk: &GaloisKeys) -> Ciphertext {
        self.apply_galois(ct, galois_elt_conjugate(self.ctx), gk)
    }

    fn apply_galois(&self, ct: &Ciphertext, g: usize, gk: &GaloisKeys) -> Ciphertext {
        let key = gk.keys.get(&g).unwrap_or_else(|| panic!("missing Galois key for element {g}"));
        let t = &self.ctx.tables;
        let permute = |p: &RnsPoly| -> RnsPoly {
            let mut c = p.clone();
            c.to_coeff(t);
            for (limb, &b) in c.limbs.iter_mut().zip(&c.basis) {
                let m = t[b].modulus;
                *limb = automorphism_coeffs(limb, g, |x| m.neg(x));
            }
            c
        };
        let mut c0 = permute(&ct.c0);
        c0.to_ntt(t);
        let c1 = permute(&ct.c1);
        let (k0, k1) = self.key_switch(&c1, key, ct.level);
        c0.add_assign(&k0, t);
        Ciphertext { c0, c1: k1, level: ct.level, scale: ct.scale }
    }

    /// Hybrid key switching. `d` is in coefficient form over `q_0..=q_level`.
    /// Returns `(k0, k1)` in NTT form over `q_0..=q_level` with
    /// `k0 + k1·s ≈ d·s'`.
    fn key_switch(&self, d: &RnsPoly, key: &SwitchKey, level: usize) -> (RnsPoly, RnsPoly) {
        assert!(!d.ntt_form && d.limbs.len() == level + 1);
        let ctx = self.ctx;
        let t = &ctx.tables;
        let n = ctx.n;
        let ext: Vec<usize> = (0..=level).chain([ctx.special_index()]).collect();
        let mut acc0 = vec![vec![0u64; n]; ext.len()];
        let mut acc1 = vec![vec![0u64; n]; ext.len()];
        let mut lifted = vec![0u64; n];
        for i in 0..=level {
            let digit = &d.limbs[i];
            // Centered lift of the digit to (-q_i/2, q_i/2] keeps key-switching noise small.
            let qi = t[i].modulus;
            let centered: Vec<i64> = digit.iter().map(|&x| qi.center(x)).collect();
            for (k, &tgt) in ext.iter().enumerate() {
                let m = t[tgt].modulus;
                if tgt == i {
                    lifted.copy_from_slice(digit);
                } else {
                    for (o, &x) in lifted.iter_mut().zip(&centered) {
                        *o = m.reduce_i64(x);
                    }
                }
                t[tgt].forward(&mut lifted);
                let kb = &key.b[i].limbs[tgt];
                let ka = &key.a[i].limbs[tgt];
                let (a0, a1) = (&mut acc0[k], &mut acc1[k]);
                for c in 0..n {
                    a0[c] = m.add(a0[c], m.mul(lifted[c], kb[c]));
                    a1[c] = m.add(a1[c], m.mul(lifted[c], ka[c]));
                }
            }
        }
        // ModDown: divide by P and drop it.
        divide_round_by_last(&mut acc0, &ext, t);
        divide_round_by_last(&mut acc1, &ext, t);
        let basis: Vec<usize> = (0..=level).collect();
        (
            RnsPoly { basis: basis.clone(), limbs: acc0, ntt_form: true },
            RnsPoly { basis, limbs: acc1, ntt_form: true },
        )
    }
}
