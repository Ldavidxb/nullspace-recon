//! Key generation: secret, public, relinearization and Galois (rotation) keys.
//!
//! Key switching uses the hybrid RNS method with one special prime `P` and
//! one decomposition digit per chain prime (dnum = L + 1). The switching key
//! from `s'` to `s` is, for each digit `i`,
//!
//! ```text
//!   b_i = -a_i·s + e_i + P·g_i·s'   (mod Q_L·P),   g_i ≡ δ_ij (mod q_j), g_i ≡ 0 (mod P)
//! ```
//!
//! so `P·g_i·s'` only touches limb `i`.

use std::collections::HashMap;

use crate::context::CkksContext;
use crate::rns::RnsPoly;
use crate::sampling::{Sampler, zeroize_noise_buffer};
use zeroize::Zeroize;

#[derive(Clone)]
pub struct SecretKey {
    pub(crate) coeffs: Vec<i64>,
    /// NTT form over the full basis `q_0..q_L, P`.
    pub(crate) poly: RnsPoly,
}

/// Zeroize secret key material on drop so it does not linger in
/// deallocated memory or get swapped to disk.
impl Drop for SecretKey {
    fn drop(&mut self) {
        self.coeffs.zeroize();
        for limb in &mut self.poly.limbs {
            limb.zeroize();
        }
        self.poly.basis.zeroize();
    }
}

#[derive(Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PublicKey {
    /// NTT form over `q_0..q_L`: `b = -a·s + e`.
    pub(crate) b: RnsPoly,
    pub(crate) a: RnsPoly,
}

#[derive(Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SwitchKey {
    /// One `(b_i, a_i)` pair per chain prime, each over the full basis.
    pub(crate) b: Vec<RnsPoly>,
    pub(crate) a: Vec<RnsPoly>,
}

#[derive(Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RelinKey(pub(crate) SwitchKey);

#[derive(Clone, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct GaloisKeys {
    pub(crate) keys: HashMap<usize, SwitchKey>,
}

impl GaloisKeys {
    pub fn has(&self, galois_elt: usize) -> bool {
        self.keys.contains_key(&galois_elt)
    }
}

/// Galois element for a left rotation by `steps` slots.
pub fn galois_elt_for_rotation(ctx: &CkksContext, steps: isize) -> usize {
    let slots = ctx.slots as isize;
    let k = steps.rem_euclid(slots) as u64;
    let m = 2 * ctx.n as u64;
    let mut g = 1u64;
    for _ in 0..k {
        g = g * 5 % m;
    }
    g as usize
}

/// Galois element for complex conjugation of every slot.
pub fn galois_elt_conjugate(ctx: &CkksContext) -> usize {
    2 * ctx.n - 1
}

/// Apply `X -> X^g` to a coefficient vector of `Z_q[X]/(X^N+1)`.
pub(crate) fn automorphism_coeffs<T: Copy>(a: &[T], g: usize, neg: impl Fn(T) -> T) -> Vec<T> {
    let n = a.len();
    let two_n = 2 * n;
    let mut out = a.to_vec();
    for (i, &c) in a.iter().enumerate() {
        let j = i * g % two_n;
        if j < n {
            out[j] = c;
        } else {
            out[j - n] = neg(c);
        }
    }
    out
}

pub struct KeyGenerator<'a> {
    ctx: &'a CkksContext,
    sampler: Sampler,
    sk: SecretKey,
}

impl<'a> KeyGenerator<'a> {
    pub fn new(ctx: &'a CkksContext) -> Self {
        Self::with_sampler(ctx, Sampler::new())
    }

    pub fn with_sampler(ctx: &'a CkksContext, mut sampler: Sampler) -> Self {
        let coeffs = sampler.ternary(ctx.n);
        let mut poly = RnsPoly::from_signed(&coeffs, ctx.full_basis(), &ctx.tables);
        poly.to_ntt(&ctx.tables);
        Self { ctx, sampler, sk: SecretKey { coeffs, poly } }
    }

    pub fn secret_key(&self) -> &SecretKey {
        &self.sk
    }

    fn error_ntt(&mut self, basis: Vec<usize>) -> RnsPoly {
        let mut e = self.sampler.gaussian(self.ctx.n);
        let mut p = RnsPoly::from_signed(&e, basis, &self.ctx.tables);
        p.to_ntt(&self.ctx.tables);
        zeroize_noise_buffer(&mut e);
        p
    }

    pub fn public_key(&mut self) -> PublicKey {
        let ctx = self.ctx;
        let basis = ctx.chain_basis(ctx.max_level);
        let a = self.sampler.uniform(ctx.n, basis.clone(), &ctx.tables);
        let s = self.sk.poly.restricted(&basis);
        let mut b = self.error_ntt(basis);
        b.sub_assign(&a.mul(&s, &ctx.tables), &ctx.tables);
        PublicKey { b, a }
    }

    /// Switching key that turns a ciphertext component under `s_prime`
    /// (NTT form, full basis) into one under `s`.
    fn switch_key(&mut self, s_prime: &RnsPoly) -> SwitchKey {
        let ctx = self.ctx;
        let full = ctx.full_basis();
        let p = ctx.tables[ctx.special_index()].modulus.value();
        let mut bs = Vec::with_capacity(ctx.max_level + 1);
        let mut as_ = Vec::with_capacity(ctx.max_level + 1);
        for i in 0..=ctx.max_level {
            let a = self.sampler.uniform(ctx.n, full.clone(), &ctx.tables);
            let mut b = self.error_ntt(full.clone());
            b.sub_assign(&a.mul(&self.sk.poly, &ctx.tables), &ctx.tables);
            let qi = ctx.tables[i].modulus;
            let p_mod = qi.reduce(p);
            for (x, &sp) in b.limbs[i].iter_mut().zip(&s_prime.limbs[i]) {
                *x = qi.add(*x, qi.mul(p_mod, sp));
            }
            bs.push(b);
            as_.push(a);
        }
        SwitchKey { b: bs, a: as_ }
    }

    pub fn relin_key(&mut self) -> RelinKey {
        let s2 = self.sk.poly.mul(&self.sk.poly, &self.ctx.tables);
        RelinKey(self.switch_key(&s2))
    }

    /// Keys for left rotations by each of `steps` (negative = right), plus
    /// conjugation if requested.
    pub fn galois_keys(&mut self, steps: &[isize], conjugate: bool) -> GaloisKeys {
        let mut elts: Vec<usize> = steps.iter().map(|&k| galois_elt_for_rotation(self.ctx, k)).collect();
        if conjugate {
            elts.push(galois_elt_conjugate(self.ctx));
        }
        let mut gk = GaloisKeys::default();
        for g in elts {
            if g == 1 || gk.keys.contains_key(&g) {
                continue;
            }
            let rotated = automorphism_coeffs(&self.sk.coeffs, g, |x: i64| -x);
            let mut s_g = RnsPoly::from_signed(&rotated, self.ctx.full_basis(), &self.ctx.tables);
            s_g.to_ntt(&self.ctx.tables);
            let key = self.switch_key(&s_g);
            gk.keys.insert(g, key);
        }
        gk
    }
}
