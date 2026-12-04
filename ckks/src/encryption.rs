//! Ciphertexts, encryption and decryption.

use crate::context::{CkksContext, Plaintext};
use crate::keys::{PublicKey, SecretKey};
use crate::rns::RnsPoly;
use crate::sampling::Sampler;

/// `(c0, c1)` with `c0 + c1·s ≈ Δ·m (mod Q_level)`. Both in NTT form.
#[derive(Clone, Debug)]
pub struct Ciphertext {
    pub c0: RnsPoly,
    pub c1: RnsPoly,
    pub level: usize,
    pub scale: f64,
}

pub struct Encryptor<'a> {
    ctx: &'a CkksContext,
    pk: PublicKey,
    sampler: Sampler,
}

impl<'a> Encryptor<'a> {
    pub fn new(ctx: &'a CkksContext, pk: PublicKey) -> Self {
        Self::with_sampler(ctx, pk, Sampler::new())
    }

    pub fn with_sampler(ctx: &'a CkksContext, pk: PublicKey, sampler: Sampler) -> Self {
        Self { ctx, pk, sampler }
    }

    fn small_ntt(&self, coeffs: &[i64], basis: &[usize]) -> RnsPoly {
        let mut p = RnsPoly::from_signed(coeffs, basis.to_vec(), &self.ctx.tables);
        p.to_ntt(&self.ctx.tables);
        p
    }

    /// Public-key encryption at the plaintext's level.
    pub fn encrypt(&mut self, pt: &Plaintext) -> Ciphertext {
        let ctx = self.ctx;
        let t = &ctx.tables;
        let basis = ctx.chain_basis(pt.level);
        let (u, e0, e1) = (self.sampler.ternary(ctx.n), self.sampler.gaussian(ctx.n), self.sampler.gaussian(ctx.n));
        let u = self.small_ntt(&u, &basis);
        let e0 = self.small_ntt(&e0, &basis);
        let e1 = self.small_ntt(&e1, &basis);
        let b = self.pk.b.restricted(&basis);
        let a = self.pk.a.restricted(&basis);
        let mut c0 = b.mul(&u, t);
        c0.add_assign(&e0, t);
        c0.add_assign(&pt.poly, t);
        let mut c1 = a.mul(&u, t);
        c1.add_assign(&e1, t);
        Ciphertext { c0, c1, level: pt.level, scale: pt.scale }
    }
}

pub struct Decryptor<'a> {
    ctx: &'a CkksContext,
    sk: SecretKey,
}

impl<'a> Decryptor<'a> {
    pub fn new(ctx: &'a CkksContext, sk: SecretKey) -> Self {
        Self { ctx, sk }
    }

    /// Symmetric (secret-key) encryption: smaller fresh noise than public-key.
    pub fn encrypt_symmetric(&self, pt: &Plaintext, sampler: &mut Sampler) -> Ciphertext {
        let ctx = self.ctx;
        let t = &ctx.tables;
        let basis = ctx.chain_basis(pt.level);
        let a = sampler.uniform(ctx.n, basis.clone(), t);
        let mut e = RnsPoly::from_signed(&sampler.gaussian(ctx.n), basis.clone(), t);
        e.to_ntt(t);
        let s = self.sk.poly.restricted(&basis);
        let mut c0 = e;
        c0.sub_assign(&a.mul(&s, t), t);
        c0.add_assign(&pt.poly, t);
        Ciphertext { c0, c1: a, level: pt.level, scale: pt.scale }
    }

    /// Returns the raw decrypted plaintext `c0 + c1·s`.
    ///
    /// SECURITY: CKKS decryptions leak information about `s` (Li–Micciancio,
    /// EUROCRYPT 2021). Never release decrypted values to another party
    /// without noise flooding; see the crate README.
    pub fn decrypt(&self, ct: &Ciphertext) -> Plaintext {
        let t = &self.ctx.tables;
        let s = self.sk.poly.restricted(&ct.c0.basis);
        let mut m = ct.c1.mul(&s, t);
        m.add_assign(&ct.c0, t);
        Plaintext { poly: m, level: ct.level, scale: ct.scale }
    }
}
