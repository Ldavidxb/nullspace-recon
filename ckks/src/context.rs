//! Precomputed state for one CKKS parameter set: primes, NTT tables, encoder.

use crate::arith::Modulus;
use crate::encoder::{Complex, Encoder};
use crate::ntt::NttTable;
use crate::params::{CkksParams, ParamError};
use crate::prime::{primes_below, primes_near};
use crate::rns::{CrtComposer, RnsPoly};

#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Plaintext {
    /// NTT form over the chain basis `q_0..=q_level`.
    pub poly: RnsPoly,
    pub level: usize,
    pub scale: f64,
}

pub struct CkksContext {
    pub params: CkksParams,
    pub n: usize,
    pub slots: usize,
    /// Number of rescaling primes `L`; fresh ciphertexts are at level `L`.
    pub max_level: usize,
    /// Tables for `q_0, ..., q_L`, then the special prime `P` at index `L + 1`.
    pub tables: Vec<NttTable>,
    pub log_qp: f64,
    encoder: Encoder,
    /// CRT composers for each level (`q_0..=q_l`).
    crt: Vec<CrtComposer>,
}

impl CkksContext {
    pub fn new(params: CkksParams) -> Result<Self, ParamError> {
        params.validate_shape()?;
        let n = params.n();
        let two_n = 2 * n as u64;
        let q0 = primes_below(params.q0_bits, two_n, 1, &[])[0];
        let p = primes_below(params.special_bits, two_n, 1, &[q0])[0];
        let scale_primes = primes_near(params.scale_bits, two_n, params.levels, &[q0, p]);
        let mut chain = vec![q0];
        chain.extend(scale_primes);
        let all: Vec<u64> = chain.iter().copied().chain([p]).collect();
        let log_qp: f64 = all.iter().map(|&q| (q as f64).log2()).sum();
        params.check_security(log_qp)?;

        let tables: Vec<NttTable> = all.iter().map(|&q| NttTable::new(q, n)).collect();
        let moduli: Vec<Modulus> = chain.iter().map(|&q| Modulus::new(q)).collect();
        let crt = (0..chain.len()).map(|l| CrtComposer::new(&moduli[..=l])).collect();
        Ok(Self {
            max_level: params.levels,
            slots: n / 2,
            n,
            params,
            tables,
            log_qp,
            encoder: Encoder::new(n),
            crt,
        })
    }

    /// Table index of the special prime `P`.
    pub fn special_index(&self) -> usize {
        self.max_level + 1
    }

    /// The modulus chain `q_0, ..., q_L` followed by `P`.
    pub fn primes(&self) -> Vec<u64> {
        self.tables.iter().map(|t| t.modulus.value()).collect()
    }

    pub fn chain_basis(&self, level: usize) -> Vec<usize> {
        assert!(level <= self.max_level);
        (0..=level).collect()
    }

    /// `q_0, ..., q_L, P`
    pub fn full_basis(&self) -> Vec<usize> {
        (0..=self.special_index()).collect()
    }

    /// Default scale `Δ = 2^scale_bits`.
    pub fn default_scale(&self) -> f64 {
        2f64.powi(self.params.scale_bits as i32)
    }

    pub fn encode(&self, values: &[Complex], scale: f64, level: usize) -> Plaintext {
        let coeffs = self.encoder.encode_coeffs(values, scale);
        let mut poly = RnsPoly::from_signed(&coeffs, self.chain_basis(level), &self.tables);
        poly.to_ntt(&self.tables);
        Plaintext { poly, level, scale }
    }

    pub fn encode_real(&self, values: &[f64], scale: f64, level: usize) -> Plaintext {
        let v: Vec<Complex> = values.iter().map(|&x| Complex::new(x, 0.0)).collect();
        self.encode(&v, scale, level)
    }

    pub fn decode(&self, pt: &Plaintext) -> Vec<Complex> {
        let mut poly = pt.poly.clone();
        poly.to_coeff(&self.tables);
        let crt = &self.crt[pt.level];
        let mut residues = vec![0u64; pt.level + 1];
        let coeffs: Vec<f64> = (0..self.n)
            .map(|c| {
                for (r, limb) in residues.iter_mut().zip(&poly.limbs) {
                    *r = limb[c];
                }
                crt.compose_centered_f64(&residues)
            })
            .collect();
        self.encoder.decode_coeffs(&coeffs, pt.scale)
    }

    pub fn decode_real(&self, pt: &Plaintext) -> Vec<f64> {
        self.decode(pt).into_iter().map(|c| c.re).collect()
    }
}
