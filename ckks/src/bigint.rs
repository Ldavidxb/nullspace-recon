//! Minimal unsigned big integer: just enough for CRT reconstruction.

use std::cmp::Ordering;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigUint {
    /// Little-endian 64-bit limbs, no trailing zero limbs.
    limbs: Vec<u64>,
}

impl BigUint {
    pub fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    pub fn from_u64(x: u64) -> Self {
        let mut s = Self { limbs: vec![x] };
        s.normalize();
        s
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// `self = self * m + a`
    pub fn mul_add_small(&mut self, m: u64, a: u64) {
        let mut carry = a as u128;
        for l in self.limbs.iter_mut() {
            let t = *l as u128 * m as u128 + carry;
            *l = t as u64;
            carry = t >> 64;
        }
        if carry > 0 {
            self.limbs.push(carry as u64);
        }
        self.normalize();
    }

    /// `self -= other`; panics if `other > self`.
    pub fn sub_assign(&mut self, other: &Self) {
        assert!(*self >= *other, "BigUint underflow");
        let mut borrow = 0u64;
        for i in 0..self.limbs.len() {
            let o = other.limbs.get(i).copied().unwrap_or(0);
            let (d1, b1) = self.limbs[i].overflowing_sub(o);
            let (d2, b2) = d1.overflowing_sub(borrow);
            self.limbs[i] = d2;
            borrow = (b1 || b2) as u64;
        }
        self.normalize();
    }

    pub fn shr1(&self) -> Self {
        let mut out = self.limbs.clone();
        for i in 0..out.len() {
            let hi = out.get(i + 1).copied().unwrap_or(0);
            out[i] = (out[i] >> 1) | (hi << 63);
        }
        let mut s = Self { limbs: out };
        s.normalize();
        s
    }

    pub fn bits(&self) -> u32 {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() as u32 - 1) * 64 + (64 - top.leading_zeros()),
        }
    }

    pub fn to_f64(&self) -> f64 {
        self.limbs
            .iter()
            .rev()
            .fold(0.0f64, |acc, &l| acc * 18446744073709551616.0 + l as f64)
    }

    pub fn rem_u64(&self, m: u64) -> u64 {
        self.limbs
            .iter()
            .rev()
            .fold(0u128, |r, &l| ((r << 64) | l as u128) % m as u128) as u64
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        self.limbs
            .len()
            .cmp(&other.limbs.len())
            .then_with(|| self.limbs.iter().rev().cmp(other.limbs.iter().rev()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic() {
        let mut x = BigUint::from_u64(u64::MAX);
        x.mul_add_small(u64::MAX, 5); // (2^64-1)^2 + 5
        assert_eq!(x.bits(), 128);
        assert_eq!(x.rem_u64(1_000_000_007), (((u64::MAX as u128).pow(2) + 5) % 1_000_000_007) as u64);
        let y = x.clone();
        x.sub_assign(&BigUint::from_u64(6));
        assert!(x < y);
        assert_eq!(BigUint::from_u64(10).shr1(), BigUint::from_u64(5));
        assert_eq!(BigUint::from_u64(1 << 40).to_f64(), (1u64 << 40) as f64);
        let mut z = y.clone();
        z.sub_assign(&y);
        assert!(z.is_zero());
    }
}
