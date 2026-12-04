//! NTT-friendly prime generation and primitive roots of unity.

fn mulmod(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

fn powmod(mut b: u64, mut e: u64, m: u64) -> u64 {
    let mut r = 1u64 % m;
    b %= m;
    while e > 0 {
        if e & 1 == 1 {
            r = mulmod(r, b, m);
        }
        b = mulmod(b, b, m);
        e >>= 1;
    }
    r
}

const MR_BASES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

/// Deterministic Miller–Rabin, exact for all `u64`.
pub fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for p in MR_BASES {
        if n % p == 0 {
            return n == p;
        }
    }
    let mut d = n - 1;
    let mut s = 0;
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    'outer: for a in MR_BASES {
        let mut x = powmod(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 1..s {
            x = mulmod(x, x, n);
            if x == n - 1 {
                continue 'outer;
            }
        }
        return false;
    }
    true
}

/// `count` distinct primes `q ≡ 1 (mod two_n)` with exactly `bits` bits,
/// largest first, skipping anything in `exclude`.
pub fn primes_below(bits: u32, two_n: u64, count: usize, exclude: &[u64]) -> Vec<u64> {
    assert!(bits <= 61 && (1u64 << bits) > 2 * two_n);
    let lo = 1u64 << (bits - 1);
    let mut c = (1u64 << bits) - two_n + 1;
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        assert!(c > lo, "not enough {bits}-bit primes ≡ 1 mod {two_n}");
        if is_prime(c) && !exclude.contains(&c) {
            out.push(c);
        }
        c -= two_n;
    }
    out
}

/// `count` distinct primes `q ≡ 1 (mod two_n)` as close as possible to
/// `2^bits`, alternating above and below so that their product stays close
/// to `2^(bits*count)`. Used for the rescaling primes so the CKKS scale is
/// stable across levels.
pub fn primes_near(bits: u32, two_n: u64, count: usize, exclude: &[u64]) -> Vec<u64> {
    assert!(bits <= 60 && (1u64 << bits) > 2 * two_n);
    let target = 1u64 << bits;
    let mut up = target + 1;
    let mut down = target - two_n + 1;
    let mut out = Vec::with_capacity(count);
    let mut take_up = true;
    while out.len() < count {
        let c = if take_up {
            loop {
                let c = up;
                up += two_n;
                if is_prime(c) && !exclude.contains(&c) {
                    break c;
                }
            }
        } else {
            loop {
                assert!(down > target / 2, "ran out of primes near 2^{bits}");
                let c = down;
                down -= two_n;
                if is_prime(c) && !exclude.contains(&c) {
                    break c;
                }
            }
        };
        out.push(c);
        take_up = !take_up;
    }
    out
}

/// A primitive `two_n`-th root of unity modulo prime `q` (`two_n` a power of two).
pub fn primitive_root_2n(q: u64, two_n: u64) -> u64 {
    assert!(two_n.is_power_of_two() && (q - 1) % two_n == 0);
    let exp = (q - 1) / two_n;
    for g in 2..q {
        let psi = powmod(g, exp, q);
        // psi^(2n) = 1 always; psi^n = -1 means the order is exactly 2n.
        if powmod(psi, two_n / 2, q) == q - 1 {
            return psi;
        }
    }
    unreachable!("q is not prime or two_n does not divide q-1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miller_rabin_known_values() {
        assert!(is_prime(2) && is_prime(3) && is_prime(3329) && is_prime(12289));
        assert!(is_prime((1 << 61) - 1));
        assert!(!is_prime(1) && !is_prime(3215031751) && !is_prime(561));
        assert!(!is_prime((1u64 << 61) + 1));
    }

    #[test]
    fn generated_primes_are_ntt_friendly() {
        let two_n = 1u64 << 15;
        let ps = primes_below(60, two_n, 3, &[]);
        let qs = primes_near(40, two_n, 4, &ps);
        for &q in ps.iter().chain(qs.iter()) {
            assert!(is_prime(q));
            assert_eq!(q % two_n, 1);
            let psi = primitive_root_2n(q, two_n);
            assert_eq!(powmod(psi, two_n, q), 1);
            assert_eq!(powmod(psi, two_n / 2, q), q - 1);
        }
        for &q in &ps {
            assert_eq!(64 - q.leading_zeros(), 60);
        }
        let mut all: Vec<u64> = ps.iter().chain(qs.iter()).copied().collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 7);
    }
}
