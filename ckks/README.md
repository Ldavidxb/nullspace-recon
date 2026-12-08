# CipherMorph Inference — Core Engine (ciphermorph-core)

Leveled **CKKS** homomorphic encryption in Rust. It runs over an RNS chain of
64-bit NTT-friendly primes. The scheme is implemented from scratch, with no
external crypto library. The only dependencies are `rand` and `rand_chacha`,
used for the ChaCha20 CSPRNG.

> **Status: milestone 1 (core scheme). Not audited. Do not use for real data yet.**
> See [Security status](#security-status).

## What's implemented

| Layer | Module | Notes |
|---|---|---|
| 64-bit modular arithmetic | `arith` | Montgomery (R = 2^64, `u128` intermediates) and Shoup products, `q < 2^62` |
| NTT-friendly primes | `prime` | Deterministic Miller–Rabin; primes `≡ 1 mod 2N`; scale primes alternate around `2^Δbits` to keep the scale stable |
| Negacyclic NTT | `ntt` | Complete NTT over `Z_q[X]/(X^N+1)` (Cooley–Tukey / Gentleman–Sande), any `N = 2^k` |
| RNS polynomials + CRT | `rns`, `bigint` | Per-prime limbs; Garner reconstruction to centered `f64`; divide-and-round by a prime |
| Parameters + security check | `params` | Rejects `log2(QP)` above the HomomorphicEncryption.org 128-bit bound unless explicitly marked insecure |
| Encoder | `encoder` | Canonical embedding via the special FFT; `N/2` complex slots |
| Keys | `keys` | Ternary secret, public key, relinearization key, Galois keys (rotations + conjugation) |
| Encrypt / decrypt | `encryption` | Public-key and symmetric encryption |
| Evaluator | `evaluator` | add/sub/negate, plaintext add/mul, ct×ct mul + relinearize, rescale, mod-drop, rotate, conjugate |
| Key switching | `evaluator` | Hybrid RNS key switching: one special prime `P`, one digit per chain prime, centered digit lift, ModDown |

### Parameter presets (both 128-bit secure per the HE standard)

| Preset | N | Slots | Depth | Chain bits | log2(QP) | Max |
|---|---|---|---|---|---|---|
| `n8192_depth3` | 8192 | 4096 | 3 | 50 + 3×40, P = 46 | 216 | 218 |
| `n16384_depth7` | 16384 | 8192 | 7 | 60 + 7×40, P = 60 | 400 | 438 |

With Δ = 2^40, the values decrypted at level 0 must satisfy |x| < q₀ / (2Δ),
which is 512 for the N=8192 preset.

## Usage

```rust
use ciphermorph_core::*;

let ctx = CkksContext::new(CkksParams::n8192_depth3())?;
let mut kg = KeyGenerator::new(&ctx);
let (pk, rlk) = (kg.public_key(), kg.relin_key());
let gk = kg.galois_keys(&[1, 2, 4], false);
let mut enc = Encryptor::new(&ctx, pk);
let dec = Decryptor::new(&ctx, kg.secret_key().clone());
let ev = Evaluator::new(&ctx);

let x = enc.encrypt(&ctx.encode_real(&[1.0, 2.0, 3.0], ctx.default_scale(), ctx.max_level));
let y = ev.mul_relin_rescale(&x, &x, &rlk);   // x²
let y = ev.rotate(&y, 1, &gk);                // shift slots left by 1
let out = ctx.decode_real(&dec.decrypt(&y));  // ≈ [4, 9, 0, ...]
```

## Tests and measurements

```bash
cargo test --release                        # 18 tests: unit + end-to-end on secure params
cargo run --release --example bench         # timings
cargo run --release --example noise_probe   # precision after each operation
```

The end-to-end tests run on the secure N=8192 preset. They cover encryption
and decryption (public key, symmetric, wrong key), add, sub, x·y, x⁸ through
the full depth, plaintext ops, rotations by ±k, conjugation, and an encrypted
dot product built from rotate-and-sum.

Measured precision at N=8192 with Δ = 2^40 (max absolute slot error):

| Operation | Max error |
|---|---|
| Fresh encryption | 1.4e-7 |
| Rotation | 5.5e-7 |
| Conjugation | 5.1e-7 |

Single-thread timings on the dev container, before any optimisation work:

| Operation | N=8192, L=3 | N=16384, L=7 |
|---|---|---|
| encrypt (pk) | 9 ms | 35 ms |
| mul + relin | 27 ms | 166 ms |
| rescale | 7 ms | 24 ms |
| rotate | 30 ms | 178 ms |

These are about 5–10× slower than tuned libraries. Speed-ups are on the roadmap.

## Security status

Do not deploy until these are addressed:

1. **No external review.** Homegrown FHE needs an independent cryptographic audit before it touches customer data.
2. **IND-CPA-D / key recovery from decryptions** (Li–Micciancio 2021). If decrypted results go to anyone other than the key holder, decryption must add noise flooding. This is not implemented yet.
3. **Not constant-time.** The Gaussian sampler (Box–Muller) and some branches are not constant-time, and no side-channel analysis has been done.
4. **Gaussian sampler** is rounded continuous Box–Muller with a 6σ tail cut. Its statistical distance has not been analysed.
5. **Parameter bounds** come from the HE standard table (classical 128-bit, ternary secret). They have not been re-estimated with the lattice estimator for this exact configuration.
6. Secret key material is not zeroised on drop.

## Roadmap

| Milestone | Scope |
|---|---|
| **M1 (this)** | Core leveled CKKS: everything in the table above |
| M2 | Performance: lazy reduction, fused key-switch loops, precomputed lift tables, multithreading across limbs; AVX-512 IFMA path |
| M3 | Linear algebra: diagonal (Halevi–Shoup) matrix–vector product, baby-step/giant-step, hoisted rotations |
| M4 | Activations: Chebyshev/minimax polynomial evaluation (Paterson–Stockmeyer), depth-optimal ReLU/sigmoid/GELU approximations |
| M5 | Integration: encrypt → Ring-Neural layers → decrypt pipeline; serialization; WASM build |
| M6 | Hardening: noise flooding on decrypt, constant-time sampler, zeroization, lattice-estimator check, cross-validation against OpenFHE/Lattigo, external audit |
| M7 | Bootstrapping (only if models deeper than the modulus chain allows are required) |
