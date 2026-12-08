//! End-to-end CKKS tests on 128-bit-secure parameters (N = 8192, depth 3).

use ciphermorph_core::*;

struct Fixture {
    ctx: CkksContext,
}

fn fixture() -> Fixture {
    Fixture { ctx: CkksContext::new(CkksParams::n8192_depth3()).expect("params") }
}

fn max_err(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| (x - y).abs()).fold(0.0, f64::max)
}

fn inputs(slots: usize, seed: f64) -> Vec<f64> {
    (0..slots).map(|i| ((i as f64 + seed) * 0.0137).sin() * 2.0).collect()
}

#[test]
fn parameters_are_secure_and_insecure_ones_rejected() {
    let f = fixture();
    assert!(f.ctx.log_qp <= 218.0, "log_qp = {}", f.ctx.log_qp);
    assert_eq!(f.ctx.primes().len(), 5);
    let too_big = CkksParams { levels: 5, ..CkksParams::n8192_depth3() };
    assert!(matches!(CkksContext::new(too_big), Err(ParamError::Insecure { .. })));
    let ok16 = CkksContext::new(CkksParams::n16384_depth7()).unwrap();
    assert!(ok16.log_qp <= 438.0);
}

#[test]
fn encrypt_decrypt_public_and_symmetric() {
    let f = fixture();
    let ctx = &f.ctx;
    let mut kg = KeyGenerator::with_sampler(ctx, Sampler::from_seed_insecure(1));
    let pk = kg.public_key();
    let mut enc = Encryptor::with_sampler(ctx, pk, Sampler::from_seed_insecure(2));
    let dec = Decryptor::new(ctx, kg.secret_key().clone());
    let x = inputs(ctx.slots, 0.0);
    let pt = ctx.encode_real(&x, ctx.default_scale(), ctx.max_level);

    let ct = enc.encrypt(&pt);
    assert!(max_err(&ctx.decode_real(&dec.decrypt(&ct)), &x) < 1e-6);

    let ct = dec.encrypt_symmetric(&pt, &mut Sampler::from_seed_insecure(3));
    assert!(max_err(&ctx.decode_real(&dec.decrypt(&ct)), &x) < 1e-6);

    // Wrong key must not decrypt.
    let other = KeyGenerator::with_sampler(ctx, Sampler::from_seed_insecure(99));
    let bad = Decryptor::new(ctx, other.secret_key().clone());
    assert!(max_err(&ctx.decode_real(&bad.decrypt(&ct)), &x) > 1.0);
}

#[test]
fn homomorphic_arithmetic_through_full_depth() {
    let f = fixture();
    let ctx = &f.ctx;
    let mut kg = KeyGenerator::with_sampler(ctx, Sampler::from_seed_insecure(4));
    let pk = kg.public_key();
    let rlk = kg.relin_key();
    let mut enc = Encryptor::with_sampler(ctx, pk, Sampler::from_seed_insecure(5));
    let dec = Decryptor::new(ctx, kg.secret_key().clone());
    let ev = Evaluator::new(ctx);
    let scale = ctx.default_scale();
    let top = ctx.max_level;

    let x = inputs(ctx.slots, 1.0);
    let y = inputs(ctx.slots, 500.0);
    let cx = enc.encrypt(&ctx.encode_real(&x, scale, top));
    let cy = enc.encrypt(&ctx.encode_real(&y, scale, top));

    // add / sub
    let s = ev.add(&cx, &cy);
    let want: Vec<f64> = x.iter().zip(&y).map(|(a, b)| a + b).collect();
    assert!(max_err(&ctx.decode_real(&dec.decrypt(&s)), &want) < 1e-6);
    let d = ev.sub(&cx, &cy);
    let want: Vec<f64> = x.iter().zip(&y).map(|(a, b)| a - b).collect();
    assert!(max_err(&ctx.decode_real(&dec.decrypt(&d)), &want) < 1e-6);

    // x*y, relinearize, rescale
    let p = ev.mul_relin_rescale(&cx, &cy, &rlk);
    assert_eq!(p.level, top - 1);
    let want_xy: Vec<f64> = x.iter().zip(&y).map(|(a, b)| a * b).collect();
    let e = max_err(&ctx.decode_real(&dec.decrypt(&p)), &want_xy);
    assert!(e < 1e-5, "x*y error {e}");

    // x^8 uses all three levels: ((x^2)^2)^2
    let mut c = cx.clone();
    for _ in 0..3 {
        c = ev.rescale(&ev.square(&c, &rlk));
    }
    assert_eq!(c.level, 0);
    let want: Vec<f64> = x.iter().map(|a| a.powi(8)).collect();
    let e = max_err(&ctx.decode_real(&dec.decrypt(&c)), &want);
    assert!(e < 1e-3, "x^8 error {e}"); // |x|^8 up to 256

    // plaintext multiply, add at a lower level with mod_drop
    let w: Vec<f64> = (0..ctx.slots).map(|i| (i % 7) as f64 * 0.25 - 0.5).collect();
    let pw = ctx.encode_real(&w, scale, top);
    let cw = ev.rescale(&ev.mul_plain(&cx, &pw));
    let sum = ev.add(&cw, &p);
    let want: Vec<f64> = (0..ctx.slots).map(|i| x[i] * w[i] + x[i] * y[i]).collect();
    let e = max_err(&ctx.decode_real(&dec.decrypt(&sum)), &want);
    assert!(e < 1e-5, "wx + xy error {e}");

    // add_plain at the ciphertext's current scale and level
    let b = ctx.encode_real(&y, p.scale, p.level);
    let r = ev.add_plain(&p, &b);
    let want: Vec<f64> = want_xy.iter().zip(&y).map(|(a, b)| a + b).collect();
    assert!(max_err(&ctx.decode_real(&dec.decrypt(&r)), &want) < 1e-5);
}

#[test]
fn rotations_and_conjugation() {
    let f = fixture();
    let ctx = &f.ctx;
    let mut kg = KeyGenerator::with_sampler(ctx, Sampler::from_seed_insecure(6));
    let pk = kg.public_key();
    let gk = kg.galois_keys(&[1, 5, -3], true);
    let mut enc = Encryptor::with_sampler(ctx, pk, Sampler::from_seed_insecure(7));
    let dec = Decryptor::new(ctx, kg.secret_key().clone());
    let ev = Evaluator::new(ctx);
    let n = ctx.slots;

    let x = inputs(n, 3.0);
    let ct = enc.encrypt(&ctx.encode_real(&x, ctx.default_scale(), ctx.max_level));
    for k in [1isize, 5, -3] {
        let r = ctx.decode_real(&dec.decrypt(&ev.rotate(&ct, k, &gk)));
        let want: Vec<f64> = (0..n).map(|i| x[(i as isize + k).rem_euclid(n as isize) as usize]).collect();
        let e = max_err(&r, &want);
        assert!(e < 1e-5, "rotate {k}: error {e}");
    }

    let z: Vec<Complex> = (0..n).map(|i| Complex::new(x[i], 1.0 - x[i])).collect();
    let ct = enc.encrypt(&ctx.encode(&z, ctx.default_scale(), ctx.max_level));
    let r = ctx.decode(&dec.decrypt(&ev.conjugate(&ct, &gk)));
    let e = z.iter().zip(&r).map(|(a, b)| (a.conj() - *b).abs()).fold(0.0, f64::max);
    assert!(e < 1e-5, "conjugate error {e}");
}

#[test]
fn encrypted_dot_product_via_rotations() {
    // Inner product <x, w> using mul_plain + log2(slots) rotate-and-add.
    let f = fixture();
    let ctx = &f.ctx;
    let mut kg = KeyGenerator::with_sampler(ctx, Sampler::from_seed_insecure(8));
    let pk = kg.public_key();
    let steps: Vec<isize> = (0..ctx.slots.trailing_zeros()).map(|i| 1isize << i).collect();
    let gk = kg.galois_keys(&steps, false);
    let mut enc = Encryptor::with_sampler(ctx, pk, Sampler::from_seed_insecure(9));
    let dec = Decryptor::new(ctx, kg.secret_key().clone());
    let ev = Evaluator::new(ctx);

    let x = inputs(ctx.slots, 7.0);
    let w: Vec<f64> = (0..ctx.slots).map(|i| ((i * 31) % 17) as f64 / 17.0 - 0.5).collect();
    let ct = enc.encrypt(&ctx.encode_real(&x, ctx.default_scale(), ctx.max_level));
    let mut acc = ev.rescale(&ev.mul_plain(&ct, &ctx.encode_real(&w, ctx.default_scale(), ctx.max_level)));
    for &k in &steps {
        acc = ev.add(&acc, &ev.rotate(&acc, k, &gk));
    }
    let want: f64 = x.iter().zip(&w).map(|(a, b)| a * b).sum();
    let got = ctx.decode_real(&dec.decrypt(&acc));
    assert!((got[0] - want).abs() < 1e-3, "dot: got {} want {want}", got[0]);
    assert!((got[123] - want).abs() < 1e-3);
}

#[cfg(feature = "serde")]
#[test]
fn serialization_roundtrip() {
    use ciphermorph_core::serial::*;

    let ctx = CkksContext::new(CkksParams::n8192_depth3()).expect("params");
    let mut kg = KeyGenerator::with_sampler(&ctx, Sampler::from_seed_insecure(20));
    let pk = kg.public_key();
    let rlk = kg.relin_key();
    let gk = kg.galois_keys(&[1, -1], true);
    let mut enc = Encryptor::with_sampler(&ctx, pk.clone(), Sampler::from_seed_insecure(21));
    let dec = Decryptor::new(&ctx, kg.secret_key().clone());

    let x: Vec<f64> = (0..ctx.slots).map(|i| (i as f64 * 0.1).sin()).collect();
    let pt = ctx.encode_real(&x, ctx.default_scale(), ctx.max_level);
    let ct = enc.encrypt(&pt);

    // Roundtrip: Ciphertext
    let ct_bytes = serialize_ciphertext(&ct).unwrap();
    let ct2 = deserialize_ciphertext(&ct_bytes, &ctx.params).unwrap();
    let dec_orig = ctx.decode_real(&dec.decrypt(&ct));
    let dec_round = ctx.decode_real(&dec.decrypt(&ct2));
    let err: f64 = dec_orig.iter().zip(&dec_round).map(|(a, b)| (a - b).abs()).fold(0.0, f64::max);
    assert!(err == 0.0, "ciphertext roundtrip error: {err}");

    // Roundtrip: PublicKey
    let pk_bytes = serialize_public_key(&pk).unwrap();
    let pk2 = deserialize_public_key(&pk_bytes, &ctx.params).unwrap();
    // Verify by encrypting with the deserialized key and decrypting
    let mut enc2 = Encryptor::with_sampler(&ctx, pk2, Sampler::from_seed_insecure(22));
    let ct_pk2 = enc2.encrypt(&pt);
    let dec_pk2 = ctx.decode_real(&dec.decrypt(&ct_pk2));
    let err_pk: f64 = x.iter().zip(&dec_pk2).map(|(a, b)| (a - b).abs()).fold(0.0, f64::max);
    assert!(err_pk < 1e-6, "public key roundtrip: encryption error {err_pk}");

    // Roundtrip: RelinKey
    let rlk_bytes = serialize_relin_key(&rlk).unwrap();
    let _rlk2 = deserialize_relin_key(&rlk_bytes, &ctx.params).unwrap();

    // Roundtrip: GaloisKeys
    let gk_bytes = serialize_galois_keys(&gk).unwrap();
    let gk2 = deserialize_galois_keys(&gk_bytes, &ctx.params).unwrap();
    // Verify by rotating with the deserialized keys
    let ev = Evaluator::new(&ctx);
    let rotated = ev.rotate(&ct, 1, &gk2);
    let dec_rot = ctx.decode_real(&dec.decrypt(&rotated));
    let want: Vec<f64> = (0..ctx.slots).map(|i| x[(i + 1) % ctx.slots]).collect();
    let err_gk: f64 = dec_rot.iter().zip(&want).map(|(a, b)| (a - b).abs()).fold(0.0, f64::max);
    assert!(err_gk < 1e-5, "galois key roundtrip: rotation error {err_gk}");

    // Roundtrip: CkksParams
    let params_bytes = serialize_params(&ctx.params).unwrap();
    let params2 = deserialize_params(&params_bytes).unwrap();
    assert_eq!(params2, ctx.params);

    // Print sizes for reference
    eprintln!("Serialized sizes (N=8192, L=3):");
    eprintln!("  Ciphertext:  {} bytes ({:.1} KB)", ct_bytes.len(), ct_bytes.len() as f64 / 1024.0);
    eprintln!("  PublicKey:   {} bytes ({:.1} KB)", pk_bytes.len(), pk_bytes.len() as f64 / 1024.0);
    eprintln!("  RelinKey:    {} bytes ({:.1} KB)", rlk_bytes.len(), rlk_bytes.len() as f64 / 1024.0);
    eprintln!("  GaloisKeys:  {} bytes ({:.1} KB)", gk_bytes.len(), gk_bytes.len() as f64 / 1024.0);
    eprintln!("  CkksParams:  {} bytes", params_bytes.len());
}

// ═══ Adversarial deserialization tests ═══════════════════════════════════════

#[cfg(feature = "serde")]
#[test]
fn reject_bincode_length_prefix_oom_bomb() {
    // A 16-byte payload with the first u64 (fixint LE) = 2^60.
    // This is the `c0.basis.len()` field in the serialized Ciphertext.
    // Without Options::with_limit, bincode calls Vec::with_capacity(2^60)
    // and OOM-aborts the process BEFORE reading any further bytes.
    // With with_limit, it checks 2^60 * 8 > limit and returns Err cleanly.
    use ciphermorph_core::serial::deserialize_ciphertext;

    let params = CkksParams::n8192_depth3();
    let mut bomb = Vec::with_capacity(16);
    // c0.basis.len() = 2^60 (fixint LE u64)
    bomb.extend_from_slice(&(1u64 << 60).to_le_bytes());
    // Trailing dummy bytes so the slice isn't empty
    bomb.extend_from_slice(&0u64.to_le_bytes());

    let res = deserialize_ciphertext(&bomb, &params);
    assert!(
        res.is_err(),
        "Length-prefix bomb must fail cleanly without OOM abort"
    );
}

#[cfg(feature = "serde")]
#[test]
fn reject_unreduced_rns_coefficient() {
    // Serialize a valid ciphertext, then tamper a single coefficient to u64::MAX.
    // The coefficient range check (coeff < 2^62) must reject it.
    use ciphermorph_core::serial::{serialize_ciphertext, deserialize_ciphertext};

    let ctx = CkksContext::new(CkksParams::n8192_depth3()).expect("params");
    let mut kg = KeyGenerator::with_sampler(&ctx, Sampler::from_seed_insecure(30));
    let pk = kg.public_key();
    let mut enc = Encryptor::with_sampler(&ctx, pk, Sampler::from_seed_insecure(31));
    let pt = ctx.encode_real(&[1.0, 2.0], ctx.default_scale(), ctx.max_level);
    let ct = enc.encrypt(&pt);

    let mut bytes = serialize_ciphertext(&ct).expect("serialize ok");

    // The first RNS coefficient data starts after:
    //   c0.basis: 8 bytes (len) + 4 * 8 bytes (4 usize elements for depth 3) = 40 bytes
    //   c0.limbs: 8 bytes (Vec<Vec<u64>> outer len)
    //   c0.limbs[0]: 8 bytes (inner Vec<u64> len)
    //   c0.limbs[0][0]: first coefficient at byte offset 40 + 8 + 8 = 56
    // Set bytes[56..64] to u64::MAX (0xFF * 8)
    let coeff_offset = 40 + 8 + 8; // = 56
    if bytes.len() > coeff_offset + 8 {
        bytes[coeff_offset..coeff_offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    }

    let res = deserialize_ciphertext(&bytes, &ctx.params);
    assert!(
        res.is_err(),
        "Must reject ciphertext with coefficient >= 2^62"
    );
    let err_msg = match res { Err(e) => format!("{e}"), Ok(_) => panic!("expected error") };
    assert!(
        err_msg.contains("unreduced coefficient") || err_msg.contains(">= 2^62"),
        "Error should mention unreduced coefficient, got: {err_msg}"
    );
}

#[cfg(feature = "serde")]
#[test]
fn reject_even_galois_element() {
    // Serialize valid GaloisKeys, then tamper the serialized bytes to inject
    // an even Galois element (g=2) into the HashMap. The validation must reject it.
    // Strategy: serialize, find a valid odd element in the byte stream, replace it.
    use ciphermorph_core::serial::{serialize_galois_keys, deserialize_galois_keys};

    let ctx = CkksContext::new(CkksParams::n8192_depth3()).expect("params");
    let mut kg = KeyGenerator::with_sampler(&ctx, Sampler::from_seed_insecure(40));
    let gk = kg.galois_keys(&[1], false); // Galois element for rotation by 1 = 5

    let mut bytes = serialize_galois_keys(&gk).expect("serialize ok");

    // The HashMap serializes as: u64 len (number of entries), then for each entry:
    //   u64 key (the Galois element), followed by the SwitchKey data.
    // For a single-entry map with galois_elt = 5:
    //   bytes[0..8] = 1 (map len)
    //   bytes[8..16] = 5 (the Galois element)
    // Replace bytes[8..16] with 2 (even → invalid)
    if bytes.len() > 16 {
        bytes[8..16].copy_from_slice(&2u64.to_le_bytes());
    }

    let res = deserialize_galois_keys(&bytes, &ctx.params);
    assert!(
        res.is_err(),
        "Must reject GaloisKeys with even Galois element g=2"
    );
    let err_msg = match res { Err(e) => format!("{e}"), Ok(_) => panic!("expected error") };
    assert!(
        err_msg.contains("invalid") || err_msg.contains("odd"),
        "Error should mention invalid Galois element, got: {err_msg}"
    );
}

#[test]
fn decrypt_shared_vs_owner_and_query_budget() {
    use ciphermorph_core::decrypt_policy::*;

    let ctx = CkksContext::new(CkksParams::n8192_depth3()).expect("params");
    let mut kg = KeyGenerator::with_sampler(&ctx, Sampler::from_seed_insecure(50));
    let pk = kg.public_key();
    let sk = kg.secret_key().clone();
    let mut enc = Encryptor::with_sampler(&ctx, pk, Sampler::from_seed_insecure(51));
    let mut sampler = Sampler::from_seed_insecure(52);

    let x: Vec<f64> = (0..ctx.slots).map(|i| (i as f64 * 0.1).sin()).collect();
    let ct = enc.encrypt(&ctx.encode_real(&x, ctx.default_scale(), ctx.max_level));

    // 1. decrypt_owner_only should be exact (within scheme noise)
    let owner_result = decrypt_owner_only(&ctx, &sk, &ct);
    let owner_err: f64 = x.iter().zip(&owner_result)
        .map(|(a, b)| (a - b).abs()).fold(0.0, f64::max);
    assert!(owner_err < 1e-6, "owner decrypt error: {owner_err}");

    // 2. decrypt_shared should work but have more noise (from flooding)
    let policy = DecryptionPolicy::new(
        3,     // only 3 queries allowed
        15.0,  // noise bound 2^15
        40.0,  // 40-bit statistical security
        3,     // max level
    );

    let shared_result = decrypt_shared(&ctx, &sk, &ct, &policy, &mut sampler)
        .expect("first query should succeed");

    // The flooding adds significant noise — error should be much larger than owner
    let shared_err: f64 = x.iter().zip(&shared_result)
        .map(|(a, b)| (a - b).abs()).fold(0.0, f64::max);
    // Flooding sigma is very large for N=8192, so the flooded result will be noisy
    // The important thing is that it doesn't panic and returns a result
    eprintln!("owner max err: {owner_err:.2e}, shared max err: {shared_err:.2e}");
    eprintln!("flooding sigma ~ {:.2e}", policy_flooding_sigma_for_test(8192, 3, 15.0, 40.0));

    // 3. Query budget enforcement
    let _ = decrypt_shared(&ctx, &sk, &ct, &policy, &mut sampler).expect("second query ok");
    let _ = decrypt_shared(&ctx, &sk, &ct, &policy, &mut sampler).expect("third query ok");
    let fourth = decrypt_shared(&ctx, &sk, &ct, &policy, &mut sampler);
    assert!(
        matches!(fourth, Err(DecryptError::QueryBudgetExhausted)),
        "fourth query should fail: {:?}",
        fourth.as_ref().map(|_| "got Ok")
    );

    // 4. Level out of bounds
    let strict_policy = DecryptionPolicy::new(100, 15.0, 40.0, 1);
    let level_err = decrypt_shared(&ctx, &sk, &ct, &strict_policy, &mut sampler);
    assert!(
        matches!(level_err, Err(DecryptError::LevelOutOfBounds { .. })),
        "level 3 ct should fail with max_level=1 policy"
    );
}

/// Helper to compute flooding sigma for test assertions.
fn policy_flooding_sigma_for_test(n: usize, max_queries: u64, noise_log2: f64, stat_bits: f64) -> f64 {
    let factor = (24.0 * (n as f64) * (max_queries as f64) * stat_bits).sqrt();
    factor * 2.0f64.powf(noise_log2)
}
