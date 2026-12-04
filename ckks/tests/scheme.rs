//! End-to-end CKKS tests on 128-bit-secure parameters (N = 8192, depth 3).

use nullspace_ckks::*;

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
