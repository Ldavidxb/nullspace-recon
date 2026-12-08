//! Rough single-thread timings: `cargo run --release --example bench`
use ciphermorph_core::*;
use std::time::Instant;

fn time<T>(label: &str, reps: u32, mut f: impl FnMut() -> T) -> T {
    let mut out = f();
    let t = Instant::now();
    for _ in 0..reps { out = f(); }
    println!("  {label:<28} {:>9.2} ms", t.elapsed().as_secs_f64() * 1e3 / reps as f64);
    out
}

fn main() {
    for params in [CkksParams::n8192_depth3(), CkksParams::n16384_depth7()] {
        let ctx = CkksContext::new(params).unwrap();
        println!("N = {}, L = {}, log2(QP) = {:.1}", ctx.n, ctx.max_level, ctx.log_qp);
        let mut kg = KeyGenerator::new(&ctx);
        let pk = kg.public_key();
        let rlk = time("relin keygen", 1, || kg.relin_key());
        let gk = kg.galois_keys(&[1], false);
        let mut enc = Encryptor::new(&ctx, pk);
        let dec = Decryptor::new(&ctx, kg.secret_key().clone());
        let ev = Evaluator::new(&ctx);
        let x: Vec<f64> = (0..ctx.slots).map(|i| (i as f64).sin()).collect();
        let pt = time("encode", 10, || ctx.encode_real(&x, ctx.default_scale(), ctx.max_level));
        let ct = time("encrypt (pk)", 10, || enc.encrypt(&pt));
        let m = time("mul + relin", 10, || ev.mul(&ct, &ct, &rlk));
        let r = time("rescale", 10, || ev.rescale(&m));
        time("rotate", 10, || ev.rotate(&ct, 1, &gk));
        let p = time("decrypt", 10, || dec.decrypt(&r));
        time("decode", 10, || ctx.decode(&p));
    }
}
