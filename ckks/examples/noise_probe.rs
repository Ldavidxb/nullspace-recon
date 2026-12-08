use ciphermorph_core::*;
fn main() {
    let ctx = CkksContext::new(CkksParams::n8192_depth3()).unwrap();
    println!("primes {:?} log_qp {:.2}", ctx.primes().iter().map(|q| (*q as f64).log2()).collect::<Vec<_>>(), ctx.log_qp);
    let mut kg = KeyGenerator::with_sampler(&ctx, Sampler::from_seed_insecure(6));
    let pk = kg.public_key();
    let gk = kg.galois_keys(&[1], true);
    let mut enc = Encryptor::with_sampler(&ctx, pk, Sampler::from_seed_insecure(7));
    let dec = Decryptor::new(&ctx, kg.secret_key().clone());
    let ev = Evaluator::new(&ctx);
    let n = ctx.slots;
    let z: Vec<Complex> = (0..n).map(|i| Complex::new((i as f64*0.01).sin(), 0.5)).collect();
    let ct = enc.encrypt(&ctx.encode(&z, ctx.default_scale(), ctx.max_level));
    let e = |a: &[Complex], b: &[Complex]| a.iter().zip(b).map(|(x,y)| (*x-*y).abs()).fold(0.0,f64::max);
    println!("fresh  {:e}", e(&ctx.decode(&dec.decrypt(&ct)), &z));
    let r = ctx.decode(&dec.decrypt(&ev.rotate(&ct, 1, &gk)));
    let w: Vec<Complex> = (0..n).map(|i| z[(i+1)%n]).collect();
    println!("rot1   {:e}", e(&r, &w));
    let c = ctx.decode(&dec.decrypt(&ev.conjugate(&ct, &gk)));
    let w: Vec<Complex> = z.iter().map(|x| x.conj()).collect();
    println!("conj   {:e}", e(&c, &w));
    for l in (0..ctx.max_level).rev() {
        let d = ev.mod_drop(&ct, l);
        let c = ctx.decode(&dec.decrypt(&ev.conjugate(&d, &gk)));
        println!("conj@{l} {:e}", e(&c, &w));
    }
}
