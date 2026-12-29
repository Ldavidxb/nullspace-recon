//! A deliberately misbehaving TLS 1.3 client built from this crate's own
//! primitives. The interop tests (tests/interop.rs) show that a correct
//! peer is accepted; these show that incorrect ones are rejected, which a
//! well-behaved client library cannot exercise.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
use ring::agreement;

use crate::crypto::{
    derive_secret, expand_label, finished_mac, hkdf_extract, CipherSuite, HashAlg, RecordKeys,
    Secret, Transcript,
};
use crate::messages as msg;
use crate::sign::verify_content;
use crate::{
    AlertDescription, CertifiedKey, ClientAuth, ClientCertVerifier, ConnectionInfo, Error,
    ServerConfig, SigningKey, TlsStream,
};

const SUITE: CipherSuite = CipherSuite::Aes128GcmSha256;
const HASH: HashAlg = HashAlg::Sha256;

fn credential(client: bool) -> (CertifiedKey, Vec<u8>) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    p.extended_key_usages = vec![if client {
        ExtendedKeyUsagePurpose::ClientAuth
    } else {
        ExtendedKeyUsagePurpose::ServerAuth
    }];
    let cert = p.self_signed(&key).unwrap().der().to_vec();
    let signer = SigningKey::from_der(&key.serialize_der()).unwrap();
    (CertifiedKey::new(vec![cert.clone()], signer).unwrap(), cert)
}

fn config() -> ServerConfig {
    ServerConfig::new(credential(false).0).unwrap()
}

type ServerResult = Result<(ConnectionInfo, std::io::Result<()>), Error>;

/// One-connection echo server.
fn serve(config: ServerConfig) -> (TcpStream, Receiver<ServerResult>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let result = TlsStream::accept(&config, sock).map(|mut tls| {
            let mut buf = [0u8; 4096];
            let outcome = loop {
                match tls.read(&mut buf) {
                    Ok(0) => break tls.shutdown(),
                    Ok(n) => {
                        if let Err(e) = tls.write_all(&buf[..n]) {
                            break Err(e);
                        }
                    }
                    Err(e) => break Err(e),
                }
            };
            (tls.info().clone(), outcome)
        });
        let _ = tx.send(result);
    });
    (tcp, rx)
}

struct Psk {
    ticket: Vec<u8>,
    age_add: u32,
    secret: Secret,
}

struct Client {
    tcp: TcpStream,
    server: Receiver<ServerResult>,
    transcript: Transcript,
    rd: Option<RecordKeys>,
    wr: Option<RecordKeys>,
    hs_buf: Vec<u8>,
    client_hs: Secret,
    master: Secret,
    client_ap: Secret,
    server_ap: Secret,
    /// Largest TLSInnerPlaintext received under encryption.
    max_inner: usize,
    /// The server's handshake flight between ServerHello and Finished.
    flight: Vec<Vec<u8>>,
}

fn extension(out: &mut Vec<u8>, typ: u16, body: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

/// Build a ClientHello. `psk` appends psk_key_exchange_modes and a
/// pre_shared_key extension whose binder is correct unless `bad_binder`.
fn client_hello(
    random: [u8; 32],
    key_share: Option<&[u8]>,
    extra: &[(u16, Vec<u8>)],
    psk: Option<(&Psk, bool)>,
    prefix: &Transcript,
) -> Vec<u8> {
    let mut exts = Vec::new();
    extension(&mut exts, 43, &[2, 3, 4]);
    extension(&mut exts, 10, &[0, 2, 0, 29]);
    extension(&mut exts, 13, &[0, 2, 4, 3]);
    let mut shares = Vec::new();
    if let Some(pk) = key_share {
        shares.extend_from_slice(&[0, 29, 0, 32]);
        shares.extend_from_slice(pk);
    }
    let mut ks = (shares.len() as u16).to_be_bytes().to_vec();
    ks.extend_from_slice(&shares);
    extension(&mut exts, 51, &ks);
    for (typ, body) in extra {
        extension(&mut exts, *typ, body);
    }
    if let Some((psk, _)) = psk {
        extension(&mut exts, 45, &[1, 1]);
        let mut body = ((psk.ticket.len() + 6) as u16).to_be_bytes().to_vec();
        body.extend_from_slice(&(psk.ticket.len() as u16).to_be_bytes());
        body.extend_from_slice(&psk.ticket);
        body.extend_from_slice(&psk.age_add.to_be_bytes());
        body.extend_from_slice(&[0, 33, 32]);
        body.extend_from_slice(&[0u8; 32]);
        extension(&mut exts, 41, &body);
    }
    let mut body = vec![3, 3];
    body.extend_from_slice(&random);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hello = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
    hello.extend_from_slice(&body);

    if let Some((psk, bad_binder)) = psk {
        let split = hello.len() - 32;
        let early = hkdf_extract(HASH, &[0u8; 32], &psk.secret);
        let binder_key = derive_secret(HASH, &early, "res binder", &HASH.hash(b""));
        let mut t = prefix.clone();
        t.update(&hello[..split - 3]);
        let mut binder = finished_mac(HASH, &binder_key, &t.hash());
        binder[31] ^= bad_binder as u8;
        hello[split..].copy_from_slice(&binder);
    }
    hello
}

impl Client {
    /// Connect and exchange hellos; returns with handshake keys installed.
    fn start(config: ServerConfig, extra: &[(u16, Vec<u8>)], psk: Option<(&Psk, bool)>) -> Self {
        let (tcp, server) = serve(config);
        let rng = ring::rand::SystemRandom::new();
        let sk = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
        let pk = sk.compute_public_key().unwrap();
        let mut c = Client {
            tcp,
            server,
            transcript: Transcript::new(HASH),
            rd: None,
            wr: None,
            hs_buf: Vec::new(),
            client_hs: Secret::default(),
            master: Secret::default(),
            client_ap: Secret::default(),
            server_ap: Secret::default(),
            max_inner: 0,
            flight: Vec::new(),
        };
        let hello = client_hello([5; 32], Some(pk.as_ref()), extra, psk, &c.transcript);
        c.transcript.update(&hello);
        c.send(22, &hello);
        let Some(sh) = c.handshake_or_alert() else {
            return c; // the caller expects an alert and will find it
        };
        assert_eq!(sh[0], 2);
        c.transcript.update(&sh);
        // legacy_version, random, session id (empty), suite, compression.
        let exts = &sh[4 + 2 + 32 + 1 + 2 + 1 + 2..];
        let pos = exts.windows(4).position(|w| w == [0, 51, 0, 36]).unwrap();
        let server_pk = &exts[pos + 8..pos + 40];
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, server_pk);
        let shared = agreement::agree_ephemeral(sk, &peer, |s| s.to_vec()).unwrap();

        let zeros = [0u8; 32];
        let empty = HASH.hash(b"");
        let early = match psk {
            Some((psk, _)) => hkdf_extract(HASH, &zeros, &psk.secret),
            None => hkdf_extract(HASH, &zeros, &zeros),
        };
        let hs = hkdf_extract(
            HASH,
            &derive_secret(HASH, &early, "derived", &empty),
            &shared,
        );
        let th = c.transcript.hash();
        c.client_hs = derive_secret(HASH, &hs, "c hs traffic", &th);
        let server_hs = derive_secret(HASH, &hs, "s hs traffic", &th);
        c.master = hkdf_extract(HASH, &derive_secret(HASH, &hs, "derived", &empty), &zeros);
        c.rd = Some(RecordKeys::new(SUITE, &server_hs));
        c.wr = Some(RecordKeys::new(SUITE, &c.client_hs));

        // Server flight up to Finished, verifying the server's MAC.
        loop {
            let m = c.handshake_or_alert().expect("server flight");
            if m[0] == msg::HS_FINISHED {
                assert_eq!(m[4..], finished_mac(HASH, &server_hs, &c.transcript.hash()));
                c.transcript.update(&m);
                break;
            }
            c.transcript.update(&m);
            c.flight.push(m);
        }
        let th = c.transcript.hash();
        c.client_ap = derive_secret(HASH, &c.master, "c ap traffic", &th);
        c.server_ap = derive_secret(HASH, &c.master, "s ap traffic", &th);
        c.rd = Some(RecordKeys::new(SUITE, &c.server_ap));
        c
    }

    /// Send one record, protected if write keys are installed.
    fn send(&mut self, typ: u8, body: &[u8]) {
        self.send_padded(typ, body, 0)
    }

    fn send_padded(&mut self, typ: u8, body: &[u8], padding: usize) {
        let mut rec = Vec::new();
        match self.wr.as_mut() {
            None => {
                rec.extend_from_slice(&[typ, 3, 3]);
                rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
                rec.extend_from_slice(body);
            }
            Some(keys) => {
                let mut inner = body.to_vec();
                inner.push(typ);
                inner.resize(inner.len() + padding, 0);
                let len = (inner.len() + 16) as u16;
                let header = [23, 3, 3, (len >> 8) as u8, len as u8];
                keys.seal(header, &mut inner).unwrap();
                rec.extend_from_slice(&header);
                rec.extend_from_slice(&inner);
            }
        }
        self.tcp.write_all(&rec).unwrap();
    }

    /// Receive one record: (content type, plaintext). `None` at EOF.
    fn recv(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            let mut header = [0u8; 5];
            self.tcp.read_exact(&mut header).ok()?;
            let mut body = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
            self.tcp.read_exact(&mut body).ok()?;
            match (header[0], self.rd.as_mut()) {
                (20, _) => continue,
                (23, Some(keys)) => {
                    let n = keys
                        .open(header, &mut body)
                        .expect("server record authenticates");
                    self.max_inner = self.max_inner.max(n);
                    let typ = body[n - 1];
                    body.truncate(n - 1);
                    return Some((typ, body));
                }
                (typ, _) => return Some((typ, body)),
            }
        }
    }

    /// Next handshake message, or `None` if an alert arrived instead (the
    /// alert is left for `alert()`).
    fn handshake_or_alert(&mut self) -> Option<Vec<u8>> {
        loop {
            if self.hs_buf.len() >= 4 {
                let len = u32::from_be_bytes([0, self.hs_buf[1], self.hs_buf[2], self.hs_buf[3]]);
                if self.hs_buf.len() >= 4 + len as usize {
                    return Some(self.hs_buf.drain(..4 + len as usize).collect());
                }
            }
            match self.recv()? {
                (22, body) => self.hs_buf.extend_from_slice(&body),
                (21, body) => {
                    self.hs_buf = [&[0xff, 0xff][..], &body].concat();
                    return None;
                }
                (typ, _) => panic!("unexpected record type {typ}"),
            }
        }
    }

    /// The fatal alert the server sent, skipping tickets and echoed data.
    fn alert(&mut self) -> AlertDescription {
        if let [0xff, 0xff, 2, desc] = self.hs_buf[..] {
            return AlertDescription::from_u8(desc);
        }
        loop {
            match self.recv().expect("an alert before EOF") {
                (21, body) => {
                    assert_eq!(body[0], 2, "fatal level");
                    return AlertDescription::from_u8(body[1]);
                }
                _ => continue,
            }
        }
    }

    fn expect_alert(mut self, alert: AlertDescription) {
        assert_eq!(self.alert(), alert, "alert on the wire");
        match self.server.recv().unwrap() {
            Err(Error::Protocol { alert: a, .. }) => assert_eq!(a, alert),
            Ok((_, Err(e))) => {
                let inner = e.into_inner().expect("protocol error");
                match *inner.downcast::<Error>().unwrap() {
                    Error::Protocol { alert: a, .. } => assert_eq!(a, alert),
                    other => panic!("server reported {other}"),
                }
            }
            other => panic!(
                "server did not fail: {:?}",
                other.map(|(i, r)| (i, r.is_ok()))
            ),
        }
    }

    fn finished(&self) -> Vec<u8> {
        msg::finished(&finished_mac(
            HASH,
            &self.client_hs,
            &self.transcript.hash(),
        ))
    }

    /// Send a correct Finished and switch to application keys.
    fn finish(&mut self) {
        let fin = self.finished();
        self.send(22, &fin);
        self.transcript.update(&fin);
        self.wr = Some(RecordKeys::new(SUITE, &self.client_ap));
    }

    fn echo(&mut self, data: &[u8]) -> Vec<u8> {
        self.send(23, data);
        self.read_app(data.len())
    }

    fn read_app(&mut self, len: usize) -> Vec<u8> {
        let mut back = Vec::new();
        while back.len() < len {
            match self.recv().expect("echo") {
                (23, body) => back.extend_from_slice(&body),
                (22, _) => continue, // NewSessionTicket
                (typ, body) => panic!("unexpected record {typ} {body:?}"),
            }
        }
        back
    }

    /// Read a NewSessionTicket and derive its PSK.
    fn ticket(&mut self) -> Psk {
        let nst = self.handshake_or_alert().expect("NewSessionTicket");
        assert_eq!(nst[0], msg::HS_NEW_SESSION_TICKET);
        let age_add = u32::from_be_bytes(nst[8..12].try_into().unwrap());
        let nonce_len = nst[12] as usize;
        let nonce = &nst[13..13 + nonce_len];
        let t = &nst[13 + nonce_len..];
        let ticket_len = u16::from_be_bytes([t[0], t[1]]) as usize;
        let res_master = derive_secret(HASH, &self.master, "res master", &self.transcript.hash());
        Psk {
            ticket: t[2..2 + ticket_len].to_vec(),
            age_add,
            secret: expand_label(HASH, &res_master, "resumption", nonce, 32),
        }
    }

    fn close(mut self) -> ConnectionInfo {
        self.send(21, &[1, 0]);
        let (info, outcome) = self.server.recv().unwrap().unwrap();
        outcome.unwrap();
        info
    }
}

#[test]
fn well_behaved_baseline() {
    // The test client itself works, so the failures below are meaningful.
    let mut c = Client::start(config(), &[], None);
    c.finish();
    assert_eq!(c.echo(b"hello"), b"hello");
    // Records padded per RFC 8446 §5.4 are accepted.
    c.send_padded(23, b"", 0); // empty application data is legal
    c.send_padded(23, b"padded", 300);
    assert_eq!(c.read_app(6), b"padded");
    assert!(!c.close().resumed);
}

#[test]
fn forged_client_finished_is_rejected() {
    let mut c = Client::start(config(), &[], None);
    let mut fin = c.finished();
    *fin.last_mut().unwrap() ^= 1;
    c.send(22, &fin);
    c.expect_alert(AlertDescription::DecryptError);

    // Truncated verify_data.
    let mut c = Client::start(config(), &[], None);
    let fin = c.finished();
    let mut short = fin[..fin.len() - 1].to_vec();
    short[3] -= 1;
    c.send(22, &short);
    c.expect_alert(AlertDescription::DecryptError);
}

#[test]
fn application_data_before_finished_is_rejected() {
    let mut c = Client::start(config(), &[], None);
    c.send(23, b"too early");
    c.expect_alert(AlertDescription::UnexpectedMessage);
}

#[test]
fn psk_binder_is_enforced() {
    let cfg = config();
    let ticketer = cfg.ticketer.clone();
    let server = || {
        let mut c = config();
        c.ticketer = ticketer.clone();
        c
    };
    let mut c = Client::start(cfg, &[], None);
    c.finish();
    let psk = c.ticket();
    c.close();

    // A correct binder resumes (no certificate in the server flight)...
    let mut c = Client::start(server(), &[], Some((&psk, false)));
    c.finish();
    assert_eq!(c.echo(b"resumed"), b"resumed");
    assert!(c.close().resumed);

    // ...a wrong one is fatal, not a silent fallback to a full handshake.
    let c = Client::start(server(), &[], Some((&psk, true)));
    c.expect_alert(AlertDescription::DecryptError);

    // A ticket tampered with in transit is simply unknown: full handshake.
    let mut bad = Psk {
        ticket: psk.ticket.clone(),
        age_add: psk.age_add,
        secret: psk.secret.clone(),
    };
    bad.ticket[20] ^= 1;
    let mut c = Client::start(server(), &[], None);
    c.finish();
    assert!(!c.close().resumed);
    let (tcp, rx) = serve(server());
    let mut raw = Client {
        tcp,
        server: rx,
        transcript: Transcript::new(HASH),
        rd: None,
        wr: None,
        hs_buf: Vec::new(),
        client_hs: Secret::default(),
        master: Secret::default(),
        client_ap: Secret::default(),
        server_ap: Secret::default(),
        max_inner: 0,
        flight: Vec::new(),
    };
    let hello = client_hello(
        [5; 32],
        Some(&[9; 32]),
        &[],
        Some((&bad, false)),
        &raw.transcript,
    );
    raw.send(22, &hello);
    let sh = raw.handshake_or_alert().expect("ServerHello");
    assert!(
        !sh.windows(4).any(|w| w == [0, 41, 0, 2]),
        "no pre_shared_key selected"
    );
}

#[test]
fn client_certificate_verify_is_enforced() {
    let (client_cred, client_cert) = credential(true);
    let verifier = Arc::new(ClientCertVerifier::new(vec![client_cert.clone()]).unwrap());
    let server = || config().with_client_auth(ClientAuth::Required(verifier.clone()));

    for forge in [false, true] {
        let mut c = Client::start(server(), &[], None);
        let certificate = msg::certificate(std::slice::from_ref(&client_cert), None);
        c.send(22, &certificate);
        c.transcript.update(&certificate);
        // The forgery signs the server's context string instead of the
        // client's: a valid signature by the right key over the wrong data.
        let content = verify_content(!forge, &c.transcript.hash());
        let scheme = client_cred.key.schemes()[0];
        let sig = client_cred.key.sign(scheme, &content).unwrap();
        let cv = msg::certificate_verify(scheme.id(), &sig);
        c.send(22, &cv);
        c.transcript.update(&cv);
        c.finish();
        if forge {
            c.expect_alert(AlertDescription::DecryptError);
        } else {
            assert_eq!(c.echo(b"authenticated"), b"authenticated");
            assert_eq!(c.close().peer_certificates, vec![client_cert.clone()]);
        }
    }

    // Skipping CertificateVerify after presenting a certificate.
    let mut c = Client::start(server(), &[], None);
    let certificate = msg::certificate(std::slice::from_ref(&client_cert), None);
    c.send(22, &certificate);
    c.transcript.update(&certificate);
    c.finish();
    c.expect_alert(AlertDescription::UnexpectedMessage);

    // Skipping the Certificate message altogether.
    let mut c = Client::start(server(), &[], None);
    c.finish();
    c.expect_alert(AlertDescription::UnexpectedMessage);
}

#[test]
fn post_handshake_messages_are_policed() {
    // KeyUpdate with an undefined request value.
    let mut c = Client::start(config(), &[], None);
    c.finish();
    c.send(22, &[msg::HS_KEY_UPDATE, 0, 0, 1, 2]);
    c.expect_alert(AlertDescription::IllegalParameter);

    // A handshake message that has no business after the handshake.
    let mut c = Client::start(config(), &[], None);
    c.finish();
    let fin = c.finished();
    c.send(22, &fin);
    c.expect_alert(AlertDescription::UnexpectedMessage);

    // KeyUpdate sharing a record with the Finished: it would straddle the
    // switch to application keys.
    let mut c = Client::start(config(), &[], None);
    let both = [c.finished(), msg::key_update(false)].concat();
    c.send(22, &both);
    c.expect_alert(AlertDescription::UnexpectedMessage);

    // ChangeCipherSpec after the handshake.
    let mut c = Client::start(config(), &[], None);
    c.finish();
    c.tcp.write_all(&[20, 3, 3, 0, 1, 1]).unwrap();
    c.expect_alert(AlertDescription::UnexpectedMessage);

    // A record whose plaintext is all padding has no content type.
    let mut c = Client::start(config(), &[], None);
    c.finish();
    let mut inner = vec![0u8; 8];
    let header = [23, 3, 3, 0, 24];
    c.wr.as_mut().unwrap().seal(header, &mut inner).unwrap();
    c.tcp.write_all(&[&header[..], &inner].concat()).unwrap();
    c.expect_alert(AlertDescription::UnexpectedMessage);

    // A flood of empty records.
    let mut c = Client::start(config(), &[], None);
    c.finish();
    for _ in 0..100 {
        c.send(23, b"");
    }
    c.expect_alert(AlertDescription::UnexpectedMessage);

    // Decrypted plaintext larger than 2^14 bytes.
    let mut c = Client::start(config(), &[], None);
    c.finish();
    c.send(23, &vec![1u8; (1 << 14) + 1]);
    c.expect_alert(AlertDescription::RecordOverflow);
}

#[test]
fn ocsp_response_is_stapled_only_on_request() {
    let staple = b"stand-in OCSP response".to_vec();
    let server = || {
        let (cred, _) = credential(false);
        ServerConfig::new(cred.with_ocsp_response(staple.clone())).unwrap()
    };
    let stapled = |c: &Client| {
        let cert = c
            .flight
            .iter()
            .find(|m| m[0] == msg::HS_CERTIFICATE)
            .unwrap();
        cert.windows(staple.len()).any(|w| w == staple)
    };
    // status_request: OCSP, no responder ids, no extensions.
    let mut c = Client::start(server(), &[(5, vec![1, 0, 0, 0, 0])], None);
    assert!(stapled(&c));
    c.finish();
    c.close();
    let mut c = Client::start(server(), &[], None);
    assert!(!stapled(&c));
    c.finish();
    c.close();
}

#[test]
fn record_size_limit_is_honoured() {
    // RFC 8449: with a limit of 64 the server may not send more than 64
    // bytes of inner plaintext (63 of content) per protected record.
    let mut c = Client::start(config(), &[(28, vec![0, 64])], None);
    assert!(
        c.max_inner <= 64,
        "handshake flight used {}-byte records",
        c.max_inner
    );
    c.finish();
    let data: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
    assert_eq!(c.echo(&data), data);
    assert_eq!(c.max_inner, 64);
    c.close();

    let c = Client::start(config(), &[(28, vec![0, 63])], None);
    c.expect_alert(AlertDescription::IllegalParameter);
}

#[test]
fn second_client_hello_must_match_the_first() {
    for same_random in [true, false] {
        let (tcp, server) = serve(config());
        let mut c = Client {
            tcp,
            server,
            transcript: Transcript::new(HASH),
            rd: None,
            wr: None,
            hs_buf: Vec::new(),
            client_hs: Secret::default(),
            master: Secret::default(),
            client_ap: Secret::default(),
            server_ap: Secret::default(),
            max_inner: 0,
            flight: Vec::new(),
        };
        // No key share at all: the server must ask for one.
        let hello = client_hello([5; 32], None, &[], None, &c.transcript);
        c.send(22, &hello);
        let hrr = c.handshake_or_alert().expect("HelloRetryRequest");
        assert_eq!(hrr[6..38], msg::HRR_RANDOM);
        let random = if same_random { [5; 32] } else { [6; 32] };
        let hello = client_hello(random, Some(&[9; 32]), &[], None, &c.transcript);
        c.send(22, &hello);
        if same_random {
            let sh = c.handshake_or_alert().expect("ServerHello");
            assert_eq!(sh[0], 2);
            assert_ne!(sh[6..38], msg::HRR_RANDOM);
        } else {
            c.expect_alert(AlertDescription::IllegalParameter);
        }
    }
}
