//! End-to-end tests against rustls, an independent TLS 1.3 implementation,
//! acting as the client, plus raw-socket tests of the error paths.

#![allow(deprecated)] // rustls deprecates its ring provider helper; fine for tests

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::crypto::ring as provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, RootCertStore, StreamOwned};

use tls13::{
    AlertDescription, CertifiedKey, CipherSuite, ClientAuth, ClientCertVerifier, ConnectionInfo,
    Error, NamedGroup, ServerConfig, SigningKey, TlsStream,
};

// ---------------------------------------------------------------- test PKI

struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Ca {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        p.distinguished_name.push(DnType::CommonName, name);
        let cert = p.self_signed(&key).unwrap();
        Ca { cert, key }
    }

    fn der(&self) -> Vec<u8> {
        self.cert.der().to_vec()
    }

    /// Issue a leaf for `names` with the given key; returns (cert, pkcs8).
    fn issue(&self, names: &[&str], key: &KeyPair, client: bool) -> (Vec<u8>, Vec<u8>) {
        let mut p = CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
        p.distinguished_name.push(DnType::CommonName, names[0]);
        p.extended_key_usages = vec![if client {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        let cert = p.signed_by(key, &self.cert, &self.key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    fn server_credential(
        &self,
        names: &[&str],
        alg: &'static rcgen::SignatureAlgorithm,
    ) -> CertifiedKey {
        let key = KeyPair::generate_for(alg).unwrap();
        let (cert, pkcs8) = self.issue(names, &key, false);
        CertifiedKey::new(
            vec![cert, self.der()],
            SigningKey::from_der(&pkcs8).unwrap(),
        )
        .unwrap()
    }

    fn server_config(&self) -> ServerConfig {
        ServerConfig::new(self.server_credential(&["localhost"], &rcgen::PKCS_ECDSA_P256_SHA256))
            .unwrap()
    }

    fn client_config(&self) -> ClientConfig {
        self.client_builder(provider::default_provider())
            .with_no_client_auth()
    }

    fn client_builder(
        &self,
        provider: rustls::crypto::CryptoProvider,
    ) -> rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(self.der())).unwrap();
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
    }
}

// ------------------------------------------------------------- test server

struct Report {
    info: ConnectionInfo,
    early_data: Option<Vec<u8>>,
    /// How the echo loop ended.
    outcome: io::Result<()>,
}

/// Accept `conns` connections sequentially. Each is an echo server with two
/// commands: `rekey` rotates keys (requesting the same of the client) and
/// `export` returns exporter output.
fn serve(config: ServerConfig, conns: usize) -> (SocketAddr, Receiver<Result<Report, Error>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for _ in 0..conns {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            tcp.set_nodelay(true).unwrap();
            let report = TlsStream::accept(&config, tcp).map(|mut tls| {
                let early_data = tls.take_early_data();
                let outcome = echo(&mut tls);
                Report {
                    info: tls.info().clone(),
                    early_data,
                    outcome,
                }
            });
            let _ = tx.send(report);
        }
    });
    (addr, rx)
}

fn echo(tls: &mut TlsStream<TcpStream>) -> io::Result<()> {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = tls.read(&mut buf)?;
        match &buf[..n] {
            [] => return tls.shutdown(),
            b"rekey" => {
                tls.update_keys(true)?;
                tls.write_all(b"rekeyed")?;
            }
            b"export" => {
                let mut out = [0u8; 40];
                tls.export_keying_material("EXPERIMENTAL test", b"ctx", &mut out)
                    .unwrap();
                tls.write_all(&out)?;
            }
            data => tls.write_all(data)?,
        }
    }
}

type Client<T = TcpStream> = StreamOwned<ClientConnection, T>;

fn connect_as(addr: SocketAddr, config: &Arc<ClientConfig>, name: &str) -> Client {
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let name = ServerName::try_from(name.to_string()).unwrap();
    StreamOwned::new(ClientConnection::new(config.clone(), name).unwrap(), tcp)
}

fn connect(addr: SocketAddr, config: &Arc<ClientConfig>) -> Client {
    connect_as(addr, config, "localhost")
}

fn roundtrip<T: Read + Write>(client: &mut Client<T>, data: &[u8]) -> io::Result<Vec<u8>> {
    client.write_all(data)?;
    let mut back = vec![0u8; data.len()];
    client.read_exact(&mut back)?;
    Ok(back)
}

/// Close cleanly and make sure the server answers with its own close_notify.
fn finish<T: Read + Write>(mut client: Client<T>) {
    client.conn.send_close_notify();
    client.flush().unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
}

fn peer_alert(err: &io::Error) -> Option<rustls::AlertDescription> {
    match err.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::AlertReceived(a) => Some(*a),
        _ => None,
    }
}

// ------------------------------------------------------------------- tests

#[test]
fn every_suite_and_group() {
    let ca = Ca::new("suite ca");
    let suites = [
        (
            provider::cipher_suite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::Aes128GcmSha256,
        ),
        (
            provider::cipher_suite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::Aes256GcmSha384,
        ),
        (
            provider::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::Chacha20Poly1305Sha256,
        ),
    ];
    let groups = [
        (provider::kx_group::X25519, NamedGroup::X25519),
        (provider::kx_group::SECP256R1, NamedGroup::Secp256r1),
        (provider::kx_group::SECP384R1, NamedGroup::Secp384r1),
    ];
    let (addr, reports) = serve(ca.server_config(), suites.len() * groups.len());
    for (client_suite, suite) in suites {
        for (client_group, group) in groups {
            let mut p = provider::default_provider();
            p.cipher_suites = vec![client_suite];
            p.kx_groups = vec![client_group];
            let cfg = Arc::new(ca.client_builder(p).with_no_client_auth());
            let mut client = connect(addr, &cfg);
            assert_eq!(roundtrip(&mut client, b"ping").unwrap(), b"ping");
            assert_eq!(client.conn.handshake_kind(), Some(HandshakeKind::Full));
            finish(client);
            let report = reports.recv().unwrap().unwrap();
            assert_eq!(report.info.cipher_suite, suite);
            assert_eq!(report.info.group, group);
            assert!(!report.info.resumed && !report.info.retried);
            assert_eq!(report.info.server_name.as_deref(), Some("localhost"));
            report.outcome.unwrap();
        }
    }
}

#[test]
fn hello_retry_request() {
    let ca = Ca::new("hrr ca");
    let mut server = ca.server_config();
    server.groups = vec![NamedGroup::Secp384r1];
    let (addr, reports) = serve(server, 1);
    // rustls sends a share for its first group only.
    let mut p = provider::default_provider();
    p.kx_groups = vec![provider::kx_group::X25519, provider::kx_group::SECP384R1];
    let cfg = Arc::new(ca.client_builder(p).with_no_client_auth());
    let mut client = connect(addr, &cfg);
    assert_eq!(
        roundtrip(&mut client, b"after retry").unwrap(),
        b"after retry"
    );
    assert_eq!(
        client.conn.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    finish(client);
    let report = reports.recv().unwrap().unwrap();
    assert!(report.info.retried);
    assert_eq!(report.info.group, NamedGroup::Secp384r1);
}

#[test]
fn no_common_group_or_suite() {
    let ca = Ca::new("mismatch ca");
    let mut server = ca.server_config();
    server.groups = vec![NamedGroup::Secp384r1];
    server.cipher_suites = vec![CipherSuite::Aes256GcmSha384];
    let (addr, reports) = serve(server, 2);

    let mut p = provider::default_provider();
    p.kx_groups = vec![provider::kx_group::X25519];
    let cfg = Arc::new(ca.client_builder(p).with_no_client_auth());
    let err = roundtrip(&mut connect(addr, &cfg), b"x").unwrap_err();
    assert_eq!(
        peer_alert(&err),
        Some(rustls::AlertDescription::HandshakeFailure)
    );
    assert!(matches!(
        reports.recv().unwrap(),
        Err(Error::Protocol {
            alert: AlertDescription::HandshakeFailure,
            ..
        })
    ));

    let mut p = provider::default_provider();
    p.cipher_suites = vec![provider::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let cfg = Arc::new(ca.client_builder(p).with_no_client_auth());
    let err = roundtrip(&mut connect(addr, &cfg), b"x").unwrap_err();
    assert_eq!(
        peer_alert(&err),
        Some(rustls::AlertDescription::HandshakeFailure)
    );
    assert!(reports.recv().unwrap().is_err());
}

#[test]
fn large_transfer_and_fragmentation() {
    let ca = Ca::new("bulk ca");
    let (addr, reports) = serve(ca.server_config(), 1);
    let mut client = connect(addr, &Arc::new(ca.client_config()));
    let data: Vec<u8> = (0..3_000_000u32).map(|i| ((i * 31) >> 3) as u8).collect();
    // Interleave writes and reads so neither side's socket buffer fills.
    let mut back = Vec::new();
    for chunk in data.chunks(20_000) {
        back.extend(roundtrip(&mut client, chunk).unwrap());
    }
    assert!(back == data);
    finish(client);
    reports.recv().unwrap().unwrap().outcome.unwrap();
}

#[test]
fn resumption() {
    let ca = Ca::new("resume ca");
    let (addr, reports) = serve(ca.server_config(), 3);
    let cfg = Arc::new(ca.client_config());
    for i in 0..3 {
        let mut client = connect(addr, &cfg);
        assert_eq!(roundtrip(&mut client, b"hi").unwrap(), b"hi");
        let expect = if i == 0 {
            HandshakeKind::Full
        } else {
            HandshakeKind::Resumed
        };
        assert_eq!(client.conn.handshake_kind(), Some(expect));
        finish(client);
        let report = reports.recv().unwrap().unwrap();
        assert_eq!(report.info.resumed, i > 0);
        assert_eq!(report.early_data, None);
    }
}

#[test]
fn tickets_do_not_cross_servers_or_names() {
    let ca = Ca::new("isolation ca");
    let cred =
        || ca.server_credential(&["localhost", "other.test"], &rcgen::PKCS_ECDSA_P256_SHA256);
    let (addr_a, reports_a) = serve(ServerConfig::new(cred()).unwrap(), 2);
    let (addr_b, reports_b) = serve(ServerConfig::new(cred()).unwrap(), 1);
    let cfg = Arc::new(ca.client_config());

    let mut client = connect(addr_a, &cfg);
    roundtrip(&mut client, b"hi").unwrap();
    finish(client);
    assert!(!reports_a.recv().unwrap().unwrap().info.resumed);

    // rustls caches tickets per server name, so this offers A's ticket to
    // B, which has different ticket keys: it must fall back to a full
    // handshake rather than fail.
    let mut client = connect(addr_b, &cfg);
    roundtrip(&mut client, b"hi").unwrap();
    assert_eq!(client.conn.handshake_kind(), Some(HandshakeKind::Full));
    finish(client);
    assert!(!reports_b.recv().unwrap().unwrap().info.resumed);

    // A different SNI gets no resumption either (no ticket cached for it).
    let mut client = connect_as(addr_a, &cfg, "other.test");
    roundtrip(&mut client, b"hi").unwrap();
    finish(client);
    let report = reports_a.recv().unwrap().unwrap();
    assert!(!report.info.resumed);
    assert_eq!(report.info.server_name.as_deref(), Some("other.test"));
}

/// A transport that records what the client writes and can corrupt it.
struct Tap {
    inner: TcpStream,
    written: Arc<Mutex<Vec<u8>>>,
    corrupt: Arc<AtomicBool>,
}

impl Read for Tap {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for Tap {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written.lock().unwrap().extend_from_slice(buf);
        if self.corrupt.load(Ordering::SeqCst) {
            let mut bad = buf.to_vec();
            *bad.last_mut().unwrap() ^= 1;
            self.inner.write_all(&bad)?;
            return Ok(buf.len());
        }
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn connect_tapped(addr: SocketAddr, config: &Arc<ClientConfig>) -> Client<Tap> {
    let inner = TcpStream::connect(addr).unwrap();
    inner
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let tap = Tap {
        inner,
        written: Arc::default(),
        corrupt: Arc::default(),
    };
    let name = ServerName::try_from("localhost").unwrap();
    StreamOwned::new(ClientConnection::new(config.clone(), name).unwrap(), tap)
}

#[test]
fn early_data_accepted_once_and_replay_rejected() {
    let ca = Ca::new("0rtt ca");
    let (addr, reports) = serve(ca.server_config().with_early_data(4096), 3);
    let mut cfg = ca.client_config();
    cfg.enable_early_data = true;
    let cfg = Arc::new(cfg);

    let mut client = connect(addr, &cfg);
    roundtrip(&mut client, b"prime the ticket cache").unwrap();
    finish(client);
    assert_eq!(reports.recv().unwrap().unwrap().early_data, None);

    let mut client = connect_tapped(addr, &cfg);
    client
        .conn
        .early_data()
        .expect("ticket allows early data")
        .write_all(b"GET /idempotent")
        .unwrap();
    assert_eq!(roundtrip(&mut client, b"1-rtt").unwrap(), b"1-rtt");
    assert!(client.conn.is_early_data_accepted());
    let transcript = client.sock.written.lock().unwrap().clone();
    finish(client);
    let report = reports.recv().unwrap().unwrap();
    assert!(report.info.resumed);
    assert_eq!(report.early_data.as_deref(), Some(&b"GET /idempotent"[..]));

    // An attacker replays the client's entire byte stream. The ticket has
    // already carried early data, so 0-RTT must be refused; the replayed
    // records are skipped and the handshake cannot complete.
    let mut replay = TcpStream::connect(addr).unwrap();
    replay.write_all(&transcript).unwrap();
    replay.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(reports.recv().unwrap().is_err());
}

#[test]
fn early_data_rejected_when_disabled_or_after_retry() {
    let ca = Ca::new("0rtt reject ca");
    let mut cfg = ca.client_config();
    cfg.enable_early_data = true;
    let cfg = Arc::new(cfg);

    // The server stops accepting early data between the two connections
    // (same ticket keys): it must skip the client's 0-RTT records.
    let ticketer = ca.server_config().ticketer.unwrap();
    let mut on = ca.server_config().with_early_data(4096);
    on.ticketer = Some(ticketer.clone());
    let mut off = ca.server_config();
    off.ticketer = Some(ticketer.clone());
    // Third server: accepts early data, but only speaks a group the client
    // has no share for. The HelloRetryRequest voids 0-RTT, and the early
    // records sent before it must be skipped.
    let mut hrr = ca.server_config().with_early_data(4096);
    hrr.ticketer = Some(ticketer);
    hrr.groups = vec![NamedGroup::X25519];

    let (addr_on, reports_on) = serve(on, 2);
    for (server, expect_retry) in [(off, false), (hrr, true)] {
        let mut client = connect(addr_on, &cfg);
        roundtrip(&mut client, b"prime").unwrap();
        finish(client);
        let primed = reports_on.recv().unwrap().unwrap();
        assert_ne!(primed.info.group, NamedGroup::X25519, "test premise");

        let (addr, reports) = serve(server, 1);
        let mut client = connect(addr, &cfg);
        client
            .conn
            .early_data()
            .expect("ticket allows early data")
            .write_all(&[b'e'; 3000])
            .unwrap();
        assert_eq!(roundtrip(&mut client, b"1-rtt").unwrap(), b"1-rtt");
        assert!(
            !client.conn.is_early_data_accepted(),
            "retry={expect_retry}"
        );
        finish(client);
        let report = reports.recv().unwrap().unwrap();
        assert!(report.info.resumed);
        assert_eq!(report.info.retried, expect_retry);
        assert_eq!(report.early_data, None);
    }
}

#[test]
fn client_authentication() {
    let ca = Ca::new("server ca");
    let client_ca = Ca::new("client ca");
    let rogue_ca = Ca::new("rogue ca");
    let verifier = || Arc::new(ClientCertVerifier::new(vec![client_ca.der()]).unwrap());
    let with_cert = |issuer: &Ca, alg| {
        let key = KeyPair::generate_for(alg).unwrap();
        let (cert, pkcs8) = issuer.issue(&["client.test"], &key, true);
        let cfg = ca
            .client_builder(provider::default_provider())
            .with_client_auth_cert(
                vec![CertificateDer::from(cert.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
            )
            .unwrap();
        (Arc::new(cfg), cert)
    };

    let required = ca
        .server_config()
        .with_client_auth(ClientAuth::Required(verifier()));
    let (addr, reports) = serve(required, 6);

    // Valid certificates of each key type; the second connection resumes
    // and must still report the original client identity.
    for alg in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ED25519] {
        let (cfg, cert) = with_cert(&client_ca, alg);
        for resumed in [false, true] {
            let mut client = connect(addr, &cfg);
            roundtrip(&mut client, b"hi").unwrap();
            finish(client);
            let report = reports.recv().unwrap().unwrap();
            assert_eq!(report.info.resumed, resumed);
            assert_eq!(report.info.peer_certificates, vec![cert.clone()]);
        }
    }

    // No certificate at all.
    let err = roundtrip(&mut connect(addr, &Arc::new(ca.client_config())), b"x").unwrap_err();
    assert_eq!(
        peer_alert(&err),
        Some(rustls::AlertDescription::CertificateRequired)
    );
    assert!(matches!(
        reports.recv().unwrap(),
        Err(Error::Protocol {
            alert: AlertDescription::CertificateRequired,
            ..
        })
    ));

    // A certificate from a CA the server does not trust.
    let (cfg, _) = with_cert(&rogue_ca, &rcgen::PKCS_ECDSA_P256_SHA256);
    let err = roundtrip(&mut connect(addr, &cfg), b"x").unwrap_err();
    assert_eq!(peer_alert(&err), Some(rustls::AlertDescription::UnknownCA));
    assert!(reports.recv().unwrap().is_err());

    // Optional: anonymous clients get in, bad certificates still do not.
    let optional = ca
        .server_config()
        .with_client_auth(ClientAuth::Optional(verifier()));
    let (addr, reports) = serve(optional, 3);
    let mut client = connect(addr, &Arc::new(ca.client_config()));
    roundtrip(&mut client, b"hi").unwrap();
    finish(client);
    assert!(reports
        .recv()
        .unwrap()
        .unwrap()
        .info
        .peer_certificates
        .is_empty());

    let (cfg, cert) = with_cert(&client_ca, &rcgen::PKCS_ECDSA_P384_SHA384);
    let mut client = connect(addr, &cfg);
    roundtrip(&mut client, b"hi").unwrap();
    finish(client);
    assert_eq!(
        reports.recv().unwrap().unwrap().info.peer_certificates,
        vec![cert]
    );

    let (cfg, _) = with_cert(&rogue_ca, &rcgen::PKCS_ECDSA_P256_SHA256);
    assert!(roundtrip(&mut connect(addr, &cfg), b"x").is_err());
    assert!(reports.recv().unwrap().is_err());
}

#[test]
fn server_cert_must_not_pass_as_client_cert() {
    // A serverAuth-only certificate from the trusted CA is not a client
    // certificate (EKU check).
    let ca = Ca::new("eku ca");
    let verifier = Arc::new(ClientCertVerifier::new(vec![ca.der()]).unwrap());
    let (addr, reports) = serve(
        ca.server_config()
            .with_client_auth(ClientAuth::Required(verifier)),
        1,
    );
    let key = KeyPair::generate().unwrap();
    let (cert, pkcs8) = ca.issue(&["client.test"], &key, false);
    let cfg = ca
        .client_builder(provider::default_provider())
        .with_client_auth_cert(
            vec![CertificateDer::from(cert)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
        )
        .unwrap();
    assert!(roundtrip(&mut connect(addr, &Arc::new(cfg)), b"x").is_err());
    assert!(matches!(
        reports.recv().unwrap(),
        Err(Error::Protocol {
            alert: AlertDescription::BadCertificate,
            ..
        })
    ));
}

#[test]
fn alpn() {
    let ca = Ca::new("alpn ca");
    let (addr, reports) = serve(ca.server_config().with_alpn(["h2", "http/1.1"]), 3);
    let client = |protos: &[&str]| {
        let mut cfg = ca.client_config();
        cfg.alpn_protocols = protos.iter().map(|p| p.as_bytes().to_vec()).collect();
        Arc::new(cfg)
    };

    // Server preference wins.
    let mut c = connect(addr, &client(&["http/1.1", "h2"]));
    roundtrip(&mut c, b"hi").unwrap();
    assert_eq!(c.conn.alpn_protocol(), Some(&b"h2"[..]));
    finish(c);
    assert_eq!(
        reports.recv().unwrap().unwrap().info.alpn.as_deref(),
        Some(&b"h2"[..])
    );

    // Client without ALPN is fine.
    let mut c = connect(addr, &client(&[]));
    roundtrip(&mut c, b"hi").unwrap();
    assert_eq!(c.conn.alpn_protocol(), None);
    finish(c);
    assert_eq!(reports.recv().unwrap().unwrap().info.alpn, None);

    // No overlap is fatal.
    let err = roundtrip(&mut connect(addr, &client(&["spdy/3"])), b"x").unwrap_err();
    assert_eq!(
        peer_alert(&err),
        Some(rustls::AlertDescription::NoApplicationProtocol)
    );
    assert!(reports.recv().unwrap().is_err());
}

#[test]
fn key_update_both_directions() {
    let ca = Ca::new("rekey ca");
    let (addr, reports) = serve(ca.server_config(), 1);
    let mut client = connect(addr, &Arc::new(ca.client_config()));
    assert_eq!(roundtrip(&mut client, b"before").unwrap(), b"before");
    for round in 0..3 {
        // Client rotates its sending keys.
        client.conn.refresh_traffic_keys().unwrap();
        assert_eq!(
            roundtrip(&mut client, b"client rekeyed").unwrap(),
            b"client rekeyed"
        );
        // Server rotates and asks the client to follow.
        client.write_all(b"rekey").unwrap();
        let mut ack = [0u8; 7];
        client.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, b"rekeyed", "round {round}");
        assert_eq!(roundtrip(&mut client, b"after").unwrap(), b"after");
    }
    finish(client);
    reports.recv().unwrap().unwrap().outcome.unwrap();
}

#[test]
fn exporter_matches() {
    let ca = Ca::new("exporter ca");
    let (addr, reports) = serve(ca.server_config(), 1);
    let mut client = connect(addr, &Arc::new(ca.client_config()));
    let theirs = roundtrip(&mut client, b"export").unwrap();
    let mut theirs40 = theirs;
    let mut rest = [0u8; 34];
    client.read_exact(&mut rest).unwrap();
    theirs40.extend_from_slice(&rest);
    let ours = client
        .conn
        .export_keying_material([0u8; 40], b"EXPERIMENTAL test", Some(b"ctx"))
        .unwrap();
    assert_eq!(theirs40, ours);
    finish(client);
    reports.recv().unwrap().unwrap().outcome.unwrap();
}

#[test]
fn credential_selection_by_sni_and_key_type() {
    let ca = Ca::new("sni ca");
    let a = ca
        .server_credential(&["a.test"], &rcgen::PKCS_ECDSA_P256_SHA256)
        .for_names(["a.test"]);
    let b = ca
        .server_credential(&["b.test", "x.b.test"], &rcgen::PKCS_ED25519)
        .for_names(["b.test", "*.b.test"]);
    let (addr, reports) = serve(ServerConfig::new(a).unwrap().add_credential(b), 4);
    let cfg = Arc::new(ca.client_config());
    // rustls verifies the certificate against the name, so success proves
    // the right credential was served.
    for name in ["a.test", "b.test", "x.b.test"] {
        let mut client = connect_as(addr, &cfg, name);
        roundtrip(&mut client, b"hi").unwrap();
        finish(client);
        reports.recv().unwrap().unwrap();
    }
    let err = roundtrip(&mut connect_as(addr, &cfg, "c.test"), b"x").unwrap_err();
    assert_eq!(
        peer_alert(&err),
        Some(rustls::AlertDescription::UnrecognisedName)
    );
    assert!(reports.recv().unwrap().is_err());
}

fn openssl(args: &[&str]) -> Option<String> {
    let out = Command::new("openssl").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap())
}

#[test]
fn pem_key_formats_and_rsa() {
    let Some(rsa_pkcs8) = openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
    ]) else {
        eprintln!("openssl not available; skipping");
        return;
    };
    let dir = std::env::temp_dir().join(format!("tls13-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, content: &str| {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_string()
    };
    let rsa_pkcs1 = openssl(&["rsa", "-in", &file("rsa.pem", &rsa_pkcs8), "-traditional"]).unwrap();
    let ec_sec1 = openssl(&["ecparam", "-name", "secp384r1", "-genkey", "-noout"]).unwrap();
    let ec_pkcs8 = openssl(&[
        "pkcs8",
        "-topk8",
        "-nocrypt",
        "-in",
        &file("ec.pem", &ec_sec1),
    ])
    .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(rsa_pkcs1.contains("BEGIN RSA PRIVATE KEY"));
    assert!(ec_sec1.contains("BEGIN EC PRIVATE KEY"));

    let ca = Ca::new("pem ca");
    let pem = |der: &[u8]| {
        // A tiny PEM encoder for the certificate chain.
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for c in der.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                b64.push(if i <= c.len() {
                    T[(n >> (18 - 6 * i) & 63) as usize] as char
                } else {
                    '='
                });
            }
        }
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|l| std::str::from_utf8(l).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    };
    let cases = [
        (&rsa_pkcs8, &rsa_pkcs1, &rcgen::PKCS_RSA_SHA256),
        (&ec_pkcs8, &ec_sec1, &rcgen::PKCS_ECDSA_P384_SHA384),
    ];
    let (mut servers, mut wrong_keys) = (Vec::new(), Vec::new());
    for (pkcs8, legacy, alg) in cases {
        let key = KeyPair::from_pkcs8_pem_and_sign_algo(pkcs8, alg).unwrap();
        let (cert, _) = ca.issue(&["localhost"], &key, false);
        let chain = pem(&cert) + &pem(&ca.der());
        // Both encodings of the same key load and match the certificate.
        servers.push(CertifiedKey::from_pem(&chain, pkcs8).unwrap());
        servers.push(CertifiedKey::from_pem(&chain, legacy).unwrap());
        wrong_keys.push(chain);
    }
    // A key that does not belong to the certificate is refused up front.
    assert!(matches!(
        CertifiedKey::from_pem(&wrong_keys[0], &ec_pkcs8),
        Err(Error::Config(_))
    ));

    let cfg = Arc::new(ca.client_config());
    for credential in servers {
        let (addr, reports) = serve(ServerConfig::new(credential).unwrap(), 1);
        let mut client = connect(addr, &cfg);
        roundtrip(&mut client, b"hi").unwrap();
        finish(client);
        reports.recv().unwrap().unwrap().outcome.unwrap();
    }
}

#[test]
fn tampered_record_is_fatal() {
    let ca = Ca::new("tamper ca");
    let (addr, reports) = serve(ca.server_config(), 1);
    let mut client = connect_tapped(addr, &Arc::new(ca.client_config()));
    assert_eq!(roundtrip(&mut client, b"intact").unwrap(), b"intact");
    client.sock.corrupt.store(true, Ordering::SeqCst);
    let err = roundtrip(&mut client, b"corrupted").unwrap_err();
    assert_eq!(
        peer_alert(&err),
        Some(rustls::AlertDescription::BadRecordMac)
    );
    let outcome = reports.recv().unwrap().unwrap().outcome;
    assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[test]
fn truncation_is_detected() {
    let ca = Ca::new("truncation ca");
    let (addr, reports) = serve(ca.server_config(), 1);
    let mut client = connect(addr, &Arc::new(ca.client_config()));
    roundtrip(&mut client, b"hi").unwrap();
    // Drop the TCP connection without close_notify.
    client.sock.shutdown(std::net::Shutdown::Both).unwrap();
    let outcome = reports.recv().unwrap().unwrap().outcome;
    assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}

// ----------------------------------------------- raw-socket protocol tests

/// Send raw bytes, then return the alert the server answers with.
fn raw_exchange(config: ServerConfig, bytes: &[u8]) -> (Option<(u8, u8)>, Result<Report, Error>) {
    let (addr, reports) = serve(config, 1);
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.write_all(bytes).unwrap();
    let mut reply = Vec::new();
    let _ = tcp.read_to_end(&mut reply);
    let alert = match reply[..] {
        [21, 3, 3, 0, 2, level, desc] => Some((level, desc)),
        _ => None,
    };
    (alert, reports.recv().unwrap())
}

fn record(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut r = vec![typ, 3, 1];
    r.extend_from_slice(&(body.len() as u16).to_be_bytes());
    r.extend_from_slice(body);
    r
}

struct Hello {
    version: u16,
    compression: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    /// A minimal, valid TLS 1.3 ClientHello offering X25519.
    fn valid() -> Self {
        Hello {
            version: 0x0303,
            compression: vec![0],
            extensions: vec![
                (43, vec![2, 3, 4]),
                (10, vec![0, 2, 0, 29]),
                (13, vec![0, 2, 4, 3]),
                (51, [&[0, 36, 0, 29, 0, 32][..], &[9u8; 32]].concat()),
            ],
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut body = self.version.to_be_bytes().to_vec();
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.push(self.compression.len() as u8);
        body.extend_from_slice(&self.compression);
        let mut exts = Vec::new();
        for (typ, data) in &self.extensions {
            exts.extend_from_slice(&typ.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut msg = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        msg.extend_from_slice(&body);
        msg
    }
}

fn expect_alert(hello_or_bytes: Vec<u8>, alert: AlertDescription) {
    let ca = Ca::new("raw ca");
    let (wire, result) = raw_exchange(ca.server_config(), &hello_or_bytes);
    assert_eq!(wire, Some((2, alert as u8)), "alert on the wire");
    match result {
        Err(Error::Protocol { alert: a, .. }) => assert_eq!(a, alert),
        other => panic!("expected {alert:?}, got {:?}", other.map(|_| ()).err()),
    }
}

#[test]
fn valid_raw_hello_gets_server_hello() {
    // Sanity-check the hand-built hello, so the negative tests below fail
    // for the reason they claim.
    let ca = Ca::new("raw ca");
    let (addr, _reports) = serve(ca.server_config(), 1);
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.write_all(&record(22, &Hello::valid().encode()))
        .unwrap();
    let mut head = [0u8; 6];
    tcp.read_exact(&mut head).unwrap();
    assert_eq!(
        (head[0], head[5]),
        (22, 2),
        "handshake record carrying ServerHello"
    );
}

#[test]
fn malformed_hellos_get_the_right_alert() {
    use AlertDescription::*;
    let hello = |f: fn(&mut Hello)| {
        let mut h = Hello::valid();
        f(&mut h);
        record(22, &h.encode())
    };
    // Not TLS at all.
    expect_alert(b"GET / HTTP/1.1\r\n\r\n".to_vec(), UnexpectedMessage);
    // TLS 1.2-only client: no supported_versions.
    expect_alert(hello(|h| h.extensions.remove(0).1.clear()), ProtocolVersion);
    // supported_versions without 1.3.
    expect_alert(
        hello(|h| h.extensions[0].1 = vec![2, 3, 3]),
        ProtocolVersion,
    );
    expect_alert(hello(|h| h.version = 0x0302), IllegalParameter);
    expect_alert(hello(|h| h.compression = vec![1, 0]), IllegalParameter);
    // Duplicate extension.
    expect_alert(
        hello(|h| h.extensions.push((10, vec![0, 2, 0, 29]))),
        IllegalParameter,
    );
    expect_alert(hello(|h| drop(h.extensions.remove(1))), MissingExtension); // supported_groups
    expect_alert(hello(|h| drop(h.extensions.remove(2))), MissingExtension); // signature_algorithms
    expect_alert(hello(|h| drop(h.extensions.remove(3))), MissingExtension); // key_share
                                                                             // Truncated extension body.
    expect_alert(
        hello(|h| h.extensions[1].1 = vec![0, 4, 0, 29]),
        DecodeError,
    );
    // X25519 share of the wrong length.
    expect_alert(
        hello(|h| h.extensions[3].1 = vec![0, 6, 0, 29, 0, 2, 1, 1]),
        IllegalParameter,
    );
    // Low-order X25519 point: the shared secret would be all zero.
    expect_alert(
        hello(|h| h.extensions[3].1 = [&[0, 36, 0, 29, 0, 32][..], &[0u8; 32]].concat()),
        IllegalParameter,
    );
    // P-256 point not on the curve.
    expect_alert(
        hello(|h| {
            h.extensions[1].1 = vec![0, 2, 0, 23];
            h.extensions[3].1 = [&[0, 69, 0, 23, 0, 65, 4][..], &[1u8; 64]].concat();
        }),
        IllegalParameter,
    );
    // Key share for a group that was not advertised.
    expect_alert(
        hello(|h| h.extensions[1].1 = vec![0, 2, 0, 23]),
        IllegalParameter,
    );
    // pre_shared_key not last.
    expect_alert(
        hello(|h| {
            let mut psk = vec![0, 6, 0, 0, 0, 0, 0, 0];
            psk[1] = 7;
            psk.splice(2..4, [0, 1, 0x61]);
            psk.extend_from_slice(&[0, 33, 32]);
            psk.extend_from_slice(&[0u8; 32]);
            h.extensions.insert(0, (41, psk));
            h.extensions.insert(0, (45, vec![1, 1]));
        }),
        IllegalParameter,
    );
    // early_data without a PSK.
    expect_alert(hello(|h| h.extensions.push((42, vec![]))), IllegalParameter);
    // Server only does certificate auth with schemes it has a key for.
    expect_alert(
        hello(|h| h.extensions[2].1 = vec![0, 2, 8, 7]),
        HandshakeFailure,
    );
    // Oversized record.
    expect_alert(
        [&[22, 3, 1, 0x40, 0x01][..], &[0u8; 0x4001]].concat(),
        RecordOverflow,
    );
    // ChangeCipherSpec before any ClientHello.
    expect_alert(record(20, &[1]), UnexpectedMessage);
    // Application data in the clear.
    expect_alert(record(23, b"hello"), UnexpectedMessage);
    // Wrong first handshake message (a Finished).
    expect_alert(record(22, &[20, 0, 0, 1, 0]), UnexpectedMessage);
    // Handshake message larger than the configured maximum.
    expect_alert(record(22, &[1, 0xff, 0xff, 0xff]), DecodeError);
}

#[test]
fn unknown_psk_falls_back_and_fragmented_hello_works() {
    // A ClientHello with a garbage ticket (and a syntactically valid
    // binder), split across three records with a ChangeCipherSpec after it:
    // the server must ignore the PSK and answer with a full handshake.
    let mut h = Hello::valid();
    h.extensions.push((45, vec![1, 1]));
    let mut psk = vec![0, 46];
    psk.extend_from_slice(&[0, 40]);
    psk.extend_from_slice(&[0xab; 40]);
    psk.extend_from_slice(&[0, 0, 0, 0]);
    psk.extend_from_slice(&[0, 33, 32]);
    psk.extend_from_slice(&[0u8; 32]);
    h.extensions.push((41, psk));
    let msg = h.encode();
    let mut wire = Vec::new();
    for part in [&msg[..1], &msg[1..50], &msg[50..]] {
        wire.extend(record(22, part));
    }
    wire.extend(record(20, &[1]));

    let ca = Ca::new("raw ca");
    let (addr, _reports) = serve(ca.server_config(), 1);
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.write_all(&wire).unwrap();
    let mut head = [0u8; 5];
    tcp.read_exact(&mut head).unwrap();
    assert_eq!(head[0], 22);
    let mut sh = vec![0u8; u16::from_be_bytes([head[3], head[4]]) as usize];
    tcp.read_exact(&mut sh).unwrap();
    assert_eq!(sh[0], 2, "ServerHello");
    // No pre_shared_key extension (type 41) was selected: the extensions
    // are supported_versions and key_share only.
    let exts = &sh[4 + 2 + 32 + 1 + 2 + 1 + 2..];
    assert_eq!(&exts[..2], &[0, 43]);
    assert_eq!(&exts[6..8], &[0, 51]);
    assert_eq!(exts.len(), 6 + 4 + 36);
}
