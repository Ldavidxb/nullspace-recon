//! The server handshake (RFC 8446 §2, §4) and the established stream.

use std::io::{self, Read, Write};

use crate::config::{ClientAuth, ServerConfig};
use crate::crypto::{
    derive_secret, expand_label, finished_mac, finished_verify, hkdf_extract, random_bytes,
    CipherSuite, RecordKeys, Secret, Transcript,
};
use crate::error::{AlertDescription, Error, Result};
use crate::kx::NamedGroup;
use crate::messages::{self as msg, ClientHello, EncryptedExtensions, HelloKind};
use crate::record::{
    Conn, Msg, CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, MAX_PLAINTEXT,
};
use crate::sign::{verify_content, CertifiedKey, SignatureScheme};
use crate::ticket::{now_ms, SessionState};

/// PSK identities examined per ClientHello; each costs an AEAD open.
const MAX_PSK_IDENTITIES: usize = 4;
/// Tolerated skew between the client's and our view of a ticket's age
/// before 0-RTT is refused (RFC 8446 §8.3).
const EARLY_DATA_AGE_WINDOW_MS: u64 = 10_000;

/// Facts about an established connection.
#[derive(Clone, Debug)]
pub struct ConnectionInfo {
    pub cipher_suite: CipherSuite,
    pub group: NamedGroup,
    /// The negotiated ALPN protocol, if any.
    pub alpn: Option<Vec<u8>>,
    /// The SNI host name the client sent (lowercased), if any.
    pub server_name: Option<String>,
    /// Whether the handshake resumed a session from a ticket.
    pub resumed: bool,
    /// Whether a HelloRetryRequest round trip was needed.
    pub retried: bool,
    /// The validated client certificate chain (leaf first, DER). On a
    /// resumed session this is the chain from the original handshake.
    pub peer_certificates: Vec<Vec<u8>>,
}

struct Established {
    info: ConnectionInfo,
    early_data: Option<Vec<u8>>,
    client_secret: Secret,
    server_secret: Secret,
    exporter_secret: Secret,
}

fn expect_handshake<S: Read + Write>(conn: &mut Conn<S>, want: u8) -> Result<Vec<u8>> {
    match conn.next_msg()? {
        Msg::Handshake(typ, raw) if typ == want => Ok(raw),
        Msg::Handshake(typ, _) => Err(Error::unexpected(format!(
            "expected handshake message {want}, got {typ}"
        ))),
        Msg::AppData(_) => Err(Error::unexpected("application data during the handshake")),
        Msg::CloseNotify => Err(Error::PeerAlert(AlertDescription::CloseNotify)),
    }
}

fn select_suite(cfg: &ServerConfig, ch: &ClientHello) -> Result<CipherSuite> {
    cfg.cipher_suites
        .iter()
        .copied()
        .find(|s| ch.cipher_suites.contains(&s.id()))
        .ok_or_else(|| {
            Error::proto(
                AlertDescription::HandshakeFailure,
                "no cipher suite in common",
            )
        })
}

enum GroupChoice {
    Share(NamedGroup, Vec<u8>),
    Retry(NamedGroup),
}

fn select_group(cfg: &ServerConfig, ch: &ClientHello) -> Result<GroupChoice> {
    let missing = |what| Error::proto(AlertDescription::MissingExtension, what);
    let groups = ch
        .groups
        .as_ref()
        .ok_or_else(|| missing("supported_groups is required"))?;
    let shares = ch
        .key_shares
        .as_ref()
        .ok_or_else(|| missing("key_share is required"))?;
    if shares.iter().any(|(g, _)| !groups.contains(g)) {
        return Err(Error::illegal(
            "key_share for a group not in supported_groups",
        ));
    }
    let mutual: Vec<NamedGroup> = cfg
        .groups
        .iter()
        .copied()
        .filter(|g| groups.contains(&g.id()))
        .collect();
    for g in &mutual {
        if let Some((_, share)) = shares.iter().find(|(id, _)| *id == g.id()) {
            return Ok(GroupChoice::Share(*g, share.clone()));
        }
    }
    mutual
        .first()
        .map(|g| GroupChoice::Retry(*g))
        .ok_or_else(|| {
            Error::proto(
                AlertDescription::HandshakeFailure,
                "no key exchange group in common",
            )
        })
}

fn select_alpn(cfg: &ServerConfig, ch: &ClientHello) -> Result<Option<Vec<u8>>> {
    let Some(offered) = &ch.alpn else {
        return Ok(None);
    };
    if cfg.alpn_protocols.is_empty() {
        return Ok(None);
    }
    cfg.alpn_protocols
        .iter()
        .find(|p| offered.contains(p))
        .cloned()
        .map(Some)
        .ok_or_else(|| {
            Error::proto(
                AlertDescription::NoApplicationProtocol,
                "no ALPN protocol in common",
            )
        })
}

/// Pick the credential and signature scheme for certificate authentication.
/// Returns `(credential, scheme, matched_by_name)`.
fn select_credential<'a>(
    cfg: &'a ServerConfig,
    ch: &ClientHello,
) -> Result<(&'a CertifiedKey, SignatureScheme, bool)> {
    let sig_algs = ch.sig_algs.as_ref().ok_or_else(|| {
        Error::proto(
            AlertDescription::MissingExtension,
            "signature_algorithms is required for certificate authentication",
        )
    })?;
    let sni = ch.server_name.as_deref();
    let named = cfg
        .certs
        .iter()
        .filter(|c| sni.is_some_and(|n| c.matches_name(n)))
        .map(|c| (c, true));
    let fallback = cfg
        .certs
        .iter()
        .filter(|c| c.names.is_empty())
        .map(|c| (c, false));
    let mut any = false;
    for (cert, by_name) in named.chain(fallback) {
        any = true;
        if let Some(scheme) = cert
            .key
            .schemes()
            .iter()
            .find(|s| sig_algs.contains(&s.id()))
        {
            return Ok((cert, *scheme, by_name));
        }
    }
    Err(if any {
        Error::proto(
            AlertDescription::HandshakeFailure,
            "no signature scheme in common",
        )
    } else {
        Error::proto(
            AlertDescription::UnrecognizedName,
            "no certificate for the requested server name",
        )
    })
}

struct Resumption {
    index: u16,
    state: SessionState,
    early_secret: Secret,
}

/// Find the first offered PSK that is one of our live tickets and verify
/// its binder against `transcript ‖ truncated ClientHello` (§4.2.11.2).
fn try_resume(
    cfg: &ServerConfig,
    ch: &ClientHello,
    raw: &[u8],
    transcript: &Transcript,
    suite: CipherSuite,
) -> Result<Option<Resumption>> {
    let (Some(offer), Some(ticketer)) = (&ch.psk, &cfg.ticketer) else {
        return Ok(None);
    };
    // Only (EC)DHE PSKs: resumption keeps forward secrecy.
    if !ch
        .psk_modes
        .as_ref()
        .is_some_and(|m| m.contains(&msg::PSK_DHE_KE))
    {
        return Ok(None);
    }
    let hash = suite.hash();
    for (index, (identity, _)) in offer.identities.iter().enumerate().take(MAX_PSK_IDENTITIES) {
        let Some(state) = ticketer.open(identity) else {
            continue;
        };
        let auth_ok = match cfg.client_auth {
            ClientAuth::Required(_) => !state.client_certs.is_empty(),
            _ => true,
        };
        if state.suite.hash() != hash || state.sni != ch.server_name || !auth_ok {
            continue;
        }
        let early_secret = hkdf_extract(hash, &vec![0u8; hash.len()], &state.psk);
        let binder_key = derive_secret(hash, &early_secret, "res binder", &hash.hash(b""));
        let mut t = transcript.clone();
        t.update(&raw[..offer.truncated_len]);
        if !finished_verify(hash, &binder_key, &t.hash(), &offer.binders[index]) {
            return Err(Error::proto(
                AlertDescription::DecryptError,
                "PSK binder verification failed",
            ));
        }
        return Ok(Some(Resumption {
            index: index as u16,
            state,
            early_secret,
        }));
    }
    Ok(None)
}

fn handshake<S: Read + Write>(conn: &mut Conn<S>, cfg: &ServerConfig) -> Result<Established> {
    cfg.validate()?;

    // ---- ClientHello, and possibly HelloRetryRequest + second ClientHello.
    let mut raw = expect_handshake(conn, msg::HS_CLIENT_HELLO)?;
    conn.ccs_allowed = true;
    let mut ch = ClientHello::parse(&raw)?;
    let suite = select_suite(cfg, &ch)?;
    let hash = suite.hash();
    let mut transcript = Transcript::new(hash);
    let early_skip = (cfg.max_early_data_size as usize).max(MAX_PLAINTEXT);
    let mut retried = false;
    let mut ccs_sent = false;

    let (group, client_share) = match select_group(cfg, &ch)? {
        GroupChoice::Share(group, share) => (group, share),
        GroupChoice::Retry(group) => {
            retried = true;
            transcript.update(&raw);
            transcript.rollup_for_hrr();
            let hrr = msg::server_hello(HelloKind::Retry, &ch.session_id, suite.id(), group.id());
            transcript.update(&hrr);
            conn.write_record(CT_HANDSHAKE, &hrr)?;
            if !ch.session_id.is_empty() {
                conn.write_record(CT_CHANGE_CIPHER_SPEC, &[1])?;
                ccs_sent = true;
            }
            conn.flush()?;
            if ch.early_data {
                conn.skip_budget = early_skip;
            }
            raw = expect_handshake(conn, msg::HS_CLIENT_HELLO)?;
            conn.skip_budget = 0;
            let ch2 = ClientHello::parse(&raw)?;
            // The second hello must be the first one, updated only as the
            // retry demanded (§4.1.2).
            if ch2.random != ch.random
                || ch2.session_id != ch.session_id
                || ch2.cipher_suites != ch.cipher_suites
                || ch2.server_name != ch.server_name
                || ch2.alpn != ch.alpn
            {
                return Err(Error::illegal("second ClientHello differs from the first"));
            }
            if ch2.early_data {
                return Err(Error::illegal("early_data in second ClientHello"));
            }
            let share = match ch2.key_shares.as_deref() {
                Some([(g, share)]) if *g == group.id() => share.clone(),
                _ => {
                    return Err(Error::illegal(
                        "second ClientHello must carry exactly the requested key share",
                    ))
                }
            };
            ch = ch2;
            (group, share)
        }
    };

    // ---- Negotiation.
    let alpn = select_alpn(cfg, &ch)?;
    let resumption = try_resume(cfg, &ch, &raw, &transcript, suite)?;
    let credential = match resumption {
        Some(_) => None,
        None => Some(select_credential(cfg, &ch)?),
    };

    // 0-RTT is accepted only for the first PSK, with an identical suite and
    // ALPN, a fresh ticket age, and a ticket that has not carried early
    // data before (§4.2.10, §8).
    let mut early = false;
    if let (true, false, Some(res), Some(ticketer), Some(offer)) =
        (ch.early_data, retried, &resumption, &cfg.ticketer, &ch.psk)
    {
        let st = &res.state;
        let client_age = offer.identities[0].1.wrapping_sub(st.age_add) as u64;
        let server_age = now_ms().saturating_sub(st.issued_ms);
        early = res.index == 0
            && cfg.max_early_data_size > 0
            && st.max_early_data > 0
            && st.suite == suite
            && st.alpn == alpn
            && client_age.abs_diff(server_age) <= EARLY_DATA_AGE_WINDOW_MS
            && ticketer.claim_early_data(&offer.identities[0].0);
    }

    // ---- ServerHello and the handshake secrets (§7.1).
    let (server_share, shared) = group.exchange(&client_share)?;
    let mut random = [0u8; 32];
    random_bytes(&mut random)?;
    let zeros = vec![0u8; hash.len()];
    let empty_hash = hash.hash(b"");
    let early_secret = match &resumption {
        Some(res) => res.early_secret.clone(),
        None => hkdf_extract(hash, &zeros, &zeros),
    };
    transcript.update(&raw);
    let log = |label: &str, secret: &[u8]| {
        if let Some(kl) = &cfg.key_log {
            kl.log(label, &ch.random, secret);
        }
    };
    let client_early_secret = early.then(|| {
        let s = derive_secret(hash, &early_secret, "c e traffic", &transcript.hash());
        log("CLIENT_EARLY_TRAFFIC_SECRET", &s);
        s
    });

    let sh = msg::server_hello(
        HelloKind::Server {
            random,
            key_share: &server_share,
            selected_psk: resumption.as_ref().map(|r| r.index),
        },
        &ch.session_id,
        suite.id(),
        group.id(),
    );
    transcript.update(&sh);
    conn.write_record(CT_HANDSHAKE, &sh)?;
    if !ch.session_id.is_empty() && !ccs_sent {
        conn.write_record(CT_CHANGE_CIPHER_SPEC, &[1])?;
    }

    let derived = derive_secret(hash, &early_secret, "derived", &empty_hash);
    let handshake_secret = hkdf_extract(hash, &derived, &shared);
    let th = transcript.hash();
    let client_hs = derive_secret(hash, &handshake_secret, "c hs traffic", &th);
    let server_hs = derive_secret(hash, &handshake_secret, "s hs traffic", &th);
    log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", &client_hs);
    log("SERVER_HANDSHAKE_TRAFFIC_SECRET", &server_hs);

    conn.set_write_keys(RecordKeys::new(suite, &server_hs));
    match &client_early_secret {
        Some(s) => conn.set_read_keys(RecordKeys::new(suite, s))?,
        None => {
            conn.set_read_keys(RecordKeys::new(suite, &client_hs))?;
            if ch.early_data && !retried {
                conn.skip_budget = early_skip;
            }
        }
    }
    if let Some(limit) = ch.record_size_limit {
        // The limit counts the content type byte (RFC 8449 §4).
        conn.max_fragment = (limit as usize - 1).min(MAX_PLAINTEXT);
    }

    // ---- EncryptedExtensions .. Finished.
    let ee = msg::encrypted_extensions(&EncryptedExtensions {
        ack_server_name: credential.is_some_and(|(_, _, by_name)| by_name),
        alpn: alpn.as_deref(),
        early_data: early,
        record_size_limit: ch.record_size_limit.map(|_| MAX_PLAINTEXT as u16 + 1),
    });
    transcript.update(&ee);
    conn.write_record(CT_HANDSHAKE, &ee)?;

    let verifier = match (&cfg.client_auth, &credential) {
        // Certificate authentication never accompanies a PSK (§4.3.2).
        (ClientAuth::Optional(v) | ClientAuth::Required(v), Some(_)) => Some(v),
        _ => None,
    };
    if let Some((cert, scheme, _)) = credential {
        if verifier.is_some() {
            let schemes: Vec<u16> = SignatureScheme::VERIFIABLE.iter().map(|s| s.id()).collect();
            let cr = msg::certificate_request(&schemes);
            transcript.update(&cr);
            conn.write_record(CT_HANDSHAKE, &cr)?;
        }
        let ocsp = cert.ocsp.as_deref().filter(|_| ch.status_request);
        let certificate = msg::certificate(&cert.chain, ocsp);
        transcript.update(&certificate);
        conn.write_record(CT_HANDSHAKE, &certificate)?;

        let signature = cert
            .key
            .sign(scheme, &verify_content(false, &transcript.hash()))?;
        let cv = msg::certificate_verify(scheme.id(), &signature);
        transcript.update(&cv);
        conn.write_record(CT_HANDSHAKE, &cv)?;
    }

    let fin = msg::finished(&finished_mac(hash, &server_hs, &transcript.hash()));
    transcript.update(&fin);
    conn.write_record(CT_HANDSHAKE, &fin)?;
    conn.flush()?;

    // ---- Application secrets.
    let derived = derive_secret(hash, &handshake_secret, "derived", &empty_hash);
    let master_secret = hkdf_extract(hash, &derived, &zeros);
    let th = transcript.hash();
    let client_ap = derive_secret(hash, &master_secret, "c ap traffic", &th);
    let server_ap = derive_secret(hash, &master_secret, "s ap traffic", &th);
    let exporter_secret = derive_secret(hash, &master_secret, "exp master", &th);
    log("CLIENT_TRAFFIC_SECRET_0", &client_ap);
    log("SERVER_TRAFFIC_SECRET_0", &server_ap);
    log("EXPORTER_SECRET", &exporter_secret);
    conn.set_write_keys(RecordKeys::new(suite, &server_ap));

    // ---- Client's second flight.
    let mut early_data = None;
    if early {
        let mut buf = Vec::new();
        loop {
            match conn.next_msg()? {
                Msg::AppData(data) => {
                    if buf.len() + data.len() > cfg.max_early_data_size as usize {
                        return Err(Error::unexpected("early data exceeds max_early_data_size"));
                    }
                    buf.extend_from_slice(&data);
                }
                Msg::Handshake(msg::HS_END_OF_EARLY_DATA, eoed) => {
                    if eoed.len() != 4 {
                        return Err(Error::decode("EndOfEarlyData must be empty"));
                    }
                    transcript.update(&eoed);
                    break;
                }
                Msg::Handshake(..) => {
                    return Err(Error::unexpected("expected EndOfEarlyData"));
                }
                Msg::CloseNotify => return Err(Error::PeerAlert(AlertDescription::CloseNotify)),
            }
        }
        conn.set_read_keys(RecordKeys::new(suite, &client_hs))?;
        early_data = Some(buf);
    }

    let mut peer_certificates = match (&cfg.client_auth, &resumption) {
        (ClientAuth::None, _) | (_, None) => Vec::new(),
        (_, Some(res)) => res.state.client_certs.clone(),
    };
    if let Some(verifier) = verifier {
        let certificate = expect_handshake(conn, msg::HS_CERTIFICATE)?;
        let chain = msg::parse_certificate(&certificate[4..])?;
        transcript.update(&certificate);
        if chain.is_empty() {
            if matches!(cfg.client_auth, ClientAuth::Required(_)) {
                return Err(Error::proto(
                    AlertDescription::CertificateRequired,
                    "client did not present a certificate",
                ));
            }
        } else {
            let th = transcript.hash();
            let cv = expect_handshake(conn, msg::HS_CERTIFICATE_VERIFY)?;
            let (scheme, signature) = msg::parse_certificate_verify(&cv[4..])?;
            let scheme = SignatureScheme::from_id(scheme).ok_or_else(|| {
                Error::illegal("client signed with a scheme that was not offered")
            })?;
            verifier.verify(&chain, scheme, &verify_content(true, &th), signature)?;
            transcript.update(&cv);
            peer_certificates = chain;
        }
    }

    let th = transcript.hash();
    let client_fin = expect_handshake(conn, msg::HS_FINISHED)?;
    if !finished_verify(hash, &client_hs, &th, &client_fin[4..]) {
        return Err(Error::proto(
            AlertDescription::DecryptError,
            "client Finished verification failed",
        ));
    }
    transcript.update(&client_fin);
    conn.set_read_keys(RecordKeys::new(suite, &client_ap))?;
    conn.ccs_allowed = false;

    // ---- NewSessionTicket (§4.6.1).
    if let Some(ticketer) = &cfg.ticketer {
        let resumption_master =
            derive_secret(hash, &master_secret, "res master", &transcript.hash());
        for i in 0..cfg.tickets_per_handshake {
            let nonce = [i];
            let mut age_add = [0u8; 4];
            random_bytes(&mut age_add)?;
            let age_add = u32::from_be_bytes(age_add);
            let state = SessionState {
                suite,
                issued_ms: now_ms(),
                lifetime_secs: ticketer.lifetime_secs(),
                age_add,
                max_early_data: cfg.max_early_data_size,
                psk: expand_label(hash, &resumption_master, "resumption", &nonce, hash.len()),
                alpn: alpn.clone(),
                sni: ch.server_name.clone(),
                client_certs: peer_certificates.clone(),
            };
            let ticket = ticketer.seal(&state)?;
            if ticket.len() > u16::MAX as usize {
                break; // e.g. a huge client chain; resumption is optional
            }
            let nst = msg::new_session_ticket(
                state.lifetime_secs,
                age_add,
                &nonce,
                &ticket,
                state.max_early_data,
            );
            conn.write_record(CT_HANDSHAKE, &nst)?;
        }
        conn.flush()?;
    }

    Ok(Established {
        info: ConnectionInfo {
            cipher_suite: suite,
            group,
            alpn,
            server_name: ch.server_name,
            resumed: resumption.is_some(),
            retried,
            peer_certificates,
        },
        early_data,
        client_secret: client_ap,
        server_secret: server_ap,
        exporter_secret,
    })
}

/// An established TLS 1.3 connection. Implements [`Read`] and [`Write`]
/// over the plaintext.
///
/// The stream is blocking: `S` must be a blocking transport. Set socket
/// timeouts on `S` before calling [`TlsStream::accept`] to bound the
/// handshake against stalled peers.
pub struct TlsStream<S> {
    conn: Conn<S>,
    info: ConnectionInfo,
    early_data: Option<Vec<u8>>,
    client_secret: Secret,
    server_secret: Secret,
    exporter_secret: Secret,
    plain: Vec<u8>,
    plain_pos: usize,
    peer_closed: bool,
    close_sent: bool,
    key_update_owed: bool,
    failed: bool,
}

impl<S: Read + Write> TlsStream<S> {
    /// Run the server handshake on `io`. On protocol errors the appropriate
    /// fatal alert is sent to the client before returning.
    pub fn accept(config: &ServerConfig, io: S) -> Result<Self> {
        let mut conn = Conn::new(io, config.max_handshake_message_size);
        match handshake(&mut conn, config) {
            Ok(est) => Ok(TlsStream {
                conn,
                info: est.info,
                early_data: est.early_data,
                client_secret: est.client_secret,
                server_secret: est.server_secret,
                exporter_secret: est.exporter_secret,
                plain: Vec::new(),
                plain_pos: 0,
                peer_closed: false,
                close_sent: false,
                key_update_owed: false,
                failed: false,
            }),
            Err(e) => {
                if let Error::Protocol { alert, .. } = &e {
                    conn.send_alert(*alert);
                }
                Err(e)
            }
        }
    }

    pub fn info(&self) -> &ConnectionInfo {
        &self.info
    }

    /// 0-RTT data the client sent with its first flight, if early data was
    /// offered and accepted. `Some` (possibly empty) exactly once.
    ///
    /// Early data is not protected against replay by TLS beyond this
    /// server's single-use ticket register; treat it like an idempotent
    /// request (RFC 8446 §8).
    pub fn take_early_data(&mut self) -> Option<Vec<u8>> {
        self.early_data.take()
    }

    pub fn get_ref(&self) -> &S {
        self.conn.io()
    }

    pub fn get_mut(&mut self) -> &mut S {
        self.conn.io_mut()
    }

    /// RFC 8446 §7.5 exporter (also RFC 5705's interface).
    pub fn export_keying_material(
        &self,
        label: &str,
        context: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        let hash = self.info.cipher_suite.hash();
        if label.len() > 249 || out.len() > 255 * hash.len() {
            return Err(Error::Config("exporter label or output too long".into()));
        }
        let secret = derive_secret(hash, &self.exporter_secret, label, &hash.hash(b""));
        let okm = expand_label(hash, &secret, "exporter", &hash.hash(context), out.len());
        out.copy_from_slice(&okm);
        Ok(())
    }

    /// Rotate our sending keys now (§4.6.3). With `request_peer`, the client
    /// is asked to rotate its keys as well.
    pub fn update_keys(&mut self, request_peer: bool) -> io::Result<()> {
        self.check_writable()?;
        self.send_key_update(request_peer)
            .and_then(|_| self.conn.flush())
            .map_err(|e| self.fail(e))
    }

    /// Send `close_notify`. The peer can still be read until it closes too.
    pub fn shutdown(&mut self) -> io::Result<()> {
        if !self.close_sent && !self.failed {
            self.close_sent = true;
            self.conn.send_alert(AlertDescription::CloseNotify);
        }
        Ok(())
    }

    fn next_update(&self, secret: &[u8]) -> Secret {
        let hash = self.info.cipher_suite.hash();
        expand_label(hash, secret, "traffic upd", &[], hash.len())
    }

    fn send_key_update(&mut self, request_peer: bool) -> Result<()> {
        self.conn
            .write_record(CT_HANDSHAKE, &msg::key_update(request_peer))?;
        self.server_secret = self.next_update(&self.server_secret);
        self.conn
            .set_write_keys(RecordKeys::new(self.info.cipher_suite, &self.server_secret));
        self.key_update_owed = false;
        Ok(())
    }

    fn fail(&mut self, e: Error) -> io::Error {
        if let Error::Protocol { alert, .. } = &e {
            self.conn.send_alert(*alert);
        }
        self.failed = true;
        e.into()
    }

    fn check_writable(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS connection failed",
            ));
        }
        if self.close_sent {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "close_notify already sent",
            ));
        }
        Ok(())
    }

    /// Process records until application data is buffered or the peer closes.
    fn fill_plaintext(&mut self) -> Result<()> {
        while self.plain_pos == self.plain.len() && !self.peer_closed {
            match self.conn.next_msg()? {
                Msg::AppData(data) => {
                    self.plain = data;
                    self.plain_pos = 0;
                }
                Msg::CloseNotify => self.peer_closed = true,
                Msg::Handshake(msg::HS_KEY_UPDATE, raw) => {
                    let request = match raw[4..] {
                        [0] => false,
                        [1] => true,
                        _ => return Err(Error::illegal("malformed KeyUpdate")),
                    };
                    self.client_secret = self.next_update(&self.client_secret);
                    self.conn.set_read_keys(RecordKeys::new(
                        self.info.cipher_suite,
                        &self.client_secret,
                    ))?;
                    // Answered lazily, before our next write, so a flood of
                    // requests cannot make us write (or block) from a read.
                    self.key_update_owed |= request;
                }
                Msg::Handshake(typ, _) => {
                    return Err(Error::unexpected(format!(
                        "unexpected post-handshake message {typ}"
                    )))
                }
            }
        }
        Ok(())
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    /// Returns `Ok(0)` only after the peer's `close_notify`; a transport EOF
    /// without it is an [`io::ErrorKind::UnexpectedEof`] error (truncation).
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS connection failed",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if let Err(e) = self.fill_plaintext() {
            return Err(match e {
                // Timeouts and the like are not fatal to the TLS state.
                Error::Io(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    e
                }
                e => self.fail(e),
            });
        }
        let n = buf.len().min(self.plain.len() - self.plain_pos);
        buf[..n].copy_from_slice(&self.plain[self.plain_pos..self.plain_pos + n]);
        self.plain_pos += n;
        Ok(n)
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    /// Encrypts and sends all of `buf` before returning. Wrap the stream in
    /// a `BufWriter` if you make many small writes.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check_writable()?;
        if buf.is_empty() {
            return Ok(0);
        }
        let rotate = self.key_update_owed
            || self.conn.write_seq() >= self.info.cipher_suite.key_update_threshold();
        let res = (|| {
            if rotate {
                self.send_key_update(false)?;
            }
            self.conn.write_record(CT_APPLICATION_DATA, buf)?;
            self.conn.flush()
        })();
        res.map_err(|e| self.fail(e))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.conn.io_mut().flush()
    }
}
