//! Server configuration.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::{Arc, Mutex};

use crate::crypto::CipherSuite;
use crate::error::{Error, Result};
use crate::kx::NamedGroup;
use crate::sign::{CertifiedKey, ClientCertVerifier};
use crate::ticket::Ticketer;

/// Whether, and how strictly, clients must present a certificate.
#[derive(Clone)]
pub enum ClientAuth {
    /// Do not request a client certificate.
    None,
    /// Request one; continue without if the client declines. A certificate
    /// that *is* presented must still validate.
    Optional(Arc<ClientCertVerifier>),
    /// Request one and abort with `certificate_required` if absent.
    Required(Arc<ClientCertVerifier>),
}

/// Receives traffic secrets in NSS key log format, for debugging with
/// Wireshark. Never enable this in production.
pub trait KeyLog: Send + Sync {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]);
}

/// A [`KeyLog`] that appends to a file.
pub struct KeyLogFile(Mutex<File>);

impl KeyLogFile {
    pub fn new(path: &str) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(KeyLogFile(Mutex::new(file)))
    }

    /// Opens the file named by `SSLKEYLOGFILE`, if set.
    pub fn from_env() -> Option<Self> {
        Self::new(&std::env::var("SSLKEYLOGFILE").ok()?).ok()
    }
}

impl KeyLog for KeyLogFile {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let line = format!("{label} {} {}\n", hex(client_random), hex(secret));
        if let Ok(mut f) = self.0.lock() {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

/// Configuration shared by all connections of a server. Fields are public;
/// the builder-style methods are conveniences.
pub struct ServerConfig {
    pub(crate) certs: Vec<CertifiedKey>,
    /// Enabled cipher suites, most preferred first.
    pub cipher_suites: Vec<CipherSuite>,
    /// Enabled key exchange groups, most preferred first.
    pub groups: Vec<NamedGroup>,
    /// ALPN protocols, most preferred first. Empty disables ALPN. If both
    /// sides offer ALPN without overlap the handshake fails.
    pub alpn_protocols: Vec<Vec<u8>>,
    pub client_auth: ClientAuth,
    /// Session ticket issuer; `None` disables resumption.
    pub ticketer: Option<Arc<Ticketer>>,
    /// NewSessionTicket messages sent after each handshake.
    pub tickets_per_handshake: u8,
    /// Maximum 0-RTT bytes per connection. `0` (the default) disables early
    /// data. Early data is replayable in general (RFC 8446 §8): enable it
    /// only for idempotent requests.
    pub max_early_data_size: u32,
    pub key_log: Option<Arc<dyn KeyLog>>,
    /// Largest handshake message accepted from the client.
    pub max_handshake_message_size: usize,
}

impl ServerConfig {
    /// A configuration with safe defaults: all three TLS 1.3 suites, X25519,
    /// P-256 and P-384, resumption with two six-hour tickets, no early
    /// data, no client authentication.
    pub fn new(credential: CertifiedKey) -> Result<Self> {
        Ok(ServerConfig {
            certs: vec![credential],
            cipher_suites: CipherSuite::ALL.to_vec(),
            groups: NamedGroup::ALL.to_vec(),
            alpn_protocols: Vec::new(),
            client_auth: ClientAuth::None,
            ticketer: Some(Arc::new(Ticketer::new(6 * 3600)?)),
            tickets_per_handshake: 2,
            max_early_data_size: 0,
            key_log: None,
            max_handshake_message_size: 128 * 1024,
        })
    }

    /// Add another credential (e.g. a second key type, or another SNI name).
    /// Credentials are tried in the order added: first those whose names
    /// match the SNI, then those without names.
    pub fn add_credential(mut self, credential: CertifiedKey) -> Self {
        self.certs.push(credential);
        self
    }

    pub fn with_alpn<I, P>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.alpn_protocols = protocols.into_iter().map(|p| p.as_ref().to_vec()).collect();
        self
    }

    pub fn with_client_auth(mut self, client_auth: ClientAuth) -> Self {
        self.client_auth = client_auth;
        self
    }

    pub fn with_early_data(mut self, max_bytes: u32) -> Self {
        self.max_early_data_size = max_bytes;
        self
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.cipher_suites.is_empty() || self.groups.is_empty() {
            return Err(Error::Config("no cipher suites or groups enabled".into()));
        }
        if self
            .alpn_protocols
            .iter()
            .any(|p| p.is_empty() || p.len() > 255)
        {
            return Err(Error::Config(
                "ALPN protocol names must be 1..=255 bytes".into(),
            ));
        }
        Ok(())
    }
}
