//! A TLS 1.3 server (RFC 8446).
//!
//! The protocol — record layer, handshake state machine, key schedule,
//! session tickets, 0-RTT, client authentication — is implemented here.
//! Cryptographic primitives come from *ring*, and X.509 path validation of
//! client certificates from *webpki*; neither is reimplemented.
//!
//! ```no_run
//! use std::io::{Read, Write};
//! use std::net::TcpListener;
//! use tls13::{CertifiedKey, ServerConfig, TlsStream};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let cert = std::fs::read_to_string("cert.pem")?;
//! let key = std::fs::read_to_string("key.pem")?;
//! let config = ServerConfig::new(CertifiedKey::from_pem(&cert, &key)?)?
//!     .with_alpn(["http/1.1"]);
//!
//! for tcp in TcpListener::bind("127.0.0.1:8443")?.incoming() {
//!     let mut tls = match TlsStream::accept(&config, tcp?) {
//!         Ok(tls) => tls,
//!         Err(e) => { eprintln!("handshake failed: {e}"); continue }
//!     };
//!     let mut request = [0u8; 4096];
//!     let _ = tls.read(&mut request)?;
//!     tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")?;
//!     tls.shutdown()?;
//! }
//! # Ok(()) }
//! ```

#![forbid(unsafe_code)]

mod codec;
mod config;
mod crypto;
mod error;
mod kx;
mod messages;
mod record;
#[cfg(test)]
mod selftest;
mod server;
mod sign;
mod ticket;

pub use config::{ClientAuth, KeyLog, KeyLogFile, ServerConfig};
pub use crypto::{CipherSuite, HashAlg};
pub use error::{AlertDescription, Error, Result};
pub use kx::NamedGroup;
pub use server::{ConnectionInfo, TlsStream};
pub use sign::{certs_from_pem, CertifiedKey, ClientCertVerifier, SignatureScheme, SigningKey};
pub use ticket::Ticketer;
