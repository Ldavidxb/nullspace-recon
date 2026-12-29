# nullspace-tls13

A TLS 1.3 server in Rust, implementing the protocol of
[RFC 8446](https://www.rfc-editor.org/rfc/rfc8446): record layer, handshake
state machine, key schedule, session tickets, 0-RTT and client
authentication.

The protocol logic is written here. The cryptographic primitives (AEADs,
HMAC, ECDH, signatures) come from [*ring*](https://crates.io/crates/ring) and
X.509 path validation of client certificates from
[*rustls-webpki*](https://crates.io/crates/rustls-webpki); neither is
reimplemented. `#![forbid(unsafe_code)]`.

> **Status.** This has an extensive test suite and interoperates with
> rustls, OpenSSL and curl, but it has had no independent security review.
> For production traffic use a reviewed stack such as rustls.

## Usage

```rust
use std::io::{Read, Write};
use std::net::TcpListener;
use tls13::{CertifiedKey, ServerConfig, TlsStream};

let config = ServerConfig::new(CertifiedKey::from_pem(&cert_pem, &key_pem)?)?
    .with_alpn(["http/1.1"]);

for tcp in TcpListener::bind("127.0.0.1:8443")?.incoming() {
    let mut tls = TlsStream::accept(&config, tcp?)?;   // runs the handshake
    let mut buf = [0u8; 4096];
    let n = tls.read(&mut buf)?;
    tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")?;
    tls.shutdown()?;                                    // close_notify
}
```

`TlsStream<S>` works over any blocking `Read + Write` transport and itself
implements `Read + Write`. A runnable threaded HTTPS server is in
[`examples/https_server.rs`](examples/https_server.rs):

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out cert.pem -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost
```

```bash
cargo run --example https_server -- cert.pem key.pem 127.0.0.1:8443
```

```bash
curl --cacert cert.pem https://localhost:8443/
```

## What is implemented

| Area | Support |
|---|---|
| Cipher suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| Key exchange | X25519, secp256r1, secp384r1; HelloRetryRequest when the client sent no usable share |
| Server authentication | ECDSA P-256/P-384, Ed25519, RSA (RSA-PSS signatures); keys as PKCS#8, PKCS#1 or SEC1 PEM; key/certificate match checked at load |
| Credential selection | Several credentials, chosen by SNI (exact and `*.` wildcard) and the client's `signature_algorithms`; OCSP stapling |
| Client authentication | Optional or required; chain, validity and `clientAuth` EKU validated by webpki; CertificateVerify checked |
| Resumption | Stateless tickets (ChaCha20-Poly1305, automatic key rotation), `psk_dhe_ke` only so resumed sessions keep forward secrecy; binders verified |
| 0-RTT | Off by default. When enabled: first PSK only, same suite and ALPN, ticket-age freshness window, single-use ticket register; rejected early data is skipped as §4.2.10 requires |
| Record layer | Fragmentation, padding removal, length limits, `record_size_limit` (RFC 8449), middlebox-compatibility ChangeCipherSpec |
| Post-handshake | KeyUpdate in both directions, automatic rekey before AEAD limits, close_notify, truncation detection |
| Extensions | `server_name`, ALPN, `supported_versions`, `supported_groups`, `key_share`, `signature_algorithms`, `psk_key_exchange_modes`, `pre_shared_key`, `early_data`, `record_size_limit`, `status_request` |
| Other | Exporters (RFC 8446 §7.5), `SSLKEYLOGFILE`-style key logging, precise alerts for every failure |

## What is not

- **TLS 1.2 and below.** Older clients receive a `protocol_version` alert.
- **Post-quantum key exchange** (X25519MLKEM768): *ring* has no ML-KEM.
- **Post-handshake client authentication** and **`psk_ke`** (non-DHE) resumption, by choice.
- **Certificate revocation** (CRL/OCSP) for client certificates.
- **Async / non-blocking I/O.** The handshake needs a blocking transport;
  set socket timeouts to bound stalled peers (the example does).
- **Distributed deployments.** Ticket keys and the 0-RTT replay register
  are per process. Behind a load balancer, tickets from one instance fall
  back to a full handshake on another, and 0-RTT replay protection does not
  span instances — leave early data off there.

## Security notes

- 0-RTT data is replayable in principle (RFC 8446 §8). Enable
  `with_early_data` only for idempotent requests; the application gets the
  early bytes separately via `TlsStream::take_early_data` so it can tell.
- A resumed session reports the client certificate chain validated in the
  original handshake; it is not re-validated, so its trust is bounded by
  the ticket lifetime (six hours by default).
- `read` returns `Ok(0)` only after the peer's `close_notify`. A bare TCP
  close surfaces as `UnexpectedEof`, so truncation is detectable.
- Constant-time behaviour of secret-dependent operations is inherited from
  *ring* (AEAD, HMAC verification, ECDH, signing).

## Tests

```bash
cargo test
```

- `tests/interop.rs` — rustls as an independent client: every suite ×
  group, HelloRetryRequest, resumption, 0-RTT acceptance / rejection /
  replay, client certificates, ALPN, SNI credential selection, key updates,
  exporters, bulk transfer, tampering and truncation; plus hand-built
  malformed ClientHellos checked against the exact alert expected. The RSA
  and PEM-format test needs the `openssl` CLI and is skipped without it.
- `src/selftest.rs` — a deliberately misbehaving client that forges the
  client Finished, PSK binders and CertificateVerify, sends messages out of
  order or across key changes, and floods empty records. A well-behaved
  client library cannot produce these, and they are the checks that
  matter.
- Unit tests for HKDF (RFC 5869 vector), the key schedule (RFC 8448
  values), record protection, tickets and PEM parsing.
