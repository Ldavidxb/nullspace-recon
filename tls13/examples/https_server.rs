//! A small threaded HTTPS server.
//!
//! ```text
//! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
//!     -keyout key.pem -out cert.pem -days 30 -subj /CN=localhost \
//!     -addext subjectAltName=DNS:localhost
//! cargo run --example https_server -- cert.pem key.pem 127.0.0.1:8443
//! curl --cacert cert.pem https://localhost:8443/
//! ```
//!
//! Set `SSLKEYLOGFILE` to dump secrets for Wireshark.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use tls13::{CertifiedKey, KeyLogFile, ServerConfig, TlsStream};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "usage: {} <cert.pem> <key.pem> [addr] [early-data-bytes]",
            args[0]
        );
        std::process::exit(2);
    }
    let addr = args.get(3).map_or("127.0.0.1:8443", String::as_str);
    let credential = CertifiedKey::from_pem(
        &std::fs::read_to_string(&args[1])?,
        &std::fs::read_to_string(&args[2])?,
    )?;
    let mut config = ServerConfig::new(credential)?.with_alpn(["http/1.1"]);
    if let Some(max) = args.get(4) {
        config = config.with_early_data(max.parse()?);
    }
    if let Some(key_log) = KeyLogFile::from_env() {
        config.key_log = Some(Arc::new(key_log));
    }
    let config = Arc::new(config);

    let listener = TcpListener::bind(addr)?;
    eprintln!("listening on https://{addr}");
    for tcp in listener.incoming() {
        let (tcp, config) = (tcp?, config.clone());
        std::thread::spawn(move || {
            let peer = tcp.peer_addr().ok();
            if let Err(e) = serve(&config, tcp) {
                eprintln!("{peer:?}: {e}");
            }
        });
    }
    Ok(())
}

fn serve(config: &ServerConfig, tcp: TcpStream) -> Result<(), Box<dyn std::error::Error>> {
    // Bound how long a stalled peer can hold a thread.
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    tcp.set_nodelay(true)?;
    let mut tls = TlsStream::accept(config, tcp)?;
    let info = tls.info().clone();
    let early = tls.take_early_data().unwrap_or_default();

    // Early data, when accepted, is the start of the request stream.
    let mut reader = BufReader::new(std::io::Read::chain(
        std::io::Cursor::new(early.clone()),
        &mut tls,
    ));
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" || header == "\n" {
            break;
        }
    }
    drop(reader);

    let body = format!(
        "hello from nullspace-tls13\n\
         request:      {}\n\
         cipher suite: {}\n\
         group:        {:?}\n\
         alpn:         {}\n\
         server name:  {}\n\
         resumed:      {}\n\
         early data:   {} bytes\n",
        request_line.trim_end(),
        info.cipher_suite.name(),
        info.group,
        info.alpn
            .as_deref()
            .map_or("-".into(), String::from_utf8_lossy),
        info.server_name.as_deref().unwrap_or("-"),
        info.resumed,
        early.len(),
    );
    write!(
        tls,
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    )?;
    tls.shutdown()?;
    Ok(())
}
