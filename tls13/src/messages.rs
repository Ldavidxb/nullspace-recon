//! Handshake message parsing and serialisation (RFC 8446 §4).

use crate::codec::{put_u16, put_u32, u16_list, with_len, Reader};
use crate::error::{AlertDescription, Error, Result};

pub(crate) const HS_CLIENT_HELLO: u8 = 1;
pub(crate) const HS_SERVER_HELLO: u8 = 2;
pub(crate) const HS_NEW_SESSION_TICKET: u8 = 4;
pub(crate) const HS_END_OF_EARLY_DATA: u8 = 5;
pub(crate) const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const HS_CERTIFICATE: u8 = 11;
pub(crate) const HS_CERTIFICATE_REQUEST: u8 = 13;
pub(crate) const HS_CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const HS_FINISHED: u8 = 20;
pub(crate) const HS_KEY_UPDATE: u8 = 24;

const EXT_SERVER_NAME: u16 = 0;
const EXT_STATUS_REQUEST: u16 = 5;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_RECORD_SIZE_LIMIT: u16 = 28;
const EXT_PRE_SHARED_KEY: u16 = 41;
const EXT_EARLY_DATA: u16 = 42;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
const EXT_KEY_SHARE: u16 = 51;

pub(crate) const TLS13: u16 = 0x0304;
pub(crate) const PSK_DHE_KE: u8 = 1;

/// ServerHello.random value that marks a HelloRetryRequest.
pub(crate) const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub(crate) struct PskOffer {
    /// `(identity, obfuscated_ticket_age)`
    pub identities: Vec<(Vec<u8>, u32)>,
    pub binders: Vec<Vec<u8>>,
    /// Length of the ClientHello message (with its 4-byte header) up to,
    /// but excluding, the binders list: the input to the binder MAC.
    pub truncated_len: usize,
}

pub(crate) struct ClientHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub supported_versions: Option<Vec<u16>>,
    pub groups: Option<Vec<u16>>,
    pub key_shares: Option<Vec<(u16, Vec<u8>)>>,
    pub sig_algs: Option<Vec<u16>>,
    pub server_name: Option<String>,
    pub alpn: Option<Vec<Vec<u8>>>,
    pub psk_modes: Option<Vec<u8>>,
    pub psk: Option<PskOffer>,
    pub early_data: bool,
    pub record_size_limit: Option<u16>,
    pub status_request: bool,
}

impl ClientHello {
    /// Parse a complete ClientHello handshake message (`raw` includes the
    /// 4-byte handshake header). Performs the syntactic checks; negotiation
    /// happens in the handshake driver.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.take(4)?;
        let legacy_version = r.u16()?;
        let random: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
        let session_id = r.vec8()?;
        if session_id.len() > 32 {
            return Err(Error::decode("legacy_session_id longer than 32 bytes"));
        }
        let suites = r.vec16()?;
        if suites.is_empty() {
            return Err(Error::decode("empty cipher suite list"));
        }
        let cipher_suites = u16_list(suites)?;
        let compression = r.vec8()?;

        let mut ch = ClientHello {
            random,
            session_id: session_id.to_vec(),
            cipher_suites,
            supported_versions: None,
            groups: None,
            key_shares: None,
            sig_algs: None,
            server_name: None,
            alpn: None,
            psk_modes: None,
            psk: None,
            early_data: false,
            record_size_limit: None,
            status_request: false,
        };

        if r.is_empty() {
            // A pre-extensions hello cannot be offering TLS 1.3.
            return Err(Error::proto(
                AlertDescription::ProtocolVersion,
                "ClientHello has no extensions; TLS 1.3 is required",
            ));
        }
        let ext_start = r.pos() + 2;
        let mut exts = Reader::new(r.vec16()?);
        r.expect_end()?;

        let mut seen: Vec<u16> = Vec::new();
        while !exts.is_empty() {
            let typ = exts.u16()?;
            let body_offset = ext_start + exts.pos() + 2;
            let body = exts.vec16()?;
            if seen.contains(&typ) {
                return Err(Error::illegal("duplicate extension in ClientHello"));
            }
            seen.push(typ);
            let mut b = Reader::new(body);
            match typ {
                EXT_SUPPORTED_VERSIONS => {
                    let v = b.vec8()?;
                    if v.is_empty() {
                        return Err(Error::decode("empty supported_versions"));
                    }
                    ch.supported_versions = Some(u16_list(v)?);
                    b.expect_end()?;
                }
                EXT_SUPPORTED_GROUPS => {
                    let v = b.vec16()?;
                    if v.is_empty() {
                        return Err(Error::decode("empty supported_groups"));
                    }
                    ch.groups = Some(u16_list(v)?);
                    b.expect_end()?;
                }
                EXT_KEY_SHARE => {
                    let mut list = Reader::new(b.vec16()?);
                    b.expect_end()?;
                    let mut shares: Vec<(u16, Vec<u8>)> = Vec::new();
                    while !list.is_empty() {
                        let group = list.u16()?;
                        let key = list.vec16()?;
                        if key.is_empty() {
                            return Err(Error::decode("empty key_exchange"));
                        }
                        if shares.iter().any(|(g, _)| *g == group) {
                            return Err(Error::illegal("duplicate group in key_share"));
                        }
                        shares.push((group, key.to_vec()));
                    }
                    ch.key_shares = Some(shares);
                }
                EXT_SIGNATURE_ALGORITHMS => {
                    let v = b.vec16()?;
                    if v.is_empty() {
                        return Err(Error::decode("empty signature_algorithms"));
                    }
                    ch.sig_algs = Some(u16_list(v)?);
                    b.expect_end()?;
                }
                EXT_SERVER_NAME => {
                    let mut list = Reader::new(b.vec16()?);
                    b.expect_end()?;
                    let mut name = None;
                    while !list.is_empty() {
                        let name_type = list.u8()?;
                        let value = list.vec16()?;
                        if name_type == 0 {
                            if name.is_some() {
                                return Err(Error::illegal("multiple host_name entries in SNI"));
                            }
                            name = Some(parse_host_name(value)?);
                        }
                    }
                    if name.is_none() {
                        return Err(Error::decode("server_name without a host_name"));
                    }
                    ch.server_name = name;
                }
                EXT_ALPN => {
                    let mut list = Reader::new(b.vec16()?);
                    b.expect_end()?;
                    let mut protos = Vec::new();
                    while !list.is_empty() {
                        let p = list.vec8()?;
                        if p.is_empty() {
                            return Err(Error::decode("empty ALPN protocol name"));
                        }
                        protos.push(p.to_vec());
                    }
                    if protos.is_empty() {
                        return Err(Error::decode("empty ALPN protocol list"));
                    }
                    ch.alpn = Some(protos);
                }
                EXT_PSK_KEY_EXCHANGE_MODES => {
                    let v = b.vec8()?;
                    if v.is_empty() {
                        return Err(Error::decode("empty psk_key_exchange_modes"));
                    }
                    ch.psk_modes = Some(v.to_vec());
                    b.expect_end()?;
                }
                EXT_EARLY_DATA => {
                    b.expect_end()?;
                    ch.early_data = true;
                }
                EXT_RECORD_SIZE_LIMIT => {
                    let limit = b.u16()?;
                    b.expect_end()?;
                    if limit < 64 {
                        return Err(Error::illegal("record_size_limit below 64"));
                    }
                    ch.record_size_limit = Some(limit);
                }
                EXT_STATUS_REQUEST => {
                    // Only OCSP (type 1) exists; we staple if we have one.
                    ch.status_request = b.u8()? == 1;
                }
                EXT_PRE_SHARED_KEY => {
                    if !exts.is_empty() {
                        return Err(Error::illegal(
                            "pre_shared_key must be the last ClientHello extension",
                        ));
                    }
                    let mut ids = Reader::new(b.vec16()?);
                    let mut identities = Vec::new();
                    while !ids.is_empty() {
                        let id = ids.vec16()?;
                        if id.is_empty() {
                            return Err(Error::decode("empty PSK identity"));
                        }
                        identities.push((id.to_vec(), ids.u32()?));
                    }
                    let truncated_len = body_offset + b.pos();
                    let mut bs = Reader::new(b.vec16()?);
                    b.expect_end()?;
                    let mut binders = Vec::new();
                    while !bs.is_empty() {
                        let binder = bs.vec8()?;
                        if binder.len() < 32 {
                            return Err(Error::decode("PSK binder shorter than 32 bytes"));
                        }
                        binders.push(binder.to_vec());
                    }
                    if identities.is_empty() || identities.len() != binders.len() {
                        return Err(Error::illegal("PSK identities and binders do not pair up"));
                    }
                    ch.psk = Some(PskOffer {
                        identities,
                        binders,
                        truncated_len,
                    });
                }
                _ => {} // Unknown extensions are ignored (RFC 8446 §4.1.2).
            }
        }

        // Version negotiation comes before any other semantic check, so a
        // TLS 1.2-only client gets `protocol_version`, not something obscure.
        let offers_13 = ch
            .supported_versions
            .as_ref()
            .is_some_and(|v| v.contains(&TLS13));
        if !offers_13 {
            return Err(Error::proto(
                AlertDescription::ProtocolVersion,
                "client does not offer TLS 1.3",
            ));
        }
        if legacy_version != 0x0303 {
            return Err(Error::illegal("legacy_version must be 0x0303"));
        }
        if compression != [0] {
            return Err(Error::illegal("legacy_compression_methods must be [null]"));
        }
        if ch.psk.is_some() && ch.psk_modes.is_none() {
            return Err(Error::proto(
                AlertDescription::MissingExtension,
                "pre_shared_key without psk_key_exchange_modes",
            ));
        }
        if ch.early_data && ch.psk.is_none() {
            return Err(Error::illegal("early_data without pre_shared_key"));
        }
        Ok(ch)
    }
}

fn parse_host_name(raw: &[u8]) -> Result<String> {
    let ok = !raw.is_empty()
        && raw.len() <= 253
        && raw
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
        && raw
            .split(|c| *c == b'.')
            .all(|l| !l.is_empty() && l.len() <= 63);
    if !ok {
        return Err(Error::illegal("SNI host_name is not a valid DNS name"));
    }
    Ok(String::from_utf8_lossy(raw).to_ascii_lowercase())
}

fn handshake(typ: u8, body: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = vec![typ];
    with_len(&mut out, 3, body);
    out
}

fn extension(out: &mut Vec<u8>, typ: u16, body: impl FnOnce(&mut Vec<u8>)) {
    put_u16(out, typ);
    with_len(out, 2, body);
}

/// What distinguishes a ServerHello from a HelloRetryRequest.
pub(crate) enum HelloKind<'a> {
    Server {
        random: [u8; 32],
        key_share: &'a [u8],
        selected_psk: Option<u16>,
    },
    Retry,
}

pub(crate) fn server_hello(
    kind: HelloKind<'_>,
    session_id: &[u8],
    suite: u16,
    group: u16,
) -> Vec<u8> {
    handshake(HS_SERVER_HELLO, |o| {
        put_u16(o, 0x0303);
        o.extend_from_slice(match &kind {
            HelloKind::Server { random, .. } => random,
            HelloKind::Retry => &HRR_RANDOM,
        });
        with_len(o, 1, |o| o.extend_from_slice(session_id));
        put_u16(o, suite);
        o.push(0);
        with_len(o, 2, |o| {
            extension(o, EXT_SUPPORTED_VERSIONS, |o| put_u16(o, TLS13));
            extension(o, EXT_KEY_SHARE, |o| {
                put_u16(o, group);
                if let HelloKind::Server { key_share, .. } = &kind {
                    with_len(o, 2, |o| o.extend_from_slice(key_share));
                }
            });
            if let HelloKind::Server {
                selected_psk: Some(index),
                ..
            } = &kind
            {
                extension(o, EXT_PRE_SHARED_KEY, |o| put_u16(o, *index));
            }
        });
    })
}

pub(crate) struct EncryptedExtensions<'a> {
    pub ack_server_name: bool,
    pub alpn: Option<&'a [u8]>,
    pub early_data: bool,
    pub record_size_limit: Option<u16>,
}

pub(crate) fn encrypted_extensions(ee: &EncryptedExtensions<'_>) -> Vec<u8> {
    handshake(HS_ENCRYPTED_EXTENSIONS, |o| {
        with_len(o, 2, |o| {
            if ee.ack_server_name {
                extension(o, EXT_SERVER_NAME, |_| {});
            }
            if let Some(proto) = ee.alpn {
                extension(o, EXT_ALPN, |o| {
                    with_len(o, 2, |o| with_len(o, 1, |o| o.extend_from_slice(proto)))
                });
            }
            if let Some(limit) = ee.record_size_limit {
                extension(o, EXT_RECORD_SIZE_LIMIT, |o| put_u16(o, limit));
            }
            if ee.early_data {
                extension(o, EXT_EARLY_DATA, |_| {});
            }
        });
    })
}

pub(crate) fn certificate_request(schemes: &[u16]) -> Vec<u8> {
    handshake(HS_CERTIFICATE_REQUEST, |o| {
        o.push(0); // empty certificate_request_context
        with_len(o, 2, |o| {
            extension(o, EXT_SIGNATURE_ALGORITHMS, |o| {
                with_len(o, 2, |o| schemes.iter().for_each(|s| put_u16(o, *s)))
            });
        });
    })
}

pub(crate) fn certificate(chain: &[Vec<u8>], ocsp: Option<&[u8]>) -> Vec<u8> {
    handshake(HS_CERTIFICATE, |o| {
        o.push(0); // empty certificate_request_context
        with_len(o, 3, |o| {
            for (i, cert) in chain.iter().enumerate() {
                with_len(o, 3, |o| o.extend_from_slice(cert));
                with_len(o, 2, |o| {
                    if let (0, Some(resp)) = (i, ocsp) {
                        extension(o, EXT_STATUS_REQUEST, |o| {
                            o.push(1); // CertificateStatusType ocsp
                            with_len(o, 3, |o| o.extend_from_slice(resp));
                        });
                    }
                });
            }
        });
    })
}

pub(crate) fn certificate_verify(scheme: u16, signature: &[u8]) -> Vec<u8> {
    handshake(HS_CERTIFICATE_VERIFY, |o| {
        put_u16(o, scheme);
        with_len(o, 2, |o| o.extend_from_slice(signature));
    })
}

pub(crate) fn finished(verify_data: &[u8]) -> Vec<u8> {
    handshake(HS_FINISHED, |o| o.extend_from_slice(verify_data))
}

pub(crate) fn new_session_ticket(
    lifetime: u32,
    age_add: u32,
    nonce: &[u8],
    ticket: &[u8],
    max_early_data: u32,
) -> Vec<u8> {
    handshake(HS_NEW_SESSION_TICKET, |o| {
        put_u32(o, lifetime);
        put_u32(o, age_add);
        with_len(o, 1, |o| o.extend_from_slice(nonce));
        with_len(o, 2, |o| o.extend_from_slice(ticket));
        with_len(o, 2, |o| {
            if max_early_data > 0 {
                extension(o, EXT_EARLY_DATA, |o| put_u32(o, max_early_data));
            }
        });
    })
}

pub(crate) fn key_update(request_update: bool) -> Vec<u8> {
    handshake(HS_KEY_UPDATE, |o| o.push(request_update as u8))
}

/// Parse the client's Certificate message body into a DER chain.
pub(crate) fn parse_certificate(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut r = Reader::new(body);
    if !r.vec8()?.is_empty() {
        return Err(Error::illegal(
            "certificate_request_context must be empty during the handshake",
        ));
    }
    let mut list = Reader::new(r.vec24()?);
    r.expect_end()?;
    let mut chain = Vec::new();
    while !list.is_empty() {
        let cert = list.vec24()?;
        if cert.is_empty() {
            return Err(Error::decode("empty certificate entry"));
        }
        // We solicited no certificate extensions, so any here is unsolicited.
        if !list.vec16()?.is_empty() {
            return Err(Error::proto(
                AlertDescription::UnsupportedExtension,
                "unsolicited extension in client Certificate",
            ));
        }
        chain.push(cert.to_vec());
    }
    Ok(chain)
}

pub(crate) fn parse_certificate_verify(body: &[u8]) -> Result<(u16, &[u8])> {
    let mut r = Reader::new(body);
    let scheme = r.u16()?;
    let sig = r.vec16()?;
    r.expect_end()?;
    Ok((scheme, sig))
}
