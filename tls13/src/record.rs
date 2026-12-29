//! The record layer (RFC 8446 §5) and handshake message reassembly, over a
//! blocking transport.

use std::io::{self, Read, Write};

use crate::crypto::{RecordKeys, TAG_LEN};
use crate::error::{AlertDescription, Error, Result};

pub(crate) const CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const CT_ALERT: u8 = 21;
pub(crate) const CT_HANDSHAKE: u8 = 22;
pub(crate) const CT_APPLICATION_DATA: u8 = 23;

pub(crate) const MAX_PLAINTEXT: usize = 1 << 14;
/// Tolerated middlebox-compatibility ChangeCipherSpec records.
const MAX_CCS: u32 = 16;
/// Consecutive records that carry no payload (e.g. empty application data
/// or `user_canceled`) before we assume a denial-of-service attempt.
const MAX_EMPTY_RECORDS: u32 = 64;

pub(crate) enum Msg {
    /// A complete handshake message: its type, and the whole message
    /// including the 4-byte header (as needed for the transcript).
    Handshake(u8, Vec<u8>),
    AppData(Vec<u8>),
    CloseNotify,
}

pub(crate) struct Conn<S> {
    io: S,
    rbuf: Vec<u8>,
    rpos: usize,
    wbuf: Vec<u8>,
    hs_buf: Vec<u8>,
    read: Option<RecordKeys>,
    write: Option<RecordKeys>,
    max_handshake: usize,
    /// Largest plaintext fragment we emit (lowered by record_size_limit).
    pub max_fragment: usize,
    /// Bytes of undecryptable records we may still silently drop while the
    /// client is sending early data that we rejected (RFC 8446 §4.2.10).
    pub skip_budget: usize,
    /// ChangeCipherSpec is legal only between the first ClientHello and the
    /// client's Finished.
    pub ccs_allowed: bool,
    ccs_seen: u32,
    empty_run: u32,
}

impl<S: Read + Write> Conn<S> {
    pub fn new(io: S, max_handshake: usize) -> Self {
        Conn {
            io,
            rbuf: Vec::new(),
            rpos: 0,
            wbuf: Vec::new(),
            hs_buf: Vec::new(),
            read: None,
            write: None,
            max_handshake,
            max_fragment: MAX_PLAINTEXT,
            skip_budget: 0,
            ccs_allowed: false,
            ccs_seen: 0,
            empty_run: 0,
        }
    }

    pub fn io(&self) -> &S {
        &self.io
    }
    pub fn io_mut(&mut self) -> &mut S {
        &mut self.io
    }

    /// Install new read keys. Keys may only change on a record boundary
    /// that is also a handshake message boundary (RFC 8446 §5.1).
    pub fn set_read_keys(&mut self, keys: RecordKeys) -> Result<()> {
        if !self.hs_buf.is_empty() {
            return Err(Error::unexpected("handshake message spans a key change"));
        }
        self.read = Some(keys);
        Ok(())
    }

    pub fn set_write_keys(&mut self, keys: RecordKeys) {
        self.write = Some(keys);
    }

    pub fn write_seq(&self) -> u64 {
        self.write.as_ref().map_or(0, |k| k.seq())
    }

    fn fill(&mut self, need: usize) -> Result<()> {
        while self.rbuf.len() - self.rpos < need {
            if self.rpos > 0 {
                self.rbuf.drain(..self.rpos);
                self.rpos = 0;
            }
            let old = self.rbuf.len();
            self.rbuf.resize(old + 18 * 1024, 0);
            let got = loop {
                match self.io.read(&mut self.rbuf[old..]) {
                    Ok(n) => break Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => break Err(e),
                }
            };
            self.rbuf.truncate(old + *got.as_ref().unwrap_or(&0));
            if got? == 0 {
                return Err(Error::UnexpectedEof);
            }
        }
        Ok(())
    }

    /// Read one record and return its (inner) content type and plaintext.
    fn read_record(&mut self) -> Result<(u8, Vec<u8>)> {
        loop {
            self.fill(5)?;
            let header: [u8; 5] = self.rbuf[self.rpos..self.rpos + 5]
                .try_into()
                .expect("5 bytes");
            let typ = header[0];
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if !(CT_CHANGE_CIPHER_SPEC..=CT_APPLICATION_DATA).contains(&typ) {
                return Err(Error::unexpected("unknown record content type"));
            }
            let max = if self.read.is_some() && typ == CT_APPLICATION_DATA {
                MAX_PLAINTEXT + 256
            } else {
                MAX_PLAINTEXT
            };
            if len > max {
                return Err(Error::proto(
                    AlertDescription::RecordOverflow,
                    "record exceeds the maximum length",
                ));
            }
            self.fill(5 + len)?;
            let mut payload = self.rbuf[self.rpos + 5..self.rpos + 5 + len].to_vec();
            self.rpos += 5 + len;

            if typ == CT_CHANGE_CIPHER_SPEC {
                // Middlebox compatibility (RFC 8446 §5, Appendix D.4): a
                // lone 0x01 is dropped; anything else is an error.
                self.ccs_seen += 1;
                if !self.ccs_allowed || payload != [1] || self.ccs_seen > MAX_CCS {
                    return Err(Error::unexpected("unexpected ChangeCipherSpec"));
                }
                continue;
            }

            let Some(keys) = self.read.as_mut() else {
                if typ == CT_APPLICATION_DATA {
                    // Early data sent before the client saw our
                    // HelloRetryRequest.
                    if self.skip_budget >= len {
                        self.skip_budget -= len;
                        continue;
                    }
                    return Err(Error::unexpected(
                        "application data before the handshake keys",
                    ));
                }
                if payload.is_empty() {
                    return Err(Error::unexpected("empty handshake or alert record"));
                }
                return Ok((typ, payload));
            };

            if typ != CT_APPLICATION_DATA {
                return Err(Error::unexpected("unprotected record after key agreement"));
            }
            let Some(inner_len) = (len > TAG_LEN)
                .then(|| keys.open(header, &mut payload))
                .flatten()
            else {
                if self.skip_budget >= len {
                    self.skip_budget -= len;
                    continue;
                }
                return Err(Error::proto(
                    AlertDescription::BadRecordMac,
                    "record failed authentication",
                ));
            };
            // The first record that authenticates ends any early data.
            self.skip_budget = 0;
            if inner_len > MAX_PLAINTEXT + 1 {
                return Err(Error::proto(
                    AlertDescription::RecordOverflow,
                    "decrypted record exceeds the maximum length",
                ));
            }
            // TLSInnerPlaintext: content || type || zero padding.
            let Some(type_pos) = payload[..inner_len].iter().rposition(|b| *b != 0) else {
                return Err(Error::unexpected("record has no content type"));
            };
            let inner_typ = payload[type_pos];
            payload.truncate(type_pos);
            match inner_typ {
                CT_APPLICATION_DATA => {}
                CT_HANDSHAKE | CT_ALERT if !payload.is_empty() => {}
                CT_HANDSHAKE | CT_ALERT => {
                    return Err(Error::unexpected("empty handshake or alert record"))
                }
                _ => return Err(Error::unexpected("invalid inner content type")),
            }
            return Ok((inner_typ, payload));
        }
    }

    fn pop_handshake(&mut self) -> Result<Option<Msg>> {
        if self.hs_buf.len() < 4 {
            return Ok(None);
        }
        let len = (self.hs_buf[1] as usize) << 16
            | (self.hs_buf[2] as usize) << 8
            | self.hs_buf[3] as usize;
        if len > self.max_handshake {
            return Err(Error::decode("handshake message too large"));
        }
        if self.hs_buf.len() < 4 + len {
            return Ok(None);
        }
        let raw: Vec<u8> = self.hs_buf.drain(..4 + len).collect();
        Ok(Some(Msg::Handshake(raw[0], raw)))
    }

    /// Block until the next handshake message, application data record or
    /// close_notify. Fatal alerts surface as [`Error::PeerAlert`].
    pub fn next_msg(&mut self) -> Result<Msg> {
        loop {
            if let Some(msg) = self.pop_handshake()? {
                self.empty_run = 0;
                return Ok(msg);
            }
            let (typ, payload) = self.read_record()?;
            if typ != CT_HANDSHAKE && !self.hs_buf.is_empty() {
                return Err(Error::unexpected(
                    "handshake message interleaved with another record type",
                ));
            }
            match typ {
                CT_HANDSHAKE => self.hs_buf.extend_from_slice(&payload),
                CT_APPLICATION_DATA => {
                    if payload.is_empty() {
                        self.note_empty()?;
                    } else {
                        self.empty_run = 0;
                    }
                    return Ok(Msg::AppData(payload));
                }
                _ => {
                    if payload.len() != 2 {
                        return Err(Error::decode("malformed alert"));
                    }
                    match AlertDescription::from_u8(payload[1]) {
                        AlertDescription::CloseNotify => return Ok(Msg::CloseNotify),
                        // Informational; a close_notify follows (§6.1).
                        AlertDescription::UserCanceled => self.note_empty()?,
                        other => return Err(Error::PeerAlert(other)),
                    }
                }
            }
        }
    }

    fn note_empty(&mut self) -> Result<()> {
        self.empty_run += 1;
        if self.empty_run > MAX_EMPTY_RECORDS {
            return Err(Error::unexpected("too many empty records"));
        }
        Ok(())
    }

    /// Queue `data` as one or more records of the given type.
    pub fn write_record(&mut self, typ: u8, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(self.max_fragment.max(1)) {
            match self.write.as_mut() {
                None => {
                    self.wbuf.extend_from_slice(&[typ, 3, 3]);
                    self.wbuf
                        .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                    self.wbuf.extend_from_slice(chunk);
                }
                Some(keys) => {
                    let len = (chunk.len() + 1 + TAG_LEN) as u16;
                    let header = [CT_APPLICATION_DATA, 3, 3, (len >> 8) as u8, len as u8];
                    let mut inner = Vec::with_capacity(len as usize);
                    inner.extend_from_slice(chunk);
                    inner.push(typ);
                    keys.seal(header, &mut inner)?;
                    self.wbuf.extend_from_slice(&header);
                    self.wbuf.extend_from_slice(&inner);
                }
            }
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        let res = self.io.write_all(&self.wbuf).and_then(|_| self.io.flush());
        self.wbuf.clear();
        Ok(res?)
    }

    /// Best-effort alert; transport errors are ignored because the
    /// connection is being torn down anyway.
    pub fn send_alert(&mut self, alert: AlertDescription) {
        let level = match alert {
            AlertDescription::CloseNotify | AlertDescription::UserCanceled => 1,
            _ => 2,
        };
        self.wbuf.clear();
        if self.write_record(CT_ALERT, &[level, alert as u8]).is_ok() {
            let _ = self.flush();
        }
    }
}
