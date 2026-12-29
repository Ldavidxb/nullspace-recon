//! Stateless session tickets (RFC 8446 §4.6.1) and the 0-RTT anti-replay
//! strike register (§8.1).
//!
//! A ticket is `key_name(8) || nonce(12) || ChaCha20-Poly1305(state)`. Ticket
//! keys rotate automatically; the previous key keeps decrypting until the
//! tickets it issued have expired.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::aead;
use zeroize::Zeroizing;

use crate::codec::{put_u16, put_u24, put_u32, with_len, Reader};
use crate::crypto::{random_bytes, ticket_aead, CipherSuite, Secret};
use crate::error::Result;

const KEY_NAME_LEN: usize = 8;
const NONCE_LEN: usize = 12;
const STATE_VERSION: u8 = 1;
/// Upper bound on remembered 0-RTT tickets; when full, 0-RTT is refused.
const MAX_STRIKES: usize = 1 << 17;

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Everything needed to resume a session, sealed inside the ticket.
pub(crate) struct SessionState {
    pub suite: CipherSuite,
    pub issued_ms: u64,
    pub lifetime_secs: u32,
    pub age_add: u32,
    pub max_early_data: u32,
    pub psk: Secret,
    pub alpn: Option<Vec<u8>>,
    pub sni: Option<String>,
    pub client_certs: Vec<Vec<u8>>,
}

impl SessionState {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        out.push(STATE_VERSION);
        put_u16(&mut out, self.suite.id());
        out.extend_from_slice(&self.issued_ms.to_be_bytes());
        put_u32(&mut out, self.lifetime_secs);
        put_u32(&mut out, self.age_add);
        put_u32(&mut out, self.max_early_data);
        with_len(&mut out, 1, |o| o.extend_from_slice(&self.psk));
        with_len(&mut out, 2, |o| {
            if let Some(a) = &self.alpn {
                o.extend_from_slice(a)
            }
        });
        with_len(&mut out, 2, |o| {
            if let Some(s) = &self.sni {
                o.extend_from_slice(s.as_bytes())
            }
        });
        with_len(&mut out, 3, |o| {
            for c in &self.client_certs {
                put_u24(o, c.len());
                o.extend_from_slice(c);
            }
        });
        out
    }

    fn decode(buf: &[u8]) -> Option<Self> {
        let mut r = Reader::new(buf);
        if r.u8().ok()? != STATE_VERSION {
            return None;
        }
        let suite = CipherSuite::from_id(r.u16().ok()?)?;
        let issued_ms = u64::from_be_bytes(r.take(8).ok()?.try_into().ok()?);
        let lifetime_secs = r.u32().ok()?;
        let age_add = r.u32().ok()?;
        let max_early_data = r.u32().ok()?;
        let psk = Zeroizing::new(r.vec8().ok()?.to_vec());
        let alpn = r.vec16().ok()?;
        let sni = r.vec16().ok()?;
        let mut certs = Reader::new(r.vec24().ok()?);
        let mut client_certs = Vec::new();
        while !certs.is_empty() {
            client_certs.push(certs.vec24().ok()?.to_vec());
        }
        r.expect_end().ok()?;
        Some(SessionState {
            suite,
            issued_ms,
            lifetime_secs,
            age_add,
            max_early_data,
            psk,
            alpn: (!alpn.is_empty()).then(|| alpn.to_vec()),
            sni: if sni.is_empty() {
                None
            } else {
                Some(String::from_utf8(sni.to_vec()).ok()?)
            },
            client_certs,
        })
    }
}

struct TicketKey {
    name: [u8; KEY_NAME_LEN],
    key: aead::LessSafeKey,
    created: Instant,
}

impl TicketKey {
    fn generate() -> Result<Self> {
        let mut name = [0u8; KEY_NAME_LEN];
        let mut key = Zeroizing::new([0u8; 32]);
        random_bytes(&mut name)?;
        random_bytes(&mut key[..])?;
        Ok(TicketKey {
            name,
            key: ticket_aead(&key),
            created: Instant::now(),
        })
    }
}

struct Keys {
    current: TicketKey,
    previous: Option<TicketKey>,
}

/// Issues and opens session tickets, and tracks 0-RTT ticket use.
///
/// Keys and the replay register live in this process only: tickets are not
/// portable across server instances, and 0-RTT replay protection does not
/// extend to a fleet sharing nothing but a load balancer.
pub struct Ticketer {
    keys: Mutex<Keys>,
    lifetime: Duration,
    strikes: Mutex<HashMap<[u8; 32], Instant>>,
}

impl Ticketer {
    /// `lifetime_secs` bounds ticket validity and is also the key rotation
    /// period. RFC 8446 caps it at seven days.
    pub fn new(lifetime_secs: u32) -> Result<Self> {
        Ok(Ticketer {
            keys: Mutex::new(Keys {
                current: TicketKey::generate()?,
                previous: None,
            }),
            lifetime: Duration::from_secs(lifetime_secs.clamp(1, 604_800) as u64),
            strikes: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn lifetime_secs(&self) -> u32 {
        self.lifetime.as_secs() as u32
    }

    fn rotate(&self, keys: &mut Keys) -> Result<()> {
        if keys.current.created.elapsed() >= self.lifetime {
            let old = std::mem::replace(&mut keys.current, TicketKey::generate()?);
            // A key idle for two periods has no live tickets left.
            keys.previous = (old.created.elapsed() < self.lifetime * 2).then_some(old);
        }
        Ok(())
    }

    pub(crate) fn seal(&self, state: &SessionState) -> Result<Vec<u8>> {
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        self.rotate(&mut keys)?;
        let mut nonce = [0u8; NONCE_LEN];
        random_bytes(&mut nonce)?;
        let mut body = state.encode().to_vec();
        let name = keys.current.name;
        keys.current
            .key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(name),
                &mut body,
            )
            .map_err(|_| crate::error::Error::internal("ticket encryption failed"))?;
        let mut out = Vec::with_capacity(KEY_NAME_LEN + NONCE_LEN + body.len());
        out.extend_from_slice(&name);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decrypt and validate a ticket. Returns `None` for anything that is
    /// not a live ticket of ours; the handshake then falls back to full.
    pub(crate) fn open(&self, ticket: &[u8]) -> Option<SessionState> {
        if ticket.len() < KEY_NAME_LEN + NONCE_LEN + 16 {
            return None;
        }
        let (name, rest) = ticket.split_at(KEY_NAME_LEN);
        let (nonce, body) = rest.split_at(NONCE_LEN);
        let mut body = Zeroizing::new(body.to_vec());
        let plain_len = {
            let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
            self.rotate(&mut keys).ok()?;
            let key = [Some(&keys.current), keys.previous.as_ref()]
                .into_iter()
                .flatten()
                .find(|k| k.name == name)?;
            key.key
                .open_in_place(
                    aead::Nonce::try_assume_unique_for_key(nonce).ok()?,
                    aead::Aad::from(name),
                    &mut body[..],
                )
                .ok()?
                .len()
        };
        let state = SessionState::decode(&body[..plain_len])?;
        let age_ms = now_ms().checked_sub(state.issued_ms)?;
        let lifetime = state.lifetime_secs.min(self.lifetime_secs());
        (age_ms <= lifetime as u64 * 1000).then_some(state)
    }

    /// Record the first 0-RTT use of a ticket. Returns `false` if this
    /// ticket has already carried early data (a replay) or the register is
    /// full; the caller must then reject early data.
    pub(crate) fn claim_early_data(&self, ticket: &[u8]) -> bool {
        let digest: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, ticket)
            .as_ref()
            .try_into()
            .expect("SHA-256 output");
        let now = Instant::now();
        let mut strikes = self.strikes.lock().unwrap_or_else(|e| e.into_inner());
        if strikes.len() >= MAX_STRIKES {
            strikes.retain(|_, expiry| *expiry > now);
            if strikes.len() >= MAX_STRIKES {
                return false;
            }
        }
        // Remember for as long as the ticket could still decrypt.
        strikes.insert(digest, now + self.lifetime * 2).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> SessionState {
        SessionState {
            suite: CipherSuite::Aes128GcmSha256,
            issued_ms: now_ms(),
            lifetime_secs: 60,
            age_add: 0xdead_beef,
            max_early_data: 1024,
            psk: Zeroizing::new(vec![9; 32]),
            alpn: Some(b"h2".to_vec()),
            sni: Some("example.com".into()),
            client_certs: vec![vec![1, 2, 3], vec![4]],
        }
    }

    #[test]
    fn roundtrip() {
        let t = Ticketer::new(60).unwrap();
        let ticket = t.seal(&state()).unwrap();
        let s = t.open(&ticket).unwrap();
        assert_eq!(s.age_add, 0xdead_beef);
        assert_eq!(s.psk.to_vec(), vec![9; 32]);
        assert_eq!(s.alpn.as_deref(), Some(&b"h2"[..]));
        assert_eq!(s.sni.as_deref(), Some("example.com"));
        assert_eq!(s.client_certs, vec![vec![1, 2, 3], vec![4]]);
    }

    #[test]
    fn rejects_tampering_foreign_keys_and_expiry() {
        let t = Ticketer::new(60).unwrap();
        let ticket = t.seal(&state()).unwrap();
        for i in 0..ticket.len() {
            let mut bad = ticket.clone();
            bad[i] ^= 0x40;
            assert!(t.open(&bad).is_none(), "byte {i}");
        }
        assert!(t.open(&ticket[..ticket.len() - 1]).is_none());
        assert!(t.open(&[]).is_none());
        assert!(Ticketer::new(60).unwrap().open(&ticket).is_none());

        let mut old = state();
        old.issued_ms -= 61_000;
        assert!(t.open(&t.seal(&old).unwrap()).is_none());
        let mut future = state();
        future.issued_ms += 60_000;
        assert!(t.open(&t.seal(&future).unwrap()).is_none());
    }

    #[test]
    fn early_data_is_single_use() {
        let t = Ticketer::new(60).unwrap();
        assert!(t.claim_early_data(b"ticket-a"));
        assert!(!t.claim_early_data(b"ticket-a"));
        assert!(t.claim_early_data(b"ticket-b"));
    }
}
