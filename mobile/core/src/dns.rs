//! One encrypted UDP association per resolver, independent of client ports.
use std::{collections::HashMap, net::SocketAddrV4, time::Duration};

use tokio::time::Instant;

pub const MAX_PENDING: usize = 256;
const TIMEOUT: Duration = Duration::from_secs(10);

// Only multiplex ordinary single-question DNS. Other UDP stays opaque.
pub fn question(body: &[u8], response: bool) -> Option<&[u8]> {
    let expected = if response { 0x80 } else { 0 };
    if body.get(2)? & 0xf8 != expected || body.get(4..6)? != [0, 1] {
        return None;
    }
    let mut pos = 12;
    loop {
        let len = usize::from(*body.get(pos)?);
        pos += 1 + len;
        if len > 63 || pos > 12 + 255 {
            return None;
        }
        if len == 0 {
            return body.get(12..pos + 4);
        }
    }
}

struct Query {
    client: SocketAddrV4,
    original: [u8; 2],
    question: Vec<u8>,
    expires: Instant,
}

#[derive(Default)]
pub struct Pending {
    queries: HashMap<u16, Query>,
    // Sample without replacement. Late answers cannot match a subsequent
    // query, even when both clients used the same ID and question.
    unused: Option<Vec<u16>>,
}

impl Pending {
    // Keep at least half the ID space available for random selection.
    // Drain in-flight replies before replacing the encrypted session.
    pub fn retiring(&self) -> bool {
        self.unused.as_ref().is_some_and(|ids| ids.len() <= 32768)
    }

    pub fn last_expiry(&self) -> Option<Instant> {
        self.queries.values().map(|q| q.expires).max()
    }

    pub fn query(&mut self, client: SocketAddrV4, body: &mut [u8], now: Instant) -> Option<()> {
        self.queries.retain(|_, q| q.expires > now);
        if self.queries.len() >= MAX_PENDING || self.retiring() {
            return None;
        }
        let question = question(body, false)?.to_vec();
        let ids = self.unused.get_or_insert_with(|| (0..=u16::MAX).collect());
        let index = (getrandom::u32().ok()? as usize).checked_rem(ids.len())?;
        let id = ids.swap_remove(index);
        self.queries.insert(
            id,
            Query {
                client,
                original: [body[0], body[1]],
                question,
                expires: now + TIMEOUT,
            },
        );
        body[..2].copy_from_slice(&id.to_be_bytes());
        Some(())
    }

    pub fn answer(&mut self, body: &mut [u8], now: Instant) -> Option<SocketAddrV4> {
        let question = question(body, true)?;
        let id = u16::from_be_bytes([body[0], body[1]]);
        let query = self.queries.get(&id)?;
        if query.expires <= now || question != query.question {
            return None;
        }
        let query = self.queries.remove(&id)?;
        body[..2].copy_from_slice(&query.original);
        Some(query.client)
    }
}
