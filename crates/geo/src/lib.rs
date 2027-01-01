//! Public IPv4 ranges registered to RU holders at RIPE NCC.
//! A match says nothing about physical location or the desired forwarding path.
#![forbid(unsafe_code)]

use std::{net::Ipv4Addr, sync::Arc};
use thiserror::Error;
use time::OffsetDateTime;

#[cfg(feature = "desktop")]
mod registry;
#[cfg(feature = "desktop")]
mod store;
#[cfg(feature = "desktop")]
mod update;
#[cfg(feature = "desktop")]
pub use store::{GeoStore, Registrations};
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum Error {
    #[error("GeoRU data has an invalid format or address range")]
    Invalid,
    #[error("GeoRU data exceeds the size limit")]
    Size,
    #[error("GeoRU publication is stale, in the future or inconsistent with the clock")]
    Time,
    #[error("GeoRU publication is older than the cache or conflicts with its version")]
    Rollback,
    #[error("GeoRU address coverage changed unexpectedly")]
    Coverage,
    #[error("GeoRU HTTPS source is unavailable or returned an unexpected response")]
    Source,
    #[error("RIPE NCC and the APNIC mirror disagree. Retry after the mirror updates")]
    Disagreement,
    #[error("Cannot access the private GeoRU cache")]
    Storage,
    #[error("GeoRU cache integrity check failed")]
    Integrity,
    #[error("Another GeoRU update is running")]
    Busy,
}

const LIFETIME: u64 = 72 * 3600;
const MAGIC: &[u8; 4] = b"WGR1";
const HEADER: usize = 4 + 8 + 8 + 32;
const MAX_RANGES: usize = 16_384;
/// Bound the length before allocating a buffer for an authenticated IPC frame.
pub const MAX_ENCODED_LEN: usize = HEADER + MAX_RANGES * 8;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeoRu {
    version: u32,
    serial: u64,
    checked: u64,
    digest: [u8; 32],
    ranges: Arc<[(u32, u32)]>,
}

// Include globally reachable special-use assignments as a precaution.
// https://www.iana.org/assignments/iana-ipv4-special-registry/
const SPECIAL: [(u32, u32); 17] = [
    (0x00000000, 0x00ffffff), // this network
    (0x0a000000, 0x0affffff),
    (0x64400000, 0x647fffff), // shared
    (0x7f000000, 0x7fffffff),
    (0xa9fe0000, 0xa9feffff),
    (0xac100000, 0xac1fffff),
    (0xc0000000, 0xc00000ff), // protocol assignments
    (0xc0000200, 0xc00002ff),
    (0xc01fc400, 0xc01fc4ff), // AS112
    (0xc034c100, 0xc034c1ff), // AMT
    (0xc0586300, 0xc05863ff), // 6to4
    (0xc0a80000, 0xc0a8ffff),
    (0xc0af3000, 0xc0af30ff), // AS112
    (0xc6120000, 0xc613ffff), // benchmarking
    (0xc6336400, 0xc63364ff),
    (0xcb007100, 0xcb0071ff),
    (0xe0000000, u32::MAX), // multicast and reserved
];

// RIPE NCC uses the Unix second ending the day in CET/CEST as its serial.
fn publication(serial: u64) -> Result<u32, Error> {
    let second = i64::try_from(serial).map_err(|_| Error::Time)?;
    let dt = OffsetDateTime::from_unix_timestamp(second).map_err(|_| Error::Time)?;
    if !(2020..=9999).contains(&dt.year()) || !matches!(dt.to_hms(), (21 | 22, 59, 59)) {
        return Err(Error::Time);
    }
    Ok(dt.year() as u32 * 10000 + dt.month() as u32 * 100 + dt.day() as u32)
}

impl GeoRu {
    fn new(
        serial: u64,
        checked: u64,
        digest: [u8; 32],
        ranges: Vec<(u32, u32)>,
    ) -> Result<Self, Error> {
        let version = publication(serial)?;
        if !(serial..serial + LIFETIME).contains(&checked) {
            return Err(Error::Time);
        }
        if !(2048..=MAX_RANGES).contains(&ranges.len()) {
            return Err(Error::Coverage);
        }
        let mut total = 0u64;
        let mut previous = None;
        for &(lo, hi) in &ranges {
            if lo > hi
                || hi - lo >= 1 << 20
                || previous.is_some_and(|last: u32| lo <= last.saturating_add(1))
                || SPECIAL
                    .iter()
                    .any(|&(first, last)| lo <= last && hi >= first)
            {
                return Err(Error::Invalid);
            }
            previous = Some(hi);
            total += u64::from(hi - lo + 1);
        }
        if !(32_000_000..=56_000_000).contains(&total) {
            return Err(Error::Coverage);
        }
        Ok(Self {
            version,
            serial,
            checked,
            digest,
            ranges: ranges.into(),
        })
    }

    /// The caller checks freshness and routing exceptions before allowing a bypass.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        let index = self.ranges.partition_point(|&(_, end)| end < ip);
        self.ranges
            .get(index)
            .is_some_and(|&(start, _)| start <= ip)
    }

    /// Sorted, disjoint, inclusive host-order IPv4 intervals.
    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.ranges
    }

    /// End date of the RIPE NCC release as YYYYMMDD.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Last successful check against both mirrors in Unix seconds.
    pub fn checked_at(&self) -> u64 {
        self.checked
    }

    /// Exclusive deadline in Unix seconds, independent of cache revalidation.
    pub fn expires_at(&self) -> u64 {
        self.serial + LIFETIME
    }

    pub fn is_fresh(&self, now: u64) -> bool {
        (self.checked..self.expires_at()).contains(&now)
    }

    /// For an authenticated channel only. This frame carries no authority of its own.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + self.ranges.len() * 8);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.serial.to_be_bytes());
        bytes.extend_from_slice(&self.checked.to_be_bytes());
        bytes.extend_from_slice(&self.digest);
        for &(start, end) in self.ranges.iter() {
            bytes.extend_from_slice(&start.to_be_bytes());
            bytes.extend_from_slice(&end.to_be_bytes());
        }
        bytes
    }

    /// Validate structure after authenticating the sender. Check `is_fresh` before use.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ENCODED_LEN {
            return Err(Error::Size);
        }
        if bytes.len() < HEADER
            || !bytes.starts_with(MAGIC)
            || !(bytes.len() - HEADER).is_multiple_of(8)
        {
            return Err(Error::Invalid);
        }
        let serial = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
        let checked = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let digest = bytes[20..HEADER].try_into().unwrap();
        let ranges = bytes[HEADER..]
            .chunks_exact(8)
            .map(|pair| {
                (
                    u32::from_be_bytes(pair[..4].try_into().unwrap()),
                    u32::from_be_bytes(pair[4..].try_into().unwrap()),
                )
            })
            .collect();
        Self::new(serial, checked, digest, ranges)
    }
}
