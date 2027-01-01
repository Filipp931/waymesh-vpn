//! Strict subset of the RIPE NCC v2 delegated statistics exchange format.
use super::{Error, GeoRu, Registrations, publication};
use std::net::{Ipv4Addr, Ipv6Addr};
use time::{Date, Month};

pub(super) const MAX_RECORDS: u32 = 300_000;

fn fields<const N: usize>(line: &str) -> Result<[&str; N], Error> {
    let mut parts = line.split('|');
    let mut output = [""; N];
    for value in &mut output {
        *value = parts.next().ok_or(Error::Invalid)?;
    }
    if parts.next().is_some() {
        return Err(Error::Invalid);
    }
    Ok(output)
}

fn number(field: &str) -> Result<u32, Error> {
    if !field.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::Invalid);
    }
    field.parse().map_err(|_| Error::Invalid)
}

fn date(field: &str) -> Result<u32, Error> {
    if field.len() != 8 {
        return Err(Error::Invalid);
    }
    let n = number(field)?;
    if n != 0 {
        let month = Month::try_from((n / 100 % 100) as u8).map_err(|_| Error::Invalid)?;
        Date::from_calendar_date((n / 10000) as i32, month, (n % 100) as u8)
            .map_err(|_| Error::Invalid)?;
    }
    Ok(n)
}

fn kind(field: &str) -> Result<usize, Error> {
    match field {
        "ipv4" => Ok(0),
        "ipv6" => Ok(1),
        "asn" => Ok(2),
        _ => Err(Error::Invalid),
    }
}

pub(super) fn parse(
    bytes: &[u8],
    digest: [u8; 32],
    now: u64,
) -> Result<(GeoRu, Registrations), Error> {
    if !bytes.ends_with(b"\n") || !bytes.is_ascii() {
        return Err(Error::Invalid);
    }
    let mut lines = str::from_utf8(bytes)
        .map_err(|_| Error::Invalid)?
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let ["2", "ripencc", serial, total, "19700101", end, zone] =
        fields(lines.next().ok_or(Error::Invalid)?)?
    else {
        return Err(Error::Invalid);
    };
    let serial = u64::from(number(serial)?);
    let version = publication(serial)?;
    let expected_zone = if serial % 86400 == 23 * 3600 - 1 {
        "+0100"
    } else {
        "+0200"
    };
    if zone != expected_zone || date(end)? != version {
        return Err(Error::Time);
    }
    let total = number(total)?;
    if total > MAX_RECORDS {
        return Err(Error::Size);
    }
    let mut remaining = [0; 3];
    for _ in 0..3 {
        let ["ripencc", "*", ty, "*", count, "summary"] =
            fields(lines.next().ok_or(Error::Invalid)?)?
        else {
            return Err(Error::Invalid);
        };
        let count = number(count)?;
        let slot = &mut remaining[kind(ty)?];
        if *slot != 0 || !(1..=total).contains(&count) {
            return Err(Error::Invalid);
        }
        *slot = count;
    }
    if remaining.iter().sum::<u32>() != total {
        return Err(Error::Invalid);
    }
    let mut ipv4 = Vec::with_capacity(remaining[0] as usize);
    for line in lines {
        let [
            "ripencc",
            cc,
            ty,
            start,
            value,
            day,
            "allocated" | "assigned",
        ] = fields(line)?
        else {
            return Err(Error::Invalid);
        };
        let slot = &mut remaining[kind(ty)?];
        *slot = slot.checked_sub(1).ok_or(Error::Invalid)?;
        let value = number(value)?;
        if cc.len() != 2
            || !cc.bytes().all(|c| c.is_ascii_uppercase())
            || value == 0
            || date(day)? > version
        {
            return Err(Error::Invalid);
        }
        match ty {
            "ipv4" => {
                let lo = u32::from(start.parse::<Ipv4Addr>().map_err(|_| Error::Invalid)?);
                let hi = lo.checked_add(value - 1).ok_or(Error::Invalid)?;
                ipv4.push((lo, hi, [cc.as_bytes()[0], cc.as_bytes()[1]]));
            }
            "ipv6" if value <= 128 => {
                start.parse::<Ipv6Addr>().map_err(|_| Error::Invalid)?;
            }
            "asn" => {
                number(start)?
                    .checked_add(value - 1)
                    .ok_or(Error::Invalid)?;
            }
            _ => return Err(Error::Invalid),
        }
    }
    if remaining != [0; 3] {
        return Err(Error::Invalid);
    }
    ipv4.sort_unstable();
    // Reject conflicting ownership, including overlaps with non-RU records.
    if ipv4.windows(2).any(|w| w[0].1 >= w[1].0) {
        return Err(Error::Invalid);
    }
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for &(lo, hi, country) in &ipv4 {
        if &country != b"RU" {
            continue;
        }
        if let Some((_, last)) = ranges.last_mut()
            && last.checked_add(1) == Some(lo)
        {
            *last = hi;
        } else {
            ranges.push((lo, hi));
        }
    }
    let index = GeoRu::new(serial, now, digest, ranges)?;
    Ok((
        index,
        Registrations {
            digest,
            ranges: ipv4,
        },
    ))
}

// Compare exact address coverage. Equal-size substitutions must also count.
pub(super) fn advance(old: &GeoRu, new: &GeoRu) -> Result<(), Error> {
    if new.checked < old.checked
        || new.version < old.version
        || (new.version == old.version && (new.digest != old.digest || new.ranges != old.ranges))
    {
        return Err(Error::Rollback);
    }
    let size = |snapshot: &GeoRu| {
        snapshot
            .ranges
            .iter()
            .map(|&(lo, hi)| u64::from(hi - lo + 1))
            .sum::<u64>()
    };
    let (mut i, mut j, mut overlap) = (0, 0, 0u64);
    while i < old.ranges.len() && j < new.ranges.len() {
        let (a, b) = old.ranges[i];
        let (c, d) = new.ranges[j];
        if a <= d && c <= b {
            overlap += u64::from(b.min(d) - a.max(c) + 1);
        }
        if b <= d {
            i += 1;
        }
        if b >= d {
            j += 1;
        }
    }
    let previous = size(old);
    let changed = previous + size(new) - 2 * overlap;
    if changed * 100 > previous * 2 {
        return Err(Error::Coverage);
    }
    Ok(())
}
