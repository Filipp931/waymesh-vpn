use super::*;
use std::{hint::black_box, time::Instant};
use waymesh_link::PROBE_ADDR;

#[path = "../../../geo/tests/support/mod.rs"]
mod fixture;

const NOW: u64 = 1_800_000_000;
const PROTOCOLS: [Transport; 2] = [Transport::Tcp, Transport::Udp];
const RANGES: usize = 11_518;

#[test]
fn full_mode_time_errors_and_expiry_never_choose_direct() {
    let geo = fixture::synthetic(NOW);
    let full = Preview::new(None, None, &[]);
    let split = Preview::new(Some(&geo), None, &[]);
    let dst = SocketAddr::from((Ipv4Addr::from(geo.ranges()[0].0), 443));
    for protocol in PROTOCOLS {
        assert_eq!(full.classify(dst, protocol, NOW), Decision::Tunnel);
        for now in [0, NOW - 1, geo.expires_at(), u64::MAX] {
            assert_eq!(split.classify(dst, protocol, now), Decision::Tunnel);
        }
        for now in [NOW, geo.expires_at() - 1] {
            assert_eq!(split.classify(dst, protocol, now), Decision::RuDirect);
        }
    }

    // A replacement may remove a destination. Each preview stays bound to
    // the exact selected image, including while both versions are fresh.
    let newer = fixture::synthetic_count(NOW + 86_400, RANGES);
    let replacement = Preview::new(Some(&newer), None, &[]);
    let removed = SocketAddr::from((Ipv4Addr::from(geo.ranges()[0].1), 443));
    let check = |preview: &Preview| preview.classify(removed, Transport::Tcp, newer.checked_at());
    assert_eq!(check(&split), Decision::RuDirect);
    assert_eq!(check(&replacement), Decision::Tunnel);
}

#[test]
fn every_interval_edge_and_adjacent_gap_on_both_transports() {
    let geo = fixture::synthetic_count(NOW, RANGES);
    let preview = Preview::new(Some(&geo), None, &[]);
    assert_eq!(geo.ranges().len(), RANGES);
    for protocol in PROTOCOLS {
        for &(lo, hi) in geo.ranges() {
            let classify = |host: u32| {
                preview.classify(SocketAddr::from((Ipv4Addr::from(host), 443)), protocol, NOW)
            };
            assert_eq!(classify(lo - 1), Decision::Tunnel);
            assert_eq!(classify(lo), Decision::RuDirect);
            assert_eq!(classify(hi), Decision::RuDirect);
            assert_eq!(classify(hi + 1), Decision::Tunnel);
        }
    }
}

#[test]
fn relay_control_and_dns_have_priority_even_on_a_match() {
    let geo = fixture::synthetic(NOW);
    let base = geo.ranges()[0].0;
    let relay = Ipv4Addr::from(base);
    let a = Ipv4Addr::from(base + 1);
    let b = Ipv4Addr::from(base + 2);
    let other = Ipv4Addr::from(base + 3);
    let preview = Preview::new(Some(&geo), Some(relay), &[b, a, b]);
    for protocol in PROTOCOLS {
        let classify = |ip, port| preview.classify(SocketAddr::from((ip, port)), protocol, NOW);
        for port in [53, 853, 443, 8443, 65535] {
            assert_eq!(classify(relay, port), Decision::RelayOnly);
            for protected in [a, b, desktop::DNS, desktop::TUN_IP] {
                assert_eq!(classify(protected, port), Decision::Tunnel);
            }
        }
        assert_eq!(
            preview.classify(PROBE_ADDR, protocol, NOW),
            Decision::Tunnel
        );
        for port in [53, 853, 5353, 5355] {
            assert_eq!(classify(other, port), Decision::Tunnel);
        }
        if protocol == Transport::Udp {
            for port in [784, 8853] {
                assert_eq!(classify(other, port), Decision::Tunnel);
            }
        }
        assert_eq!(classify(other, 0), Decision::Blocked);
        assert_eq!(classify(other, 443), Decision::RuDirect);
    }
}

#[test]
fn local_dns_and_ipv6_keep_existing_guards() {
    let geo = fixture::synthetic(NOW);
    for approved in [None, Some(&geo)] {
        let preview = Preview::new(approved, None, &[]);
        for protocol in PROTOCOLS {
            let classify = |ip: &str, port| {
                let ip: IpAddr = ip.parse().unwrap();
                preview.classify(SocketAddr::from((ip, port)), protocol, NOW)
            };
            for ip in [
                "127.0.0.1",
                "192.168.0.1",
                "::1",
                "fd00::1",
                "fe80::1",
                "ff02::1",
            ] {
                assert_eq!(classify(ip, 443), Decision::Local);
                assert_eq!(classify(ip, 53), Decision::Blocked);
            }
            for ip in ["2001:db8::1", "64:ff9b::1", "::ffff:192.0.2.1"] {
                assert_eq!(classify(ip, 443), Decision::Blocked);
            }
        }
    }
}

#[test]
fn preview_cannot_open_an_exception_in_the_live_guard() {
    let geo = fixture::synthetic_count(NOW, RANGES);
    let relay = Ipv4Addr::new(192, 0, 2, 20);
    let preview = Preview::new(Some(&geo), Some(relay), &[]);
    let guard = crate::plan::protected_ranges(relay);
    for &(lo, hi) in geo.ranges() {
        let dst = SocketAddr::from((Ipv4Addr::from(lo), 443));
        assert_eq!(
            preview.classify(dst, Transport::Tcp, NOW),
            Decision::RuDirect
        );
        assert!(guard.iter().any(|&(first, last)| first <= lo && hi <= last));
    }
}

/// Deterministic shuffled accesses. Select misses inside gaps so both hits
/// and misses have to search the range index. No parsing in the timed loop.
fn workload(geo: &GeoRu, percent: usize) -> Vec<SocketAddr> {
    let mut seed = 42u32;
    let mut next = || {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        seed
    };
    let mut destinations = Vec::with_capacity(50_000);
    for i in 0..50_000 {
        let (lo, hi) = geo.ranges()[i % geo.ranges().len()];
        let offset = next() % (hi - lo + 1);
        let start = if i % 100 < percent { lo } else { hi + 1 };
        let port = if i % 2 == 0 { 443 } else { 8443 };
        destinations.push(SocketAddr::from((Ipv4Addr::from(start + offset), port)));
    }
    for i in (1..destinations.len()).rev() {
        destinations.swap(i, next() as usize % (i + 1));
    }
    destinations
}

#[test]
#[ignore = "release microbenchmark, no timing threshold"]
fn classification_load() {
    let geo = fixture::synthetic_count(NOW, RANGES);
    let relay = Ipv4Addr::new(192, 0, 2, 20);
    let control = [Ipv4Addr::new(192, 0, 2, 30)];
    for protocol in PROTOCOLS {
        for (approved, percent) in [
            (None, 50),
            (Some(&geo), 0),
            (Some(&geo), 50),
            (Some(&geo), 100),
        ] {
            let preview = Preview::new(approved, Some(relay), &control);
            let cases = workload(&geo, percent);
            let expected = if approved.is_some() {
                cases.len() * percent / 100
            } else {
                0
            };
            let run = || {
                black_box(&cases)
                    .iter()
                    .filter(|&&addr| preview.classify(addr, protocol, NOW) == Decision::RuDirect)
                    .count()
            };
            assert_eq!(run(), expected);
            let mut timings = [0f64; 21];
            for sample in &mut timings {
                let start = Instant::now();
                let matched = black_box(run());
                *sample = start.elapsed().as_secs_f64() * 1e9 / cases.len() as f64;
                assert_eq!(matched, expected);
            }
            timings.sort_unstable_by(f64::total_cmp);
            println!(
                "{protocol:?} split={} ranges={RANGES} hits={percent}% lookups={} batch_avg_ns_p50={:.2} batch_avg_ns_p95={:.2} median_Mlookups_s={:.2}",
                approved.is_some(),
                cases.len() * timings.len(),
                timings[10],
                timings[19],
                1e3 / timings[10]
            );
        }
    }
}
