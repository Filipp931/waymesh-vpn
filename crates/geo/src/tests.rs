use super::*;

const JAN_1: u64 = 1_767_308_399; // 2026-01-01 22:59:59 UTC
const START: u32 = 0x20000000;
fn generated(day: u64) -> GeoRu {
    let ranges = (0..2048)
        .map(|i| {
            let first = START + i * 32768;
            (first, first + 16383)
        })
        .collect();
    GeoRu::new(day, day + 2, [42; 32], ranges).unwrap()
}

#[test]
fn binary_search_includes_endpoints_and_excludes_holes() {
    let index = generated(JAN_1);
    assert_eq!(index.version(), 20260101);
    assert!(index.is_fresh(index.checked_at()));
    assert!(!index.is_fresh(index.checked_at() - 1));
    assert!(!index.is_fresh(index.expires_at()));
    assert!(index.is_fresh(index.expires_at() - 1));
    for &(lo, hi) in index.ranges() {
        for ip in [lo, lo + 1, hi - 1, hi] {
            assert!(index.contains(ip.into()));
        }
        for ip in [lo - 1, hi + 1] {
            assert!(!index.contains(ip.into()));
        }
    }
    assert_eq!(GeoRu::decode(&index.encode()).unwrap(), index);
}

#[test]
fn bounded_canonical_frames_require_a_valid_deadline_and_public_addresses() {
    let wire = generated(JAN_1).encode();
    for cut in [0, 4, 8, HEADER - 1, HEADER, wire.len() - 8, wire.len() - 1] {
        assert!(GeoRu::decode(&wire[..cut]).is_err());
    }
    assert_eq!(
        GeoRu::decode(&vec![0; MAX_ENCODED_LEN + 1]),
        Err(Error::Size)
    );
    for bad in [0, JAN_1 - 1, u64::MAX] {
        let mut bytes = wire.clone();
        bytes[4..12].copy_from_slice(&bad.to_be_bytes());
        assert_eq!(GeoRu::decode(&bytes), Err(Error::Time));
    }
    let mut stale = wire.clone();
    stale[12..20].copy_from_slice(&(JAN_1 + LIFETIME).to_be_bytes());
    assert_eq!(GeoRu::decode(&stale), Err(Error::Time));
    let mut ranges = generated(JAN_1).ranges().to_vec();
    for (lo, hi) in SPECIAL {
        ranges[0] = (lo, lo);
        ranges.sort_unstable();
        assert_eq!(
            GeoRu::new(JAN_1, JAN_1, [0; 32], ranges.clone()),
            Err(Error::Invalid)
        );
        ranges = generated(JAN_1).ranges().to_vec();
        // An interval can cross a reservation despite public endpoints.
        if lo != 0 && hi - lo < 0x10000 {
            ranges[0] = (lo - 1, hi + 1);
            ranges.sort_unstable();
            assert_eq!(
                GeoRu::new(JAN_1, JAN_1, [0; 32], ranges.clone()),
                Err(Error::Invalid)
            );
            ranges = generated(JAN_1).ranges().to_vec();
        }
    }
    for pair in [
        (START + 8, START),
        (START, START + 32_767),
        (START, START + 32_768),
        (START, START + (1 << 20)),
    ] {
        ranges[0] = pair;
        assert_eq!(
            GeoRu::new(JAN_1, JAN_1, [0; 32], ranges.clone()),
            Err(Error::Invalid)
        );
    }
}

#[cfg(feature = "desktop")]
pub(crate) mod desktop {
    use super::*;
    use crate::store::Snapshot;
    use std::{fmt::Write as _, fs};
    use tempfile::tempdir;

    pub(crate) fn release() -> String {
        let mut input = format!(
            "# test\n\n2|ripencc|{JAN_1}|2052|19700101|20260101|+0100\n\
        ripencc|*|ipv4|*|2050|summary\n\
        ripencc|*|asn|*|1|summary\n\
        ripencc|*|ipv6|*|1|summary\n\
        ripencc|ZZ|asn|64512|1|00000000|allocated\n\
        ripencc|RU|ipv6|2001:db8::|32|20200101|assigned\n\
        ripencc|ZZ|ipv4|192.0.2.0|256|20220101|assigned\n\
        ripencc|RU|ipv4|32.0.0.5|16379|20220301|assigned\n\
        ripencc|RU|ipv4|32.0.0.0|5|20220228|allocated\n"
        );
        for &(lo, _) in generated(JAN_1).ranges()[1..].iter().rev() {
            writeln!(
                input,
                "ripencc|RU|ipv4|{}|16384|20201201|allocated",
                Ipv4Addr::from(lo)
            )
            .unwrap();
        }
        input
    }

    #[test]
    fn unsorted_non_cidr_ranges_merge_only_when_adjacent_and_ru() {
        let input = release();
        let parse = |s: &str| registry::parse(s.as_bytes(), [42; 32], JAN_1 + 2).map(|p| p.0);
        assert_eq!(parse(&input).unwrap(), generated(JAN_1));
        for (original, changed) in [
            ("2|ripencc", "2|other"),
            ("20260101", "20260102"),
            ("2052|1970", "2051|1970"),
            ("2050|summary", "2049|summary"),
            ("*|asn|", "*|ipv4|"),
            ("+0100", "+0200"),
            ("16379|", "32768|"),
            ("32.0.0.5", "32.0.0.4"),
            ("192.0.2.0", "32.0.0.0"),
            ("32.0.0.0|5", "255.255.255.254|5"),
            ("|5|2022", "|0|2022"),
            ("ZZ|ipv4", "RU|ipv4"),
            ("RU|ipv4", "ru|ipv4"),
            ("|assigned", "|reserved"),
            ("|assigned", "|assigned|extra"),
            ("20220228", "20220230"),
            ("|32|2020", "|129|2020"),
        ] {
            let changed = input.replacen(original, changed, 1);
            assert!(parse(&changed).is_err(), "accepted {original}");
        }
        assert!(parse(input.trim_end()).is_err());
        assert!(parse(&input[..input.len() - 200]).is_err());
        assert_eq!(
            registry::parse(input.as_bytes(), [0; 32], JAN_1 - 1),
            Err(Error::Time)
        );
        assert_eq!(
            registry::parse(input.as_bytes(), [0; 32], JAN_1 + LIFETIME),
            Err(Error::Time)
        );
    }

    fn snapshot(day: u64) -> Snapshot {
        Snapshot {
            index: generated(day),
            tags: ["\"origin\"".into(), "\"mirror\"".into()],
        }
    }

    #[test]
    fn missing_or_unreadable_registration_data_is_independent_of_routes() {
        let temp = tempdir().unwrap();
        let dir = temp.path().join("geo");
        let store = GeoStore::new(dir.clone());
        assert_eq!(store.load(), Ok(None));
        assert_eq!(store.registrations(), Ok(None));
        assert!(!dir.exists());
        let _guard = store.writer().unwrap();
        let index = store.commit(None, None, snapshot(JAN_1)).unwrap();
        fs::create_dir(dir.join("registry.cache")).unwrap();
        assert_eq!(store.registrations(), Err(Error::Storage));
        assert_eq!(store.load(), Ok(Some(index)));
    }

    #[test]
    fn registration_hints_skip_special_addresses_and_non_country_codes() {
        let now = JAN_1 + 2;
        let original = release();
        for (code, ip) in [
            ("ZZ", "40.0.0.3"),
            ("AP", "40.0.0.3"),
            ("EU", "40.0.0.3"),
            ("XX", "40.0.0.3"),
            ("DE", "192.0.2.3"),
            ("DE", "10.0.0.3"),
        ] {
            let record = format!("{code}|ipv4|{ip}|1");
            let text = original.replace("ZZ|ipv4|192.0.2.0|256", &record);
            let (index, hints) = registry::parse(text.as_bytes(), [42; 32], now).unwrap();
            assert_eq!(hints.country(&index, ip.parse().unwrap(), now), None);
            assert_eq!(index, generated(JAN_1));
        }
    }

    #[test]
    fn optional_codes_are_authenticated_bound_to_the_release_and_do_not_change_georu() {
        let text = release().replace("ZZ|ipv4|192.0.2.0|256", "DE|ipv4|40.0.0.3|7");
        let now = JAN_1 + 2;
        let (index, hints) = registry::parse(text.as_bytes(), [42; 32], now).unwrap();
        assert_eq!(index.encode(), generated(JAN_1).encode());
        let temp = tempdir().unwrap();
        let dir = temp.path().join("geo");
        let store = GeoStore::new(dir.clone());
        let _guard = store.writer().unwrap();
        store.commit(None, None, snapshot(JAN_1)).unwrap();
        assert_eq!(store.registrations(), Ok(None));
        let original = fs::read(dir.join("ru.cache")).unwrap();
        store.save_registrations(&hints).unwrap();
        let stored = GeoStore::new(dir.clone()).registrations().unwrap().unwrap();
        assert_eq!(stored, hints);
        let ip = |octet| Ipv4Addr::new(40, 0, 0, octet);
        for n in [3, 5, 9] {
            assert_eq!(stored.country(&index, ip(n), now), Some("DE"));
            assert!(!index.contains(ip(n)));
        }
        for n in [2, 10] {
            assert_eq!(stored.country(&index, ip(n), now), None);
        }
        assert_eq!(stored.country(&index, START.into(), now), Some("RU"));
        assert_eq!(stored.country(&index, ip(3), now - 1), None);
        assert_eq!(stored.country(&index, ip(3), index.expires_at()), None);
        let mut other = index.clone();
        other.digest[0] ^= 1;
        assert_eq!(stored.country(&other, ip(3), now), None);

        let path = dir.join("registry.cache");
        let mut content = fs::read(&path).unwrap();
        content[100] ^= 1;
        fs::write(&path, content).unwrap();
        assert_eq!(store.registrations(), Err(Error::Integrity));
        fs::write(&path, &original).unwrap();
        assert_eq!(store.registrations(), Err(Error::Integrity));
        fs::write(&path, vec![0; 3_100_000]).unwrap();
        assert_eq!(store.registrations(), Err(Error::Size));
        assert_eq!(fs::read(dir.join("ru.cache")).unwrap(), original);
        assert_eq!(store.load(), Ok(Some(index)));
    }

    #[test]
    fn restart_is_atomic_and_rejects_rollback_forks_and_equal_size_substitutions() {
        let temp = tempdir().unwrap();
        let store = GeoStore::new(temp.path().join("geo"));
        assert_eq!(store.load(), Ok(None));
        let guard = store.writer().unwrap();
        assert!(matches!(store.writer(), Err(Error::Busy)));
        store.commit(None, None, snapshot(JAN_1)).unwrap();
        drop(guard);
        let reopened = GeoStore::new(temp.path().join("geo"));
        let _guard = reopened.writer().unwrap();
        let old = reopened.read().unwrap().unwrap();
        assert_eq!(old.tags, snapshot(JAN_1).tags);
        assert_eq!(old.index, generated(JAN_1));
        assert_eq!(
            reopened.commit(Some(&old), None, snapshot(JAN_1 - 86400)),
            Err(Error::Rollback)
        );
        let mut fork = snapshot(JAN_1);
        fork.index.digest[0] ^= 1;
        assert_eq!(
            reopened.commit(Some(&old), None, fork),
            Err(Error::Rollback)
        );
        let mut changed = snapshot(JAN_1 + 86400);
        for (lo, hi) in Arc::make_mut(&mut changed.index.ranges) {
            *lo += 16384;
            *hi += 16384;
        }
        assert_eq!(
            reopened.commit(Some(&old), None, changed),
            Err(Error::Coverage)
        );
        let mut invalid = snapshot(JAN_1 + 86400);
        invalid.tags[0] = "\r\n".into();
        assert_eq!(
            reopened.commit(Some(&old), None, invalid),
            Err(Error::Invalid)
        );
        fs::write(temp.path().join("geo").join("unfinished.tmp"), b"truncated").unwrap();
        assert_eq!(reopened.load().unwrap().unwrap(), old.index);
        let next = reopened
            .commit(Some(&old), None, snapshot(JAN_1 + 86400))
            .unwrap();
        assert_eq!(reopened.load().unwrap().unwrap(), next);
    }

    #[test]
    fn reset_and_restore_cannot_discard_the_running_consoles_baseline() {
        let temp = tempdir().unwrap();
        let dir = temp.path().join("geo");
        let store = GeoStore::new(dir.clone());
        let guard = store.writer().unwrap();
        let disk = dir.join("ru.cache");
        let first = store.commit(None, None, snapshot(JAN_1)).unwrap();
        let backup = fs::read(&disk).unwrap();
        let old = store.read().unwrap();
        let current = store
            .commit(old.as_ref(), Some(&first), snapshot(JAN_1 + 86400))
            .unwrap();
        let latest = store.read().unwrap();

        // A backup replaces the file during a download, despite the lock.
        fs::write(&disk, backup).unwrap();
        let commit = |before: Option<&Snapshot>, next| store.commit(before, Some(&current), next);
        assert_eq!(
            commit(latest.as_ref(), snapshot(JAN_1 + 2 * 86400)),
            Err(Error::Integrity)
        );
        assert_eq!(store.load().unwrap().unwrap(), first);
        assert_eq!(commit(old.as_ref(), snapshot(JAN_1)), Err(Error::Rollback));

        // A missing file forces a full check against the in-memory snapshot.
        fs::remove_file(&disk).unwrap();
        assert_eq!(commit(None, snapshot(JAN_1)), Err(Error::Rollback));
        let mut fork = snapshot(JAN_1 + 86400);
        fork.index.digest[0] ^= 1;
        assert_eq!(commit(None, fork), Err(Error::Rollback));
        let mut changed = snapshot(JAN_1 + 2 * 86400);
        for (lo, hi) in Arc::make_mut(&mut changed.index.ranges) {
            *lo += 16384;
            *hi += 16384;
        }
        assert_eq!(commit(None, changed), Err(Error::Coverage));
        assert!(!disk.exists());
        let recovered = commit(None, snapshot(JAN_1 + 2 * 86400)).unwrap();
        drop(guard);
        assert_eq!(GeoStore::new(dir).load().unwrap(), Some(recovered));
    }

    #[test]
    fn concurrent_startup_allows_one_writer_and_releases_it_on_abort() {
        let temp = tempdir().unwrap();
        let store = GeoStore::new(temp.path().join("geo"));
        let start = std::sync::Barrier::new(4);
        let finish = std::sync::Barrier::new(4);
        let winners = std::thread::scope(|scope| {
            let contenders: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        let guard = store.writer();
                        finish.wait();
                        match guard {
                            Ok(_) => 1,
                            Err(Error::Busy) => 0,
                            Err(e) => panic!("unexpected lock error: {e}"),
                        }
                    })
                })
                .collect();
            contenders
                .into_iter()
                .map(|t| t.join().unwrap())
                .sum::<u32>()
        });
        assert_eq!(winners, 1);
        assert!(store.load().unwrap().is_none());
        let _guard = store.writer().unwrap();
        store.commit(None, None, snapshot(JAN_1)).unwrap();
    }

    #[test]
    fn modified_key_cache_or_validator_never_reaches_lookup() {
        let temp = tempdir().unwrap();
        let dir = temp.path().join("geo");
        let store = GeoStore::new(dir.clone());
        let _guard = store.writer().unwrap();
        store.commit(None, None, snapshot(JAN_1)).unwrap();
        for (name, offset) in [("ru.cache", 4), ("ru.cache", 100), ("cache.key", 0)] {
            let path = dir.join(name);
            let mut bytes = fs::read(&path).unwrap();
            bytes[offset] ^= 1;
            fs::write(&path, &bytes).unwrap();
            assert_eq!(store.load(), Err(Error::Integrity));
            bytes[offset] ^= 1;
            fs::write(&path, &bytes).unwrap();
        }
        fs::remove_file(dir.join("cache.key")).unwrap();
        assert_eq!(store.load(), Err(Error::Integrity));
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_files_and_no_link_following() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let temp = tempdir().unwrap();
        let dir = temp.path().join("geo");
        let store = GeoStore::new(dir.clone());
        let guard = store.writer().unwrap();
        store.commit(None, None, snapshot(JAN_1)).unwrap();
        drop(guard);
        assert_eq!(dir.metadata().unwrap().mode() & 0o777, 0o700);
        for name in ["cache.key", "ru.cache", "writer.lock"] {
            assert_eq!(dir.join(name).metadata().unwrap().mode() & 0o777, 0o600);
        }
        let link = temp.path().join("linked");
        symlink(&dir, &link).unwrap();
        assert_eq!(GeoStore::new(link).load(), Err(Error::Storage));
        fs::rename(dir.join("ru.cache"), dir.join("other")).unwrap();
        symlink("other", dir.join("ru.cache")).unwrap();
        assert_eq!(store.load(), Err(Error::Storage));
    }
}
