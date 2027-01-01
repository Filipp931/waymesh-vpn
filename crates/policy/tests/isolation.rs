use waymesh_policy::{Health, Member, Strategy, choose};

const STRATEGIES: [Strategy; 7] = [
    Strategy::Priority,
    Strategy::Weighted,
    Strategy::RoundRobin,
    Strategy::Quality,
    Strategy::Latency,
    Strategy::Throughput,
    Strategy::Sticky,
];

fn member(id: u32, tier: u32, weight: u32) -> Member {
    Member {
        id,
        tier,
        weight,
        enabled: true,
    }
}

fn online(id: u32) -> Health {
    Health {
        id,
        online: true,
        rtt_ms: 35,
        mbps: 100,
        loss_bp: 25,
    }
}

fn check_all(members: &[Member], health: &[Health], expected: Option<u32>) {
    for (index, strategy) in STRATEGIES.iter().copied().enumerate() {
        for (seq, site) in [(0, 0), (1, 23), (101, 42), (u32::MAX, u32::MAX)] {
            assert_eq!(
                choose(members, health, strategy, seq, site),
                expected,
                "strategy #{index}, seq={seq}, site={site}, members={members:?}, health={health:?}",
            );
        }
    }
}

#[test]
fn shared_monitoring_never_grants_another_groups_exit() {
    let family = [member(10, 0, 1)];
    let guests = [member(20, 0, 1)];
    let mut health = [online(20), online(10)];
    check_all(&family, &health, Some(10));
    check_all(&guests, &health, Some(20));
    health[1].online = false;
    check_all(&family, &health, None);
    check_all(&guests, &health, Some(20));
    check_all(&family, &health[..1], None);
    check_all(&[], &health, None);
    check_all(&guests, &[], None);
}

#[test]
fn duplicate_metrics_for_an_unrelated_group_are_ignored() {
    let members = [member(10, 0, 1)];
    let health = [online(20), online(10), online(20)];
    check_all(&members, &health, Some(10));
}

#[test]
fn disabling_or_revoking_the_current_exit_removes_it_immediately() {
    let mut members = [member(7, 0, 100), member(2, 1, 1)];
    let health = [online(7), online(2), online(9)];
    check_all(&members, &health, Some(7));
    members[0].enabled = false;
    check_all(&members, &health, Some(2));
    check_all(&members[1..], &health, Some(2));
    members[1].enabled = false;
    check_all(&members, &health, None);
    members[0].enabled = true;
    check_all(&members, &health, Some(7));
}

#[test]
fn every_strategy_stays_in_the_first_available_tier() {
    // Each base-4 digit represents missing health, offline, disabled or live.
    // The four exits appear out of tier order and health arrives in reverse order.
    for state in 0..256_u32 {
        let mut members = [
            member(50, 2, 100),
            member(8, 0, 1),
            member(30, 1, 9),
            member(2, 0, 3),
        ];
        let mut health = vec![Health {
            rtt_ms: 1,
            mbps: 9999,
            loss_bp: 0,
            ..online(99)
        }];
        let mut eligible = [Vec::new(), Vec::new(), Vec::new()];
        for (i, m) in members.iter_mut().enumerate().rev() {
            match (state >> (2 * i)) & 3 {
                0 => continue,
                1 => {
                    health.push(Health {
                        online: false,
                        ..online(m.id)
                    });
                    continue;
                }
                2 => m.enabled = false,
                _ => eligible[m.tier as usize].push(m.id),
            }
            health.push(online(m.id));
        }
        let allowed = eligible.iter().find(|ids| !ids.is_empty());
        for (index, strategy) in STRATEGIES.iter().copied().enumerate() {
            for seq in [0, 1, 11, 99, u32::MAX] {
                let result = choose(&members, &health, strategy, seq, seq);
                let valid = match (allowed, result) {
                    (None, None) => true,
                    (Some(ids), Some(id)) => ids.contains(&id),
                    _ => false,
                };
                assert!(
                    valid,
                    "state={state}, strategy #{index}, seq={seq}, expected {allowed:?}, got {result:?}"
                );
            }
        }
    }
}

#[test]
fn invalid_configuration_rejects_the_whole_group_even_with_a_healthy_primary() {
    let first = member(5, 0, 1);
    for invalid in [
        member(0, 1, 1),
        member(6, 1, 0),
        member(6, 1, 101),
        member(6, 1, u32::MAX),
        member(6, 3, 1),
        member(6, u32::MAX, 1),
        member(5, 2, 1),
    ] {
        check_all(&[first, invalid], &[online(5), online(6)], None);
        check_all(&[invalid, first], &[online(5)], None);
    }
}

#[test]
fn duplicates_for_a_group_member_cannot_be_resolved_by_input_order() {
    let members = [member(1, 0, 1), member(2, 1, 1)];
    let offline = Health {
        online: false,
        ..online(1)
    };
    for health in [
        [online(1), online(2), offline],
        [offline, online(2), online(1)],
        [online(2), online(1), online(2)],
    ] {
        check_all(&members, &health, None);
    }
}

#[test]
fn priority_uses_member_order_then_falls_back_within_the_same_tier() {
    let members = [member(3, 1, 100), member(88, 0, 1), member(7, 0, 99)];
    let mut health = [online(7), online(3), online(88)];
    let pick = |h: &[Health]| choose(&members, h, Strategy::Priority, 23, 8);
    assert_eq!(pick(&health), Some(88));
    health[2].online = false;
    assert_eq!(pick(&health), Some(7));
    health[0].online = false;
    assert_eq!(pick(&health), Some(3));
}

#[test]
fn weighted_cycle_counts_only_live_members_of_the_selected_tier() {
    let members = [
        member(7, 0, 7),
        member(9, 0, 100),
        member(5, 0, 3),
        member(4, 1, 100),
    ];
    let health = [online(4), online(5), online(7), online(10)];
    for start in [0, 10, 100] {
        let mut count = [0; 2];
        for seq in start..start + 10 {
            match choose(&members, &health, Strategy::Weighted, seq, 5) {
                Some(7) => count[0] += 1,
                Some(5) => count[1] += 1,
                other => panic!("unexpected exit {other:?} at seq={seq}"),
            }
        }
        assert_eq!(count, [7, 3]);
    }
}

#[test]
fn round_robin_ignores_weights_and_skips_unavailable_members() {
    let members = [member(1, 0, 1), member(2, 0, 5), member(3, 0, 100)];
    let health = [online(3), online(1)];
    let pick = |seq| choose(&members, &health, Strategy::RoundRobin, seq, 5);
    assert!(matches!(pick(0), Some(1) | Some(3)));
    assert!(matches!(pick(1), Some(1) | Some(3)));
    assert_ne!(pick(0), pick(1));
    assert_eq!(pick(0), pick(2));
    assert_eq!(pick(1), pick(3));
}

#[test]
fn sticky_uses_the_site_instead_of_always_choosing_the_first_member() {
    let members = [member(10, 0, 1), member(30, 0, 1)];
    let health = [online(10), online(30)];
    let mut seen = [false; 2];
    for site in 0..256 {
        match choose(&members, &health, Strategy::Sticky, 0, site) {
            Some(10) => seen[0] = true,
            Some(30) => seen[1] = true,
            other => panic!("unexpected sticky exit {other:?}"),
        }
    }
    assert_eq!(seen, [true, true]);
}

#[test]
fn sticky_preserves_the_site_until_its_exit_goes_offline() {
    let members = [member(40, 0, 1), member(8, 0, 1), member(6, 1, 1)];
    for site in [0, 1, 17, 1001, u32::MAX] {
        let mut health = [online(6), online(8), online(40)];
        let pick = |seq, h: &[Health]| choose(&members, h, Strategy::Sticky, seq, site);
        let first = pick(0, &health).unwrap();
        assert!(first == 8 || first == 40);
        for seq in [1, 2, 7, u32::MAX] {
            assert_eq!(pick(seq, &health), Some(first));
        }
        health.iter_mut().find(|h| h.id == first).unwrap().online = false;
        assert_eq!(pick(0, &health), Some(if first == 8 { 40 } else { 8 }));
    }
}

#[test]
fn rankings_observe_the_requested_metric_after_filtering() {
    let members = [member(3, 1, 1), member(5, 0, 1), member(7, 0, 1)];
    let mut health = [
        Health {
            rtt_ms: 1,
            mbps: 2000,
            loss_bp: 0,
            ..online(3)
        },
        Health {
            rtt_ms: 8,
            mbps: 60,
            loss_bp: 5,
            ..online(7)
        },
        Health {
            rtt_ms: 60,
            mbps: 400,
            loss_bp: 300,
            ..online(5)
        },
    ];
    assert_eq!(choose(&members, &health, Strategy::Latency, 0, 0), Some(7));
    assert_eq!(
        choose(&members, &health, Strategy::Throughput, 0, 0),
        Some(5)
    );
    health[1].mbps = 800;
    assert_eq!(choose(&members, &health, Strategy::Quality, 0, 0), Some(7));
}
