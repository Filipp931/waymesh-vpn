use waymesh_policy::{
    Decision, Edge, Error, Member, Request, Stage, Strategy, resolve_json, valid_id,
};

const EXAMPLE: &str = include_str!("../examples/route.json");

fn example() -> Request {
    serde_json::from_str(EXAMPLE).unwrap()
}

fn path(request: &Request) -> Vec<u32> {
    match request.resolve() {
        Decision::Routed { path, .. } => path,
        Decision::Denied { reason } => panic!("unexpected denial: {reason}"),
    }
}

fn denied(request: &Request, reason: Error) {
    assert_eq!(request.resolve(), Decision::Denied { reason });
}

#[test]
fn json_and_typed_decisions_agree_and_explain_every_hop() {
    let request = example();
    request.policy.validate().unwrap();
    let output: Decision = serde_json::from_str(&resolve_json(EXAMPLE)).unwrap();
    assert_eq!(output, request.resolve());
    let Decision::Routed {
        path,
        binding,
        evidence,
        reused,
    } = output
    else {
        panic!("valid example must route");
    };
    assert!(!reused);
    assert_eq!(path, [1, 3]);
    assert_eq!(binding.group, "family");
    assert_eq!(binding.revision, request.policy.revision);
    assert_eq!(binding.path, path);
    assert_eq!(evidence.len(), path.len());
    for (stage, hop) in evidence.iter().enumerate() {
        let channel = &request.policy.channels[path[stage] as usize - 1];
        assert_eq!(hop.stage, stage);
        assert_eq!(
            hop.strategy,
            request.policy.groups[0].stages[stage].strategy
        );
        assert_eq!(hop.health.id, path[stage]);
        assert_eq!(hop.node, channel.node);
        assert_eq!(hop.tag, channel.tag);
    }
    assert_eq!(evidence[0].weight, 70);
}

#[test]
fn weighted_entry_and_priority_exit_fail_independently() {
    let mut request = example();
    let mut moscow = 0;
    for seq in 0..100 {
        request.seq = seq;
        let route = path(&request);
        moscow += usize::from(route[0] == 1);
        assert_eq!(route[1], 3);
        request.health[2].online = false;
        assert_eq!(path(&request), [route[0], 4]);
        request.health[2].online = true;
    }
    assert_eq!(moscow, 70);
    request.policy.channels[0].enabled = false;
    assert_eq!(path(&request), [2, 3]);
    request.policy.groups[0].stages[1].members[0].enabled = false;
    assert_eq!(path(&request), [2, 4]);
    request.health[3].loss_bp = 10_000;
    denied(&request, Error::NoRoute { stage: 1 });
    request.health[3].loss_bp = 0;
    request.health.retain(|sample| sample.id != 2);
    denied(&request, Error::NoRoute { stage: 0 });
}

#[test]
fn link_failure_is_local_and_dead_ends_are_pruned_before_weighting() {
    let mut request = example();
    request.down_edges.push(Edge { from: 1, to: 3 });
    assert_eq!(path(&request), [1, 4]);
    request.seq = 3;
    assert_eq!(path(&request), [2, 3]);
    request.seq = 0;
    request.down_edges.push(Edge { from: 1, to: 4 });
    assert_eq!(path(&request), [2, 3]);
    request.down_edges.push(Edge { from: 2, to: 3 });
    assert_eq!(path(&request), [2, 4]);
    request.down_edges.push(Edge { from: 2, to: 4 });
    denied(&request, Error::NoRoute { stage: 0 });
}

#[test]
fn three_stages_require_end_to_end_reachability() {
    let mut request = example();
    let group = &mut request.policy.groups[0];
    group.stages.push(Stage {
        strategy: Strategy::Latency,
        members: vec![Member {
            id: 5,
            tier: 0,
            weight: 1,
            enabled: true,
        }],
    });
    group.edges = vec![
        Edge { from: 1, to: 3 },
        Edge { from: 2, to: 4 },
        Edge { from: 3, to: 5 },
        Edge { from: 4, to: 5 },
    ];
    assert_eq!(path(&request), [1, 3, 5]);
    request.down_edges.push(Edge { from: 3, to: 5 });
    assert_eq!(path(&request), [2, 4, 5]);
    request.health[4].online = false;
    denied(&request, Error::NoRoute { stage: 2 });
    request.policy.groups[0].edges.push(Edge { from: 1, to: 5 });
    denied(&request, Error::InvalidEdge { from: 1, to: 5 });
}

#[test]
fn every_health_and_edge_subset_matches_the_allowed_routes() {
    let mut request = example();
    let group = &mut request.policy.groups[0];
    group.stages[0].strategy = Strategy::Priority;
    let edges = group.edges.clone();
    // Enumerate all four-channel outages and all four independent link failures.
    for state in 0..256_u32 {
        for sample in request.health.iter_mut().take(4) {
            sample.online = (state >> (sample.id - 1)) & 1 == 0;
        }
        request.down_edges = edges
            .iter()
            .enumerate()
            .filter(|(index, _)| state >> (4 + index) & 1 != 0)
            .map(|(_, &edge)| edge)
            .collect();
        let expected = edges.iter().find(|edge| {
            request.health[edge.from as usize - 1].online
                && request.health[edge.to as usize - 1].online
                && !request.down_edges.contains(edge)
        });
        match (expected, request.resolve()) {
            (Some(edge), Decision::Routed { path, .. }) => {
                assert_eq!(path, [edge.from, edge.to], "state {state}");
            }
            (
                None,
                Decision::Denied {
                    reason: Error::NoRoute { .. },
                },
            ) => {}
            other => panic!("state {state} yielded {other:?}"),
        }
    }
}

#[test]
fn all_strategies_observe_group_specific_memberships_and_tiers() {
    let mut request = example();
    request.health[3].rtt_ms = 1;
    request.health[4].rtt_ms = 1;
    let mut bad = request.health[4];
    bad.loss_bp = 20_000;
    request.health.push(bad);
    for strategy in [
        Strategy::Priority,
        Strategy::Weighted,
        Strategy::RoundRobin,
        Strategy::Quality,
        Strategy::Latency,
        Strategy::Throughput,
        Strategy::Sticky,
    ] {
        request.policy.groups[0].stages[1].strategy = strategy;
        assert_eq!(path(&request), [1, 3]);
        request.health[2].online = false;
        assert_eq!(path(&request), [1, 4]);
        request.health[3].online = false;
        denied(&request, Error::NoRoute { stage: 1 });
        request.health[2].online = true;
        request.health[3].online = true;
    }
    request.group = "guests".into();
    denied(&request, Error::InvalidHealth { id: 5 });
    request.health.pop();
    request.health[4].online = false;
    assert_eq!(path(&request), [4]);
    request.group = "missing".into();
    denied(&request, Error::UnknownGroup);
}

#[test]
fn bound_connections_do_not_migrate_when_a_primary_recovers_or_a_link_fails() {
    let mut request = example();
    request.health[2].online = false;
    let Decision::Routed { binding, .. } = request.resolve() else {
        panic!()
    };
    request.binding = Some(binding);
    request.seq = 3;
    request.health[2].online = true;
    assert_eq!(path(&request), [1, 4]);
    assert!(matches!(
        request.resolve(),
        Decision::Routed { reused: true, .. }
    ));
    request.down_edges.push(Edge { from: 1, to: 4 });
    denied(&request, Error::BindingUnavailable { stage: 1 });
    request.binding = None;
    assert_eq!(path(&request), [2, 3]);
}

#[test]
fn binding_is_rechecked_against_revision_group_membership_and_enabled_flags() {
    let mut request = example();
    let Decision::Routed { mut binding, .. } = request.resolve() else {
        panic!()
    };
    request.binding = Some(binding.clone());
    request.policy.revision += 1;
    denied(&request, Error::InvalidBinding);
    request.policy.revision -= 1;
    request.group = "guests".into();
    denied(&request, Error::InvalidBinding);
    request.group = "family".into();
    request.policy.channels[0].enabled = false;
    denied(&request, Error::BindingUnavailable { stage: 0 });
    request.policy.channels[0].enabled = true;
    binding.path[1] = 5;
    request.binding = Some(binding);
    denied(&request, Error::BindingUnavailable { stage: 1 });
}

#[test]
fn malformed_measurements_are_denied_even_for_a_reserve() {
    let mut request = example();
    let good = request.health[3];
    request.health.push(good);
    denied(&request, Error::InvalidHealth { id: 4 });
    request.health.pop();
    for (rtt, mbps, loss) in [(0, 100, 0), (1, 0, 0), (1, 100, 10_001)] {
        request.health[3].rtt_ms = rtt;
        request.health[3].mbps = mbps;
        request.health[3].loss_bp = loss;
        denied(&request, Error::InvalidHealth { id: 4 });
    }
}

#[test]
fn invalid_registry_or_membership_fails_before_routing() {
    let mut request = example();
    request.policy.revision = 0;
    denied(&request, Error::InvalidRevision);
    request = example();
    request.policy.channels[2].tag = request.policy.channels[0].tag.clone();
    denied(&request, Error::InvalidChannel { id: 3 });
    request = example();
    request.policy.channels[2].id = 1;
    denied(&request, Error::InvalidChannel { id: 1 });
    request = example();
    request.policy.channels[2].node = request.policy.channels[0].node.clone();
    denied(&request, Error::RepeatedNode { id: 3 });
    request = example();
    request.policy.groups[0].stages[1].members[0].id = 1;
    denied(&request, Error::RepeatedChannel { id: 1 });
    request.policy.groups[0].stages[1].members[0].id = 99;
    denied(&request, Error::UnknownChannel { id: 99 });
    request = example();
    request.policy.groups[0].stages[1].members[1].tier = 3;
    denied(&request, Error::InvalidMember { stage: 1, id: 4 });
    request = example();
    request.policy.groups[1].id = "family".into();
    denied(&request, Error::InvalidGroup);
}

#[test]
fn edges_cannot_escape_a_group_repeat_skip_loop_or_reverse() {
    for (from, to) in [(1, 5), (1, 99), (1, 3), (2, 2), (1, 2), (3, 1)] {
        let mut request = example();
        request.policy.groups[0].edges.push(Edge { from, to });
        let expected = Error::InvalidEdge { from, to };
        assert_eq!(request.policy.validate(), Err(expected.clone()));
        denied(&request, expected);
    }
    let mut request = example();
    request.policy.groups[0].edges.clear();
    assert_eq!(request.policy.validate(), Err(Error::NoRoute { stage: 0 }));
    request.policy.groups[0].stages[1].members.clear();
    denied(&request, Error::EmptyStage { stage: 1 });
}

#[test]
fn malformed_json_and_unknown_options_never_allow_direct_access() {
    for input in [
        "{".to_owned(),
        EXAMPLE.replace("\"weighted\"", "\"direct\""),
        EXAMPLE.replace("\"seq\": 0", "\"seq\": -1"),
        EXAMPLE.replace("\"seq\": 0", "\"seq\": 0, \"fallback\": \"direct\""),
    ] {
        let decision: Decision = serde_json::from_str(&resolve_json(&input)).unwrap();
        assert_eq!(
            decision,
            Decision::Denied {
                reason: Error::InvalidJson
            }
        );
    }
}

#[test]
fn group_and_tag_identifiers_have_a_shared_unambiguous_format() {
    assert!(valid_id("team.A_2-backup"));
    assert!(valid_id(&"a".repeat(128)));
    for input in ["", "a b", "a/b", "line\nbreak", &"a".repeat(129)] {
        assert!(!valid_id(input));
    }
}
