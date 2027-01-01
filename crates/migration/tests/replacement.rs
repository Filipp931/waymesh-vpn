use waymesh_migration::*;

const OLD: Node = Node([1; 32]);
const NEW: Node = Node([2; 32]);
const OTHER: Node = Node([3; 32]);

fn grant(device: u128) -> Grant {
    Grant {
        network_id: Uuid::from_u128(10),
        server: "entry".into(),
        device: Uuid::from_u128(device),
        group: "family".into(),
        access_revision: 9,
    }
}

fn planned(grants: &[Grant]) -> Coordinator {
    let mut c = Coordinator::new(11, OLD, grants.iter().cloned()).unwrap();
    c.plan(c.revision(), NEW, grants.iter().cloned()).unwrap();
    c
}

fn apply(c: &mut Coordinator, ticket: &Ticket) {
    for event in [Event::Downloaded, Event::Applied] {
        c.report(c.revision(), ticket, event).unwrap();
    }
}

fn verify(c: &mut Coordinator, grant: &Grant) {
    let ticket = c.publish(c.revision(), grant).unwrap();
    apply(c, &ticket);
    c.report(
        c.revision(),
        &ticket,
        Event::PathVerified(ticket.target.node),
    )
    .unwrap();
}

#[test]
fn devices_cut_over_independently_and_sessions_drain_explicitly() {
    let a = grant(1);
    let b = Grant {
        group: "guest".into(),
        ..grant(2)
    };
    let mut c = Coordinator::new(5, OLD, [a.clone(), b.clone()]).unwrap();
    let old = c.open(c.revision(), &a).unwrap();
    c.plan(c.revision(), NEW, [b.clone(), a.clone()]).unwrap();
    let ticket = c.publish(c.revision(), &a).unwrap();
    for event in [Event::Downloaded, Event::Applied, Event::PathVerified(NEW)] {
        let interim = c.open(c.revision(), &a).unwrap();
        assert_eq!(interim.target.node, OLD);
        c.close(c.revision(), &interim).unwrap();
        c.report(c.revision(), &ticket, event).unwrap();
    }
    let new = c.open(c.revision(), &a).unwrap();
    assert_eq!(new.target, ticket.target);
    assert_eq!(c.client(b.device).unwrap().serving, Some(old.target));
    assert_eq!(
        c.impact().unwrap(),
        Impact {
            devices: vec![b.device],
            sessions: vec![old.clone()]
        }
    );
    verify(&mut c, &b);
    assert_eq!(c.retire(c.revision(), Mode::Graceful), Err(Error::InUse));
    assert!(c.is_bound(&old));
    c.close(c.revision(), &old).unwrap();
    assert_eq!(
        c.retire(c.revision(), Mode::Graceful),
        Ok(Impact::default())
    );
    assert!(c.is_bound(&new));
    assert_eq!(c.rollback(c.revision()), Err(Error::OutOfOrder));
    assert_eq!(
        c.plan(c.revision(), OLD, [a.clone(), b.clone()]),
        Err(Error::InvalidPlan)
    );
    assert_eq!(c.plan(c.revision(), OTHER, [a, b]).unwrap().generation, 7);
}

#[test]
fn delayed_out_of_order_and_failed_probes_do_not_move_traffic() {
    let g = grant(1);
    let mut c = planned(std::slice::from_ref(&g));
    let ticket = c.publish(c.revision(), &g).unwrap();
    let before = c.revision();
    for event in [Event::Applied, Event::PathVerified(NEW)] {
        assert_eq!(c.report(before, &ticket, event), Err(Error::OutOfOrder));
    }
    apply(&mut c, &ticket);
    assert_eq!(
        c.report(before, &ticket, Event::PathVerified(NEW)),
        Err(Error::Conflict)
    );
    c.report(c.revision(), &ticket, Event::PathVerified(OTHER))
        .unwrap();
    assert_eq!(c.client(g.device).unwrap().progress, Progress::Failed);
    assert_eq!(c.open(c.revision(), &g).unwrap().target.node, OLD);
    let retry = c.publish(c.revision(), &g).unwrap();
    apply(&mut c, &retry);
    assert_eq!(
        c.report(c.revision(), &ticket, Event::PathVerified(NEW)),
        Err(Error::Stale)
    );
    c.report(c.revision(), &retry, Event::Failed).unwrap();
    assert_eq!(c.retire(c.revision(), Mode::Graceful), Err(Error::InUse));
    verify(&mut c, &g);
    assert_eq!(c.open(c.revision(), &g).unwrap().target.node, NEW);
}

#[test]
fn loss_of_profile_source_preserves_verified_route_and_allows_cached_apply() {
    let g = grant(1);
    let mut c = planned(std::slice::from_ref(&g));
    let t = c.publish(c.revision(), &g).unwrap();
    c.connectivity(c.revision(), &g, Connectivity::UpdateSourceUnavailable)
        .unwrap();
    assert_eq!(
        c.report(c.revision(), &t, Event::Downloaded),
        Err(Error::Unavailable)
    );
    let old = c.open(c.revision(), &g).unwrap();
    assert_eq!(old.target.node, OLD);
    c.connectivity(c.revision(), &g, Connectivity::Online)
        .unwrap();
    c.report(c.revision(), &t, Event::Downloaded).unwrap();
    c.connectivity(c.revision(), &g, Connectivity::UpdateSourceUnavailable)
        .unwrap();
    c.report(c.revision(), &t, Event::Applied).unwrap();
    c.report(c.revision(), &t, Event::PathVerified(NEW))
        .unwrap();
    assert_eq!(c.open(c.revision(), &g).unwrap().target.node, NEW);
    assert!(c.is_bound(&old));
}

#[test]
fn emergency_reports_lost_sessions_and_blocks_until_recovery() {
    let a = grant(1);
    let b = grant(2);
    let mut c = planned(&[a.clone(), b.clone()]);
    c.connectivity(c.revision(), &b, Connectivity::Offline)
        .unwrap();
    let t = c.publish(c.revision(), &b).unwrap();
    assert_eq!(
        c.report(c.revision(), &t, Event::Downloaded),
        Err(Error::Unavailable)
    );
    assert_eq!(c.open(c.revision(), &b), Err(Error::Unavailable));
    assert_eq!(c.retire(c.revision(), Mode::Graceful), Err(Error::InUse));
    let old = c.open(c.revision(), &a).unwrap();
    verify(&mut c, &a);
    let new = c.open(c.revision(), &a).unwrap();
    let impact = c.impact().unwrap();
    assert_eq!(impact.devices, vec![b.device]);
    assert_eq!(impact.sessions, vec![old.clone()]);
    assert_eq!(c.retire(c.revision(), Mode::Emergency), Ok(impact));
    assert!(c.is_bound(&new));
    assert!(!c.is_bound(&old));
    c.connectivity(c.revision(), &b, Connectivity::Online)
        .unwrap();
    assert_eq!(c.open(c.revision(), &b), Err(Error::Unavailable));
    apply(&mut c, &t);
    c.report(c.revision(), &t, Event::PathVerified(NEW))
        .unwrap();
    assert_eq!(c.open(c.revision(), &b).unwrap().target.node, NEW);
}

#[test]
fn rollback_issues_new_generation_and_preserves_revocations_and_bindings() {
    let a = grant(1);
    let b = grant(2);
    let mut c = planned(&[a.clone(), b.clone()]);
    let revoked = c.open(c.revision(), &b).unwrap();
    let late = c.publish(c.revision(), &b).unwrap();
    let t = c.publish(c.revision(), &a).unwrap();
    apply(&mut c, &t);
    c.report(c.revision(), &t, Event::PathVerified(NEW))
        .unwrap();
    let draining = c.open(c.revision(), &a).unwrap();
    assert_eq!(c.revoke(c.revision(), &b).unwrap(), vec![revoked]);
    assert_eq!(
        c.rollback(c.revision()),
        Ok(Target {
            generation: 13,
            node: OLD
        })
    );
    assert_eq!(
        c.report(c.revision(), &t, Event::PathVerified(NEW)),
        Err(Error::Stale)
    );
    assert_eq!(
        c.report(c.revision(), &late, Event::Downloaded),
        Err(Error::Denied)
    );
    assert_eq!(c.publish(c.revision(), &b), Err(Error::Denied));
    assert_eq!(c.open(c.revision(), &b), Err(Error::Denied));
    assert_eq!(c.client(b.device).unwrap().progress, Progress::Revoked);
    assert_eq!(c.client(a.device).unwrap().serving, Some(draining.target));
    verify(&mut c, &a);
    assert_eq!(c.open(c.revision(), &a).unwrap().target.generation, 13);
    assert_eq!(c.retire(c.revision(), Mode::Graceful), Err(Error::InUse));
    c.close(c.revision(), &draining).unwrap();
    c.retire(c.revision(), Mode::Graceful).unwrap();
    assert_eq!(
        c.plan(c.revision(), OTHER, [a.clone(), b]),
        Err(Error::Denied)
    );
    c.plan(c.revision(), OTHER, [a]).unwrap();
}

#[test]
fn authorization_and_session_scope_are_exact() {
    let a = grant(1);
    let mut c = planned(std::slice::from_ref(&a));
    let session = c.open(c.revision(), &a).unwrap();
    let t = c.publish(c.revision(), &a).unwrap();
    let rev = c.revision();
    for wrong in [
        Grant {
            access_revision: 8,
            ..a.clone()
        },
        Grant {
            group: "Family".into(),
            ..a.clone()
        },
        Grant {
            server: "exit".into(),
            ..a.clone()
        },
        Grant {
            network_id: Uuid::from_u128(5),
            ..a.clone()
        },
        grant(2),
    ] {
        assert_eq!(c.open(rev, &wrong), Err(Error::Denied));
        assert_eq!(c.revoke(rev, &wrong), Err(Error::Denied));
        let bad_ticket = Ticket {
            grant: wrong,
            ..t.clone()
        };
        assert_eq!(
            c.report(rev, &bad_ticket, Event::Downloaded),
            Err(Error::Denied)
        );
    }
    let mut forged = session.clone();
    forged.target.generation += 1;
    assert_eq!(c.close(rev, &forged), Err(Error::Stale));
    assert_eq!(c.close(rev - 1, &session), Err(Error::Conflict));
    c.close(rev, &session).unwrap();
    assert_eq!(c.close(c.revision(), &session), Err(Error::Stale));
    assert_eq!(c.revision(), rev + 1);
}

#[test]
fn reject_empty_incomplete_conflicting_or_exhausted_plans_atomically() {
    let a = grant(1);
    let b = grant(2);
    assert!(matches!(
        Coordinator::new(1, OLD, []),
        Err(Error::InvalidPlan)
    ));
    assert!(matches!(
        Coordinator::new(1, OLD, [a.clone(), a.clone()]),
        Err(Error::InvalidPlan)
    ));
    let mut c = Coordinator::new(1, OLD, [a.clone(), b.clone()]).unwrap();
    let rev = c.revision();
    assert_eq!(c.plan(rev, NEW, []), Err(Error::InvalidPlan));
    assert_eq!(c.plan(rev, NEW, [a.clone()]), Err(Error::InvalidPlan));
    assert_eq!(
        c.plan(rev, NEW, [a.clone(), a.clone()]),
        Err(Error::InvalidPlan)
    );
    assert_eq!(
        c.plan(rev, OLD, [a.clone(), b.clone()]),
        Err(Error::InvalidPlan)
    );
    assert_eq!(
        c.plan(rev, Node([0; 32]), [a.clone(), b.clone()]),
        Err(Error::InvalidPlan)
    );
    c.plan(rev, NEW, [a.clone(), b.clone()]).unwrap();
    assert_eq!(
        c.plan(rev, OTHER, [a.clone(), b.clone()]),
        Err(Error::Conflict)
    );
    assert_eq!(
        c.plan(c.revision(), OTHER, [a.clone(), b]),
        Err(Error::InvalidPlan)
    );
    assert_eq!(c.target().node, NEW);
    let mut exhausted = Coordinator::new(u64::MAX, OLD, [a.clone()]).unwrap();
    assert_eq!(exhausted.plan(rev, NEW, [a]), Err(Error::Exhausted));
    assert_eq!(exhausted.revision(), rev);
    assert_eq!(exhausted.previous(), None);
}

#[test]
fn rollback_requires_reverification_even_for_devices_that_never_switched() {
    let a = grant(1);
    let b = grant(2);
    let mut c = planned(&[a.clone(), b.clone()]);
    let pinned = c.open(c.revision(), &a).unwrap();
    verify(&mut c, &b);
    let restored = c.rollback(c.revision()).unwrap();
    verify(&mut c, &b);
    assert_eq!(pinned.target.node, restored.node);
    assert_ne!(pinned.target.generation, restored.generation);
    let revision = c.revision();
    assert_eq!(
        c.impact().unwrap(),
        Impact {
            devices: vec![a.device],
            sessions: vec![],
        }
    );
    assert_eq!(c.retire(revision, Mode::Graceful), Err(Error::InUse));
    assert_eq!(c.revision(), revision);
    verify(&mut c, &a);
    c.retire(c.revision(), Mode::Graceful).unwrap();
    assert!(c.is_bound(&pinned));
    assert_eq!(c.open(c.revision(), &a).unwrap().target, restored);
}

#[test]
fn loss_of_replacement_during_drain_preserves_only_surviving_sessions() {
    let a = grant(1);
    let b = grant(2);
    let mut c = planned(&[a.clone(), b.clone()]);
    let surviving = c.open(c.revision(), &a).unwrap();
    verify(&mut c, &a);
    let lost = c.open(c.revision(), &a).unwrap();
    c.rollback(c.revision()).unwrap();
    let impact = c.retire(c.revision(), Mode::Emergency).unwrap();
    assert_eq!(impact.sessions, vec![lost]);
    assert_eq!(impact.devices, vec![a.device, b.device]);
    assert!(c.is_bound(&surviving));
    assert_eq!(c.open(c.revision(), &a), Err(Error::Unavailable));
    assert_eq!(c.open(c.revision(), &b), Err(Error::Unavailable));
    verify(&mut c, &b);
    assert_eq!(c.open(c.revision(), &b).unwrap().target.generation, 13);
    verify(&mut c, &a);
    assert_eq!(c.open(c.revision(), &a).unwrap().target.generation, 13);
}

#[test]
fn an_offline_device_alone_prevents_graceful_retirement() {
    let g = grant(1);
    let mut c = planned(std::slice::from_ref(&g));
    c.connectivity(c.revision(), &g, Connectivity::Offline)
        .unwrap();
    c.publish(c.revision(), &g).unwrap();
    let revision = c.revision();
    assert_eq!(c.retire(revision, Mode::Graceful), Err(Error::InUse));
    assert_eq!(c.revision(), revision);
    c.revoke(revision, &g).unwrap();
    assert_eq!(
        c.retire(c.revision(), Mode::Graceful),
        Ok(Impact::default())
    );
    assert_eq!(c.open(c.revision(), &g), Err(Error::Denied));
}
