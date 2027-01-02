use super::*;
use crate::validate_pool;
use std::cell::RefCell;
use waymesh_engine::{Protocol, generate_pair_for};
use waymesh_link::Endpoint;

const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const BACKUP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const TUN: u64 = 8;
const DEFAULT: Route = Route {
    network: Ipv4Addr::UNSPECIFIED,
    bits: 0,
    luid: 7,
    via: Ipv4Addr::new(192, 168, 0, 1),
};
const LAN: Route = Route {
    network: Ipv4Addr::new(192, 168, 0, 0),
    bits: 24,
    via: Ipv4Addr::UNSPECIFIED,
    ..DEFAULT
};

fn channels() -> [ChannelEndpoint; 3] {
    [
        Endpoint::generate(BACKUP, 9000).unwrap(),
        Endpoint::generate(SERVER, 8443).unwrap(),
        Endpoint::generate(SERVER, 8444).unwrap(),
    ]
    .map(Into::into)
}

fn plan() -> Plan {
    Plan::survey(&channels(), &[LAN, DEFAULT], true).unwrap()
}

#[test]
fn rejects_empty_oversize_malformed_and_duplicate_endpoints() {
    assert_eq!(validate_pool(&[]), Err(Error::Conflict));
    let mut batch: Vec<_> = (0..=crate::MAX_ENDPOINTS)
        .map(|i| Endpoint::generate(SERVER, 1024 + i as u16).unwrap())
        .collect();
    assert_eq!(validate_pool(&batch), Err(Error::Conflict));
    batch.pop();
    assert_eq!(validate_pool(&batch), Ok(()));
    batch[1].port = batch[0].port;
    assert_eq!(validate_pool(&batch), Err(Error::Conflict));
    batch[1].port = 53;
    assert_eq!(validate_pool(&batch), Err(Error::Relay));
}

#[test]
fn rejects_stacked_defaults_public_routes_existing_bypasses_and_virtual_uplink() {
    let foreign = Route {
        luid: 99,
        ..DEFAULT
    };
    for extra in [
        foreign,
        Route { bits: 1, ..foreign },
        Route {
            bits: 1,
            network: Ipv4Addr::new(128, 0, 0, 0),
            ..foreign
        },
        Route {
            bits: 7,
            network: Ipv4Addr::new(10, 0, 0, 0),
            ..foreign
        },
        Route {
            bits: 30,
            network: Ipv4Addr::new(198, 18, 237, 0),
            ..foreign
        },
        Route {
            bits: 32,
            network: DNS,
            ..foreign
        },
        Route {
            bits: 32,
            network: SERVER,
            ..DEFAULT
        },
    ] {
        assert!(matches!(
            Plan::survey(&channels(), &[DEFAULT, extra], true),
            Err(Error::Conflict)
        ));
    }
    assert!(Plan::survey(&channels(), &[DEFAULT], false).is_err());
    assert!(Plan::survey(&channels(), &[LAN], true).is_err());
    assert!(
        Plan::survey(
            &channels(),
            &[Route {
                via: BACKUP,
                ..DEFAULT
            }],
            true
        )
        .is_err()
    );
    for invalid in [
        DNS,
        TUN_IP,
        Ipv4Addr::LOCALHOST,
        DEFAULT.via,
        Ipv4Addr::new(192, 0, 2, 1),
    ] {
        let mut endpoints = channels();
        endpoints[1] = Endpoint::generate(invalid, 8443).unwrap().into();
        assert!(Plan::survey(&endpoints, &[DEFAULT], true).is_err());
    }
}

#[test]
fn filter_ranges_protect_both_public_halves_and_exclude_only_relays_and_local_space() {
    let ranges = plan().protected_ranges();
    assert!(ranges.windows(2).all(|pair| pair[0].1 < pair[1].0));
    let covered = |ip: Ipv4Addr| {
        ranges
            .iter()
            .any(|&(first, last)| (first..=last).contains(&u32::from(ip)))
    };
    for addr in [
        DNS,
        Ipv4Addr::new(203, 0, 113, 8),
        Ipv4Addr::new(203, 0, 113, 11),
        Ipv4Addr::new(223, 255, 255, 255),
        Ipv4Addr::new(172, 32, 0, 0),
    ] {
        assert!(covered(addr));
    }
    for addr in [
        SERVER,
        BACKUP,
        DEFAULT.via,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(10, 0, 1, 1),
        Ipv4Addr::new(172, 31, 255, 255),
        Ipv4Addr::BROADCAST,
    ] {
        assert!(!covered(addr));
    }
}

#[test]
fn guard_never_combines_port_sets_or_opens_another_protocol() {
    let mut endpoints = channels().to_vec();
    endpoints.push(Endpoint::generate(SERVER, 1024).unwrap().into());
    for pair in [(SERVER, 8446), (Ipv4Addr::new(203, 0, 113, 11), u16::MAX)] {
        let addr = pair.into();
        endpoints.push(waymesh_engine::generate_pair(addr, addr).unwrap().0.into());
    }
    let plan = Plan::survey(&endpoints, &[DEFAULT], true).unwrap();
    assert_eq!(plan.relays.len(), 3);
    for (&ip, ports) in &plan.relays {
        let gaps: Vec<_> = ports.blocked().collect();
        for protocol in [6, 17] {
            for port in 0..=u16::MAX {
                let blocked = gaps
                    .iter()
                    .any(|&(p, first, last)| protocol == p && (first..=last).contains(&port));
                let selected = endpoints.iter().any(|endpoint| {
                    endpoint.address() == (ip, port).into()
                        && (protocol == 6 || matches!(endpoint, ChannelEndpoint::Shadowsocks(_)))
                });
                assert_ne!(blocked, selected);
            }
        }
    }
    for protocol in 0..=u8::MAX {
        let blocked = BLOCK_PROTOCOLS
            .iter()
            .any(|&(first, last)| (first..=last).contains(&protocol));
        assert_eq!(blocked, !matches!(protocol, 6 | 17));
    }
}

#[test]
fn each_managed_port_allows_only_its_outer_transport_even_on_a_shared_host() {
    let managed = |protocol, host, port| {
        let addr = (host, port).into();
        ChannelEndpoint::from(generate_pair_for(protocol, addr, addr).unwrap().0)
    };
    for protocol in Protocol::ALL {
        let endpoints = [
            managed(protocol, SERVER, 9000),
            managed(Protocol::Wireguard, SERVER, 9001),
            managed(Protocol::Vless, SERVER, 8999),
            Endpoint::generate(SERVER, 9002).unwrap().into(),
            Endpoint::generate(BACKUP, 9000).unwrap().into(),
            managed(protocol, BACKUP, u16::MAX),
        ];
        let plan = Plan::survey(&endpoints, &[DEFAULT], true).unwrap();
        assert_eq!(plan.relays.len(), 2);
        assert_eq!(plan.changes(TUN).count(), 4);
        let outer = match protocol {
            Protocol::Hysteria2 | Protocol::Tuic | Protocol::Wireguard => 17,
            _ => 6,
        };
        for (&host, ports) in &plan.relays {
            let gaps: Vec<_> = ports.blocked().collect();
            for transport in [6, 17] {
                for port in 0..=u16::MAX {
                    let allowed = match (host, port) {
                        (SERVER, 8999) => transport == 6,
                        (SERVER, 9000) | (BACKUP, u16::MAX) => transport == outer,
                        (SERVER, 9001) => transport == 17,
                        (SERVER, 9002) | (BACKUP, 9000) => true,
                        _ => false,
                    };
                    let blocked = gaps
                        .iter()
                        .any(|&(p, first, last)| p == transport && (first..=last).contains(&port));
                    assert_ne!(blocked, allowed, "{protocol} {transport} {port}");
                }
            }
        }
    }
}

#[test]
fn vless_must_share_the_same_desktop_rules_and_have_a_unique_pair() {
    let addr = (SERVER, 8443).into();
    let mut client = waymesh_engine::generate_pair(addr, addr).unwrap().0;
    let mut endpoints = channels().to_vec();
    for host in [
        SERVER,
        DEFAULT.via,
        DNS,
        TUN_IP,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(192, 0, 2, 1),
    ] {
        client.endpoint = (host, 8443).into();
        endpoints.push(client.clone().into());
        assert!(matches!(
            Plan::survey(&endpoints, &[DEFAULT], true),
            Err(Error::Conflict)
        ));
        endpoints.pop();
    }
    client.endpoint = (SERVER, 8445).into();
    client.ca_pem.clear();
    endpoints.push(client.into());
    assert_eq!(validate_channels(&endpoints), Err(Error::Relay));
}

#[derive(Default)]
struct State {
    inserted: Vec<Route>,
    removed: Vec<Route>,
    renewed: Vec<Route>,
    protected: bool,
    dns: bool,
    calls: usize,
    fail: usize,
    replaced: Option<Route>,
}

#[derive(Default)]
struct Fake(RefCell<State>);

impl Fake {
    fn step(&self) -> Result<(), Error> {
        let mut state = self.0.borrow_mut();
        state.calls += 1;
        if state.calls == state.fail {
            Err(Error::Routing)
        } else {
            Ok(())
        }
    }
}

impl Network for &Fake {
    fn protect(&mut self, tun: u64, policy: &Plan) -> Result<(), Error> {
        self.step()?;
        assert_eq!((tun, policy.uplink), (TUN, DEFAULT));
        assert_eq!(policy.relays, plan().relays);
        self.0.borrow_mut().protected = true;
        Ok(())
    }
    fn configure_adapter(&mut self, tun: u64, dns: Ipv4Addr) -> Result<(), Error> {
        self.step()?;
        assert_eq!((tun, dns), (TUN, DNS));
        let mut state = self.0.borrow_mut();
        assert!(state.protected);
        state.dns = true;
        Ok(())
    }
    fn insert(&mut self, route: Route, seconds: u32) -> Result<(), Error> {
        self.step()?;
        assert_eq!(seconds, 60);
        let mut state = self.0.borrow_mut();
        assert!(state.protected && state.dns);
        state.inserted.push(route);
        Ok(())
    }
    fn verify(&mut self, routes: &[Route]) -> Result<(), Error> {
        self.step()?;
        assert_eq!(routes, self.0.borrow().inserted);
        Ok(())
    }
    fn refresh_owned(&mut self, route: Route, seconds: u32) -> Result<(), Error> {
        self.step()?;
        let mut state = self.0.borrow_mut();
        assert_eq!(seconds, 60);
        if state.replaced == Some(route) {
            return Err(Error::Conflict);
        }
        state.renewed.push(route);
        Ok(())
    }
    fn remove_owned(&mut self, route: Route) -> Result<(), Error> {
        let mut state = self.0.borrow_mut();
        assert!(state.protected);
        if state.replaced == Some(route) {
            return Err(Error::Conflict);
        }
        state.removed.push(route);
        Ok(())
    }
    fn unprotect(&mut self) -> Result<(), Error> {
        assert!(self.0.borrow().protected);
        self.0.borrow_mut().protected = false;
        Ok(())
    }
}

#[test]
fn rejects_conflicting_tunnel_identity_before_any_changes() {
    let fake = Fake::default();
    for luid in [0, DEFAULT.luid] {
        assert!(matches!(
            Session::arm(&fake, plan(), luid),
            Err(Error::Conflict)
        ));
    }
    assert_eq!(fake.0.borrow().calls, 0);
}

#[test]
fn every_activation_failure_reverses_only_successful_inserts() {
    for fail in 1..=plan().changes(TUN).count() + 3 {
        let fake = Fake::default();
        fake.0.borrow_mut().fail = fail;
        assert!(matches!(
            Session::arm(&fake, plan(), TUN),
            Err(Error::Routing)
        ));
        let state = fake.0.borrow();
        assert!(!state.protected);
        assert!(state.removed.iter().eq(state.inserted.iter().rev()));
        assert!(!state.removed.contains(&LAN));
        assert!(!state.removed.contains(&DEFAULT));
    }
}

#[test]
fn arms_bypass_first_renews_all_leases_and_reverses_on_cancellation() {
    let fake = Fake::default();
    let mut session = Session::arm(&fake, plan(), TUN).unwrap();
    let [relay, backup, lower, upper]: [Route; 4] =
        plan().changes(TUN).collect::<Vec<_>>().try_into().unwrap();
    assert_eq!(
        relay,
        Route {
            network: SERVER,
            bits: 32,
            ..DEFAULT
        }
    );
    assert_eq!(
        backup,
        Route {
            network: BACKUP,
            ..relay
        }
    );
    assert_eq!((lower.luid, upper.luid), (TUN, TUN));
    assert_eq!((lower.bits, upper.bits), (1, 1));
    assert_eq!(lower.network, Ipv4Addr::UNSPECIFIED);
    assert_eq!(upper.network, Ipv4Addr::new(128, 0, 0, 0));
    session.maintain().unwrap();
    drop(session);
    let state = fake.0.borrow();
    assert_eq!(state.inserted, [relay, backup, lower, upper]);
    assert_eq!(state.renewed, state.inserted);
    assert_eq!(state.removed, [upper, lower, backup, relay]);
    assert!(!state.protected);
}

#[test]
fn failed_verification_or_lease_renewal_restores_all_owned_routes() {
    let count = plan().changes(TUN).count();
    for completed in 0..=count {
        let fake = Fake::default();
        let mut session = Session::arm(&fake, plan(), TUN).unwrap();
        let calls = fake.0.borrow().calls;
        // Maintenance first verifies the plan, then renews each lease.
        fake.0.borrow_mut().fail = calls + completed + 1;
        assert_eq!(session.maintain(), Err(Error::Routing));
        session.close().unwrap();
        drop(session);
        let state = fake.0.borrow();
        assert_eq!(state.renewed.len(), completed.saturating_sub(1));
        assert_eq!(state.removed.len(), count);
        assert!(state.removed.iter().eq(state.inserted.iter().rev()));
        assert!(!state.protected);
    }
}

#[test]
fn changed_route_is_never_refreshed_or_removed_and_other_cleanup_continues() {
    for (index, route) in plan().changes(TUN).enumerate() {
        let fake = Fake::default();
        let mut session = Session::arm(&fake, plan(), TUN).unwrap();
        fake.0.borrow_mut().replaced = Some(route);
        assert_eq!(session.maintain(), Err(Error::Conflict));
        assert_eq!(session.close(), Err(Error::Cleanup));
        drop(session);
        let state = fake.0.borrow();
        assert_eq!(state.renewed, state.inserted[..index]);
        assert!(
            state
                .removed
                .iter()
                .eq(state.inserted.iter().rev().filter(|&&other| other != route))
        );
        assert!(!state.protected);
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_extended_relay_outage_releases_all_leases_and_filters() {
    use crate::{PoolMode, pool::Pool};
    use tokio::{
        sync::{oneshot, watch},
        time::Instant,
    };

    let fake = Fake::default();
    let mut session = Session::arm(&fake, plan(), TUN).unwrap();
    let mut pool = Pool::new(PoolMode::Priority);
    let (ready, signal) = oneshot::channel();
    let (status, mut reports) = watch::channel(None::<crate::PoolStatus>);
    let mut initial = [None; crate::MAX_ENDPOINTS];
    initial[0] = Some(25);
    let outage = async {
        signal.await.unwrap();
        let start = Instant::now();
        while start.elapsed().as_secs() <= u64::from(LEASE) {
            reports.changed().await.unwrap();
        }
        assert_eq!(reports.borrow().unwrap().active, None);
        let state = fake.0.borrow();
        assert!(state.protected && state.removed.is_empty());
        assert!(state.renewed.len() >= 6 * state.inserted.len());
        for renewed in state.renewed.chunks(state.inserted.len()) {
            assert_eq!(renewed, state.inserted);
        }
    };
    tokio::select! {
        result = pool.supervise(
            async || [None; crate::MAX_ENDPOINTS],
            initial, ready, status, || session.maintain(), async |_, _| true,
        ) => panic!("unexpected end: {result:?}"),
        () = outage => (),
    }
    session.close().unwrap();
    let state = fake.0.borrow();
    assert!(state.removed.iter().eq(state.inserted.iter().rev()));
    assert!(!state.protected);
}

#[test]
fn api_can_run_on_a_tokio_worker_without_starting_it() {
    fn assert_send<T: Send>(_: T) {}
    let endpoint = waymesh_link::Endpoint::generate(SERVER, 8443).unwrap();
    let (_, shutdown) = tokio::sync::oneshot::channel();
    let (ready, _) = tokio::sync::oneshot::channel();
    assert_send(crate::run(endpoint, shutdown, ready));
}
