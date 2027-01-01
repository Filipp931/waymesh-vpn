use super::*;
use std::cell::RefCell;

const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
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

fn plan() -> Plan {
    Plan::survey(SERVER, &[LAN, DEFAULT], true).unwrap()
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
            Plan::survey(SERVER, &[DEFAULT, extra], true),
            Err(Error::Conflict)
        ));
    }
    assert!(Plan::survey(SERVER, &[DEFAULT], false).is_err());
    assert!(Plan::survey(SERVER, &[LAN], true).is_err());
    for invalid in [
        DNS,
        TUN_IP,
        Ipv4Addr::LOCALHOST,
        DEFAULT.via,
        Ipv4Addr::new(192, 0, 2, 1),
    ] {
        assert!(Plan::survey(invalid, &[DEFAULT], true).is_err());
    }
}

#[test]
fn filter_ranges_protect_both_public_halves_and_exclude_only_relay_and_local_space() {
    let covered = |ip: Ipv4Addr| {
        protected_ranges(SERVER)
            .iter()
            .any(|&(first, last)| (first..=last).contains(&u32::from(ip)))
    };
    for addr in [
        DNS,
        Ipv4Addr::new(203, 0, 113, 8),
        Ipv4Addr::new(203, 0, 113, 10),
        Ipv4Addr::new(223, 255, 255, 255),
        Ipv4Addr::new(172, 32, 0, 0),
    ] {
        assert!(covered(addr));
    }
    for addr in [
        SERVER,
        DEFAULT.via,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(10, 0, 1, 1),
        Ipv4Addr::new(172, 31, 255, 255),
        Ipv4Addr::BROADCAST,
    ] {
        assert!(!covered(addr));
    }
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
    fn protect(&mut self, tun: u64, relay: Route) -> Result<(), Error> {
        self.step()?;
        assert_eq!((tun, relay), (TUN, plan().relay));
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
fn every_activation_failure_reverses_only_successful_inserts() {
    for fail in 1..=6 {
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
    let [relay, lower, upper] = plan().changes(TUN);
    assert_eq!(
        relay,
        Route {
            network: SERVER,
            bits: 32,
            ..DEFAULT
        }
    );
    assert_eq!((lower.luid, upper.luid), (TUN, TUN));
    assert_eq!((lower.bits, upper.bits), (1, 1));
    assert_eq!(lower.network, Ipv4Addr::UNSPECIFIED);
    assert_eq!(upper.network, Ipv4Addr::new(128, 0, 0, 0));
    session.maintain().unwrap();
    drop(session);
    let state = fake.0.borrow();
    assert_eq!(state.inserted, [relay, lower, upper]);
    assert_eq!(state.renewed, state.inserted);
    assert_eq!(state.removed, [upper, lower, relay]);
    assert!(!state.protected);
}

#[test]
fn changed_route_is_never_refreshed_or_removed_and_other_cleanup_continues() {
    let fake = Fake::default();
    let mut session = Session::arm(&fake, plan(), TUN).unwrap();
    let [relay, lower, upper] = plan().changes(TUN);
    fake.0.borrow_mut().replaced = Some(lower);
    assert_eq!(session.maintain(), Err(Error::Conflict));
    assert_eq!(session.close(), Err(Error::Cleanup));
    drop(session);
    let state = fake.0.borrow();
    assert_eq!(state.renewed, [relay]);
    assert_eq!(state.removed, [upper, relay]);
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
