use super::*;
use secrecy::ExposeSecret;

#[test]
fn required_socket_and_firewall_match_every_typed_protocol() {
    let image = binary();
    for protocol in Protocol::ALL {
        let tree = Tree::new();
        let id = Uuid::new_v4();
        let cfg = engine_config(protocol, 9001);
        let install = || Request::install(id, ssh_address(22), 9001, &cfg, &image).unwrap();
        let server =
            waymesh_engine::ServerConfig::from_relay_json(cfg.expose_secret().as_bytes()).unwrap();
        assert!(Request::install(server.uuid, ssh_address(22), 9001, &cfg, &image).is_err());
        assert!(install().header.ends_with(&format!(" {protocol}\n")));
        assert!(install().config == cfg.expose_secret().as_bytes());
        let port = PortRequest {
            id: Some(id),
            ..requested(9001)
        };
        let inspect = || {
            let request = preflight::inventory_with_protocols(
                ssh_address(22),
                &[port],
                1024,
                &[(9001, protocol)],
            )
            .unwrap();
            preflight::parse(tree.send(&request, 0).as_bytes(), 22, &[port]).unwrap()
        };
        let (required, other, busy) = match protocol.transport() {
            Transport::Tcp => ("tcp", "udp", PortState::Tcp),
            Transport::Udp => ("udp", "tcp", PortState::Udp),
        };
        let firewall = |allowed| {
            fs::write(tree.0.join("ufw-rules"), format!(
                "Status: active\n9001/{allowed} ALLOW Anywhere\n20000/{allowed} ALLOW Anywhere\n"
            )).unwrap();
        };
        firewall(other);
        assert_eq!(inspect().ports[0].firewall, Firewall::Restricted);
        tree.send(&install(), 44);
        tree.empty();
        firewall(required);
        let foreign = tree.0.join(format!("other-{required}"));
        fs::write(&foreign, []).unwrap();
        assert_eq!(inspect().ports[0].state, busy);
        tree.send(&install(), 43);
        fs::remove_file(&foreign).unwrap();
        fs::write(tree.0.join(format!("other-{other}")), []).unwrap();
        fs::write(
            tree.0.join("sockets"),
            format!("{other} UNCONN 0 0 0.0.0.0:20000 0.0.0.0:*\n"),
        )
        .unwrap();
        let report = inspect();
        assert_eq!(report.ports[0].state, PortState::Free);
        assert_eq!(report.ports[0].firewall, Firewall::Allowed);
        assert_eq!(report.suggested[0].port, 20000);
        assert_eq!(report.suggested[0].firewall, Firewall::Allowed);
        assert_eq!(tree.send(&install(), 0), "upload\ncreated\n");
        assert_eq!(tree.send(&install(), 0), "unchanged\n");
        assert_eq!(tree.send(&install().verification(), 0), "unchanged\n");
        assert_eq!(inspect().ports[0].state, PortState::Owned);
        firewall(other);
        tree.send(&install().verification(), 44);
        firewall(required);
        for flag in [
            foreign,
            tree.0.join(format!("extra-{other}")),
            tree.0.join("stale-pid"),
        ] {
            fs::write(&flag, []).unwrap();
            tree.send(&install().verification(), 46);
            assert_eq!(inspect().ports[0].state, PortState::Unhealthy);
            fs::remove_file(flag).unwrap();
        }
        tree.send(&Request::remove(id).unwrap(), 0);
        tree.empty();
    }
}

#[test]
fn mixed_suggestions_require_both_protocols_and_preserve_managed_reservations() {
    let tree = Tree::new();
    let ports = [requested(9001), requested(9002)];
    let query = |second| {
        let req = preflight::trial_inventory(
            ssh_address(22),
            &ports,
            1024,
            &[(9001, Protocol::Tuic), (9002, second)],
        )
        .unwrap();
        preflight::parse(tree.send(&req, 0).as_bytes(), 22, &ports).unwrap()
    };
    fs::write(
        tree.0.join("sockets"),
        concat!(
            "tcp LISTEN 0 0 0.0.0.0:20000 0.0.0.0:*\n",
            "udp UNCONN 0 0 0.0.0.0:20001 0.0.0.0:*\n"
        ),
    )
    .unwrap();
    fs::write(
        tree.0.join("ufw-rules"),
        "Status: active\n20002/udp ALLOW Anywhere\n",
    )
    .unwrap();
    let mixed = query(Protocol::Trojan);
    assert_eq!(mixed.suggested[0].port, 20002);
    assert_eq!(mixed.suggested[0].firewall, Firewall::Restricted);
    let udp = query(Protocol::Wireguard);
    assert_eq!(udp.suggested[0].port, 20000);
    assert_eq!(udp.suggested[1].firewall, Firewall::Allowed);
    fs::remove_file(tree.0.join("ufw-rules")).unwrap();
    let id = Uuid::new_v4();
    let config = engine_config(Protocol::Trojan, 9001);
    let image = binary();
    let req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    tree.send(&req, 0);
    assert_eq!(
        query(Protocol::Wireguard).ports[0].state,
        PortState::Conflict
    );
    tree.send(&Request::remove(id).unwrap(), 0);
    tree.empty();
}

#[test]
fn udp_ignores_only_unambiguous_tcp_drops_and_queries_only_udp_on_firewalld() {
    let tree = Tree::new();
    let id = Uuid::new_v4();
    let image = binary();
    let config = engine_config(Protocol::Wireguard, 9001);
    let req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    for (name, tcp, udp, mixed) in [
        (
            "nft-rules",
            "hook input priority filter\ntcp dport 9001 drop",
            "hook input priority filter\nudp dport 9001 drop",
            "hook input priority filter\npolicy drop",
        ),
        (
            "iptables-rules",
            "-A INPUT -p tcp -m tcp --dport 9001 -j DROP",
            "-A INPUT -p udp -m udp --dport 9001 -j DROP",
            "-A INPUT ! -p tcp -j DROP",
        ),
    ] {
        let file = tree.0.join(name);
        fs::write(&file, tcp).unwrap();
        tree.send(&req, 0);
        tree.send(&Request::remove(id).unwrap(), 0);
        for blocked in [udp, mixed] {
            fs::write(&file, blocked).unwrap();
            tree.send(&req, 44);
        }
        fs::remove_file(file).unwrap();
    }
    fs::write(tree.0.join("firewalld"), []).unwrap();
    fs::write(tree.0.join("allow-tcp"), []).unwrap();
    tree.send(&req, 44);
    fs::remove_file(tree.0.join("allow-tcp")).unwrap();
    fs::write(tree.0.join("allow-udp"), []).unwrap();
    tree.send(&req, 0);
    tree.send(&Request::remove(id).unwrap(), 0);
    tree.empty();
}
