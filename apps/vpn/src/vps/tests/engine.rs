use super::*;
use waymesh_engine::{ServerConfig, Transport};

#[test]
fn advertised_methods_are_reversible_and_cannot_override_the_listener_or_security() {
    let rows = json!(channel::catalog());
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), Method::COUNT);
    let mut names = std::collections::BTreeSet::new();
    let mut batch = channels(Method::COUNT as u16);
    let expected = Method::SS
        .into_iter()
        .chain(Protocol::ALL.into_iter().map(Method::Engine));
    for ((row, c), method) in rows.iter().zip(&mut batch.channels).zip(expected) {
        let name = row["method"].as_str().unwrap();
        assert!(names.insert(name));
        c.method = serde_json::from_value(row["method"].clone()).unwrap();
        assert_eq!(c.method, method);
        assert_eq!(row["method"], json!(method));
        assert_eq!(row["device"], method.protocol().is_none());
        assert_eq!(row["cascade"], method.protocol().is_none());
        assert_eq!(row["supports_datagrams"], true);
        assert_eq!(row["custom_uuid"], method.custom_uuid());
        let Some(p) = method.protocol() else {
            assert_eq!(row["transport"], "tcp+udp");
            continue;
        };
        assert_eq!(
            name,
            if p == Protocol::Vless {
                "vless-tls"
            } else {
                p.as_str()
            }
        );
        assert_eq!(row["protocol"], p.as_str());
        assert_eq!(row["transport"], p.transport().as_str());
        assert_eq!(row["experimental"], p == Protocol::Sail);
        assert_eq!(
            ProbeError::Engine(p).inbound(),
            match p.transport() {
                Transport::Tcp => "TCP",
                Transport::Udp => "UDP",
            }
        );
        for (role, device) in [
            (Role::Direct, true),
            (
                Role::Entry {
                    exit_id: Uuid::new_v4(),
                },
                false,
            ),
            (
                Role::Exit {
                    source: Ipv4Addr::LOCALHOST,
                    entry_id: None,
                },
                false,
            ),
        ] {
            assert!(!method.supports(role, device));
        }
        for key in [
            "transport",
            "insecure",
            "credential_uuid",
            "auth",
            "wireguard",
            "tls",
            "config",
        ] {
            let mut channel = json!({"method":name,"port":18000});
            channel[key] = json!("forbidden");
            assert!(serde_json::from_value::<Channel>(channel).is_err());
        }
    }
    assert_eq!(rows.iter().filter(|r| r["auto"] == true).count(), 4);
    assert!(batch.split(true).is_ok());
    for name in [
        "vless",
        "Trojan",
        "socks5",
        "HTTP",
        "hysteria2 ",
        "wireguard\n",
        "direct",
    ] {
        assert!(serde_json::from_value::<Method>(json!(name)).is_err());
    }
}

#[test]
fn preflight_accepts_only_one_unambiguous_subset_of_managed_ports() {
    let input = |extra: Value| {
        let mut body = json!({"server":"192.0.2.17","ssh_port":22,"fingerprint":"test",
            "ports":[18000,18001,18002],"password":"test"});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value::<inspect::Check>(body)
            .ok()
            .and_then(|v| v.protocols().ok())
    };
    assert_eq!(input(json!({})), Some(vec![]));
    assert_eq!(
        input(json!({"vless_ports":[18001]})),
        Some(vec![(18001, Protocol::Vless)])
    );
    let udp = json!({"port":18000,"method":"wireguard"});
    let tcp = json!({"port":18001,"method":"socks"});
    assert_eq!(
        input(json!({"engine_channels":[udp,tcp]})),
        Some(vec![(18000, Protocol::Wireguard), (18001, Protocol::Socks)])
    );
    for bad in [
        json!({"engine_channels":null}),
        json!({"vless_ports":null}),
        json!({"vless_ports":[], "engine_channels":[udp]}),
        json!({"engine_channels":[udp,udp]}),
        json!({"engine_channels":[udp,{"port":18000,"method":"http"}]}),
        json!({"engine_channels":[udp],"source":"32.0.0.4"}),
        json!({"engine_channels":[{"port":18999,"method":"http"}]}),
        json!({"engine_channels":[{"port":18001,"method":Method::SS[0]}]}),
        json!({"engine_channels":[{"port":18001,"method":"tuic","transport":"tcp"}]}),
        json!({"engine_channels":[[18001,"tuic"]]}),
        json!({"ports":[18000,18000]}),
        json!({"ports":[22]}),
    ] {
        assert!(input(bad).is_none());
    }
}

#[test]
fn private_pairs_bind_each_protocol_to_the_legacy_descriptor_and_mixed_pool() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path.clone()).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    let (ss, _) = request().split().ok().unwrap();
    let (base, _) = ctl.vault.reserve(&mut ctl.db, token, ss).unwrap();
    store::finish(&mut ctl.db, base, Deployment::installed()).unwrap();
    let mut expected = Vec::new();
    for (offset, p) in Protocol::ALL.into_iter().enumerate() {
        let (id, _) = Install {
            method: Method::Engine(p),
            port: 18001 + offset as u16,
            ..request()
        }
        .split()
        .ok()
        .unwrap();
        let (uuid, prepared) = ctl.vault.reserve(&mut ctl.db, token, id.clone()).unwrap();
        let server =
            ServerConfig::from_relay_json(prepared.config.expose_secret().as_bytes()).unwrap();
        let Endpoint::Vless(client) = prepared.endpoint else {
            panic!("expected managed pair")
        };
        assert_eq!((client.protocol, server.protocol), (p, p));
        assert!(client.uuid == server.uuid && client.uuid != uuid);
        let client_json = client.config_json().unwrap();
        let record = store::get(&ctl.db, uuid).unwrap();
        let (descriptor, sealed): (Vec<u8>, Vec<u8>) = ctl
            .db
            .query_row(
                "SELECT descriptor,sealed FROM vps WHERE id=?1",
                [uuid.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        if p == Protocol::Vless {
            let legacy = format!(
                r#"{{"id":"{}","server":"{}","ssh_port":22,"port":{},"fingerprint":"{}","device":false,"method":"vless-tls"}}"#,
                uuid, id.server, id.port, id.fingerprint
            );
            assert_eq!(descriptor, legacy.as_bytes());
            assert!(!client_json.expose_secret().contains("protocol"));
            assert!(!prepared.config.expose_secret().contains("protocol"));
        }
        // Even when presented with authentic bytes, a substituted method
        // (including another one with the same socket) cannot decode a pair.
        let wrong = Identity {
            method: Method::Engine(if p == Protocol::Trojan {
                Protocol::Socks
            } else {
                Protocol::Trojan
            }),
            ..id.clone()
        };
        let encoded = ctl
            .vault
            .endpoint(token, &record)
            .unwrap()
            .encode()
            .unwrap();
        assert!(Relay::decode(&wrong, encoded).is_err());
        assert!(
            ctl.vault
                .open_endpoint(token, &id, &serde_json::to_vec(&wrong).unwrap(), &sealed)
                .is_err()
        );
        let public = record.public().to_string();
        for config in [json!(&client), json!(&server)] {
            for pointer in [
                "/uuid",
                "/auth",
                "/server_name",
                "/wireguard/private_key",
                "/wireguard/peer_public_key",
            ] {
                if let Some(value) = config.pointer(pointer).and_then(Value::as_str) {
                    assert!(!public.contains(value));
                    for bytes in [&descriptor, &sealed] {
                        assert!(!bytes.windows(value.len()).any(|s| s == value.as_bytes()));
                    }
                }
            }
        }
        store::finish(&mut ctl.db, uuid, Deployment::installed()).unwrap();
        expected.push((id, client_json, prepared.config));
    }
    drop(ctl);
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    for (id, client, server) in expected {
        let pool = resolve_pool(&ctl, token, &[base, id.id]).ok().unwrap();
        let [Endpoint::Shadowsocks(_), Endpoint::Vless(config)] = &pool[..] else {
            panic!("expected mixed pool")
        };
        assert!(config.config_json().unwrap().expose_secret() == client.expose_secret());
        assert!(ready(&ctl, token, id.id, true).is_err());
        let (_, retry) = ctl.vault.reserve(&mut ctl.db, token, id).unwrap();
        assert!(retry.verify_only && retry.config.expose_secret() == server.expose_secret());
    }
}
