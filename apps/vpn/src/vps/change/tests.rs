use super::*;
use crate::control::now;
use crate::vps::tests::TestEndpoint;
use axum::{extract::FromRequestParts, response::IntoResponse};

const PORT: u16 = 24103;
const SERVER: Ipv4Addr = Ipv4Addr::new(32, 10, 0, 1);

fn open(root: &tempfile::TempDir, password: &str) -> (Control, SecretString) {
    let mut ctl = Control::open(root.path().join("control")).unwrap();
    let time = now().unwrap();
    let session = ctl.access.login(password, time).unwrap();
    ctl.vault
        .unlock(&session, ctl.access.network_id().unwrap(), password, time)
        .unwrap();
    (ctl, session.token)
}

fn fixture() -> (tempfile::TempDir, String, Control, SecretString) {
    let dir = tempfile::tempdir().unwrap();
    let password = Uuid::new_v4().to_string();
    Control::initialize(dir.path().join("control"), &password).unwrap();
    let (ctl, secret) = open(&dir, &password);
    (dir, password, ctl, secret)
}

fn direct() -> Identity {
    Identity {
        id: Uuid::new_v4(),
        server: SERVER,
        port: PORT,
        ssh_port: 22,
        fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode([42; 32])),
        method: Method::default(),
        device: false,
        role: Role::Direct,
    }
}

fn install(ctl: &mut Control, token: &str, identity: &Identity) -> Prepared {
    let (id, plan) = ctl
        .vault
        .reserve(&mut ctl.db, token, identity.clone())
        .unwrap();
    store::finish(&mut ctl.db, id, Deployment::installed()).unwrap();
    plan
}

fn input(id: &Identity) -> Input {
    Input {
        id: id.id,
        expected_generation: 1,
        new_port: id.port,
        method: id.method,
        rotate_key: true,
        vless_uuid: None,
        credential_uuid: None,
        acknowledge_profiles: false,
        fingerprint: id.fingerprint.clone(),
        password: Some("synthetic-login-only".into()),
        private_key: None,
        pro: None,
    }
}

fn recovery(id: &Identity, change_id: Uuid) -> Recovery {
    Recovery {
        id: id.id,
        expected_generation: 1,
        change_id,
        fingerprint: id.fingerprint.clone(),
        password: None,
        private_key: Some("synthetic-key".into()),
    }
}

fn passing() -> Check {
    (
        Ok(()),
        Some(Measurement {
            ms: 19,
            at: 1_000_000,
        }),
    )
}

fn committed() -> Resolution {
    Resolution {
        outcome: Outcome::Committed,
        check: Some(passing()),
    }
}

#[test]
fn owner_editor_rejects_ambiguous_requests_and_malformed_bearers() {
    let id = direct();
    let body = json!({"id":id.id,"expected_generation":1,"new_port":PORT,"method":id.method,
        "rotate_key":true,"acknowledge_profiles":false,"fingerprint":id.fingerprint,"password":"test"});
    assert!(serde_json::from_value::<Input>(body.clone()).is_ok());
    for (field, value) in [
        ("key", json!("arbitrary")),
        ("server", json!(SERVER)),
        ("device", json!(false)),
        ("method", json!("unsupported")),
        ("vless_uuid", json!(null)),
        ("vless_uuid", json!(Uuid::nil())),
        ("vless_uuid", json!("not a credential")),
        ("vless_uuid", json!(Uuid::new_v4().simple().to_string())),
        ("credential_uuid", json!(null)),
        ("credential_uuid", json!(Uuid::nil())),
        (
            "credential_uuid",
            json!(Uuid::new_v4().simple().to_string()),
        ),
        ("credential_uuid", json!({"uuid":Uuid::new_v4()})),
        ("pro", Value::Null),
        ("pro", json!([1, "a", "keep"])),
    ] {
        let mut bad = body.clone();
        bad[field] = value;
        assert!(serde_json::from_value::<Input>(bad).is_err());
    }
    let duplicate = format!(r#"{{"rotate_key":false,{}"#, &body.to_string()[1..]);
    assert!(serde_json::from_str::<Input>(&duplicate).is_err());
    assert!(serde_json::from_value::<Recovery>(body).is_err());
}

#[test]
fn rotations_and_port_moves_preserve_uuid_aad_and_reject_stale_edits() {
    let (_root, _, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let identity = direct();
    let original = install(&mut ctl, token, &identity);
    let mut request = input(&identity);
    request.rotate_key = false;
    request.new_port = PORT + 1;
    let op = Operation::prepare(&mut ctl, token, request).ok().unwrap();
    assert!(op.previous.ss().key.expose_secret() == op.replacement.ss().key.expose_secret());
    let response = op.finish(&mut ctl.db, committed()).unwrap();
    assert_eq!(response["generation"], 2);
    assert_eq!(response["profiles_invalidated"], false);
    assert!(Operation::prepare(&mut ctl, token, input(&identity)).is_err());
    let mut record = store::get(&ctl.db, identity.id).unwrap();
    assert_eq!(record.identity.port, PORT + 1);
    assert!(
        ready(&ctl, token, identity.id, false)
            .ok()
            .unwrap()
            .ss()
            .key
            .expose_secret()
            == original.endpoint.ss().key.expose_secret()
    );
    for method in Method::SS {
        let mut change = input(&record.identity);
        change.expected_generation = record.generation;
        change.method = method;
        let op = Operation::prepare(&mut ctl, token, change).ok().unwrap();
        assert!(op.previous.ss().key.expose_secret() != op.replacement.ss().key.expose_secret());
        let fresh = op.replacement.ss().key.clone();
        op.finish(&mut ctl.db, committed()).unwrap();
        record = store::get(&ctl.db, identity.id).unwrap();
        assert_eq!(record.identity.method, method);
        assert_eq!(record.identity.port, PORT + 1);
        assert!(
            ready(&ctl, token, identity.id, false)
                .ok()
                .unwrap()
                .ss()
                .key
                .expose_secret()
                == fresh.expose_secret()
        );
        assert!(ready(&ctl, token, identity.id, true).is_err());
        assert!(pending(&ctl.db).unwrap().is_none());
    }
}

#[tokio::test]
async fn restart_preserves_the_exact_private_candidate_until_reconciled() {
    let (root, password, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let device = Identity {
        device: true,
        ..direct()
    };
    install(&mut ctl, token, &device);
    assert!(Operation::prepare(&mut ctl, token, input(&device)).is_err());
    let unsupported = Input {
        method: Method::Engine(Protocol::Vless),
        acknowledge_profiles: true,
        ..input(&device)
    };
    assert!(Operation::prepare(&mut ctl, token, unsupported).is_err());
    assert!(pending(&ctl.db).unwrap().is_none());
    let change = Input {
        acknowledge_profiles: true,
        ..input(&device)
    };
    let op = Operation::prepare(&mut ctl, token, change).ok().unwrap();
    let change_id = op.intent.change_id;
    let config = op.replacement_config.clone();
    let journal = Journal::read(&ctl.db).unwrap().unwrap();
    let public = store::list(&ctl.db).unwrap();
    assert_eq!(public[0]["status"], "pending");
    assert_eq!(public[0]["change_pending"]["change_id"], json!(change_id));
    assert_eq!(public[0]["changeable"], false);
    for value in [
        "synthetic-login-only",
        op.replacement.ss().key.expose_secret(),
        op.previous.ss().key.expose_secret(),
    ] {
        assert!(!json!(public).to_string().contains(value));
        for bytes in [&journal.intent, &journal.candidate] {
            assert!(!bytes.windows(value.len()).any(|s| s == value.as_bytes()));
        }
    }
    drop(op);
    drop(ctl);
    let (mut ctl, secret) = open(&root, &password);
    let token = secret.expose_secret();
    assert!(ready(&ctl, token, device.id, true).is_err());
    assert!(store::begin_removal(&mut ctl.db, device.id, None).is_err());
    assert!(
        ctl.vault
            .reserve(
                &mut ctl.db,
                token,
                Identity {
                    port: PORT + 1,
                    ..direct()
                }
            )
            .is_err()
    );
    assert!(Operation::resume(&ctl, token, recovery(&device, Uuid::new_v4())).is_err());
    let resume = |ctl: &Control| Operation::resume(ctl, token, recovery(&device, change_id));
    let mut altered = journal.decode().unwrap();
    altered.rotate_key = false;
    ctl.db
        .execute(
            "UPDATE vps_change SET intent=?1",
            [serde_json::to_vec(&altered).unwrap()],
        )
        .unwrap();
    assert!(resume(&ctl).is_err());
    ctl.db
        .execute("UPDATE vps_change SET intent=?1", [journal.intent])
        .unwrap();
    let op = resume(&ctl).ok().unwrap();
    assert!(config.expose_secret() == op.replacement_config.expose_secret());
    let result = op
        .check(Outcome::Committed, None, async |ep| {
            assert!(ep.ss().key.expose_secret() == op.replacement.ss().key.expose_secret());
            passing()
        })
        .await;
    let response = op.finish(&mut ctl.db, result).unwrap();
    assert_eq!(response["profiles_invalidated"], true);
    assert_eq!(response["verified"], true);
    assert!(resume(&ctl).is_err());
    let client = ready(&ctl, token, device.id, true).ok().unwrap();
    assert!(client.ss().config_json().unwrap().expose_secret() == config.expose_secret());
    assert!(ready(&ctl, token, device.id, false).is_err());
}

#[tokio::test]
async fn reverted_entry_probes_only_the_original_listener_and_keeps_the_exit_bound() {
    let (_root, _, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let mut entry = direct();
    let exit = Identity {
        server: Ipv4Addr::new(32, 10, 0, 2),
        role: Role::Exit {
            source: SERVER,
            entry_id: None,
        },
        method: Method::Shadowsocks(waymesh_link::Method::Aes128Gcm),
        ..direct()
    };
    entry.role = Role::Entry { exit_id: exit.id };
    let upstream = install(&mut ctl, token, &exit);
    let original = install(&mut ctl, token, &entry);
    assert!(Operation::prepare(&mut ctl, token, input(&exit)).is_err());
    let change = Input {
        method: Method::Shadowsocks(waymesh_link::Method::ChaCha20Poly1305),
        new_port: PORT + 1,
        ..input(&entry)
    };
    let op = Operation::prepare(&mut ctl, token, change).ok().unwrap();
    assert!(store::begin_removal(&mut ctl.db, exit.id, Some(entry.id)).is_err());
    assert!(op.previous_config.expose_secret() == original.config.expose_secret());
    assert!(
        op.replacement_config.expose_secret()
            == op
                .replacement
                .ss()
                .entry_config_json(upstream.endpoint.ss())
                .unwrap()
                .expose_secret()
    );
    let result = op
        .check(
            Outcome::Reverted,
            Some((Err(waymesh_link::Error::Udp.into()), None)),
            async |ep| {
                assert_eq!(ep.ss().server, SERVER);
                assert_eq!(ep.ss().port, PORT);
                assert!(ep.ss().key.expose_secret() == original.endpoint.ss().key.expose_secret());
                (
                    Err(waymesh_link::Error::Tcp.into()),
                    Some(Measurement { ms: 12, at: 42 }),
                )
            },
        )
        .await;
    let response = op.finish(&mut ctl.db, result).unwrap();
    assert_eq!(response["verified"], false);
    assert_eq!(response["outcome"], "reverted");
    let old = store::get(&ctl.db, entry.id).unwrap();
    assert!(old.identity == entry);
    assert_eq!(old.status, "failed");
    assert_eq!(old.probe_ms, Some(12));
    assert!(ready(&ctl, token, entry.id, false).is_err());
    assert!(Operation::prepare(&mut ctl, token, input(&entry)).is_err());
    let record = store::get(&ctl.db, exit.id).unwrap();
    assert!(
        record.identity.role
            == Role::Exit {
                source: SERVER,
                entry_id: Some(entry.id)
            }
    );
    assert!(ctl.vault.client(&ctl.db, token, &record).is_err());
    let change = Input {
        expected_generation: 2,
        ..input(&entry)
    };
    let op = Operation::prepare(&mut ctl, token, change).ok().unwrap();
    op.finish(&mut ctl.db, committed()).unwrap();
    assert!(ready(&ctl, token, entry.id, false).is_ok());
}

#[test]
fn guarded_pro_change_and_recovery_commit_the_board_and_installation_together() {
    for method in [
        Method::SS[1],
        Method::Engine(Protocol::Vless),
        Method::Engine(Protocol::Wireguard),
    ] {
        guarded_pro_change(method);
    }
}

fn guarded_pro_change(method: Method) {
    let (_root, _, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let id = direct();
    install(&mut ctl, token, &id);
    let mut plan = json!({
        "schema":1,
        "hosts":[{"id":"h","name":"Server","server":SERVER,"ssh_port":22,"fingerprint":id.fingerprint}],
        "channels":[{"id":"c","name":"Channel","host_id":"h","port":PORT,"method":id.method,"role":"direct"}],
        "groups":[{"id":"main","name":"Main","mode":"priority","channels":["c"]}],
        "rules":[{"id":"r","kind":"default","group_id":"main"},
                 {"id":"d","kind":"domain","group_id":"main","value":"demo.example"}]
    });
    ctl.db
        .execute_batch(
            "CREATE TABLE pro_plan(id INTEGER PRIMARY KEY, version INTEGER, body BLOB) STRICT;",
        )
        .unwrap();
    ctl.db
        .execute(
            "INSERT INTO pro_plan VALUES(1,1,?1)",
            [serde_json::to_vec(&plan).unwrap()],
        )
        .unwrap();
    let request = |version, action: &str| Input {
        pro: Some(
            serde_json::from_value(json!({"version":version,"channel_id":"c","action":action}))
                .unwrap(),
        ),
        new_port: PORT + 1,
        method,
        ..input(&id)
    };
    assert_eq!(store::list(&ctl.db).unwrap()[0]["pro_managed"], true);
    assert!(Operation::prepare(&mut ctl, token, input(&id)).is_err());
    assert!(Operation::prepare(&mut ctl, token, request(0, "keep")).is_err());
    assert!(Operation::prepare(&mut ctl, token, request(1, "verify")).is_err());
    let revision = ctl.access.control_revision().unwrap();
    let op = Operation::prepare(&mut ctl, token, request(1, "keep"))
        .ok()
        .unwrap();
    let change_id = op.intent.change_id;
    assert_eq!(ctl.access.control_revision().unwrap(), revision + 1);
    // Inject a failed CAS after the remote commit. Neither the old row nor
    // the pending journal may be lost, even after the owner's session ends.
    ctl.db.execute("UPDATE pro_plan SET version=2", []).unwrap();
    assert!(op.finish(&mut ctl.db, committed()).is_err());
    assert_eq!(store::get(&ctl.db, id.id).unwrap().generation, 1);
    assert!(pending(&ctl.db).unwrap().is_some());
    ctl.db.execute("UPDATE pro_plan SET version=1", []).unwrap();
    let op = Operation::resume(&ctl, token, recovery(&id, change_id))
        .ok()
        .unwrap();
    ctl.vault.lock(token);
    op.finish(&mut ctl.db, committed()).unwrap();
    assert_eq!(ctl.access.control_revision().unwrap(), revision + 2);
    let (version, body): (u32, Vec<u8>) = ctl
        .db
        .query_row("SELECT version,body FROM pro_plan", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(version, 2);
    plan["channels"][0]["port"] = json!(PORT + 1);
    plan["channels"][0]["method"] = json!(method);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), plan);
    let record = store::get(&ctl.db, id.id).unwrap();
    assert_eq!(record.generation, 2);
    assert_eq!(record.identity.port, PORT + 1);
    assert_eq!(record.identity.method, method);
    assert_eq!(store::list(&ctl.db).unwrap()[0]["pro_managed"], true);
}

#[test]
fn all_private_pairs_move_both_halves_rotate_and_reconcile_with_the_same_id() {
    let (_root, _, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let initial = direct();
    install(&mut ctl, token, &initial);
    for (i, p) in Protocol::ALL.into_iter().enumerate() {
        let current = store::get(&ctl.db, initial.id).unwrap();
        let method = Method::Engine(p);
        let uuid = Uuid::new_v4();
        let change = || Input {
            expected_generation: current.generation,
            method,
            ..input(&current.identity)
        };
        let invalid = |credential_uuid, vless_uuid| Input {
            credential_uuid,
            vless_uuid,
            ..change()
        };
        for request in [
            invalid(Some(initial.id), None),
            invalid(Some(uuid), Some(uuid)),
            Input {
                rotate_key: false,
                ..change()
            },
        ] {
            assert!(Operation::prepare(&mut ctl, token, request).is_err());
        }
        if p != Protocol::Vless {
            assert!(Operation::prepare(&mut ctl, token, invalid(None, Some(uuid))).is_err());
        }
        if !method.custom_uuid() {
            assert!(Operation::prepare(&mut ctl, token, invalid(Some(uuid), None)).is_err());
        }
        let op = Operation::prepare(
            &mut ctl,
            token,
            Input {
                credential_uuid: method.custom_uuid().then_some(uuid),
                ..change()
            },
        )
        .ok()
        .unwrap();
        let config = op.replacement_config.clone();
        let Endpoint::Vless(client) = &op.replacement else {
            panic!("expected managed client")
        };
        assert_eq!(client.protocol, p);
        if method.custom_uuid() {
            assert!(client.uuid == uuid);
        }
        let mut moved_client = client.clone();
        let mut moved_server =
            waymesh_engine::ServerConfig::from_relay_json(config.expose_secret().as_bytes())
                .unwrap();
        assert_eq!(moved_server.protocol, p);
        assert!(moved_server.uuid == client.uuid);
        let journal = Journal::read(&ctl.db).unwrap().unwrap();
        let public = json!(store::list(&ctl.db).unwrap()).to_string();
        for config in [json!(&moved_server), json!(&moved_client)] {
            for pointer in ["/uuid", "/auth", "/wireguard/private_key"] {
                if let Some(value) = config.pointer(pointer).and_then(Value::as_str) {
                    assert!(!public.contains(value));
                    for bytes in [&journal.intent, &journal.candidate] {
                        assert!(!bytes.windows(value.len()).any(|s| s == value.as_bytes()));
                    }
                }
            }
        }
        let resume = Recovery {
            expected_generation: current.generation,
            ..recovery(&initial, op.intent.change_id)
        };
        drop(op);
        let op = Operation::resume(&ctl, token, resume).ok().unwrap();
        assert!(op.replacement_config.expose_secret() == config.expose_secret());
        op.finish(&mut ctl.db, committed()).unwrap();
        let row = store::get(&ctl.db, initial.id).unwrap();
        let port = PORT + 1 + i as u16;
        let movement = Input {
            expected_generation: row.generation,
            rotate_key: false,
            new_port: port,
            ..input(&row.identity)
        };
        let op = Operation::prepare(&mut ctl, token, movement).ok().unwrap();
        moved_client.endpoint.set_port(port);
        moved_server.listen.set_port(port);
        let Endpoint::Vless(after) = &op.replacement else {
            panic!("expected managed client")
        };
        assert!(
            moved_client.config_json().unwrap().expose_secret()
                == after.config_json().unwrap().expose_secret()
        );
        assert!(
            moved_server.config_json().unwrap().expose_secret()
                == op.replacement_config.expose_secret()
        );
        op.finish(&mut ctl.db, committed()).unwrap();
        let row = store::get(&ctl.db, initial.id).unwrap();
        let rotation = || Input {
            expected_generation: row.generation,
            ..input(&row.identity)
        };
        let reuse = Input {
            credential_uuid: Some(moved_client.uuid),
            ..rotation()
        };
        assert!(Operation::prepare(&mut ctl, token, reuse).is_err());
        let op = Operation::prepare(&mut ctl, token, rotation())
            .ok()
            .unwrap();
        let Endpoint::Vless(fresh) = &op.replacement else {
            panic!("expected managed client")
        };
        assert!(fresh.uuid != moved_client.uuid);
        let old = json!(moved_server);
        let new: Value = serde_json::from_str(op.replacement_config.expose_secret()).unwrap();
        for pointer in [
            "/key_pem",
            "/certificate_pem",
            "/auth",
            "/wireguard/private_key",
            "/wireguard/peer_public_key",
        ] {
            if old.pointer(pointer).is_some() {
                assert!(
                    new.pointer(pointer).is_some() && new.pointer(pointer) != old.pointer(pointer)
                );
            }
        }
        op.finish(
            &mut ctl.db,
            Resolution {
                outcome: Outcome::Reverted,
                check: Some(passing()),
            },
        )
        .unwrap();
        let Endpoint::Vless(restored) = ready(&ctl, token, initial.id, false).ok().unwrap() else {
            panic!("expected managed client")
        };
        assert!(
            restored.config_json().unwrap().expose_secret()
                == moved_client.config_json().unwrap().expose_secret()
        );
    }
}

#[test]
fn vless_port_move_preserves_both_halves_and_rotation_reissues_them() {
    use waymesh_engine::ServerConfig;
    let (_root, _, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let id = Identity {
        method: Method::Engine(Protocol::Vless),
        ..direct()
    };
    let plan = install(&mut ctl, token, &id);
    let Endpoint::Vless(initial) = plan.endpoint else {
        panic!("expected VLESS")
    };
    let server = |config: &SecretString| {
        ServerConfig::from_relay_json(config.expose_secret().as_bytes()).unwrap()
    };
    let original = server(&plan.config);
    for request in [
        Input {
            vless_uuid: Some(initial.uuid),
            ..input(&id)
        },
        Input {
            vless_uuid: Some(id.id),
            ..input(&id)
        },
        Input {
            vless_uuid: Some(Uuid::new_v4()),
            method: Method::default(),
            ..input(&id)
        },
        Input {
            vless_uuid: Some(Uuid::new_v4()),
            rotate_key: false,
            new_port: PORT + 1,
            ..input(&id)
        },
        Input {
            rotate_key: false,
            method: Method::default(),
            new_port: PORT + 1,
            ..input(&id)
        },
    ] {
        assert!(Operation::prepare(&mut ctl, token, request).is_err());
        assert!(pending(&ctl.db).unwrap().is_none());
    }
    let op = Operation::prepare(
        &mut ctl,
        token,
        Input {
            rotate_key: false,
            new_port: PORT + 1,
            ..input(&id)
        },
    )
    .ok()
    .unwrap();
    let Endpoint::Vless(client) = &op.replacement else {
        panic!("expected VLESS")
    };
    let moved = server(&op.replacement_config);
    assert_eq!(moved.listen.port(), PORT + 1);
    assert_eq!(client.endpoint.port(), PORT + 1);
    assert!(client.uuid == initial.uuid && moved.uuid == client.uuid);
    assert!(client.ca_pem == initial.ca_pem && client.server_name == initial.server_name);
    assert!(moved.key_pem.expose_secret() == original.key_pem.expose_secret());
    assert!(moved.certificate_pem == original.certificate_pem);
    op.finish(&mut ctl.db, committed()).unwrap();
    let id = store::get(&ctl.db, id.id).unwrap().identity;
    let op = Operation::prepare(
        &mut ctl,
        token,
        Input {
            expected_generation: 2,
            ..input(&id)
        },
    )
    .ok()
    .unwrap();
    let Endpoint::Vless(client) = &op.replacement else {
        panic!("expected VLESS")
    };
    let fresh = server(&op.replacement_config);
    assert!(client.uuid != initial.uuid && fresh.uuid == client.uuid);
    assert!(client.ca_pem != initial.ca_pem && client.server_name != initial.server_name);
    assert!(fresh.key_pem.expose_secret() != original.key_pem.expose_secret());
    assert!(fresh.certificate_pem != original.certificate_pem);
    op.finish(&mut ctl.db, committed()).unwrap();
    let op = Operation::prepare(
        &mut ctl,
        token,
        Input {
            expected_generation: 3,
            method: Method::default(),
            ..input(&id)
        },
    )
    .ok()
    .unwrap();
    assert!(matches!(op.replacement, Endpoint::Shadowsocks(_)));
    op.finish(&mut ctl.db, committed()).unwrap();
    assert!(matches!(
        ready(&ctl, token, id.id, false),
        Ok(Endpoint::Shadowsocks(_))
    ));
}

#[tokio::test]
async fn vless_custom_bearer_stays_sealed_during_restart_and_rollback_probes_old_client() {
    let (root, password, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let id = direct();
    let original = install(&mut ctl, token, &id);
    let uuid = Uuid::new_v4();
    let request: Input = serde_json::from_value(json!({
        "id":id.id,"expected_generation":1,"new_port":PORT,"method":"vless-tls",
        "rotate_key":true,"vless_uuid":uuid,"acknowledge_profiles":false,
        "fingerprint":id.fingerprint,"password":"test"
    }))
    .unwrap();
    let op = Operation::prepare(&mut ctl, token, request).ok().unwrap();
    let change = op.intent.change_id;
    let config = op.replacement_config.clone();
    assert!(matches!(&op.replacement,Endpoint::Vless(c) if c.uuid==uuid));
    let public = json!(store::list(&ctl.db).unwrap()).to_string();
    let journal = Journal::read(&ctl.db).unwrap().unwrap();
    for value in [uuid.to_string(), "CERTIFICATE".into(), "PRIVATE KEY".into()] {
        assert!(!public.contains(&value));
        for bytes in [&journal.intent, &journal.candidate] {
            assert!(!bytes.windows(value.len()).any(|s| s == value.as_bytes()));
        }
    }
    drop(op);
    drop(ctl);
    let (mut ctl, secret) = open(&root, &password);
    let token = secret.expose_secret();
    let op = Operation::resume(&ctl, token, recovery(&id, change))
        .ok()
        .unwrap();
    assert!(op.replacement_config.expose_secret() == config.expose_secret());
    let result = op
        .check(
            Outcome::Reverted,
            Some((Err(ProbeError::Engine(Protocol::Vless)), None)),
            async |ep| {
                assert!(ep.ss().key.expose_secret() == original.endpoint.ss().key.expose_secret());
                passing()
            },
        )
        .await;
    let response = op.finish(&mut ctl.db, result).unwrap();
    assert_eq!(response["verified"], true);
    assert_eq!(response["outcome"], "reverted");
    assert!(store::get(&ctl.db, id.id).unwrap().identity == id);
    assert!(pending(&ctl.db).unwrap().is_none());
}

#[test]
fn refuse_wrong_pin_old_version_pending_setup_trial_and_unusable_ports_before_staging() {
    let (_root, _, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let id = direct();
    install(&mut ctl, token, &id);
    let other = Identity {
        port: PORT + 1,
        ssh_port: 2210,
        ..direct()
    };
    install(&mut ctl, token, &other);
    let draft = Identity {
        port: PORT + 2,
        ssh_port: 2211,
        ..direct()
    };
    plans::save_setup(
        &mut ctl.db,
        &[draft],
        Settings {
            device: false,
            batch: false,
            role: Kind::Direct,
            source: None,
            exit_id: None,
        },
        None,
    )
    .unwrap();
    for port in [0, 22, 1023, 2210, 2211, PORT + 1, PORT + 2] {
        assert!(
            Operation::prepare(
                &mut ctl,
                token,
                Input {
                    new_port: port,
                    ..input(&id)
                }
            )
            .is_err()
        );
    }
    for bad in [
        Input {
            fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode([1; 32])),
            ..input(&id)
        },
        Input {
            private_key: Some("second".into()),
            ..input(&id)
        },
        Input {
            rotate_key: false,
            ..input(&id)
        },
        Input {
            rotate_key: false,
            method: Method::Shadowsocks(waymesh_link::Method::Aes128Gcm),
            new_port: PORT + 3,
            ..input(&id)
        },
        Input {
            expected_generation: 2,
            ..input(&id)
        },
    ] {
        assert!(Operation::prepare(&mut ctl, token, bad).is_err());
    }
    ctl.db
        .execute(
            "INSERT INTO vps_trials(id,server,ssh_port,fingerprint,port) VALUES(?1,?2,22,?3,24000)",
            params![
                Uuid::new_v4().to_string(),
                SERVER.to_string(),
                id.fingerprint
            ],
        )
        .unwrap();
    assert!(Operation::prepare(&mut ctl, token, input(&id)).is_err());
    ctl.db.execute("DELETE FROM vps_trials", []).unwrap();
    for digest in [None, Some(vec![0u8; 32])] {
        ctl.db
            .execute("UPDATE vps SET relay_digest=?1", [digest])
            .unwrap();
        assert!(Operation::prepare(&mut ctl, token, input(&id)).is_err());
        assert_eq!(store::list(&ctl.db).unwrap()[0]["changeable"], false);
    }
    assert!(pending(&ctl.db).unwrap().is_none());
}

async fn bearer(token: &SecretString) -> Bearer {
    let (mut parts, _) = Request::builder()
        .header("Authorization", format!("Bearer {}", token.expose_secret()))
        .body(())
        .unwrap()
        .into_parts();
    Bearer::from_request_parts(&mut parts, &())
        .await
        .ok()
        .unwrap()
}

#[tokio::test]
async fn active_worker_blocks_edits_and_pending_change_blocks_pool_and_probe() {
    let (_root, _, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let id = direct();
    install(&mut ctl, token, &id);
    let other = Identity {
        port: PORT + 1,
        ..direct()
    };
    install(&mut ctl, token, &other);
    let app = App::new(ctl, None);
    app.vps
        .worker
        .start(
            vec![id.id],
            worker::Mode::Priority,
            |shutdown, ready, reports| async move {
                reports.send_replace(Some(waymesh_tunnel::PoolStatus {
                    active: Some(0),
                    healthy_mask: 1,
                    latency_ms: Some(1),
                    switches: 0,
                }));
                ready.send(()).unwrap();
                shutdown.await.unwrap();
                Ok(())
            },
        )
        .await
        .ok()
        .unwrap();
    let error = start(
        State(app.clone()),
        bearer(&secret).await,
        Ok(Json(input(&id))),
    )
    .await
    .unwrap_err();
    assert_eq!(error.into_response().status(), StatusCode::CONFLICT);
    app.vps.worker.disconnect(id.id).await.ok().unwrap();
    app.owner(bearer(&secret).await, move |ctl, token| {
        assert!(pending(&ctl.db)?.is_none());
        let op = Operation::prepare(ctl, token, input(&id))?;
        assert!(resolve_pool(ctl, token, &[id.id, other.id]).is_err());
        assert!(
            ctl.vault
                .client(&ctl.db, token, &store::get(&ctl.db, id.id)?)
                .is_err()
        );
        assert!(Operation::prepare(ctl, token, input(&other)).is_err());
        assert!(
            preflight(
                ctl,
                token,
                &mut [Identity {
                    port: PORT + 2,
                    ..direct()
                }]
            )
            .is_err()
        );
        op.finish(&mut ctl.db, committed())?;
        assert!(resolve_pool(ctl, token, &[id.id, other.id]).is_ok());
        Ok(())
    })
    .await
    .ok()
    .unwrap();
}
