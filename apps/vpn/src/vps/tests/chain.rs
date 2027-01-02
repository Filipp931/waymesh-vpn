use super::*;
use waymesh_provision::{Error as Problem, Firewall, Os, PortReport, PortState, Preflight};

fn entry_server() -> Ipv4Addr {
    Ipv4Addr::new(32, 10, 0, 1)
}

fn exit() -> Install {
    Install {
        server: Ipv4Addr::new(32, 10, 0, 2),
        role: Kind::Exit,
        source: Some(entry_server()),
        method: Method::Shadowsocks(waymesh_link::Method::Aes128Gcm),
        ..request()
    }
}

fn entry(exit_id: Uuid, device: bool) -> Install {
    Install {
        server: entry_server(),
        role: Kind::Entry,
        exit_id: Some(exit_id),
        method: Method::Shadowsocks(waymesh_link::Method::ChaCha20Poly1305),
        device,
        ..request()
    }
}

fn fixture() -> (tempfile::TempDir, Control, SecretString) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    (root, ctl, secret)
}

fn reserve(
    ctl: &mut Control,
    token: &str,
    request: Install,
) -> waymesh_access::Result<(Uuid, Prepared)> {
    let (identity, _) = request.split().map_err(|_| Error::Invalid)?;
    ctl.vault.reserve(&mut ctl.db, token, identity)
}

#[test]
fn exit_pending_cleanup_blocks_entry_use_and_removal_requires_both_reviewed_generations() {
    let (_root, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let (b, _) = reserve(&mut ctl, token, exit()).unwrap();
    store::finish(&mut ctl.db, b, Deployment::installed()).unwrap();
    let (a, _) = reserve(&mut ctl, token, entry(b, false)).unwrap();
    store::finish(&mut ctl.db, a, Deployment::installed()).unwrap();
    ctl.db
        .execute(
            "INSERT INTO vps_trials(id,server,ssh_port,fingerprint,port) VALUES(?1,?2,22,?3,24000)",
            rusqlite::params![
                Uuid::new_v4().to_string(),
                exit().server.to_string(),
                exit().fingerprint
            ],
        )
        .unwrap();
    assert!(ready(&ctl, token, a, false).is_err());
    assert!(reserve(&mut ctl, token, entry(b, false)).is_err());
    ctl.db.execute("DELETE FROM vps_trials", []).unwrap();
    assert!(ready(&ctl, token, a, false).is_ok());

    let direct = json!({"id":a,"fingerprint":request().fingerprint,"password":"fixture"});
    let emergency = json!({"id":b,"fingerprint":exit().fingerprint,"password":"fixture",
        "emergency_entry_id":a});
    let allowed = |body| {
        serde_json::from_value::<Remove>(body)
            .is_ok_and(|input| removal_identity(&ctl, token, &input).is_ok())
    };
    assert!(allowed(direct.clone()));
    assert!(allowed(emergency.clone()));
    ctl.db
        .execute("UPDATE vps SET generation=2 WHERE id=?1", [a.to_string()])
        .unwrap();
    for (mut body, field) in [
        (direct.clone(), "expected_generation"),
        (emergency.clone(), "emergency_entry_generation"),
    ] {
        assert!(!allowed(body.clone()));
        for stale in [json!(null), json!(0), json!(1), json!(3)] {
            body[field] = stale;
            assert!(!allowed(body.clone()));
        }
        body[field] = json!(2);
        assert!(allowed(body));
    }
    let mut extra = direct;
    extra["expected_generation"] = json!(2);
    extra["emergency_entry_generation"] = json!(2);
    assert!(!allowed(extra));
}

fn snapshot() -> Preflight {
    Preflight {
        os: Os::Ubuntu,
        x86_64: true,
        systemd: true,
        root: true,
        space: true,
        paths: true,
        busy: false,
        apt: false,
        indexes: false,
        missing: vec![],
        packages: vec![],
        ports: vec![PortReport {
            port: 18000,
            state: PortState::Free,
            firewall: Firewall::Unknown,
        }],
        suggested: vec![],
    }
}

#[test]
fn readiness_checks_all_ports_and_fails_closed_before_setup() {
    use inspect::require_ready;
    let mut report = snapshot();
    assert_eq!(require_ready(&report), Ok(()));
    report.ports.push(PortReport {
        port: 18001,
        state: PortState::Owned,
        firewall: Firewall::Allowed,
    });
    assert_eq!(require_ready(&report), Ok(()));
    for state in [
        PortState::Tcp,
        PortState::Udp,
        PortState::TcpUdp,
        PortState::Ssh,
        PortState::Unhealthy,
        PortState::Conflict,
        PortState::Unknown,
    ] {
        report.ports[1].state = state;
        assert!(require_ready(&report).is_err());
    }
    report.ports[1].state = PortState::Free;
    report.ports[1].firewall = Firewall::Restricted;
    assert_eq!(require_ready(&report), Err(Problem::Firewall));
    for bad in [
        Preflight {
            os: Os::Unsupported,
            ..snapshot()
        },
        Preflight {
            x86_64: false,
            ..snapshot()
        },
        Preflight {
            systemd: false,
            ..snapshot()
        },
        Preflight {
            root: false,
            ..snapshot()
        },
        Preflight {
            paths: false,
            ..snapshot()
        },
        Preflight {
            busy: true,
            ..snapshot()
        },
        Preflight {
            ports: vec![],
            ..snapshot()
        },
        Preflight {
            missing: vec!["ss"],
            packages: vec!["iproute2"],
            ..snapshot()
        },
    ] {
        assert!(require_ready(&bad).is_err());
    }
    assert_eq!(
        require_ready(&Preflight {
            space: false,
            ..snapshot()
        }),
        Err(Problem::Space)
    );
    assert!(Deployment::refused(Problem::Space).halt);
    assert!(Deployment::refused(Problem::Packages).halt);
}

#[test]
fn setup_binds_role_specific_inputs_and_rejects_ambiguous_routes() {
    let host = json!({
        "server":exit().server, "ssh_port":22, "fingerprint":request().fingerprint,
        "password":request().password, "device":false
    });
    let mut setup = host.clone();
    setup["port"] = json!(18000);
    setup["role"] = json!("exit");
    setup["source"] = json!(entry_server());
    assert!(
        serde_json::from_value::<Install>(setup.clone())
            .unwrap()
            .split()
            .is_ok()
    );
    for bad in [json!("forward"), json!({"exit":null}), Value::Null] {
        setup["role"] = bad;
        assert!(serde_json::from_value::<Install>(setup.clone()).is_err());
    }
    for field in ["role", "route", "exit_id", "source"] {
        let mut batch = host.clone();
        batch["channels"] = json!([{"port":18000,"method":Method::default()}]);
        batch[field] = json!("exit");
        assert!(serde_json::from_value::<Batch>(batch).is_err());
    }
    let id = Uuid::new_v4();
    for invalid in [
        Install {
            role: Kind::Entry,
            ..exit()
        },
        Install {
            exit_id: Some(id),
            ..exit()
        },
        Install {
            source: Some(exit().server),
            ..exit()
        },
        Install {
            source: Some(Ipv4Addr::LOCALHOST),
            ..exit()
        },
        Install {
            source: None,
            ..exit()
        },
        Install {
            device: true,
            ..exit()
        },
        Install {
            source: Some(entry_server()),
            ..entry(id, false)
        },
        Install {
            exit_id: None,
            ..entry(id, false)
        },
        Install {
            exit_id: Some(id),
            ..request()
        },
        Install {
            source: Some(entry_server()),
            ..request()
        },
        entry(Uuid::nil(), false),
    ] {
        assert!(invalid.split().is_err());
    }
    let mut checks = host;
    checks.as_object_mut().unwrap().remove("device");
    checks["ports"] = json!([18000]);
    assert!(serde_json::from_value::<inspect::Check>(checks.clone()).is_ok());
    checks["id"] = json!(id);
    assert!(serde_json::from_value::<inspect::Check>(checks.clone()).is_err());
    checks.as_object_mut().unwrap().remove("id");
    checks.as_object_mut().unwrap().remove("ports");
    checks["packages"] = json!(["iproute2"]);
    checks["plan_id"] = json!(id);
    assert!(serde_json::from_value::<inspect::Dependencies>(checks.clone()).is_err());
    checks["refresh_indexes"] = json!(false);
    assert!(serde_json::from_value::<inspect::Dependencies>(checks).is_ok());
}

#[tokio::test]
async fn separate_exit_and_mobile_entry_never_expose_the_upstream() {
    use axum::response::IntoResponse;
    let (_root, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let (b, upstream) = reserve(&mut ctl, token, exit()).unwrap();
    let b_key = upstream.endpoint.ss().key.expose_secret();
    assert!(upstream.exit);
    let b_config: Value = serde_json::from_str(upstream.config.expose_secret()).unwrap();
    assert_eq!(b_config["route"], json!({"exit":{"source":entry_server()}}));
    assert!(reserve(&mut ctl, token, entry(b, true)).is_err());
    let outcome = verify_installation(
        InstallStatus::Created,
        upstream.exit,
        || async { panic!("direct exit probe") },
        |_| async { panic!("direct exit retry") },
        || async { panic!("exit rollback") },
    )
    .await;
    store::finish(&mut ctl.db, b, outcome).unwrap();
    let public = store::list(&ctl.db).unwrap();
    assert_eq!(public[0]["status"], "waiting");
    assert_eq!(public[0]["role"], "exit");
    assert!(public[0]["probe_ms"].is_null());
    assert!(ready(&ctl, token, b, false).is_err());
    let (a, entrance) = reserve(&mut ctl, token, entry(b, true)).unwrap();
    assert!(!entrance.exit);
    let a_key = entrance.endpoint.ss().key.expose_secret();
    assert!(a_key != b_key);
    let config: Value = serde_json::from_str(entrance.config.expose_secret()).unwrap();
    assert!(config["key"] == a_key);
    assert!(config["route"]["entry"]["key"] == b_key);
    assert_eq!(config["route"]["entry"]["method"], json!(exit().method));
    assert_eq!(config["route"]["entry"]["server"], json!(exit().server));
    assert!(ready(&ctl, token, a, true).is_err());
    let mut checks = 0;
    let outcome = verify_installation(
        InstallStatus::Created,
        entrance.exit,
        || {
            checks += 1;
            std::future::ready((Ok(()), Some(Measurement { ms: 56, at: 987 })))
        },
        |_| async { panic!("unexpected retry") },
        || async { panic!("unexpected removal") },
    )
    .await;
    assert_eq!(checks, 1);
    store::finish(&mut ctl.db, a, outcome).unwrap();
    assert!(ready(&ctl, token, a, false).is_err());
    let app = App::new(ctl, None);
    let snapshot = state(State(app.clone()), bearer(&secret).await)
        .await
        .ok()
        .unwrap()
        .0;
    assert!(!snapshot.to_string().contains(a_key));
    assert!(!snapshot.to_string().contains(b_key));
    let records = &snapshot["installations"];
    assert_eq!(records[0]["status"], "paired");
    assert_eq!(records[0]["entry_id"], json!(a));
    assert_eq!(records[1]["status"], "ready");
    assert_eq!(records[1]["exit_id"], json!(b));
    assert_eq!(records[1]["probe_ms"], 56);
    let profile = export(
        State(app.clone()),
        bearer(&secret).await,
        Json(Id { id: a }),
    )
    .await
    .ok()
    .unwrap()
    .0;
    assert!(profile["key"] == a_key);
    assert_eq!(profile["server"], json!(entry_server()));
    assert_eq!(profile["method"], json!(entry(b, true).method));
    assert_eq!(profile.as_object().unwrap().len(), 5);
    assert!(!profile.to_string().contains(b_key));
    assert!(!profile.to_string().contains(&exit().server.to_string()));
    assert!(!profile.to_string().contains(&b.to_string()));
    for result in [
        export(
            State(app.clone()),
            bearer(&secret).await,
            Json(Id { id: b }),
        )
        .await,
        probe(
            State(app.clone()),
            bearer(&secret).await,
            Json(Probe { id: b, pro: None }),
        )
        .await,
        connect(
            State(app.clone()),
            bearer(&secret).await,
            Json(Connect { id: b, pro: None }),
        )
        .await,
    ] {
        assert_eq!(result.into_response().status(), StatusCode::FORBIDDEN);
    }
    let wrong = Remove {
        id: b,
        expected_generation: Some(1),
        emergency_entry_generation: None,
        fingerprint: exit().fingerprint,
        password: request().password,
        private_key: None,
        emergency_entry_id: None,
    };
    let reply = remove(State(app), bearer(&secret).await, Json(wrong)).await;
    assert_eq!(reply.into_response().status(), StatusCode::CONFLICT);
}

#[test]
fn entry_checkpoint_holds_one_waiting_exit_and_disappears_when_that_exit_is_revoked() {
    let (_root, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let (b, _) = reserve(&mut ctl, token, exit()).unwrap();
    store::finish(&mut ctl.db, b, Deployment::installed()).unwrap();
    let (mut steps, _) = Batch::from(entry(b, true)).split(false).ok().unwrap();
    let details = Settings {
        role: Kind::Entry,
        exit_id: Some(b),
        source: None,
        batch: false,
        device: true,
    };
    let wizard = plans::save_setup(&mut ctl.db, &steps, details, None).unwrap();
    let mut second = steps.clone();
    second[0].port += 1;
    assert!(plans::save_setup(&mut ctl.db, &second, details, None).is_err());
    let (ports, _) = preflight(&ctl, token, &mut steps).unwrap();
    assert!(plans::for_install(&ctl.db, &steps, &ports, false, None, Some(wizard)).is_ok());
    assert!(plans::for_install(&ctl.db, &second, &ports, false, None, None).is_err());
    assert!(plans::for_install(&ctl.db, &second, &ports, false, None, Some(wizard)).is_err());
    assert_eq!(store::list(&ctl.db).unwrap()[0]["status"], "waiting");
    store::begin_removal(&mut ctl.db, b, None).unwrap();
    assert!(plans::list(&ctl.db).unwrap().is_empty());
    assert!(preflight(&ctl, token, &mut steps).is_err());
    assert!(plans::for_install(&ctl.db, &steps, &ports, false, None, Some(wizard)).is_err());
}

#[test]
fn binding_is_atomic_and_both_ids_are_authenticated_even_on_retry() {
    let (_root, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let (b, upstream) = reserve(&mut ctl, token, exit()).unwrap();
    store::finish(&mut ctl.db, b, Deployment::installed()).unwrap();
    let original = store::get(&ctl.db, b).unwrap();
    let (mut identity, _) = entry(b, false).split().ok().unwrap();
    identity.id = b;
    assert!(ctl.vault.reserve(&mut ctl.db, token, identity).is_err());
    let mut mismatch = entry(b, false);
    mismatch.server = Ipv4Addr::new(32, 10, 0, 3);
    assert!(reserve(&mut ctl, token, mismatch).is_err());
    let revision = ctl.access.control_revision().unwrap();
    ctl.db
        .execute_batch(
            "CREATE TRIGGER abort_entry BEFORE INSERT ON vps BEGIN
        SELECT RAISE(ABORT,'simulated failure'); END;",
        )
        .unwrap();
    assert!(reserve(&mut ctl, token, entry(b, false)).is_err());
    ctl.db.execute_batch("DROP TRIGGER abort_entry;").unwrap();
    assert_eq!(revision, ctl.access.control_revision().unwrap());
    assert!(store::get(&ctl.db, b).unwrap().identity == original.identity);
    assert_eq!(store::list(&ctl.db).unwrap().len(), 1);
    let (a, entrance) = reserve(&mut ctl, token, entry(b, false)).unwrap();
    assert_eq!(revision + 1, ctl.access.control_revision().unwrap());
    let mut bound = store::get(&ctl.db, b).unwrap();
    assert!(
        ctl.vault
            .endpoint(token, &bound)
            .unwrap()
            .ss()
            .key
            .expose_secret()
            == upstream.endpoint.ss().key.expose_secret()
    );
    bound.identity = original.identity;
    assert!(ctl.vault.endpoint(token, &bound).is_err());
    let mut forged = store::get(&ctl.db, a).unwrap();
    forged.identity.role = Role::Direct;
    assert!(ctl.vault.endpoint(token, &forged).is_err());
    forged.identity.role = Role::Entry {
        exit_id: Uuid::new_v4(),
    };
    assert!(ctl.vault.endpoint(token, &forged).is_err());
    assert!(
        reserve(
            &mut ctl,
            token,
            Install {
                port: 19000,
                ..entry(b, false)
            }
        )
        .is_err()
    );
    assert!(reserve(&mut ctl, token, exit()).is_err());
    assert!(
        reserve(
            &mut ctl,
            token,
            Install {
                role: Kind::Direct,
                source: None,
                ..exit()
            }
        )
        .is_err()
    );
    assert!(
        reserve(
            &mut ctl,
            token,
            Install {
                role: Kind::Direct,
                exit_id: None,
                ..entry(b, false)
            }
        )
        .is_err()
    );
    let (again, plan) = reserve(&mut ctl, token, entry(b, false)).unwrap();
    assert_eq!(a, again);
    assert!(plan.config.expose_secret() == entrance.config.expose_secret());
    let (direct, _) = reserve(
        &mut ctl,
        token,
        Install {
            server: entry_server(),
            port: 19000,
            ..request()
        },
    )
    .unwrap();
    store::finish(&mut ctl.db, direct, Deployment::installed()).unwrap();
    assert!(
        reserve(
            &mut ctl,
            token,
            Install {
                port: 19000,
                method: Method::default(),
                ..entry(b, false)
            }
        )
        .is_err()
    );
    assert!(
        reserve(
            &mut ctl,
            token,
            Install {
                server: entry_server(),
                source: Some(exit().server),
                port: 19000,
                method: Method::default(),
                ..exit()
            }
        )
        .is_err()
    );
    assert!(
        reserve(
            &mut ctl,
            token,
            Install {
                port: 20000,
                ..entry(direct, false)
            }
        )
        .is_err()
    );
    store::finish(&mut ctl.db, a, Deployment::installed()).unwrap();
    let pool = resolve_pool(&ctl, token, &[direct, a]).ok().unwrap();
    assert!(pool[1].ss().key.expose_secret() == entrance.endpoint.ss().key.expose_secret());
    assert!(resolve_pool(&ctl, token, &[direct, b]).is_err());
}

#[tokio::test]
async fn entry_rollback_and_lost_replies_retain_the_pair_until_ordered_removal() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path.clone()).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    let (b, upstream) = reserve(&mut ctl, token, exit()).unwrap();
    store::finish(&mut ctl.db, b, Deployment::refused(Problem::Remote)).unwrap();
    assert!(reserve(&mut ctl, token, entry(b, false)).is_err());
    let (same, retry) = reserve(&mut ctl, token, exit()).unwrap();
    assert_eq!(b, same);
    assert!(upstream.config.expose_secret() == retry.config.expose_secret());
    store::finish(&mut ctl.db, b, Deployment::installed()).unwrap();
    let (a, entrance) = reserve(&mut ctl, token, entry(b, false)).unwrap();
    store::finish(&mut ctl.db, a, Deployment::refused(Problem::Timeout)).unwrap();
    drop(ctl);
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    assert!(
        reserve(
            &mut ctl,
            token,
            Install {
                port: 19000,
                ..entry(b, false)
            }
        )
        .is_err()
    );
    assert!(store::begin_removal(&mut ctl.db, b, None).is_err());
    for confirmed in [false, true] {
        let (same, plan) = reserve(&mut ctl, token, entry(b, false)).unwrap();
        assert_eq!(same, a);
        assert!(plan.config.expose_secret() == entrance.config.expose_secret());
        let mut removed = false;
        let failure = verify_installation(
            InstallStatus::Created,
            plan.exit,
            || async { (Err(waymesh_link::Error::Udp.into()), None) },
            |_| async {},
            || async {
                removed = true;
                if confirmed {
                    Ok(())
                } else {
                    Err(Problem::Cleanup)
                }
            },
        )
        .await;
        assert!(removed);
        assert_eq!(failure.halt, !confirmed);
        store::finish(&mut ctl.db, a, failure).unwrap();
        let rows = store::list(&ctl.db).unwrap();
        assert_eq!(rows[0]["status"], "paired");
        assert_eq!(rows[1]["status"], "failed");
        assert!(
            reserve(
                &mut ctl,
                token,
                Install {
                    port: 19001,
                    ..entry(b, false)
                }
            )
            .is_err()
        );
        assert!(reserve(&mut ctl, token, exit()).is_err());
        store::record_probe(&mut ctl.db, a, None, None).unwrap();
        assert!(ready(&ctl, token, a, false).is_err());
    }
    store::begin_removal(&mut ctl.db, a, None).unwrap();
    assert!(store::begin_removal(&mut ctl.db, b, None).is_err());
    store::finish_removal(&mut ctl.db, a, None).unwrap();
    assert_eq!(store::list(&ctl.db).unwrap()[0]["status"], "retired");
    assert!(reserve(&mut ctl, token, entry(b, false)).is_err());
    assert!(reserve(&mut ctl, token, exit()).is_err());
    store::begin_removal(&mut ctl.db, b, None).unwrap();
    store::finish_removal(&mut ctl.db, b, None).unwrap();
    let (rotated, fresh) = reserve(&mut ctl, token, exit()).unwrap();
    assert_ne!(rotated, b);
    assert!(upstream.endpoint.ss().key.expose_secret() != fresh.endpoint.ss().key.expose_secret());
}

#[tokio::test]
async fn emergency_exit_removal_blocks_entry_before_ssh_command_and_preserves_its_record() {
    use axum::response::IntoResponse;
    let (_root, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let (b, _) = reserve(&mut ctl, token, exit()).unwrap();
    store::finish(&mut ctl.db, b, Deployment::installed()).unwrap();
    let (a, plan) = reserve(&mut ctl, token, entry(b, true)).unwrap();
    store::finish(&mut ctl.db, a, Deployment::installed()).unwrap();
    assert!(store::begin_removal(&mut ctl.db, b, Some(Uuid::new_v4())).is_err());
    assert!(store::begin_removal(&mut ctl.db, a, Some(b)).is_err());
    assert!(ready(&ctl, token, a, true).is_ok());
    let app = App::new(ctl, None);
    let bad_pin = Remove {
        id: b,
        expected_generation: Some(1),
        emergency_entry_generation: Some(1),
        fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode([43; 32])),
        password: exit().password,
        private_key: None,
        emergency_entry_id: Some(a),
    };
    assert_eq!(
        remove(State(app.clone()), bearer(&secret).await, Json(bad_pin))
            .await
            .into_response()
            .status(),
        StatusCode::CONFLICT
    );
    assert!(
        export(
            State(app.clone()),
            bearer(&secret).await,
            Json(Id { id: a })
        )
        .await
        .is_ok()
    );
    let lost = remove_relay(&app, b, Some(a), async {
        let rows = app.complete(|ctl| store::list(&ctl.db)).await.ok().unwrap();
        assert_eq!(rows[0]["status"], "pending");
        assert_eq!(rows[0]["removal_pending"], true);
        assert_eq!(rows[1]["status"], "blocked");
        let s = secret.clone();
        app.complete(move |ctl| {
            assert!(ready(ctl, s.expose_secret(), a, true).is_err());
            assert!(reserve(ctl, s.expose_secret(), entry(b, true)).is_err());
            Ok(())
        })
        .await
        .ok()
        .unwrap();
        Err(Problem::Timeout)
    })
    .await;
    assert!(lost.is_err());
    assert!(
        export(
            State(app.clone()),
            bearer(&secret).await,
            Json(Id { id: a })
        )
        .await
        .is_err()
    );
    assert!(
        probe(
            State(app.clone()),
            bearer(&secret).await,
            Json(Probe { id: a, pro: None })
        )
        .await
        .is_err()
    );
    assert!(
        remove_relay(&app, b, None, async {
            panic!("emergency confirmation missing")
        })
        .await
        .is_err()
    );
    assert!(
        remove_relay(&app, b, Some(a), async { Ok(()) })
            .await
            .is_ok()
    );
    let rows = app.complete(|ctl| store::list(&ctl.db)).await.ok().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], json!(a));
    assert_eq!(rows[0]["status"], "blocked");
    assert_eq!(rows[0]["removal_pending"], false);
    let s = secret.clone();
    app.complete(move |ctl| {
        let token = s.expose_secret();
        let record = store::get(&ctl.db, a)?;
        assert!(
            ctl.vault.endpoint(token, &record)?.ss().key.expose_secret()
                == plan.endpoint.ss().key.expose_secret()
        );
        assert!(ready(ctl, token, a, true).is_err());
        assert!(reserve(ctl, token, entry(b, true)).is_err());
        Ok(())
    })
    .await
    .ok()
    .unwrap();
    assert!(remove_relay(&app, a, None, async { Ok(()) }).await.is_ok());
    assert!(
        app.complete(|ctl| store::list(&ctl.db))
            .await
            .ok()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn preflight_uses_saved_ids_and_pins_and_bad_package_approvals_do_not_start_ssh() {
    use axum::response::IntoResponse;
    let (_root, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let (mut plan, _) = Batch::from(exit()).split(false).ok().unwrap();
    let revision = ctl.access.control_revision().unwrap();
    let (fresh, _) = preflight(&ctl, token, &mut plan).unwrap();
    assert_eq!(fresh[0].source, Some(entry_server()));
    assert_eq!(fresh[0].id, None);
    assert_eq!(revision, ctl.access.control_revision().unwrap());
    let (b, _) = reserve(&mut ctl, token, exit()).unwrap();
    let (saved, _) = preflight(&ctl, token, &mut plan).unwrap();
    assert_eq!(saved[0].id, Some(b));
    let before = store::list(&ctl.db).unwrap();
    let app = App::new(ctl, None);
    let mut input = json!({
        "server":exit().server,"ssh_port":22,"password":request().password,
        "fingerprint":format!("SHA256:{}", STANDARD_NO_PAD.encode([43;32])),
        "ports":[18001]
    });
    let bad = inspect::check(
        State(app.clone()),
        bearer(&secret).await,
        Json(serde_json::from_value(input.clone()).unwrap()),
    )
    .await;
    assert_eq!(bad.into_response().status(), StatusCode::CONFLICT);
    input.as_object_mut().unwrap().remove("ports");
    input["packages"] = json!(["iproute2"]);
    input["plan_id"] = json!(b);
    input["refresh_indexes"] = json!(true);
    let bad = inspect::dependencies(
        State(app.clone()),
        bearer(&secret).await,
        Json(serde_json::from_value(input.clone()).unwrap()),
    )
    .await;
    assert_eq!(bad.into_response().status(), StatusCode::CONFLICT);
    input["fingerprint"] = json!(exit().fingerprint);
    for packages in [
        json!([]),
        json!(["iproute2", "iproute2"]),
        json!(["unapproved"]),
    ] {
        input["packages"] = packages;
        let bad = inspect::dependencies(
            State(app.clone()),
            bearer(&secret).await,
            Json(serde_json::from_value(input.clone()).unwrap()),
        )
        .await;
        assert_eq!(bad.into_response().status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        before,
        app.complete(|ctl| store::list(&ctl.db)).await.ok().unwrap()
    );
    // Even an otherwise valid package approval for a pending exit belongs
    // to the original relay build. Reject it before opening SSH.
    app.complete(|ctl| {
        ctl.db
            .execute("UPDATE vps SET relay_digest=zeroblob(32)", [])?;
        Ok(())
    })
    .await
    .ok()
    .unwrap();
    input["packages"] = json!(["iproute2"]);
    let stale = inspect::dependencies(
        State(app),
        bearer(&secret).await,
        Json(serde_json::from_value(input).unwrap()),
    )
    .await;
    assert_eq!(stale.into_response().status(), StatusCode::CONFLICT);
}
