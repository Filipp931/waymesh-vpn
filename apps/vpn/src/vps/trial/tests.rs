use super::*;
use crate::control::now;
use axum::{extract::FromRequestParts, http::Request as HttpRequest, response::IntoResponse};
use tokio::sync::oneshot;
use waymesh_provision::Os;

const IP: Ipv4Addr = Ipv4Addr::new(32, 10, 0, 9);
const BINARY: &[u8] = &[1; 64];

fn pin() -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode([42; 32]))
}

fn open(dir: &tempfile::TempDir, password: &str) -> (Control, SecretString) {
    let mut ctl = Control::open(dir.path().join("control")).unwrap();
    let time = now().unwrap();
    let login = ctl.access.login(password, time).unwrap();
    ctl.vault
        .unlock(&login, ctl.access.network_id().unwrap(), password, time)
        .unwrap();
    (ctl, login.token)
}

fn fixture() -> (tempfile::TempDir, String, Control, SecretString, Uuid) {
    let dir = tempfile::tempdir().unwrap();
    let password = Uuid::new_v4().to_string();
    Control::initialize(dir.path().join("control"), &password).unwrap();
    let (mut ctl, token) = open(&dir, &password);
    let settings = Settings {
        batch: false,
        device: false,
        role: Kind::Direct,
        source: None,
        exit_id: None,
    };
    let identities = settings
        .identities(IP, 22, &pin(), vec![channel(17000, 0)])
        .ok()
        .unwrap();
    let id = plans::save_setup(&mut ctl.db, &identities, settings, None).unwrap();
    (dir, password, ctl, token, id)
}

async fn owner(secret: &SecretString) -> Bearer {
    let (mut parts, _) = HttpRequest::builder()
        .header(
            "Authorization",
            format!("Bearer {}", secret.expose_secret()),
        )
        .body(())
        .unwrap()
        .into_parts();
    Bearer::from_request_parts(&mut parts, &())
        .await
        .ok()
        .unwrap()
}

fn channel(port: u16, i: usize) -> Channel {
    Channel {
        port,
        method: Method::SS[i],
    }
}

#[test]
fn legacy_trial_receipts_survive_migration_without_guessing_the_transport() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE vps_trials(
           id TEXT PRIMARY KEY, server TEXT NOT NULL UNIQUE,
           ssh_port INTEGER NOT NULL, fingerprint TEXT NOT NULL, port INTEGER NOT NULL
         ) STRICT;",
    )
    .unwrap();
    let id = Uuid::new_v4();
    db.execute(
        "INSERT INTO vps_trials VALUES(?1,?2,22,?3,9001)",
        params![id.to_string(), IP.to_string(), pin()],
    )
    .unwrap();
    for _ in 0..2 {
        Vault::open(&db).unwrap();
        let rows = pending(&db).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
        assert_eq!(rows[0].port, 9001);
        assert_eq!(rows[0].transport, TrialTransport::Unknown);
        assert!(ensure_clean(&db, IP).is_err());
    }
    for (flag, expected) in [
        (true, TrialTransport::Vless),
        (false, TrialTransport::Shadowsocks),
    ] {
        db.execute("UPDATE vps_trials SET tcp_only=?1", [flag])
            .unwrap();
        Vault::open(&db).unwrap();
        assert_eq!(pending(&db).unwrap()[0].transport, expected);
    }
    for protocol in ["unknown", "wireguard"] {
        db.execute("UPDATE vps_trials SET protocol=?1", [protocol])
            .unwrap();
        assert!(pending(&db).is_err());
        assert!(ensure_clean(&db, IP).is_err());
    }
}

fn attempt(setup_id: Uuid) -> Attempt {
    Attempt {
        server: IP,
        ssh_port: 22,
        fingerprint: pin(),
        password: Some("synthetic-login".into()),
        private_key: None,
        setup_id: Some(setup_id),
        pro: None,
        channels: vec![channel(17000, 0), channel(20000, 1), channel(20000, 2)],
        index: 1,
    }
}

fn free(port: u16) -> PortReport {
    PortReport {
        port,
        state: PortState::Free,
        firewall: Firewall::Unknown,
    }
}

async fn inspect(
    _: &Target,
    ports: &[PortRequest],
    size: usize,
    protocols: &[(u16, Protocol)],
) -> Result<Preflight, Problem> {
    assert!(matches!(ports,[p] if p.port==17000 && p.id.is_none() && p.source.is_none()));
    assert!(protocols.is_empty());
    assert_eq!(size, BINARY.len());
    Ok(Preflight {
        os: Os::Debian,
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
            state: PortState::Tcp,
            ..free(17000)
        }],
        suggested: vec![free(20000)],
    })
}

async fn never(_: Target, _: Uuid, _: u16, _: Method, _: &[u8]) -> Result<TrialReport, Problem> {
    panic!("trial was not authorized")
}

async fn state_of(app: &App, token: &SecretString) -> Value {
    state(State(app.clone()), owner(token).await)
        .await
        .ok()
        .unwrap()
        .0
}

#[tokio::test]
async fn pin_version_reserved_ports_and_selection_are_checked_as_a_whole() {
    let (_dir, _password, mut ctl, session, id) = fixture();
    let token = session.expose_secret();
    let body = json!({"schema":1,"hosts":[{"id":"h","name":"h","server":IP,"ssh_port":22,"fingerprint":pin()}],
        "channels":[{"id":"exit","name":"exit","host_id":"h","role":"exit","port":24000,"method":Method::SS[0]}],
        "groups":[],"rules":[]});
    ctl.db
        .execute_batch("CREATE TABLE pro_plan(id INTEGER PRIMARY KEY, version INTEGER, body BLOB)")
        .unwrap();
    ctl.db
        .execute(
            "INSERT INTO pro_plan VALUES(1,2,?1)",
            [serde_json::to_vec(&body).unwrap()],
        )
        .unwrap();
    let target = ssh_target(IP, 22, pin(), Some("test".into()), None)
        .ok()
        .unwrap();
    let guard = |version| {
        Some(pro::HostGuard {
            version,
            host_id: "h".into(),
        })
    };
    for (pro, setup) in [
        (None, None),
        (None, Some(Uuid::new_v4())),
        (guard(2), Some(id)),
        (guard(1), None),
    ] {
        assert!(Inventory::authorize(&mut ctl, token, IP, &target, pro, setup).is_err());
    }
    let mut simple = Inventory::authorize(&mut ctl, token, IP, &target, None, Some(id)).unwrap();
    let mut input = attempt(id);
    simple.validate(&input.channels, 1).unwrap();
    assert!(simple.validate(&input.channels, 3).is_err());
    input.channels[2] = channel(17000, 1);
    assert!(simple.validate(&input.channels, 0).is_err());
    simple.declared.as_mut().unwrap().device = true;
    let mut mobile = attempt(id);
    simple.validate(&mobile.channels, 1).unwrap();
    mobile.channels[2].method = Method::Engine(Protocol::Vless);
    assert!(simple.validate(&mobile.channels, 1).is_err());
    simple.declared.as_mut().unwrap().device = false;
    let mut wizard = Inventory::authorize(&mut ctl, token, IP, &target, None, Some(id)).unwrap();
    assert!(
        simple
            .requests(20001, Method::Engine(Protocol::Vless))
            .1
            .is_empty()
    );
    wizard
        .declared
        .as_mut()
        .unwrap()
        .protocols
        .push((17000, Protocol::Vless));
    assert_eq!(
        wizard.requests(20001, Method::Engine(Protocol::Vless)).1,
        [(17000, Protocol::Vless)]
    );
    let pro = Inventory::authorize(&mut ctl, token, IP, &target, guard(2), None).unwrap();
    for port in [22, 1023, 17000, 24000] {
        assert!(
            pro.validate(&[channel(19000, 0), channel(port, 1)], 0)
                .is_err()
        );
    }
    let mut channels: Vec<_> = (0..Method::COUNT as u16)
        .map(|i| channel(20000 + i, 0))
        .collect();
    pro.validate(&channels, Method::COUNT - 1).unwrap();
    channels.push(channel(21000, 0));
    assert!(pro.validate(&channels, 0).is_err());
    assert!(
        pro.validate(&[channel(20000, 0), channel(20000, 0)], 0)
            .is_err()
    );
    let mut report = inspect(&target, &[request(17000)], BINARY.len(), &[])
        .await
        .unwrap();
    report.ports.extend([
        free(20001),
        free(24000),
        PortReport {
            firewall: Firewall::Restricted,
            ..free(20002)
        },
    ]);
    let options = pro.alternatives(report);
    assert_eq!(options.ports[0].state, PortState::Conflict);
    assert_eq!(options.suggested, vec![free(20001), free(20000)]);
    let mut args = json!({"server":IP, "ssh_port":22, "fingerprint":pin(), "password":"test",
        "pro":{"version":2,"host_id":"h"},"channels":[{"port":20000,"method":Method::SS[0]}],"index":0});
    assert!(serde_json::from_value::<Attempt>(args.clone()).is_ok());
    for bad in [
        json!([2, "h"]),
        json!(null),
        json!({"version":2,"host_id":"h","extra":false}),
    ] {
        args["pro"] = bad;
        assert!(serde_json::from_value::<Attempt>(args.clone()).is_err());
    }
}

#[tokio::test]
async fn every_simple_and_pro_trial_checks_one_outer_socket_and_keeps_its_cleanup_receipt() {
    let (_dir, _, ctl, token, setup) = fixture();
    let body = json!({"schema":1,"hosts":[{"id":"h","name":"h","server":IP,"ssh_port":22,"fingerprint":pin()}],
        "channels":[],"groups":[],"rules":[]});
    ctl.db
        .execute_batch("CREATE TABLE pro_plan(id INTEGER PRIMARY KEY, version INTEGER, body BLOB)")
        .unwrap();
    ctl.db
        .execute(
            "INSERT INTO pro_plan VALUES(1,2,?1)",
            [serde_json::to_vec(&body).unwrap()],
        )
        .unwrap();
    let app = App::new(ctl, None);
    let before = state_of(&app, &token).await;
    assert_eq!(before["methods"], json!(channel::catalog()));
    assert_eq!(before["relay_bytes"], RELAY.len());
    for simple in [true, false] {
        let port = if simple { 17000 } else { 19000 };
        for index in 0..Method::COUNT {
            let mut input = attempt(setup);
            if !simple {
                input.setup_id = None;
                input.pro = Some(pro::HostGuard {
                    version: 2,
                    host_id: "h".into(),
                });
            }
            input.index = index;
            input.channels = before["methods"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| Channel {
                    port,
                    method: serde_json::from_value(row["method"].clone()).unwrap(),
                })
                .collect();
            let selected = input.channels[index].method;
            let reply = run(app.clone(), owner(&token).await, input, BINARY,
                async |target, ports, size, protocols| {
                    assert!(matches!(ports, [p] if p.port == port && p.id.is_none() && p.source.is_none()));
                    assert_eq!(protocols, selected.protocol().map(|p| (port, p)).as_slice());
                    let mut report = inspect(target, &[request(17000)], size, &[]).await?;
                    report.ports = vec![free(port)];
                    Ok(report)
                },
                move |_, _, p, method, _| async move {
                    assert_eq!((p, method), (port, selected));
                    Err(if simple {Problem::Cleanup} else {Problem::CleanupListener})
                },
            ).await.ok().unwrap().0;
            assert_eq!(reply["cleanup_confirmed"], false);
            assert_eq!(reply["results"][0]["method"], json!(selected));
            let id = serde_json::from_value(reply["results"][0]["id"].clone()).unwrap();
            let snapshot = state_of(&app, &token).await;
            assert_eq!(snapshot["trial_pending"][0]["id"], json!(id));
            assert!(app.complete(|ctl| ensure_clean(&ctl.db, IP)).await.is_err());
            let cleanup = Cleanup {
                id,
                server: IP,
                ssh_port: 22,
                fingerprint: pin(),
                password: Some("test".into()),
                private_key: None,
            };
            let result = recover(
                app.clone(),
                owner(&token).await,
                cleanup,
                move |_, row| async move {
                    assert_eq!(
                        row.transport,
                        selected
                            .protocol()
                            .map_or(TrialTransport::Shadowsocks, TrialTransport::from)
                    );
                    Ok(())
                },
            )
            .await
            .ok()
            .unwrap()
            .0;
            assert_eq!(result["cleanup_confirmed"], true);
        }
    }
    assert_eq!(state_of(&app, &token).await, before);
}

#[test]
fn suggested_ports_must_remain_free_for_the_wizard_and_the_selected_trial() {
    let requests = |declared: [Protocol; 2], selected, port| {
        let inventory = Inventory {
            server: IP,
            saved: store::Saved::new(),
            drafts: vec![],
            protected: vec![],
            declared: Some(plans::TrialPorts {
                device: false,
                ports: vec![17000, 17001],
                protocols: vec![(17000, declared[0]), (17001, declared[1])],
            }),
        };
        inventory.requests(port, Method::Engine(selected)).1
    };
    use Protocol::*;
    assert!(requests([Tuic, Vless], Tuic, 20000).is_empty());
    assert!(requests([Vless, Trojan], Wireguard, 20000).is_empty());
    assert!(requests([Tuic, Wireguard], Socks, 20000).is_empty());
    assert_eq!(
        requests([Tuic, Wireguard], Hysteria2, 20000),
        [(17000, Tuic), (17001, Wireguard)]
    );
    assert_eq!(
        requests([Vless, Trojan], Wireguard, 17001),
        [(17000, Vless), (17001, Wireguard)]
    );
}

#[tokio::test]
async fn vless_fourth_wizard_trial_requests_tcp_only_and_keeps_xudp_score() {
    let (_dir, _, ctl, token, id) = fixture();
    let app = App::new(ctl, None);
    let mut input = attempt(id);
    input.channels.push(Channel {
        port: 17000,
        method: Method::Engine(Protocol::Vless),
    });
    input.index = 3;
    let result = run(
        app.clone(),
        owner(&token).await,
        input,
        BINARY,
        async |target, ports, size, protocols| {
            assert_eq!(protocols, [(17000, Protocol::Vless)]);
            let mut report = inspect(target, ports, size, &[]).await?;
            report.ports[0] = free(17000);
            Ok(report)
        },
        |_, _, port, method, _| async move {
            assert_eq!(port, 17000);
            assert_eq!(method, Method::Engine(Protocol::Vless));
            Ok(TrialReport {
                tcp_ms: Some(12),
                udp_ms: Some(17),
                median_ms: Some(18),
            })
        },
    )
    .await
    .ok()
    .unwrap()
    .0;
    assert_eq!(result["cleanup_confirmed"], true);
    assert_eq!(result["results"][0]["method"], "vless-tls");
    assert_eq!(result["results"][0]["udp_ms"], 17);
    assert_eq!(state_of(&app, &token).await["trial_pending"], json!([]));
}

#[tokio::test]
async fn trials_keep_independent_results_and_never_promote_the_wizard_or_a_key() {
    let (_dir, _password, ctl, token, id) = fixture();
    let app = App::new(ctl, None);
    let before = state_of(&app, &token).await;
    let mut ids = vec![];
    for udp_ms in [Some(19), None] {
        let response = run(
            app.clone(),
            owner(&token).await,
            attempt(id),
            BINARY,
            inspect,
            move |target, uuid, port, method, _| async move {
                assert_eq!(target.address, SocketAddr::from((IP, 22)));
                assert_eq!(uuid.get_version_num(), 4);
                assert_eq!((port, method), (20000, Method::SS[1]));
                Ok(TrialReport {
                    median_ms: udp_ms,
                    tcp_ms: Some(10),
                    udp_ms,
                })
            },
        )
        .await
        .ok()
        .unwrap()
        .0;
        assert_eq!(response["cleanup_confirmed"], true);
        assert_eq!(response["results"].as_array().unwrap().len(), 1);
        let row = &response["results"][0];
        assert_eq!(row["tcp_ms"], 10);
        assert_eq!(row["udp_ms"], json!(udp_ms));
        assert_eq!(row["median_ms"], json!(udp_ms));
        ids.push(row["id"].clone());
    }
    assert_ne!(ids[0], ids[1]);
    let err = run(
        app.clone(),
        owner(&token).await,
        attempt(id),
        BINARY,
        inspect,
        |_, _, _, _, _| async { Err(Problem::Login) },
    )
    .await;
    assert_eq!(err.into_response().status(), StatusCode::BAD_GATEWAY);
    assert_eq!(before, state_of(&app, &token).await);
}

#[tokio::test]
async fn pending_blocks_reuse_across_restart_and_forgotten_setup_until_exact_retry_succeeds() {
    let (dir, password, ctl, token, id) = fixture();
    let app = App::new(ctl, None);
    let response = run(
        app.clone(),
        owner(&token).await,
        attempt(id),
        BINARY,
        inspect,
        |_, _, _, _, _| async { Err(Problem::Cleanup) },
    )
    .await
    .ok()
    .unwrap()
    .0;
    assert_eq!(response["cleanup_confirmed"], false);
    let uuid: Uuid = serde_json::from_value(response["results"][0]["id"].clone()).unwrap();
    assert!(response["results"][0]["median_ms"].is_null());
    assert!(
        run(
            app.clone(),
            owner(&token).await,
            attempt(id),
            BINARY,
            inspect,
            never
        )
        .await
        .is_err()
    );
    app.complete(move |ctl| plans::forget(&mut ctl.db, id))
        .await
        .ok()
        .unwrap();
    drop(app);
    let (ctl, token) = open(&dir, &password);
    assert!(
        ctl.vault
            .host(&ctl.db, token.expose_secret(), IP, 22, &pin())
            .is_err()
    );
    assert!(ensure_clean(&ctl.db, IP).is_err());
    assert!(ensure_clean(&ctl.db, Ipv4Addr::new(32, 10, 0, 10)).is_ok());
    let app = App::new(ctl, None);
    let expected = json!([{"id":uuid,"server":IP,"ssh_port":22,"port":20000,"fingerprint":pin()}]);
    assert_eq!(state_of(&app, &token).await["trial_pending"], expected);
    let cleanup = || Cleanup {
        id: uuid,
        server: IP,
        ssh_port: 22,
        fingerprint: pin(),
        password: None,
        private_key: Some("retry-key".into()),
    };
    let mut changed = cleanup();
    changed.fingerprint = format!("SHA256:{}", STANDARD_NO_PAD.encode([33; 32]));
    assert!(
        recover(app.clone(), owner(&token).await, changed, |_, _| async {
            panic!()
        })
        .await
        .is_err()
    );
    assert!(
        recover(app.clone(), owner(&token).await, cleanup(), |_, _| async {
            Err(Problem::Login)
        })
        .await
        .is_err()
    );
    assert_eq!(state_of(&app, &token).await["trial_pending"], expected);
    assert!(
        recover(
            app.clone(),
            owner(&token).await,
            cleanup(),
            move |t, row| async move {
                assert_eq!(row.id, uuid);
                assert_eq!(row.port, 20000);
                assert_eq!(row.transport, TrialTransport::Shadowsocks);
                assert!(matches!(t.credential, Credential::PrivateKey(_)));
                Ok(())
            }
        )
        .await
        .is_ok()
    );
    assert_eq!(state_of(&app, &token).await["trial_pending"], json!([]));
    assert!(
        recover(app, owner(&token).await, cleanup(), |_, _| async {
            panic!()
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn dropping_request_preserves_lease_cleanup_and_durable_id() {
    let (_dir, _password, ctl, token, id) = fixture();
    let app = App::new(ctl, None);
    let (signal, started) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    let request = tokio::spawn(run(
        app.clone(),
        owner(&token).await,
        attempt(id),
        BINARY,
        inspect,
        move |_, id, _, _, _| async move {
            signal.send(id).unwrap();
            wait.await.unwrap();
            Ok(TrialReport::default())
        },
    ));
    let uuid = started.await.unwrap();
    request.abort();
    assert!(request.await.is_err());
    let snapshot = state_of(&app, &token).await;
    assert_eq!(snapshot["trial_pending"][0]["id"], json!(uuid));
    assert_eq!(snapshot["busy"], true);
    assert!(app.reserve().is_err());
    release.send(()).unwrap();
    drop(app.vps.operation.lock().await);
    assert_eq!(state_of(&app, &token).await["trial_pending"], json!([]));
}

#[tokio::test]
async fn vless_retry_keeps_the_receipt_while_a_listener_remains() {
    let (dir, password, ctl, token, id) = fixture();
    let app = App::new(ctl, None);
    let mut input = attempt(id);
    input.channels[1].method = Method::Engine(Protocol::Vless);
    let result = run(
        app.clone(),
        owner(&token).await,
        input,
        BINARY,
        inspect,
        |_, _, _, _, _| async { Err(Problem::Cleanup) },
    )
    .await
    .ok()
    .unwrap()
    .0;
    let uuid = serde_json::from_value(result["results"][0]["id"].clone()).unwrap();
    drop(app);
    let (ctl, token) = open(&dir, &password);
    let app = App::new(ctl, None);
    let cleanup = Cleanup {
        id: uuid,
        server: IP,
        ssh_port: 22,
        fingerprint: pin(),
        password: Some("synthetic-login".into()),
        private_key: None,
    };
    let response = recover(
        app.clone(),
        owner(&token).await,
        cleanup,
        |_, row| async move {
            assert_eq!(row.port, 20000);
            assert_eq!(row.transport, TrialTransport::Vless);
            Err(Problem::CleanupListener)
        },
    )
    .await;
    assert_eq!(response.into_response().status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        state_of(&app, &token).await["trial_pending"][0]["id"],
        json!(uuid)
    );
    assert!(app.complete(|ctl| ensure_clean(&ctl.db, IP)).await.is_err());
}

#[tokio::test]
async fn busy_tunnel_firewall_stale_suggestion_and_owner_logout_prevent_dispatch() {
    let (_dir, _password, ctl, token, id) = fixture();
    let app = App::new(ctl, None);
    let worker_id = Uuid::new_v4();
    app.vps
        .worker
        .start(
            vec![worker_id],
            worker::Mode::Priority,
            |shutdown, ready, reports| async move {
                reports.send_replace(Some(waymesh_tunnel::PoolStatus {
                    active: Some(0),
                    healthy_mask: 1,
                    latency_ms: Some(10),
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
    assert!(
        run(
            app.clone(),
            owner(&token).await,
            attempt(id),
            BINARY,
            inspect,
            never
        )
        .await
        .is_err()
    );
    app.vps.worker.disconnect(worker_id).await.ok().unwrap();
    for removed in [true, false] {
        assert!(
            run(
                app.clone(),
                owner(&token).await,
                attempt(id),
                BINARY,
                async |target, ports, size, protocols| {
                    let mut report = inspect(target, ports, size, protocols).await?;
                    if removed {
                        report.suggested.clear()
                    } else {
                        report.suggested[0].firewall = Firewall::Restricted
                    }
                    Ok(report)
                },
                never
            )
            .await
            .is_err()
        );
    }
    let response = run(
        app.clone(),
        owner(&token).await,
        attempt(id),
        BINARY,
        async |target, ports, size, protocols| {
            let secret = token.clone();
            app.complete(move |ctl| ctl.access.logout(secret.expose_secret(), now()?))
                .await
                .ok()
                .unwrap();
            inspect(target, ports, size, protocols).await
        },
        never,
    )
    .await;
    assert_eq!(response.into_response().status(), StatusCode::UNAUTHORIZED);
    assert!(
        app.complete(|ctl| pending(&ctl.db))
            .await
            .ok()
            .unwrap()
            .is_empty()
    );
}
