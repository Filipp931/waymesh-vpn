use super::*;
use waymesh_provision::{Firewall, Os, PortReport, PortState, Preflight};

const STAGE: &str = "WAYMESH_TEST_RESUME_CHILD";
const INTERRUPTED: i32 = 86;

#[tokio::test]
async fn restart_before_packages_preserves_public_settings_and_blocks_stale_requests() {
    use axum::response::IntoResponse;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path.clone()).unwrap();
    let secret = login(&mut ctl, &password);
    let input = request();
    let original = json!({
        "server":input.server, "ssh_port":input.ssh_port, "fingerprint":input.fingerprint,
        "channels":[{"port":18000,"method":Method::default()}],
        "setup":{"device":false,"role":"direct","batch":false}
    });
    let mut positional = original.clone();
    positional["setup"] = json!([false, false, "direct", null, null]);
    assert!(serde_json::from_value::<SavePlan>(positional).is_err());
    for field in [
        "password",
        "private_key",
        "refresh_indexes",
        "connect",
        "packages",
    ] {
        for nested in [true, false] {
            let mut bad = original.clone();
            if nested {
                bad["setup"][field] = json!(password)
            } else {
                bad[field] = json!(password)
            }
            assert!(serde_json::from_value::<SavePlan>(bad).is_err());
        }
    }
    let app = App::new(ctl, None);
    let save = async |data: Value| {
        save_plan(
            State(app.clone()),
            bearer(&secret).await,
            Json(serde_json::from_value(data).unwrap()),
        )
        .await
    };
    let first = save(original.clone()).await.ok().unwrap().0["id"].clone();
    let mut changed = original.clone();
    changed["replace_id"] = first.clone();
    changed["channels"][0]["port"] = json!(18001);
    let version = save(changed.clone()).await.ok().unwrap().0["id"].clone();
    assert_ne!(first, version);
    assert_eq!(
        save(changed).await.into_response().status(),
        StatusCode::CONFLICT
    );
    let packages = json!({"server":input.server,"ssh_port":22,"fingerprint":input.fingerprint,
        "plan_id":first,"password":input.password,"packages":["iproute2"],"refresh_indexes":true});
    let stale = inspect::dependencies(
        State(app.clone()),
        bearer(&secret).await,
        Json(serde_json::from_value(packages).unwrap()),
    )
    .await;
    assert_eq!(stale.into_response().status(), StatusCode::CONFLICT);
    drop(app);
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    assert!(store::list(&ctl.db).unwrap().is_empty());
    let saved = json!(plans::list(&ctl.db).unwrap());
    assert_eq!(saved.as_array().unwrap().len(), 1);
    assert_eq!(saved[0]["id"], version);
    assert_eq!(saved[0]["channels"][0]["port"], 18001);
    assert_eq!(saved[0]["setup"], original["setup"]);
    assert!(!saved.to_string().contains(&password));
    let id: Uuid = serde_json::from_value(version).unwrap();
    let (mut steps, _) = channels(1).split(false).ok().unwrap();
    steps[0].port = 18001;
    let (ports, saved) = preflight(&ctl, token, &mut steps).unwrap();
    plans::check_packages(&ctl.db, id, input.server, 22, &input.fingerprint, &saved).unwrap();
    assert!(plans::for_install(&ctl.db, &steps, &ports, false, None, None).is_err());
    assert!(plans::for_install(&ctl.db, &steps, &ports, true, None, Some(id)).is_err());
    assert!(plans::for_install(&ctl.db, &steps, &ports, false, Some(id), Some(id)).is_err());
    assert!(plans::for_install(&ctl.db, &steps, &ports, false, None, Some(id)).is_ok());
    ctl.db.execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON vps BEGIN SELECT RAISE(ABORT,'simulated'); END;").unwrap();
    assert!(
        ctl.vault
            .reserve_planned(&mut ctl.db, token, steps[0].clone(), Some(id))
            .is_err()
    );
    assert_eq!(plans::list(&ctl.db).unwrap()[0].id, id);
    ctl.db.execute_batch("DROP TRIGGER refuse;").unwrap();
    let (install, _) = ctl
        .vault
        .reserve_planned(&mut ctl.db, token, steps[0].clone(), Some(id))
        .unwrap();
    assert!(plans::list(&ctl.db).unwrap().is_empty());
    let (current, _) = preflight(&ctl, token, &mut steps).unwrap();
    assert!(plans::for_install(&ctl.db, &steps, &current, false, None, Some(id)).is_err());
    assert!(plans::for_install(&ctl.db, &steps, &current, false, None, None).is_err());
    assert!(plans::for_install(&ctl.db, &steps, &current, false, Some(install), None).is_ok());
    store::finish(&mut ctl.db, install, Deployment::installed()).unwrap();
    assert!(plans::for_install(&ctl.db, &steps, &current, false, Some(install), None).is_err());
    store::begin_removal(&mut ctl.db, install, None).unwrap();
    store::finish_removal(&mut ctl.db, install, None).unwrap();
    // The old retry cannot deploy a replacement, even on a free port.
    let (fresh, _) = preflight(&ctl, token, &mut steps).unwrap();
    assert!(plans::for_install(&ctl.db, &steps, &fresh, false, Some(install), None).is_err());
    let (mut replacement, _) = channels(1).split(false).ok().unwrap();
    replacement[0].port = 18001;
    ctl.vault
        .reserve(&mut ctl.db, token, replacement[0].clone())
        .unwrap();
    let (new, _) = preflight(&ctl, token, &mut steps).unwrap();
    assert!(plans::for_install(&ctl.db, &steps, &new, false, Some(install), None).is_err());
}

#[test]
fn wizard_promotion_is_atomic_and_immutable_during_batch_recovery() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let (mut ids, _) = channels(3).split(true).ok().unwrap();
    let settings = Settings {
        batch: true,
        device: false,
        role: Kind::Direct,
        source: None,
        exit_id: None,
    };
    let wizard = plans::save_setup(&mut ctl.db, &ids, settings, None).unwrap();
    let (ports, _) = preflight(&ctl, secret.expose_secret(), &mut ids).unwrap();
    let plan = plans::for_install(&ctl.db, &ids, &ports, true, None, Some(wizard))
        .unwrap()
        .unwrap();
    let batch = plan.start(&mut ctl.db).unwrap();
    assert_ne!(wizard, batch);
    assert!(plans::forget(&mut ctl.db, wizard).is_err());
    assert!(plans::save_setup(&mut ctl.db, &ids, settings, Some(batch)).is_err());
    assert!(plans::for_install(&ctl.db, &ids, &ports, true, None, Some(wizard)).is_err());
    assert!(plans::for_install(&ctl.db, &ids, &ports, true, None, None).is_err());
    assert!(plans::for_install(&ctl.db, &ids[1..2], &ports[1..2], false, None, None).is_err());
    assert!(plans::for_install(&ctl.db, &ids, &ports, true, Some(batch), None).is_ok());
}

#[tokio::test]
async fn restart_after_plan_and_each_reservation_preserves_order_keys_and_completed_steps() {
    use std::process::{Command, Stdio};
    if std::env::var_os(STAGE).is_some() {
        resume_stage().await;
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut resume_id: Option<Uuid> = None;
    let mut saved = Vec::new();
    let mut credentials = Vec::new();

    // Each child runs just this test with a fresh process, login and mock
    // SSH secret over a private pipe. Cut power after each durable step.
    for cut in 0..=4 {
        let login = Uuid::new_v4().to_string();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact","vps::tests::resume::restart_after_plan_and_each_reservation_preserves_order_keys_and_completed_steps"])
            .env(STAGE,"1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn().unwrap();
        serde_json::to_writer(
            child.stdin.take().unwrap(),
            &(&path, &password, &login, cut, resume_id),
        )
        .unwrap();
        credentials.push(login);
        assert_eq!(
            child.wait().unwrap().code(),
            Some(if cut < 4 { INTERRUPTED } else { 0 })
        );

        let db = rusqlite::Connection::open_with_flags(
            path.join("control.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let drafts = plans::list(&db).unwrap();
        let installations = store::list(&db).unwrap();
        let snapshot = json!({"drafts":drafts,"installations":installations});
        for login in &credentials {
            assert!(!snapshot.to_string().contains(login));
        }
        let current = db
            .prepare("SELECT id,descriptor,sealed FROM vps ORDER BY rowid")
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(current.starts_with(&saved));
        saved = current;
        if cut < 4 {
            assert_eq!(drafts.len(), 1);
            resume_id = Some(drafts[0].id);
            let ports = snapshot["drafts"][0]["channels"].as_array().unwrap();
            assert_eq!(ports.len(), 3);
            for (i, p) in ports.iter().enumerate() {
                assert_eq!(*p, json!({"port":18000+i,"method":Method::SS[i]}));
            }
            assert_eq!(installations.len(), cut);
            if let Some(last) = installations.last() {
                assert_eq!(last["status"], "pending");
            }
        } else {
            assert!(drafts.is_empty());
            assert_eq!(installations.len(), 3);
            assert!(installations.iter().all(|r| r["status"] == "ready"));
        }
    }
    for file in ["control.sqlite", "control.sqlite-wal"] {
        let Ok(bytes) = fs::read(path.join(file)) else {
            continue;
        };
        for login in &credentials {
            assert!(
                !bytes
                    .windows(login.len())
                    .any(|window| window == login.as_bytes())
            );
        }
    }
}

// Exit only the isolated child. No unwinding, SQLite close or app shutdown.
async fn resume_stage() {
    let (path, password, credential, cut, resume_id): (
        std::path::PathBuf,
        String,
        String,
        u16,
        Option<Uuid>,
    ) = serde_json::from_reader(std::io::stdin().lock()).unwrap();
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let mut batch = channels(3);
    batch.password = Some(credential);
    let (mut steps, target) = batch.split(true).ok().unwrap();
    let draft = plans::resolve(&ctl.db, &steps, true, resume_id)
        .unwrap()
        .unwrap();
    let (ports, _) = preflight(&ctl, secret.expose_secret(), &mut steps).unwrap();
    assert_eq!(
        ports.iter().filter(|p| p.id.is_some()).count(),
        usize::from(cut.saturating_sub(1))
    );
    let app = App::new(ctl, None);
    let deadline = Instant::now() + Duration::from_secs(if cut == 0 { 0 } else { 300 });
    let mut index = 0;
    let result = run_channels(
        &app,
        secret,
        steps,
        target,
        Some(deadline),
        Some(draft),
        async |_, _, plan| {
            index += 1;
            assert_eq!(plan.endpoint.address().port(), 18000 + index - 1);
            assert_eq!(
                Method::Shadowsocks(plan.endpoint.ss().method),
                Method::SS[usize::from(index - 1)]
            );
            assert_eq!(plan.verify_only, index + 1 < cut);
            if index == cut {
                std::process::exit(INTERRUPTED);
            }
            Deployment::installed()
        },
    )
    .await
    .ok()
    .unwrap()
    .0;
    if cut == 0 {
        assert!(
            result["results"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["id"].is_null())
        );
        std::process::exit(INTERRUPTED);
    }
    assert_eq!(cut, 4);
    assert_eq!(index, 3);
}

#[test]
fn stale_plans_cannot_change_inputs_or_resurrect_a_removed_channel() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    let (steps, _) = channels(3).split(true).ok().unwrap();
    let draft = plans::resolve(&ctl.db, &steps, true, None)
        .unwrap()
        .unwrap();
    let id = draft.start(&mut ctl.db).unwrap();
    assert!(plans::resolve(&ctl.db, &steps, true, Some(Uuid::new_v4())).is_err());
    let mut changed = steps.clone();
    changed.swap(0, 1);
    assert!(plans::resolve(&ctl.db, &changed, true, Some(id)).is_err());
    let mut changed = steps.clone();
    changed[1].method = Method::default();
    assert!(plans::resolve(&ctl.db, &changed, true, None).is_err());
    assert!(plans::resolve(&ctl.db, &changed[1..2], false, None).is_err());
    assert!(plans::resolve(&ctl.db, &steps[1..2], false, None).is_ok());
    changed[1].method = steps[1].method;
    changed[1].device = true;
    assert!(plans::resolve(&ctl.db, &changed[1..2], false, None).is_err());
    let mut changed = steps.clone();
    changed[0].fingerprint = format!("SHA256:{}", STANDARD_NO_PAD.encode([43; 32]));
    assert!(preflight(&ctl, token, &mut changed).is_err());

    let (removed, old) = ctl
        .vault
        .reserve(&mut ctl.db, token, steps[1].clone())
        .unwrap();
    store::finish(&mut ctl.db, removed, Deployment::installed()).unwrap();
    store::begin_removal(&mut ctl.db, removed, None).unwrap();
    let remaining = vec![steps[0].clone(), steps[2].clone()];
    assert!(plans::resolve(&ctl.db, &steps, true, Some(id)).is_err());
    assert!(plans::resolve(&ctl.db, &remaining, true, Some(id)).is_err());
    assert!(plans::forget(&mut ctl.db, id).is_err());
    let first = &steps[0];
    let saved = ctl
        .vault
        .host(&ctl.db, token, first.server, 22, &first.fingerprint)
        .unwrap();
    let check =
        |id| plans::check_packages(&ctl.db, id, first.server, 22, &first.fingerprint, &saved);
    assert!(check(id).is_err());
    let id = plans::list(&ctl.db).unwrap()[0].id;
    assert!(check(id).is_ok());
    assert!(plans::resolve(&ctl.db, &remaining, true, Some(id)).is_ok());
    assert!(
        ctl.vault
            .reserve(&mut ctl.db, token, steps[1].clone())
            .is_err()
    );
    store::finish_removal(&mut ctl.db, removed, None).unwrap();
    assert!(plans::resolve(&ctl.db, &steps, true, None).is_err());
    let (fresh_request, _) = channels(3).split(true).ok().unwrap();
    let (fresh, replacement) = ctl
        .vault
        .reserve(&mut ctl.db, token, fresh_request[1].clone())
        .unwrap();
    assert_ne!(removed, fresh);
    assert!(old.endpoint.ss().key.expose_secret() != replacement.endpoint.ss().key.expose_secret());

    ctl.db
        .execute("UPDATE vps_plans SET relay_digest=zeroblob(32)", [])
        .unwrap();
    assert!(plans::resolve(&ctl.db, &remaining, true, Some(id)).is_err());
    plans::forget(&mut ctl.db, id).unwrap();
    assert!(plans::resolve(&ctl.db, &remaining, true, Some(id)).is_err());
    assert!(store::get(&ctl.db, fresh).is_ok());
}

#[test]
fn payload_change_blocks_wizard_edits_and_survives_single_reservation_and_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path.clone()).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    let (mut steps, _) = channels(1).split(false).ok().unwrap();
    let (ports, _) = preflight(&ctl, token, &mut steps).unwrap();
    let setup = Settings {
        batch: false,
        device: false,
        role: Kind::Direct,
        source: None,
        exit_id: None,
    };
    let id = plans::save_setup(&mut ctl.db, &steps, setup, None).unwrap();
    ctl.db
        .execute("UPDATE vps_plans SET relay_digest=zeroblob(32)", [])
        .unwrap();
    assert_eq!(plans::public(&ctl.db).unwrap()[0]["relay_changed"], true);
    assert!(plans::save_setup(&mut ctl.db, &steps, setup, Some(id)).is_err());
    assert!(plans::for_install(&ctl.db, &steps, &ports, false, None, Some(id)).is_err());
    ctl.db
        .execute(
            "UPDATE vps_plans SET relay_digest=?1",
            [RELAY_DIGEST.as_slice()],
        )
        .unwrap();
    let (install, _) = ctl
        .vault
        .reserve_planned(&mut ctl.db, token, steps[0].clone(), Some(id))
        .unwrap();
    assert!(plans::list(&ctl.db).unwrap().is_empty());
    ctl.db
        .execute("UPDATE vps SET relay_digest=zeroblob(32)", [])
        .unwrap();
    drop(ctl);
    let mut ctl = Control::open(path.clone()).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    assert_eq!(store::list(&ctl.db).unwrap()[0]["relay_changed"], true);
    assert!(preflight(&ctl, token, &mut steps).is_err());
    assert!(
        ctl.vault
            .reserve(&mut ctl.db, token, steps[0].clone())
            .is_err()
    );
    assert_eq!(store::get(&ctl.db, install).unwrap().status, "pending");

    // Migration has no evidence about the previous binary. Preserve keys
    // for verification and removal without creating a replacement service.
    ctl.db
        .execute_batch("ALTER TABLE vps DROP COLUMN relay_digest")
        .unwrap();
    drop(ctl);
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let (same, plan) = ctl
        .vault
        .reserve(&mut ctl.db, secret.expose_secret(), steps[0].clone())
        .unwrap();
    assert_eq!(install, same);
    assert!(plan.verify_only);
    store::begin_removal(&mut ctl.db, same, None).unwrap();
    store::finish_removal(&mut ctl.db, same, None).unwrap();
}

#[test]
fn retries_verify_a_confirmed_service_and_never_request_a_new_upload_if_it_disappears() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    let (mut steps, _) = channels(1).split(true).ok().unwrap();
    let (id, plan) = ctl
        .vault
        .reserve(&mut ctl.db, token, steps[0].clone())
        .unwrap();
    assert!(!plan.verify_only);
    let port = PortReport {
        port: steps[0].port,
        state: PortState::Incomplete,
        firewall: Firewall::Unknown,
    };
    let mut report = Preflight {
        os: Os::Debian,
        x86_64: true,
        systemd: true,
        root: true,
        space: true,
        paths: true,
        busy: false,
        apt: true,
        indexes: false,
        missing: vec![],
        packages: vec![],
        ports: vec![port.clone()],
        suggested: vec![port],
    };
    let (_, saved) = preflight(&ctl, token, &mut steps).unwrap();
    inspect::protect(&mut report, &saved);
    assert!(inspect::require_ready(&report).is_ok());
    assert!(report.suggested.is_empty());
    store::finish(&mut ctl.db, id, Deployment::installed()).unwrap();
    for _ in 0..2 {
        let (_, saved) = preflight(&ctl, token, &mut steps).unwrap();
        report.ports[0].state = PortState::Free;
        inspect::protect(&mut report, &saved);
        assert!(inspect::require_ready(&report).is_err());
        report.ports[0].state = PortState::Owned;
        inspect::protect(&mut report, &saved);
        assert!(inspect::require_ready(&report).is_ok());
        let (same, retry) = ctl
            .vault
            .reserve(&mut ctl.db, token, steps[0].clone())
            .unwrap();
        assert_eq!(id, same);
        assert!(retry.verify_only);
        store::finish(
            &mut ctl.db,
            id,
            Deployment::refused(waymesh_provision::Error::Timeout),
        )
        .unwrap();
    }
}
