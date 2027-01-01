use super::*;
use std::fs;

use crate::control::now;
use tokio::sync::oneshot;

impl Install {
    fn split(self) -> Result<(Identity, Target), Failure> {
        let (mut plan, target) = Batch::from(self).split(false)?;
        Ok((plan.pop().unwrap(), target))
    }
}

fn request() -> Install {
    Install {
        server: Ipv4Addr::new(192, 0, 2, 17),
        ssh_port: 22,
        port: 18000,
        method: Method::default(),
        fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode([42; 32])),
        password: Some(Uuid::new_v4().to_string()),
        private_key: None,
        device: false,
    }
}

fn channels(n: u16) -> Batch {
    let mut batch = Batch::from(request());
    batch.channels = (0..n)
        .map(|i| Channel {
            port: 18000 + i,
            method: Method::ALL[usize::from(i) % Method::ALL.len()],
        })
        .collect();
    batch
}

#[test]
fn installation_inputs_require_objects_and_unique_known_fields() {
    let input = request();
    let port = input.port;
    let method = input.method;
    let channel = json!({"port":port,"method":method});
    let positional = json!([port, method]);
    let install = json!([
        input.server,
        22,
        port,
        method,
        input.fingerprint,
        false,
        input.password,
        null
    ]);
    let batch = json!([
        input.server,
        22,
        input.fingerprint,
        false,
        input.password,
        null,
        [channel]
    ]);
    assert!(serde_json::from_value::<Install>(install).is_err());
    assert!(serde_json::from_value::<Batch>(batch).is_err());
    assert!(serde_json::from_value::<Channel>(positional.clone()).is_err());
    let mut batch = json!({
        "server":input.server,"ssh_port":22,"fingerprint":input.fingerprint,
        "password":input.password,"device":false,"channels":[channel]
    });
    assert!(serde_json::from_value::<Batch>(batch.clone()).is_ok());
    batch["channels"].as_array_mut().unwrap().push(positional);
    assert!(serde_json::from_value::<Batch>(batch).is_err());
    let duplicate = r#"{"port":18000,"port":18001,"method":"2022-blake3-aes-256-gcm"}"#;
    assert!(serde_json::from_str::<Channel>(duplicate).is_err());
    let common = r#""server":"192.0.2.17","ssh_port":22,"fingerprint":"test","password":"test","device":false"#;
    for extra in [r#""device":false"#, r#""typo":true"#] {
        assert!(
            serde_json::from_str::<Install>(&format!(r#"{{{common},"port":18000,{extra}}}"#))
                .is_err()
        );
        assert!(
            serde_json::from_str::<Batch>(&format!(r#"{{{common},"channels":[],{extra}}}"#))
                .is_err()
        );
    }
}

#[test]
fn validate_whole_desktop_batch_before_network_or_storage() {
    for (count, valid) in [(0, false), (1, true), (16, true), (17, false)] {
        assert_eq!(channels(count).split(true).is_ok(), valid);
    }
    for port in [0, 1023, 18000, 2200] {
        let mut batch = channels(3);
        batch.ssh_port = 2200;
        batch.channels[2].port = port;
        assert!(batch.split(true).is_err());
    }
    let mut device = channels(1);
    device.device = true;
    assert!(device.split(true).is_err());
    let mut invalid = channels(2);
    invalid.fingerprint.clear();
    assert!(invalid.split(true).is_err());
    let mut bad_credentials = channels(2);
    bad_credentials.private_key = Some(Uuid::new_v4().to_string());
    assert!(bad_credentials.split(true).is_err());
    for bad in [
        json!({"port":18000}),
        json!({"port":18000,"method":"unknown"}),
        json!({"port":18000,"method":Method::default(),"device":true}),
    ] {
        assert!(serde_json::from_value::<Channel>(bad).is_err());
    }
    let legacy: Install = serde_json::from_value(json!({
        "server":request().server,"port":18000,"ssh_port":22,
        "fingerprint":request().fingerprint,"password":request().password,"device":false
    }))
    .unwrap();
    assert_eq!(legacy.method, Method::Aes256Gcm);
}

#[test]
fn setup_rejects_addresses_that_conflict_with_windows_routing() {
    for server in [
        "0.1.2.3",
        "10.0.0.1",
        "100.64.0.0",
        "100.127.255.255",
        "127.0.0.1",
        "169.254.1.1",
        "172.31.0.1",
        "192.168.1.1",
        "224.0.0.1",
        "255.255.255.255",
        "1.1.1.1",
        "192.0.2.1",
        "198.18.237.0",
        "198.18.237.3",
    ] {
        let mut input = request();
        input.server = server.parse().unwrap();
        assert!(input.split().is_err(), "{server}");
    }
    for server in ["100.63.255.255", "100.128.0.0", "203.0.113.10"] {
        let mut input = request();
        input.server = server.parse().unwrap();
        assert!(input.split().is_ok(), "{server}");
    }
}

#[test]
fn login_method_and_fingerprint_are_explicit() {
    let mut supplied = request();
    supplied.private_key = Some(Uuid::new_v4().to_string());
    assert!(supplied.split().is_err());
    let mut supplied = request();
    supplied.password = None;
    assert!(supplied.split().is_err());
    let mut supplied = request();
    supplied.fingerprint.replace_range(7..8, "!");
    assert!(supplied.split().is_err());
    let mut supplied = request();
    supplied.ssh_port = supplied.port;
    assert!(supplied.split().is_err());
    let mut supplied = request();
    supplied.password = None;
    supplied.private_key = Some(Uuid::new_v4().to_string());
    assert!(matches!(
        supplied.split(),
        Ok((
            _,
            Target {
                credential: Credential::PrivateKey(_),
                ..
            }
        ))
    ));
}

#[tokio::test]
async fn only_rollback_new_services_after_failed_probe() {
    let mut count = 0;
    for status in [InstallStatus::Unchanged, InstallStatus::Created] {
        assert!(
            verify(status, Ok(()), || async {
                count += 1;
                Ok(())
            })
            .await
            .error
            .is_none()
        );
        assert_eq!(count, 0);
        let reason = verify(status, Err(waymesh_link::Error::Udp), || async {
            count += 1;
            Ok(())
        })
        .await
        .error
        .unwrap();
        assert!(reason.contains("UDP"));
        assert_eq!(count, usize::from(status == InstallStatus::Created));
    }
    let reason = verify(
        InstallStatus::Created,
        Err(waymesh_link::Error::Tcp),
        || async { Err(waymesh_provision::Error::Cleanup) },
    )
    .await;
    assert!(reason.halt);
    assert!(reason.error.unwrap().contains("unconfirmed"));
}

#[tokio::test]
async fn losing_the_request_does_not_cancel_rollback() {
    let (begin, started) = oneshot::channel();
    let (finish, release) = oneshot::channel();
    let (removed, confirmed) = oneshot::channel();
    let operation = tokio::spawn(detached(async move {
        begin.send(()).unwrap();
        release.await.unwrap();
        verify(
            InstallStatus::Created,
            Err(waymesh_link::Error::Timeout),
            || async move {
                removed.send(()).unwrap();
                Ok(())
            },
        )
        .await;
        ok()
    }));
    started.await.unwrap();
    operation.abort();
    assert!(operation.await.is_err());
    finish.send(()).unwrap();
    confirmed.await.unwrap();
}

fn login(ctl: &mut Control, password: &str) -> SecretString {
    let time = now().unwrap();
    let session = ctl.access.login(password, time).unwrap();
    ctl.vault
        .unlock(&session, ctl.access.network_id().unwrap(), password, time)
        .unwrap();
    session.token
}

async fn bearer(secret: &SecretString) -> Bearer {
    use axum::extract::FromRequestParts;
    let (mut parts, _) = Request::builder()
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

#[tokio::test]
async fn partial_success_retries_and_login_failure_are_scoped_to_each_port() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let app = App::new(ctl, None);
    let input = channels(3);
    let credential = input.password.clone().unwrap();
    let (plan, target) = input.split(true).ok().unwrap();
    let mut calls = vec![];
    let mut keys = vec![];
    let deadline = Some(Instant::now() + Duration::from_secs(300));
    let result = run_channels(
        &app,
        secret.clone(),
        plan,
        target,
        deadline,
        async |_, id, endpoint| {
            // Every remote action must have a durable pending identity first.
            let saved = app
                .complete(move |ctl| store::get(&ctl.db, id))
                .await
                .ok()
                .unwrap();
            assert_eq!(saved.status, "pending");
            assert_eq!(saved.identity.method, endpoint.method);
            assert_eq!(saved.identity.port, endpoint.port);
            calls.push(endpoint.port);
            keys.push(endpoint.key.clone());
            let probe = if endpoint.port == 18001 {
                Err(waymesh_link::Error::Udp)
            } else {
                Ok(())
            };
            let mut result = verify(InstallStatus::Created, probe, || async { Ok(()) }).await;
            result.probe = Some(Measurement { ms: 73, at: 12345 });
            result
        },
    )
    .await
    .ok()
    .unwrap()
    .0;
    assert_eq!(calls, [18000, 18001, 18002]);
    let rows = &result["results"];
    assert_eq!(rows[0]["status"], "ready");
    assert_eq!(rows[1]["status"], "failed");
    assert_eq!(rows[2]["status"], "ready");
    assert_eq!(rows[1]["probe_ms"], 73);
    assert_eq!(rows[1]["probed_at"], 12345);
    assert!(!result.to_string().contains(&credential));
    for (index, key) in keys.iter().enumerate() {
        assert!(!result.to_string().contains(key.expose_secret()));
        assert_eq!(rows[index]["method"], json!(Method::ALL[index]));
        for earlier in &keys[..index] {
            assert!(key.expose_secret() != earlier.expose_secret());
        }
    }
    let (mut retry, target) = channels(3).split(true).ok().unwrap();
    let conflict = retry.last_mut().unwrap();
    conflict.method = Method::Aes256Gcm;
    retry[0].port = 19000;
    let token = secret.clone();
    assert!(
        app.complete(move |ctl| preflight(ctl, token.expose_secret(), &mut retry))
            .await
            .is_err()
    );
    assert_eq!(
        state(State(app.clone()), bearer(&secret).await)
            .await
            .ok()
            .unwrap()
            .0["installations"],
        *rows
    );
    let (mut retry, _) = channels(3).split(true).ok().unwrap();
    retry.remove(0);
    let mut attempts = 0;
    let rejected = run_channels(
        &app,
        secret.clone(),
        retry,
        target,
        deadline,
        async |_, _, endpoint| {
            attempts += 1;
            assert!(endpoint.key.expose_secret() == keys[1].expose_secret());
            Deployment::refused(waymesh_provision::Error::Login)
        },
    )
    .await
    .ok()
    .unwrap()
    .0;
    assert_eq!(attempts, 1);
    assert_eq!(rejected["results"][0]["id"], rows[1]["id"]);
    assert!(rejected["results"][0]["probe_ms"].is_null());
    assert!(rejected["results"][1]["id"].is_null());
    assert!(Deployment::refused(waymesh_provision::Error::HostKey).halt);
    assert!(!Deployment::refused(waymesh_provision::Error::Port).halt);
    let after = state(State(app.clone()), bearer(&secret).await)
        .await
        .ok()
        .unwrap()
        .0;
    assert_eq!(after["installations"][2], rows[2]);
    assert_eq!(after["installations"].as_array().unwrap().len(), 3);
    let mut single = request();
    single.port += 1;
    single.method = Method::Aes128Gcm;
    let (plan, target) = Batch::from(single).split(false).ok().unwrap();
    let reply = run_channels(
        &app,
        secret.clone(),
        plan,
        target,
        None,
        async |_, _, endpoint| {
            assert!(endpoint.key.expose_secret() == keys[1].expose_secret());
            verify(InstallStatus::Unchanged, Ok(()), || async {
                panic!("unexpected rollback")
            })
            .await
        },
    )
    .await
    .ok()
    .unwrap()
    .0;
    assert_eq!(reply, json!({"id":rows[1]["id"]}));
    let (plan, target) = channels(4).split(true).ok().unwrap();
    let skipped = run_channels(
        &app,
        secret.clone(),
        plan,
        target,
        Some(Instant::now()),
        async |_, _, _| panic!("expired batch attempted SSH"),
    )
    .await
    .ok()
    .unwrap()
    .0;
    assert!(
        skipped["results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["id"].is_null())
    );
    assert_eq!(
        state(State(app.clone()), bearer(&secret).await)
            .await
            .ok()
            .unwrap()
            .0["installations"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    // Logout during a deployment must still persist that result, then
    // prohibit a fresh login attempt for the next channel.
    let (plan, target) = channels(2).split(true).ok().unwrap();
    let mut authorized = 0;
    let result = run_channels(
        &app,
        secret.clone(),
        plan,
        target,
        deadline,
        async |_, _, _| {
            authorized += 1;
            let token = secret.clone();
            app.complete(move |ctl| {
                ctl.access.logout(token.expose_secret(), now()?)?;
                ctl.vault.lock(token.expose_secret());
                Ok(())
            })
            .await
            .ok()
            .unwrap();
            Deployment::refused(waymesh_provision::Error::Port)
        },
    )
    .await;
    assert!(result.is_err());
    assert_eq!(authorized, 1);
    let first = serde_json::from_value(rows[0]["id"].clone()).unwrap();
    let saved = app
        .complete(move |ctl| store::get(&ctl.db, first))
        .await
        .ok()
        .unwrap();
    assert_eq!(saved.status, "failed");
}

#[tokio::test]
async fn only_ready_device_profiles_export_and_v1_wire_format_is_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let mut profiles = vec![];
    for (index, method) in Method::ALL.into_iter().enumerate() {
        let mut input = request();
        input.port += index as u16;
        input.device = true;
        input.method = method;
        let (identity, _) = input.split().ok().unwrap();
        let (id, endpoint) = ctl
            .vault
            .prepare(&mut ctl.db, secret.expose_secret(), identity)
            .unwrap();
        assert!(ready(&ctl, secret.expose_secret(), id, true).is_err());
        store::finish(&mut ctl.db, id, Deployment::installed()).unwrap();
        assert!(ready(&ctl, secret.expose_secret(), id, false).is_err());
        profiles.push((id, endpoint));
    }
    let app = App::new(ctl, None);
    for (id, endpoint) in profiles {
        let profile = export(State(app.clone()), bearer(&secret).await, Json(Id { id }))
            .await
            .ok()
            .unwrap()
            .0;
        assert!(profile["key"] == endpoint.key.expose_secret());
        assert_eq!(profile["port"], endpoint.port);
        if endpoint.method == Method::Aes256Gcm {
            assert_eq!(profile["format"], "waymesh-client/v1");
            assert!(profile.get("method").is_none());
            assert_eq!(profile.as_object().unwrap().len(), 4);
        } else {
            assert_eq!(profile["format"], "waymesh-client/v2");
            assert_eq!(profile["method"], json!(endpoint.method));
        }
    }
}

#[test]
fn owner_and_device_keys_are_independent_durable_and_bound_to_their_roles() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut control = Control::open(path.clone()).unwrap();
    let secret = login(&mut control, &password);
    let token = secret.expose_secret();
    let initial = control.access.control_revision().unwrap();
    let (mut owner, _) = request().split().ok().unwrap();
    let (id, endpoint) = control
        .vault
        .prepare(&mut control.db, token, owner.clone())
        .unwrap();
    assert_eq!(control.access.control_revision().unwrap(), initial + 1);
    assert_eq!(store::get(&control.db, id).unwrap().status, "pending");
    assert!(ready(&control, token, id, false).is_err());
    let descriptor: Vec<u8> = control
        .db
        .query_row("SELECT descriptor FROM vps", [], |r| r.get(0))
        .unwrap();
    let original = format!(
        r#"{{"id":"{id}","server":"192.0.2.17","ssh_port":22,"port":18000,"fingerprint":"{}","device":false}}"#,
        owner.fingerprint
    );
    assert_eq!(descriptor, original.as_bytes());
    // Reopen a populated database with the original v1 column layout.
    control
        .db
        .execute_batch(
            "ALTER TABLE vps DROP COLUMN probe_ms; ALTER TABLE vps DROP COLUMN probed_at;
             ALTER TABLE vps DROP COLUMN deployment_error;",
        )
        .unwrap();
    drop(control);

    let mut control = Control::open(path.clone()).unwrap();
    let pending = store::get(&control.db, id).unwrap();
    assert_eq!(pending.public()["method"], "2022-blake3-aes-256-gcm");
    assert!(pending.probe_ms.is_none() && pending.probed_at.is_none());
    assert!(control.vault.endpoint(token, &pending).is_err());
    let secret = login(&mut control, &password);
    let token = secret.expose_secret();
    owner.id = Uuid::new_v4();
    let (retry, key) = control
        .vault
        .prepare(&mut control.db, token, owner.clone())
        .unwrap();
    assert_eq!(id, retry);
    assert!(key.key.expose_secret() == endpoint.key.expose_secret());
    store::finish(&mut control.db, id, Deployment::installed()).unwrap();
    store::record_probe(&mut control.db, id, Some("failed".into()), None).unwrap();
    assert!(ready(&control, token, id, false).is_err());
    store::record_probe(&mut control.db, id, None, None).unwrap();
    assert!(ready(&control, token, id, false).is_ok());
    assert!(ready(&control, token, id, true).is_err());

    let mut forged = store::get(&control.db, id).unwrap();
    forged.identity.method = Method::ChaCha20Poly1305;
    assert!(control.vault.endpoint(token, &forged).is_err());
    forged.identity.method = Method::Aes256Gcm;
    forged.identity.device = true;
    assert!(control.vault.endpoint(token, &forged).is_err());
    let mut device = owner.clone();
    device.device = true;
    assert!(
        control
            .vault
            .prepare(&mut control.db, token, device.clone())
            .is_err()
    );
    owner.fingerprint = format!("SHA256:{}", STANDARD_NO_PAD.encode([43; 32]));
    assert!(
        control
            .vault
            .prepare(&mut control.db, token, owner)
            .is_err()
    );
    device.port += 1;
    device.method = Method::ChaCha20Poly1305;
    let (device_id, device_endpoint) = control
        .vault
        .prepare(&mut control.db, token, device)
        .unwrap();
    assert_ne!(id, device_id);
    assert!(device_endpoint.key.expose_secret() != endpoint.key.expose_secret());
    store::finish(&mut control.db, device_id, Deployment::installed()).unwrap();
    assert!(ready(&control, token, device_id, true).is_ok());
    assert!(ready(&control, token, device_id, false).is_err());

    let public = serde_json::to_string(&store::list(&control.db).unwrap()).unwrap();
    assert!(!public.contains("sealed"));
    let backup = control.backup(token, now().unwrap()).unwrap();
    for key in [&device_endpoint.key, &endpoint.key] {
        assert!(!public.contains(key.expose_secret()));
        for file in [
            path.join("control.sqlite"),
            path.join("control.sqlite-wal"),
            path.join(&backup.filename),
        ] {
            let bytes = fs::read(file).unwrap();
            let raw = key.expose_secret().as_bytes();
            assert!(!bytes.windows(raw.len()).any(|window| window == raw));
        }
    }
    control.vault.lock(token);
    assert!(ready(&control, token, device_id, true).is_err());
    drop(control);

    let restored = root.path().join("restored");
    Control::restore(
        restored.clone(),
        path.join(backup.filename),
        path.join(backup.checkpoint),
        path.join("recovery.key"),
        backup.network_id,
    )
    .unwrap();
    let mut control = Control::open(restored).unwrap();
    let secret = login(&mut control, &password);
    let restored_key = ready(&control, secret.expose_secret(), device_id, true)
        .ok()
        .unwrap();
    assert!(restored_key.key.expose_secret() == device_endpoint.key.expose_secret());
    assert_eq!(restored_key.method, Method::ChaCha20Poly1305);
    store::forget(&mut control.db, device_id).unwrap();
    assert!(store::get(&control.db, device_id).is_err());
    assert!(store::get(&control.db, id).is_ok());
}

#[tokio::test]
async fn probes_cannot_confirm_deployment_or_clear_legacy_cleanup_warnings() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path.clone()).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    let (desktop, _) = request().split().ok().unwrap();
    let mut device = desktop.clone();
    device.id = Uuid::new_v4();
    device.device = true;
    device.port += 1;
    for identity in [&desktop, &device] {
        let (id, _) = ctl
            .vault
            .prepare(&mut ctl.db, token, identity.clone())
            .unwrap();
        store::record_probe(&mut ctl.db, id, None, None).unwrap();
        assert_eq!(store::get(&ctl.db, id).unwrap().status, "pending");
        assert!(ready(&ctl, token, id, identity.device).is_err());
    }
    store::finish(
        &mut ctl.db,
        device.id,
        Deployment::refused(waymesh_provision::Error::Login),
    )
    .unwrap();
    ctl.vault
        .prepare(&mut ctl.db, token, device.clone())
        .unwrap();
    let failed = verify(
        InstallStatus::Created,
        Err(waymesh_link::Error::Udp),
        || async { Err(waymesh_provision::Error::Cleanup) },
    )
    .await;
    let warning = failed.error.clone().unwrap();
    store::finish(&mut ctl.db, device.id, failed).unwrap();
    assert_eq!(
        store::get(&ctl.db, device.id).unwrap().error.as_ref(),
        Some(&warning)
    );
    store::record_probe(&mut ctl.db, device.id, None, None).unwrap();
    assert!(ready(&ctl, token, device.id, true).is_err());
    store::finish(&mut ctl.db, desktop.id, Deployment::installed()).unwrap();
    let timeout = waymesh_link::Error::Timeout.to_string();
    store::record_probe(&mut ctl.db, desktop.id, Some(timeout.clone()), None).unwrap();
    ctl.db
        .execute_batch("ALTER TABLE vps DROP COLUMN deployment_error;")
        .unwrap();
    drop(ctl);

    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    store::record_probe(&mut ctl.db, desktop.id, None, None).unwrap();
    assert!(ready(&ctl, token, desktop.id, false).is_ok());
    for error in [Some(timeout), None] {
        store::record_probe(
            &mut ctl.db,
            device.id,
            error,
            Some(Measurement { ms: 73, at: 12345 }),
        )
        .unwrap();
        let record = store::get(&ctl.db, device.id).unwrap();
        assert_eq!(record.status, "failed");
        assert_eq!(record.error.as_ref(), Some(&warning));
        assert_eq!(record.probe_ms, Some(73));
        assert!(ready(&ctl, token, device.id, true).is_err());
    }
    let (id, _) = ctl
        .vault
        .prepare(&mut ctl.db, token, device.clone())
        .unwrap();
    store::finish(
        &mut ctl.db,
        id,
        Deployment::refused(waymesh_provision::Error::Login),
    )
    .unwrap();
    assert!(
        store::get(&ctl.db, id)
            .unwrap()
            .error
            .unwrap()
            .contains(&warning)
    );
    ctl.vault.prepare(&mut ctl.db, token, device).unwrap();
    store::finish(&mut ctl.db, id, Deployment::installed()).unwrap();
    assert!(ready(&ctl, token, id, true).is_ok());
    assert!(store::get(&ctl.db, id).unwrap().error.is_none());
}

#[tokio::test]
async fn active_tunnel_blocks_discovery_and_preserves_every_saved_probe_result() {
    use axum::response::IntoResponse;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let owner = || bearer(&secret);
    let mut ids = Vec::new();
    for offset in 0..3 {
        let mut input = request();
        input.port += offset;
        input.method = Method::ALL[usize::from(offset)];
        input.device = offset != 0;
        if offset == 2 {
            input.server = Ipv4Addr::new(203, 0, 113, 15);
        }
        let (identity, _) = input.split().ok().unwrap();
        let (id, _) = ctl
            .vault
            .prepare(&mut ctl.db, secret.expose_secret(), identity)
            .unwrap();
        store::finish(
            &mut ctl.db,
            id,
            Deployment {
                probe: Some(Measurement { ms: 30, at: 555 }),
                ..Deployment::installed()
            },
        )
        .unwrap();
        ids.push(id);
    }
    let app = App::new(ctl, None);
    let before = state(State(app.clone()), owner().await)
        .await
        .ok()
        .unwrap()
        .0;
    let active = ids[0];
    assert!(
        app.vps
            .worker
            .start(active, |shutdown, ready| async move {
                ready.send(()).unwrap();
                shutdown.await.unwrap();
                Ok(())
            })
            .await
            .is_ok()
    );
    for id in ids {
        let reply = probe(State(app.clone()), owner().await, Json(Id { id })).await;
        assert_eq!(reply.into_response().status(), StatusCode::CONFLICT);
    }
    let address = Address {
        server: request().server,
        ssh_port: 22,
    };
    let reply = discover(State(app.clone()), owner().await, Json(address)).await;
    assert_eq!(reply.into_response().status(), StatusCode::CONFLICT);
    let reply = install(State(app.clone()), owner().await, Json(request())).await;
    assert_eq!(reply.into_response().status(), StatusCode::CONFLICT);
    let reply = batch(State(app.clone()), owner().await, Json(channels(3))).await;
    assert_eq!(reply.into_response().status(), StatusCode::CONFLICT);
    let reply = remove(
        State(app.clone()),
        owner().await,
        Json(Remove {
            id: active,
            fingerprint: request().fingerprint,
            password: request().password,
            private_key: None,
        }),
    )
    .await;
    assert_eq!(reply.into_response().status(), StatusCode::CONFLICT);
    let after = state(State(app.clone()), owner().await)
        .await
        .ok()
        .unwrap()
        .0;
    assert_eq!(before["installations"], after["installations"]);
    assert!(app.vps.worker.disconnect(active).await.is_ok());
}
