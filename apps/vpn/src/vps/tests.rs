use super::*;
use std::fs;

use crate::control::now;
use tokio::sync::oneshot;

fn request() -> Install {
    Install {
        server: Ipv4Addr::new(192, 0, 2, 17),
        ssh_port: 22,
        port: 18000,
        fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode([42; 32])),
        password: Some(Uuid::new_v4().to_string()),
        private_key: None,
        device: false,
    }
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
            .is_ok()
        );
        assert_eq!(count, 0);
        let reason = verify(status, Err(waymesh_link::Error::Udp), || async {
            count += 1;
            Ok(())
        })
        .await
        .unwrap_err();
        assert!(reason.contains("UDP"));
        assert_eq!(count, usize::from(status == InstallStatus::Created));
    }
    let reason = verify(
        InstallStatus::Created,
        Err(waymesh_link::Error::Tcp),
        || async { Err(waymesh_provision::Error::Cleanup) },
    )
    .await
    .unwrap_err();
    assert!(reason.contains("unconfirmed"));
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
        .await
        .map_err(remote)?;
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
    drop(control);

    let mut control = Control::open(path.clone()).unwrap();
    let pending = store::get(&control.db, id).unwrap();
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
    store::finish(&mut control.db, id, Some("failed".into())).unwrap();
    assert!(ready(&control, token, id, false).is_err());
    store::finish(&mut control.db, id, None).unwrap();
    assert!(ready(&control, token, id, false).is_ok());
    assert!(ready(&control, token, id, true).is_err());

    let mut forged = store::get(&control.db, id).unwrap();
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
    let (device_id, device_endpoint) = control
        .vault
        .prepare(&mut control.db, token, device)
        .unwrap();
    assert_ne!(id, device_id);
    assert!(device_endpoint.key.expose_secret() != endpoint.key.expose_secret());
    store::finish(&mut control.db, device_id, None).unwrap();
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
    store::forget(&mut control.db, device_id).unwrap();
    assert!(store::get(&control.db, device_id).is_err());
    assert!(store::get(&control.db, id).is_ok());
}

#[tokio::test]
async fn active_tunnel_blocks_discovery_and_preserves_every_saved_probe_result() {
    use axum::{extract::FromRequestParts, response::IntoResponse};

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let owner = || async {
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
    };
    let mut ids = Vec::new();
    for offset in 0..3 {
        let mut input = request();
        input.port += offset;
        input.device = offset != 0;
        if offset == 2 {
            input.server = Ipv4Addr::new(203, 0, 113, 15);
        }
        let (identity, _) = input.split().ok().unwrap();
        let (id, _) = ctl
            .vault
            .prepare(&mut ctl.db, secret.expose_secret(), identity)
            .unwrap();
        store::finish(&mut ctl.db, id, None).unwrap();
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
    let after = state(State(app.clone()), owner().await)
        .await
        .ok()
        .unwrap()
        .0;
    assert_eq!(before["installations"], after["installations"]);
    assert!(app.vps.worker.disconnect(active).await.is_ok());
}
