use super::*;
use waymesh_engine::{Egress, ServerConfig};

fn desktop() -> Install {
    Install {
        method: Method::Engine(Protocol::Vless),
        ..request()
    }
}

#[test]
fn strict_channel_names_and_direct_desktop_only() {
    for (cipher, method) in waymesh_link::Method::ALL.into_iter().zip(Method::SS) {
        assert_eq!(json!(method), json!(cipher));
        assert_eq!(
            serde_json::from_value::<Method>(json!(cipher)).unwrap(),
            method
        );
    }
    let valid = json!({"port":18000,"method":"vless-tls"});
    let channel: Channel = serde_json::from_value(valid).unwrap();
    assert_eq!(channel.method, Method::Engine(Protocol::Vless));
    for bad in [
        json!({"method":"vless-tls","port":18000,"insecure":true}),
        json!({"method":"vless-tls","port":18000,"vless_uuid":Uuid::new_v4()}),
        json!({"method":{"vless-tls":null},"port":18000}),
        json!({"method":"vless","port":18000}),
        json!([18000, "vless-tls"]),
    ] {
        assert!(serde_json::from_value::<Channel>(bad).is_err());
    }
    for input in [
        Install {
            device: true,
            ..desktop()
        },
        Install {
            role: Kind::Entry,
            server: Ipv4Addr::new(32, 10, 0, 1),
            exit_id: Some(Uuid::new_v4()),
            ..desktop()
        },
        Install {
            role: Kind::Exit,
            server: Ipv4Addr::new(32, 10, 0, 1),
            source: Some(Ipv4Addr::new(32, 10, 0, 2)),
            ..desktop()
        },
    ] {
        assert!(input.split().is_err());
    }
    let mut batch = channels(4);
    batch.channels[3].method = Method::Engine(Protocol::Vless);
    let (steps, _) = batch.split(true).ok().unwrap();
    assert_eq!(steps[3].method, Method::Engine(Protocol::Vless));
}

#[tokio::test]
async fn sealed_pair_survives_restart_and_supplies_only_the_client_to_mixed_pools() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control");
    let password = Uuid::new_v4().to_string();
    Control::initialize(path.clone(), &password).unwrap();
    let mut ctl = Control::open(path.clone()).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    let (identity, _) = desktop().split().ok().unwrap();
    let (id, prepared) = ctl
        .vault
        .reserve(&mut ctl.db, token, identity.clone())
        .unwrap();
    let config = prepared.config;
    let server = ServerConfig::from_relay_json(config.expose_secret().as_bytes()).unwrap();
    let Endpoint::Vless(client) = prepared.endpoint else {
        panic!("expected VLESS")
    };
    assert_eq!(
        server.listen,
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, identity.port))
    );
    assert_eq!(
        client.endpoint,
        SocketAddr::from((identity.server, identity.port))
    );
    assert!(client.uuid == server.uuid && client.uuid != id);
    assert!(
        !client
            .config_json()
            .unwrap()
            .expose_secret()
            .contains("PRIVATE KEY")
    );
    let mut record = store::get(&ctl.db, id).unwrap();
    let public = store::list(&ctl.db).unwrap();
    assert_eq!(public[0]["method"], "vless-tls");
    for value in [
        client.uuid.to_string(),
        client.server_name.clone(),
        "PRIVATE KEY".into(),
        "CERTIFICATE".into(),
    ] {
        assert!(!json!(public).to_string().contains(&value));
        assert!(
            !record
                .sealed
                .windows(value.len())
                .any(|s| s == value.as_bytes())
        );
    }
    record.identity.method = Method::default();
    assert!(ctl.vault.endpoint(token, &record).is_err());
    record.identity = identity.clone();
    record.sealed[25] ^= 1;
    assert!(ctl.vault.endpoint(token, &record).is_err());
    drop(ctl);
    let mut ctl = Control::open(path).unwrap();
    let secret = login(&mut ctl, &password);
    let token = secret.expose_secret();
    let (retry, plan) = ctl
        .vault
        .reserve(&mut ctl.db, token, identity.clone())
        .unwrap();
    assert_eq!(retry, id);
    assert!(plan.config.expose_secret() == config.expose_secret());
    assert!(ready(&ctl, token, id, false).is_err());
    store::finish(&mut ctl.db, id, Deployment::installed()).unwrap();
    let (_, plan) = ctl.vault.reserve(&mut ctl.db, token, identity).unwrap();
    assert!(plan.verify_only && plan.config.expose_secret() == config.expose_secret());
    store::finish(&mut ctl.db, id, Deployment::installed()).unwrap();
    let (ss, _) = Install {
        port: 18001,
        ..request()
    }
    .split()
    .ok()
    .unwrap();
    let (other, _) = ctl.vault.reserve(&mut ctl.db, token, ss).unwrap();
    store::finish(&mut ctl.db, other, Deployment::installed()).unwrap();
    let pool = resolve_pool(&ctl, token, &[id, other]).ok().unwrap();
    assert!(
        matches!(&pool[..], [Endpoint::Vless(v), Endpoint::Shadowsocks(_)] if v.uuid==client.uuid && v.ca_pem == client.ca_pem)
    );
    let app = App::new(ctl, None);
    assert!(
        export(State(app), bearer(&secret).await, Json(Id { id }))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn probe_requires_authenticated_tls_and_xudp_and_reports_only_tcp_ingress() {
    let addr = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    let (mut client, server) = waymesh_engine::generate_pair(addr, addr).unwrap();
    let running = server.start(Egress::ProbesOnly).await.unwrap();
    let (ok, sample) = measure(&Endpoint::Vless(client.clone())).await;
    assert!(ok.is_ok() && sample.is_some());
    client.server_name = "wrong.invalid".into();
    let (failure, _) = measure(&Endpoint::Vless(client)).await;
    running.stop().await.unwrap();
    assert!(failure.as_ref().is_err_and(ProbeError::retry));
    let outcome = verify(InstallStatus::Created, failure, || async { Ok(()) }).await;
    assert!(outcome.status == DeploymentStatus::Rollback);
    assert!(
        outcome
            .error
            .unwrap()
            .ends_with("Check inbound TCP before retrying.")
    );
}
