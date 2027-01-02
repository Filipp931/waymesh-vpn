use super::super::{Deployment, Kind, SavePlan, Settings, save_plan};
use super::*;
use crate::control::now;
use axum::{
    extract::FromRequestParts,
    http::{Request as HttpRequest, StatusCode},
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use waymesh_engine::Protocol;

fn board() -> Snapshot {
    let host = |id: &str, n: u8| {
        json!({"id":id,"name":id,"server":Ipv4Addr::new(32,10,0,n),
        "ssh_port":22,"fingerprint":format!("SHA256:{}", STANDARD_NO_PAD.encode([n;32]))})
    };
    serde_json::from_value(json!({"version":0,"plan":{
        "schema":1,"hosts":[host("first",1),host("second",2)],
        "channels":[
            {"id":"a","name":"Entry","host_id":"first","port":24101,"method":Method::SS[0],"role":"entry","exit_id":"b"},
            {"id":"b","name":"Exit","host_id":"second","port":24102,"method":Method::SS[1],"role":"exit"},
            {"id":"d","name":"Direct","host_id":"first","port":24103,"method":Method::SS[2],"role":"direct"}
        ],
        "groups":[{"id":"main","name":"Main","mode":"priority","channels":["a","d"]}],
        "rules":[{"id":"primary","kind":"default","group_id":"main"},{"id":"site","kind":"domain","group_id":"main","value":"demo.example"}]
    }})).unwrap()
}

fn fixture() -> (tempfile::TempDir, Control, SecretString) {
    let password = Uuid::new_v4().to_string();
    fixture_with_password(&password)
}

fn fixture_with_password(password: &str) -> (tempfile::TempDir, Control, SecretString) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control");
    Control::initialize(path, password).unwrap();
    let (ctl, token) = reopen(&dir, password);
    (dir, ctl, token)
}

fn reopen(dir: &tempfile::TempDir, password: &str) -> (Control, SecretString) {
    let mut ctl = Control::open(dir.path().join("control")).unwrap();
    let time = now().unwrap();
    let session = ctl.access.login(password, time).unwrap();
    ctl.vault
        .unlock(&session, ctl.access.network_id().unwrap(), password, time)
        .unwrap();
    (ctl, session.token)
}

fn guard(channel: &str, action: &str) -> StepGuard {
    serde_json::from_value(json!({"version":1,"channel_id":channel,"action":action})).unwrap()
}

fn report(ctl: &Control, token: &str) -> Review {
    let board = Snapshot::read(&ctl.db).unwrap();
    board.plan.review(ctl, token, board.version, true).unwrap()
}

fn next(ctl: &Control, token: &str) -> Identity {
    let mut result = report(ctl, token);
    assert!(result.valid);
    let mut id = result
        .steps
        .iter_mut()
        .find(|s| s.action != Action::Keep)
        .unwrap()
        .expected
        .take()
        .unwrap();
    if id.id.is_nil() {
        id.id = Uuid::new_v4();
    }
    id
}

fn finish(ctl: &mut Control, token: &str) -> Uuid {
    let id = next(ctl, token);
    let (id, _) = ctl.vault.reserve(&mut ctl.db, token, id).unwrap();
    store::finish(&mut ctl.db, id, Deployment::installed()).unwrap();
    id
}

#[test]
fn rejects_ambiguous_documents_and_unknown_fields_even_in_drafts() {
    for path in [
        "/plan/hosts/0",
        "/plan/channels/1",
        "/plan/groups/0",
        "/plan/rules/0",
        "/plan",
        "",
    ] {
        let mut data = json!(board());
        data.pointer_mut(path).unwrap()["private_key"] = json!("secret");
        assert!(serde_json::from_value::<Snapshot>(data).is_err());
    }
    for body in [
        r#"{"version":0,"version":1}"#,
        r#"{"version":0,"plan":null}"#,
        "[0]",
    ] {
        assert!(serde_json::from_str::<Request>(body).is_err());
    }
    for body in [
        json!({"id":Uuid::new_v4(),"pro":null}),
        json!({"id":Uuid::new_v4(),"pro":[1,"a","keep"]}),
    ] {
        assert!(serde_json::from_value::<super::super::Probe>(body).is_err());
    }
    let mut input = json!(board());
    input["plan"]["hosts"][0] = json!(["id", "host", "", 22, ""]);
    assert!(serde_json::from_value::<Snapshot>(input).is_err());
    let mut invalid = board().plan;
    invalid.schema = 2;
    assert!(invalid.storable().is_err());
    invalid = board().plan;
    invalid.channels[0].id = "first".into();
    assert!(invalid.storable().is_err());
    invalid = board().plan;
    invalid.rules = vec![invalid.rules[1].clone(); 129];
    assert!(invalid.bounded().is_err());
}

#[test]
fn review_identifies_invalid_fields_cycles_roles_and_unsupported_live_rules() {
    assert!(board().plan.validate().0.is_empty());
    for (path, value, code) in [
        ("/hosts/0/server", json!("127.0.0.1"), "server"),
        ("/hosts/0/server", json!("192.0.2.7"), "source"),
        ("/hosts/0/ssh_port", json!(0), "ssh_port"),
        ("/hosts/1/server", json!("32.10.0.1"), "duplicate_host"),
        ("/hosts/0/fingerprint", json!("SHA256:bad"), "fingerprint"),
        ("/channels/0/exit_id", json!("d"), "exit"),
        ("/channels/0/host_id", json!("unknown"), "host"),
        ("/channels/0/host_id", json!("second"), "cycle"),
        ("/channels/1/role", json!("unknown"), "role"),
        ("/channels/2/port", json!(24101), "port"),
        ("/channels/2/port", json!(65536), "port"),
        ("/channels/0/method", json!("unknown"), "method"),
        ("/channels/0/method", json!("vless-tls"), "method"),
        ("/channels/1/method", json!("vless-tls"), "method"),
        ("/channels/0/id", json!("b"), "id"),
        ("/groups/0/mode", json!("sticky"), "mode"),
        ("/groups/0/channels", json!(["b"]), "member"),
        ("/groups/0/channels", json!(["a", "a"]), "member"),
        (
            "/groups/0/channels",
            json!(["a", "d", "1", "2", "3", "4", "5"]),
            "size",
        ),
        ("/rules/0/group_id", json!("unknown"), "group"),
        ("/rules/0/kind", json!("app"), "rule"),
        ("/rules/1/value", json!("https://test.example/"), "domain"),
        ("/rules", json!([]), "default"),
    ] {
        let mut input = json!(board().plan);
        *input.pointer_mut(path).unwrap() = value;
        let errors = serde_json::from_value::<Plan>(input).unwrap().validate();
        assert!(
            errors.0.iter().any(|issue| issue.code == code),
            "{path}: {code}"
        );
    }
    let mut p = board().plan;
    p.channels[2].role = "entry".into();
    p.channels[2].exit_id = Some("b".into());
    assert!(p.validate().0.iter().any(|issue| issue.code == "pair"));
    p.channels[2].host_id = "second".into();
    p.channels[2].exit_id = Some("return".into());
    p.channels.push(Channel {
        id: "return".into(),
        host_id: "first".into(),
        port: 24104,
        ..p.channels[1].clone()
    });
    assert!(p.validate().0.iter().any(|issue| issue.code == "cycle"));
}

#[test]
fn engine_review_binds_the_exact_protocol_even_with_the_same_outer_socket() {
    let (_dir, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let mut desired = board();
    desired.plan.channels.drain(..2);
    desired.plan.groups[0].channels = vec!["d".into()];
    let template = desired.plan.channels.pop().unwrap();
    for (i, p) in Protocol::ALL.into_iter().enumerate() {
        let method = json!(Method::Engine(p)).as_str().unwrap().to_owned();
        desired.plan.channels.push(Channel {
            id: if i == 0 { "d".into() } else { format!("d{i}") },
            port: template.port + i as u32,
            method: method.clone(),
            ..template.clone()
        });
        for hop in [0, 1] {
            let mut cascade = board();
            cascade.plan.channels[hop].method.clone_from(&method);
            assert!(cascade.plan.validate().0.iter().any(|e| e.code == "method"));
        }
    }
    desired.write(&mut ctl.db).unwrap();
    for p in Protocol::ALL {
        let id = next(&ctl, token);
        assert_eq!(id.method, Method::Engine(p));
        let step = report(&ctl, token)
            .steps
            .into_iter()
            .find(|s| s.action == Action::Create)
            .unwrap();
        let guard = guard(&step.channel_id, "create");
        let host = (id.server, id.ssh_port, id.fingerprint.as_str());
        for q in Protocol::ALL {
            let accepted = guard
                .check_preflight(&mut ctl, token, host, &[id.port], &[(id.port, q)], None)
                .is_ok();
            assert_eq!(accepted, p == q);
        }
        finish(&mut ctl, token);
    }
    assert!(
        report(&ctl, token)
            .steps
            .iter()
            .all(|s| s.action == Action::Keep)
    );
}

#[test]
fn vless_review_binds_the_tcp_inventory_wizard_and_connection_to_the_saved_method() {
    let (_dir, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let mut desired = board();
    desired.plan.channels.drain(..2);
    desired.plan.channels[0].method = "vless-tls".into();
    desired.plan.groups[0].channels = vec!["d".into()];
    desired.write(&mut ctl.db).unwrap();
    let id = next(&ctl, token);
    let host = (id.server, id.ssh_port, id.fingerprint.as_str());
    let step = guard("d", "create");
    let ports = &[id.port];
    assert_eq!(id.method, Method::Engine(Protocol::Vless));
    assert!(
        step.check_preflight(&mut ctl, token, host, ports, &[], None)
            .is_err()
    );
    step.check_preflight(
        &mut ctl,
        token,
        host,
        ports,
        &[(id.port, Protocol::Vless)],
        None,
    )
    .unwrap();
    let ids = std::slice::from_ref(&id);
    step.check_setup(&mut ctl, token, ids).unwrap();
    let settings = Settings {
        device: false,
        batch: false,
        role: Kind::Direct,
        source: None,
        exit_id: None,
    };
    let setup = plans::save_setup(&mut ctl.db, ids, settings, None).unwrap();
    let resume = guard("d", "resume");
    let wrong = Identity {
        method: Method::default(),
        ..id.clone()
    };
    assert!(
        resume
            .check_install(&mut ctl, token, &[wrong], Some(setup), None)
            .is_err()
    );
    resume
        .check_install(&mut ctl, token, ids, Some(setup), None)
        .unwrap();
    let (uuid, prepared) = ctl
        .vault
        .reserve_planned(&mut ctl.db, token, id, Some(setup))
        .unwrap();
    assert!(matches!(
        prepared.endpoint,
        waymesh_engine::ChannelEndpoint::Vless(_)
    ));
    store::finish(&mut ctl.db, uuid, Deployment::installed()).unwrap();
    let reviewed = report(&ctl, token);
    assert!(reviewed.valid);
    assert_eq!(reviewed.steps[0].action, Action::Keep);
    assert_eq!(reviewed.connection.unwrap().ids, [uuid]);
}

#[test]
fn board_and_backup_revision_commit_together_and_survive_restart() {
    let (dir, mut ctl, secret) = fixture();
    let old = ctl.access.control_revision().unwrap();
    let mut input = board();
    input.plan.channels.clear();
    let first = input.write(&mut ctl.db).unwrap();
    assert_eq!(ctl.access.control_revision().unwrap(), old + 1);
    let h = first.plan.hosts[0].clone();
    let g = HostGuard {
        version: 1,
        host_id: h.id.clone(),
    };
    let ip = h.server.parse().unwrap();
    g.check_host(&mut ctl, secret.expose_secret(), ip, 22, &h.fingerprint)
        .unwrap();
    assert!(
        g.check_host(&mut ctl, secret.expose_secret(), ip, 23, &h.fingerprint)
            .is_err()
    );
    assert!(
        g.check_host(&mut ctl, secret.expose_secret(), ip, 22, "changed")
            .is_err()
    );
    assert!(matches!(board().write(&mut ctl.db), Err(Error::Conflict)));
    ctl.db.execute_batch("CREATE TEMP TRIGGER fail BEFORE UPDATE ON control BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    assert!(first.clone().write(&mut ctl.db).is_err());
    assert_eq!(ctl.access.control_revision().unwrap(), old + 1);
    drop(ctl);
    let mut ctl = Control::open(dir.path().join("control")).unwrap();
    assert_eq!(json!(Snapshot::read(&ctl.db).unwrap()), json!(first));
    assert_eq!(first.write(&mut ctl.db).unwrap().version, 2);
    assert!(
        g.check_host(&mut ctl, secret.expose_secret(), ip, 22, &h.fingerprint)
            .is_err()
    );
}

#[test]
fn chain_resumes_on_exact_bindings_then_connects_in_group_order() {
    let (_dir, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let mut desired = board();
    let mut preview_group = desired.plan.groups[0].clone();
    preview_group.id = "preview".into();
    desired.plan.rules[1].group_id = preview_group.id.clone();
    desired.plan.groups.push(preview_group);
    let saved = desired.write(&mut ctl.db).unwrap();
    let initial = report(&ctl, token);
    assert_eq!(json!(initial)["preview"], json!(["site"]));
    assert_eq!(json!(initial)["steps"][2]["depends_on"], "b");
    assert_eq!(json!(initial)["steps"][2]["exit_id"], Value::Null);
    assert!(initial.connection.is_none());
    assert_eq!(json!(initial), json!(report(&ctl, token)));
    assert!(store::list(&ctl.db).unwrap().is_empty());
    let exit = next(&ctl, token);
    let first = &board().plan.hosts[0];
    guard("a", "create")
        .check_preflight(
            &mut ctl,
            token,
            (first.server.parse().unwrap(), 22, &first.fingerprint),
            &[24101],
            &[],
            None,
        )
        .unwrap();
    let g = guard("b", "create");
    let ids = std::slice::from_ref(&exit);
    g.check_setup(&mut ctl, token, ids).unwrap();
    assert!(
        guard("a", "create")
            .check_setup(&mut ctl, token, ids)
            .is_err()
    );
    assert!(g.check_install(&mut ctl, token, ids, None, None).is_err());
    let host = (exit.server, exit.ssh_port, exit.fingerprint.as_str());
    assert!(
        g.check_preflight(&mut ctl, token, host, &[exit.port], &[], None)
            .is_err()
    );
    g.check_preflight(&mut ctl, token, host, &[exit.port], &[], exit.role.source())
        .unwrap();
    let settings = Settings {
        device: false,
        batch: false,
        role: Kind::Exit,
        source: exit.role.source(),
        exit_id: None,
    };
    let setup = plans::save_setup(&mut ctl.db, ids, settings, None).unwrap();
    assert_eq!(report(&ctl, token).steps[0].setup_id, Some(setup));
    assert!(g.check_setup(&mut ctl, token, ids).is_err());
    let resume = guard("b", "resume");
    resume
        .check_packages(
            &mut ctl,
            token,
            exit.server,
            exit.ssh_port,
            &exit.fingerprint,
            setup,
        )
        .unwrap();
    assert!(
        resume
            .check_install(&mut ctl, token, ids, None, Some(setup))
            .is_err()
    );
    resume
        .check_install(&mut ctl, token, ids, Some(setup), None)
        .unwrap();
    let (b, _) = ctl
        .vault
        .reserve_planned(&mut ctl.db, token, exit, Some(setup))
        .unwrap();
    let pending = report(&ctl, token);
    assert_eq!(pending.steps[0].action, Action::Resume);
    assert_eq!(pending.steps[0].installation_id, Some(b));
    let retry = next(&ctl, token);
    resume
        .check_install(&mut ctl, token, &[retry], None, Some(b))
        .unwrap();
    store::finish(&mut ctl.db, b, Deployment::installed()).unwrap();
    assert!(guard("b", "keep").check_probe(&mut ctl, token, b).is_err());
    let d = finish(&mut ctl, token);
    let a = finish(&mut ctl, token);
    let result = report(&ctl, token);
    assert!(result.steps.iter().all(|s| s.action == Action::Keep));
    assert_eq!(result.connection.unwrap().ids, [a, d]);
    let candidate = saved.plan.review(&ctl, token, 1, false).unwrap();
    assert!(candidate.valid && candidate.connection.is_none());
    // A domain-only group cannot authorize a connection, even with the
    // exact same ordered IDs and mode as the active default.
    let preview: ConnectionGuard =
        serde_json::from_value(json!({"version":1,"group_id":"preview"})).unwrap();
    assert!(
        preview
            .check_connection(&mut ctl, token, &[a, d], Some(worker::Mode::Priority))
            .is_err()
    );
    let group: ConnectionGuard =
        serde_json::from_value(json!({"version":1,"group_id":"main"})).unwrap();
    group
        .check_connection(&mut ctl, token, &[a, d], Some(worker::Mode::Priority))
        .unwrap();
    assert!(
        group
            .check_connection(&mut ctl, token, &[a, d], Some(worker::Mode::Quality))
            .is_err()
    );
    assert!(
        group
            .check_connection(&mut ctl, token, &[d, a], Some(worker::Mode::Priority))
            .is_err()
    );
    assert!(group.check_connection(&mut ctl, token, &[a], None).is_err());
    store::record_probe(&mut ctl.db, d, Some("failed".into()), None).unwrap();
    assert_eq!(report(&ctl, token).steps[1].action, Action::Verify);
    assert!(report(&ctl, token).connection.is_none());
    guard("d", "verify")
        .check_probe(&mut ctl, token, d)
        .unwrap();
    store::record_probe(&mut ctl.db, d, None, None).unwrap();
    let mut draft = Snapshot::read(&ctl.db).unwrap();
    draft.plan.groups[0].channels.pop();
    draft.plan.groups.pop();
    draft.plan.rules.pop();
    draft.plan.channels.pop();
    draft.write(&mut ctl.db).unwrap();
    assert_eq!(report(&ctl, token).extra, [d]);
    assert!(
        group
            .check_connection(&mut ctl, token, &[a, d], Some(worker::Mode::Priority))
            .is_err()
    );
    let single: ConnectionGuard =
        serde_json::from_value(json!({"version":2,"group_id":"main"})).unwrap();
    single
        .check_connection(&mut ctl, token, &[a], None)
        .unwrap();
    store::begin_removal(&mut ctl.db, a, None).unwrap();
    assert!(!report(&ctl, token).valid);
    store::finish_removal(&mut ctl.db, a, None).unwrap();
    assert!(!report(&ctl, token).valid);
    assert!(
        single
            .check_connection(&mut ctl, token, &[a], None)
            .is_err()
    );
}

#[test]
fn interrupted_entry_keeps_the_exit_and_only_retries_the_reviewed_reservation() {
    let password = Uuid::new_v4().to_string();
    let (dir, mut ctl, secret) = fixture_with_password(&password);
    let token = secret.expose_secret();
    let mut saved = board().write(&mut ctl.db).unwrap();
    let b = finish(&mut ctl, token);
    let d = finish(&mut ctl, token);
    let entry = next(&ctl, token);
    let ids = std::slice::from_ref(&entry);
    guard("a", "create")
        .check_setup(&mut ctl, token, ids)
        .unwrap();
    let settings = Settings {
        device: false,
        batch: false,
        role: Kind::Entry,
        source: None,
        exit_id: Some(b),
    };
    let setup = plans::save_setup(&mut ctl.db, ids, settings, None).unwrap();
    let stale = guard("a", "resume");
    stale
        .check_install(&mut ctl, token, ids, Some(setup), None)
        .unwrap();
    let (a, prepared) = ctl
        .vault
        .reserve_planned(&mut ctl.db, token, entry, Some(setup))
        .unwrap();
    drop(ctl);
    let (mut ctl, secret) = reopen(&dir, &password);
    let token = secret.expose_secret();
    let pending = report(&ctl, token);
    assert!(pending.valid && pending.connection.is_none());
    assert_eq!(pending.steps[2].installation_id, Some(a));
    assert!(pending.steps[2].setup_id.is_none());
    assert!(plans::list(&ctl.db).unwrap().is_empty());
    let retry = next(&ctl, token);
    let ids = std::slice::from_ref(&retry);
    assert!(
        stale
            .check_install(&mut ctl, token, ids, Some(setup), None)
            .is_err()
    );
    stale
        .check_install(&mut ctl, token, ids, None, Some(a))
        .unwrap();
    store::finish(
        &mut ctl.db,
        a,
        Deployment::refused(waymesh_provision::Error::Cleanup),
    )
    .unwrap();
    // Neither a successful transport probe nor another browser's edit
    // turns a failed installation into a confirmed channel.
    store::record_probe(&mut ctl.db, a, None, None).unwrap();
    let after_failure = report(&ctl, token);
    assert_eq!(after_failure.steps[2].action, Action::Resume);
    assert!(after_failure.connection.is_none());
    saved.plan.channels[0].method = saved.plan.channels[1].method.clone();
    let mut changed = saved.write(&mut ctl.db).unwrap();
    assert!(!report(&ctl, token).valid);
    changed.plan.channels[0] = board().plan.channels[0].clone();
    let restored = changed.write(&mut ctl.db).unwrap();
    let revision = ctl.access.control_revision().unwrap();
    let fresh: StepGuard = serde_json::from_value(json!({
        "version":restored.version,"channel_id":"a","action":"resume"
    }))
    .unwrap();
    let mut accepts = |guard: &StepGuard, identity: &Identity, id| {
        guard
            .check_install(
                &mut ctl,
                token,
                std::slice::from_ref(identity),
                None,
                Some(id),
            )
            .is_ok()
    };
    assert!(!accepts(&stale, &retry, a));
    assert!(!accepts(&fresh, &retry, d));
    for bad in [
        Identity {
            method: Method::SS[1],
            ..retry.clone()
        },
        Identity {
            role: Role::Entry { exit_id: d },
            ..retry.clone()
        },
        Identity {
            role: Role::Direct,
            ..retry.clone()
        },
        Identity {
            device: true,
            ..retry.clone()
        },
        Identity {
            fingerprint: restored.plan.hosts[1].fingerprint.clone(),
            ..retry.clone()
        },
    ] {
        assert!(!accepts(&fresh, &bad, a));
    }
    assert!(accepts(&fresh, &retry, a));
    assert_eq!(ctl.access.control_revision().unwrap(), revision);
    let (same, resumed) = ctl.vault.reserve(&mut ctl.db, token, retry).unwrap();
    assert_eq!(same, a);
    assert!(prepared.config.expose_secret() == resumed.config.expose_secret());
    store::finish(&mut ctl.db, a, Deployment::installed()).unwrap();
    let complete = report(&ctl, token);
    assert!(complete.valid);
    assert_eq!(complete.connection.as_ref().unwrap().ids, [a, d]);
    let public = json!([complete, restored, store::list(&ctl.db).unwrap()]).to_string();
    for id in [b, a, d] {
        let endpoint = ctl
            .vault
            .endpoint(token, &store::get(&ctl.db, id).unwrap())
            .unwrap();
        assert!(!public.contains(endpoint.ss().key.expose_secret()));
    }
    assert!(!public.contains(token));
}

#[test]
fn changed_or_foreign_descriptors_never_become_ready() {
    let (_dir, mut ctl, secret) = fixture();
    let token = secret.expose_secret();
    let first = board().write(&mut ctl.db).unwrap();
    let b = finish(&mut ctl, token);
    let d = finish(&mut ctl, token);
    let a = finish(&mut ctl, token);
    for (path, value) in [
        ("/hosts/0/ssh_port", json!(23)),
        (
            "/hosts/0/fingerprint",
            json!(first.plan.hosts[1].fingerprint),
        ),
        ("/channels/0/method", json!(Method::SS[1])),
        ("/channels/0/port", json!(24321)),
        ("/channels/1/port", json!(24322)),
        ("/channels/2/port", json!(24101)),
    ] {
        let mut input = json!(first.plan);
        *input.pointer_mut(path).unwrap() = value;
        let plan = serde_json::from_value::<Plan>(input).unwrap();
        assert!(!plan.review(&ctl, token, 1, false).unwrap().valid, "{path}");
    }
    let mut device = store::get(&ctl.db, d).unwrap().identity;
    device.id = Uuid::new_v4();
    device.device = true;
    device.port += 1;
    let (id, _) = ctl.vault.reserve(&mut ctl.db, token, device).unwrap();
    store::finish(&mut ctl.db, id, Deployment::installed()).unwrap();
    let mut changed = first.plan;
    changed.channels[2].port += 1;
    assert!(!changed.review(&ctl, token, 1, false).unwrap().valid);
    assert!(report(&ctl, token).extra.is_empty());
    store::begin_removal(&mut ctl.db, b, Some(a)).unwrap();
    assert!(!report(&ctl, token).valid);
    ctl.db
        .execute(
            "UPDATE vps SET sealed=zeroblob(64) WHERE id=?1",
            [d.to_string()],
        )
        .unwrap();
    assert!(
        Snapshot::read(&ctl.db)
            .unwrap()
            .plan
            .review(&ctl, token, 1, true)
            .is_err()
    );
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

#[tokio::test]
async fn stale_or_forged_step_is_refused_under_the_original_vps_lease() {
    let (_dir, ctl, secret) = fixture();
    let app = App::new(ctl, None);
    let lease = app.reserve().ok().unwrap();
    let write = |input| async {
        save(State(app.clone()), owner(&secret).await, Json(input))
            .await
            .into_response()
            .status()
    };
    assert_eq!(write(board()).await, StatusCode::CONFLICT);
    drop(lease);
    let (a, b) = tokio::join!(write(board()), write(board()));
    assert!(matches!(
        (a, b),
        (StatusCode::OK, StatusCode::CONFLICT) | (StatusCode::CONFLICT, StatusCode::OK)
    ));
    let input = board();
    let host = &input.plan.hosts[1];
    let request = |port: u16| -> SavePlan {
        serde_json::from_value(json!({
        "server":host.server,"ssh_port":22,"fingerprint":host.fingerprint,
        "channels":[{"port":port,"method":Method::SS[1]}],
        "setup":{"device":false,"role":"exit","batch":false,"source":input.plan.hosts[0].server},
        "pro":{"version":1,"channel_id":"b","action":"create"}
    })).unwrap()
    };
    assert_eq!(
        save_plan(
            State(app.clone()),
            owner(&secret).await,
            Json(request(24444))
        )
        .await
        .into_response()
        .status(),
        StatusCode::CONFLICT
    );
    assert!(
        save_plan(
            State(app.clone()),
            owner(&secret).await,
            Json(request(24102))
        )
        .await
        .is_ok()
    );
    assert!(
        save_plan(
            State(app.clone()),
            owner(&secret).await,
            Json(request(24102))
        )
        .await
        .is_err()
    );
    let token = secret.expose_secret().to_owned();
    app.complete(move |ctl| ctl.access.logout(&token, now()?))
        .await
        .ok()
        .unwrap();
    assert_eq!(write(board()).await, StatusCode::UNAUTHORIZED);
}
