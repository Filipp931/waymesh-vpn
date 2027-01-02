use super::*;
use crate::{
    Script, TrialTransport,
    trial::{Action, Trial, header},
};

fn send(tree: &Tree, id: Uuid, bytes: Option<&[u8]>, status: i32) -> String {
    let endpoint = Endpoint::generate(std::net::Ipv4Addr::LOCALHOST, 9001).unwrap();
    let image = binary();
    let protocol = fs::read_to_string(tree.0.join("protocol"))
        .ok()
        .map(|name| name.parse::<Protocol>().unwrap());
    let test = if let Some(protocol) = protocol {
        Trial::engine(protocol, std::net::Ipv4Addr::LOCALHOST, 9001, &image).unwrap()
    } else {
        Trial::shadowsocks(endpoint, &image).unwrap()
    };
    let action = match bytes {
        Some(_) => Action::Start(&test),
        None => Action::Cleanup(
            9001,
            if tree.0.join("legacy").exists() {
                TrialTransport::Unknown
            } else if let Some(protocol) = protocol {
                protocol.into()
            } else {
                TrialTransport::Shadowsocks
            },
        ),
    };
    let req = Request {
        script: Script::Trial,
        header: header(id, action).into(),
        binary: bytes.unwrap_or_default(),
        config: if bytes.is_some() { b"fixture\n" } else { b"" },
    };
    fs::create_dir_all(tree.0.join("run/systemd/transient")).unwrap();
    let fixture = include_str!("../../../tests/fixtures/trial.sh").replace("\r\n", "\n");
    let script = req
        .script
        .body()
        .replace(
            "read -r action id port size sum",
            &format!("{fixture}\nread -r action id port size sum"),
        )
        .replace(
            "| monitor ||",
            "| { monitor && status=0 || status=1; echo done >&8; exit \"$status\"; } ||",
        );
    tree.run(&req, status, script)
}

fn check_removed(tree: &Tree, id: Uuid) {
    tree.empty();
    let name = format!("waymesh-trial-{}", id.simple());
    assert!(!tree.0.join("run").join(name).exists());
    assert_eq!(
        fs::read_dir(tree.0.join("run/systemd/transient"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn read_only_trial_inventory_needs_one_image_in_tmpfs_for_all_candidates() {
    let tree = Tree::new();
    let address = ssh_address(22);
    let candidates = [9001, 9002, 9003, 9004].map(requested);
    let binary_size = 41 * 1024 * 1024;
    let query = || {
        let req = preflight::trial_inventory(
            address,
            &candidates,
            binary_size,
            &[(9001, Protocol::Vless)],
        )
        .unwrap();
        preflight::parse(tree.send(&req, 0).as_bytes(), 22, &candidates).unwrap()
    };
    fs::write(tree.0.join("low-disk"), []).unwrap();
    assert!(!tree.inspect(&candidates).space);
    assert!(query().space);
    for flag in ["noexec", "readonly", "missing-findmnt"] {
        fs::write(tree.0.join(flag), []).unwrap();
        assert!(!query().paths);
        fs::remove_file(tree.0.join(flag)).unwrap();
    }
    fs::write(tree.0.join("proc/meminfo"), "MemAvailable: 1024 kB\n").unwrap();
    assert!(!query().space);
    assert_eq!(send(&tree, Uuid::new_v4(), Some(&binary()), 49), "");
    fs::write(tree.0.join("missing-systemd-run"), []).unwrap();
    assert!(query().missing.contains(&"systemd-run"));
    fs::write(tree.0.join("persistent"), []).unwrap();
    assert!(!query().paths);
    assert!(!tree.0.join("launched").exists());
    tree.empty();
}

#[test]
fn vless_trial_and_cleanup_require_only_the_exact_tcp_listener_and_unit() {
    let tree = Tree::new();
    let id = Uuid::new_v4();
    fs::write(tree.0.join("protocol"), "vless").unwrap();
    fs::write(tree.0.join("other-udp"), []).unwrap();
    fs::write(
        tree.0.join("ufw-rules"),
        "Status: active\n9001/tcp ALLOW Anywhere\n",
    )
    .unwrap();
    assert_eq!(
        send(&tree, id, Some(&binary()), 0),
        "upload\nready\nclean\n"
    );
    check_removed(&tree, id);
    fs::write(tree.0.join("residual"), []).unwrap();
    assert_eq!(send(&tree, id, Some(&binary()), 47), "upload\nready\n");
    assert_eq!(send(&tree, id, None, 47), "occupied\n");
    assert!(!tree.0.join("stopped").exists());
    fs::remove_file(tree.0.join("residual")).unwrap();
    assert_eq!(send(&tree, id, None, 0), "clean\n");
    fs::write(tree.0.join("legacy"), []).unwrap();
    assert_eq!(send(&tree, id, None, 47), "occupied\n");
    let name = format!("waymesh-trial-{}", id.simple());
    fs::create_dir(tree.0.join("run").join(&name)).unwrap();
    let unit = tree
        .0
        .join("run/systemd/transient")
        .join(format!("{name}.service"));
    fs::write(&unit, []).unwrap();
    fs::write(tree.0.join("wrong-id"), []).unwrap();
    assert_eq!(send(&tree, id, None, 47), "");
    assert!(unit.exists() && !tree.0.join("stopped").exists());
    fs::remove_file(tree.0.join("wrong-id")).unwrap();
    assert_eq!(send(&tree, id, None, 0), "clean\n");
    assert!(tree.0.join("stopped").exists());
    fs::remove_file(tree.0.join("legacy")).unwrap();
    assert_eq!(send(&tree, id, None, 0), "clean\n");
    check_removed(&tree, id);
}

#[test]
fn every_engine_trial_requires_the_saved_listener_and_exact_unit_description() {
    for protocol in Protocol::ALL {
        let tree = Tree::new();
        let id = Uuid::new_v4();
        fs::write(tree.0.join("protocol"), protocol.as_str()).unwrap();
        let (other, residual, competing) = match protocol.transport() {
            Transport::Tcp => ("other-udp", "residual", "competing-tcp"),
            Transport::Udp => ("other-tcp", "residual-udp", "competing"),
        };
        fs::write(tree.0.join(other), []).unwrap();
        fs::write(
            tree.0.join("ufw-rules"),
            format!(
                "Status: active\n9001/{} ALLOW Anywhere\n",
                protocol.transport().as_str()
            ),
        )
        .unwrap();
        fs::write(tree.0.join(competing), []).unwrap();
        assert_eq!(
            send(&tree, id, Some(&binary()), 46),
            "upload\nrefused\nclean\n"
        );
        fs::remove_file(tree.0.join(competing)).unwrap();
        check_removed(&tree, id);
        fs::write(tree.0.join(residual), []).unwrap();
        assert_eq!(send(&tree, id, Some(&binary()), 47), "upload\nready\n");
        assert_eq!(send(&tree, id, None, 47), "occupied\n");
        assert!(!tree.0.join("stopped").exists());
        fs::remove_file(tree.0.join(residual)).unwrap();
        assert_eq!(send(&tree, id, None, 0), "clean\n");
        assert_eq!(
            send(&tree, id, Some(&binary()), 0),
            "upload\nready\nclean\n"
        );
        check_removed(&tree, id);
    }
}

#[test]
fn cleanup_rechecks_udp_after_collection_and_ignores_time_wait() {
    let tree = Tree::new();
    let id = Uuid::new_v4();
    fs::write(tree.0.join("other-udp"), []).unwrap();
    assert_eq!(send(&tree, id, None, 47), "occupied\n");
    assert!(!tree.0.join("stopped").exists());
    fs::remove_file(tree.0.join("other-udp")).unwrap();
    fs::write(
        tree.0.join("sockets"),
        "tcp TIME-WAIT 0 0 0.0.0.0:9001 0.0.0.0:1024\n",
    )
    .unwrap();
    assert_eq!(send(&tree, id, None, 0), "clean\n");
    assert_eq!(send(&tree, id, Some(&binary()), 43), "");
    assert!(!tree.0.join("launched").exists());
    check_removed(&tree, id);
}

#[test]
fn managed_lifetime_precedes_upload_and_includes_partial_failures() {
    let mut altered = binary();
    altered[13] ^= 1;
    for (bytes, flag, code, output) in [
        (binary(), None, 0, "upload\nready\nclean\n"),
        (altered, None, 46, "upload\nclean\n"),
        (vec![0; 8], None, 46, "upload\nclean\n"),
        (binary(), Some("competing"), 46, "upload\nrefused\nclean\n"),
        (binary(), Some("residual"), 47, "upload\nready\n"),
    ] {
        let tree = Tree::new();
        let id = Uuid::new_v4();
        if let Some(flag) = flag {
            fs::write(tree.0.join(flag), []).unwrap();
        }
        assert_eq!(send(&tree, id, Some(&bytes), code), output);
        assert!(tree.0.join("launched").exists());
        check_removed(&tree, id);
    }
}

#[test]
fn refuse_before_upload_or_binding() {
    for (flag, code) in [
        ("occupied", 43),
        ("blocked", 44),
        ("missing-systemd-run", 40),
        ("wrong-arch", 40),
        ("persistent", 40),
        ("noexec", 40),
        ("readonly", 40),
        ("missing-findmnt", 40),
    ] {
        let tree = Tree::new();
        let id = Uuid::new_v4();
        fs::write(tree.0.join(flag), []).unwrap();
        assert_eq!(send(&tree, id, Some(&binary()), code), "");
        assert!(!tree.0.join("launched").exists());
        check_removed(&tree, id);
    }
    let tree = Tree::new();
    let id = Uuid::new_v4();
    let path = tree.0.join(format!("run/waymesh-trial-{}", id.simple()));
    std::os::unix::fs::symlink(tree.0.join("fixture"), &path).unwrap();
    assert_eq!(send(&tree, id, Some(&binary()), 42), "");
    assert!(path.is_symlink() && !tree.0.join("launched").exists());
}

#[test]
fn cleanup_after_disconnect_is_exact_repeatable_and_never_adopts_another_service() {
    for flag in ["static", "wrong-id", "override", "stop-fail"] {
        let tree = Tree::new();
        let id = Uuid::new_v4();
        let name = format!("waymesh-trial-{}", id.simple());
        let manager = tree.0.join("run/systemd/transient");
        fs::create_dir(&manager).unwrap();
        fs::create_dir(tree.0.join("run").join(&name)).unwrap();
        let unit = manager.join(format!("{name}.service"));
        fs::write(&unit, []).unwrap();
        fs::write(tree.0.join(flag), []).unwrap();
        assert_eq!(send(&tree, id, None, 47), "");
        assert!(unit.exists() && !tree.0.join("stopped").exists());
        fs::remove_file(tree.0.join(flag)).unwrap();
        assert_eq!(send(&tree, Uuid::new_v4(), None, 0), "clean\n");
        assert!(unit.exists());
        assert_eq!(send(&tree, id, None, 0), "clean\n");
        assert!(tree.0.join("stopped").exists() && !tree.0.join("launched").exists());
        check_removed(&tree, id);
        assert_eq!(send(&tree, id, None, 0), "clean\n");
    }
}
