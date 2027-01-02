//! Exercise the real shell transaction with all paths confined to a fresh tree.
//! No relay, init process, firewall or listener is started.
use crate::{
    Firewall, Os, PortRequest, PortState, Preflight, Request, Uuid, preflight,
    tests::{binary, configuration, engine_config, ssh_address, vless_config},
};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};
use waymesh_engine::{Protocol, Transport};
use waymesh_link::{Endpoint, Method};

mod change;
mod engine;
mod trial;

struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("waymesh-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        for subdir in [
            "opt",
            "etc/systemd/system/multi-user.target.wants",
            "run/systemd/system",
            "proc",
            "usr/lib/x86_64-linux-gnu",
        ] {
            fs::create_dir_all(path.join(subdir)).unwrap();
        }
        fs::write(path.join("fixture"), []).unwrap();
        fs::write(path.join("proc/meminfo"), "MemAvailable: 65536 kB\n").unwrap();
        fs::write(path.join("usr/lib/x86_64-linux-gnu/libstdc++.so.6"), []).unwrap();
        fs::write(
            path.join("etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
        )
        .unwrap();
        Self(path)
    }

    fn send(&self, req: &Request<'_>, code: i32) -> String {
        self.run(req, code, req.script.body())
    }

    // Drop all shell traps at a deterministic boundary, as after a hard kill.
    fn interrupt(&self, req: &Request<'_>, boundary: &str) -> String {
        let script = req.script.body();
        assert_eq!(script.matches(boundary).count(), 1, "{boundary}");
        let script = script.replace(boundary, &format!("{boundary}\ntrap - EXIT; exit 97\n"));
        self.run(req, 97, script)
    }

    fn run(&self, req: &Request<'_>, code: i32, script: String) -> String {
        assert_eq!(script.matches("\nroot=\n").count(), 1);
        let script = script
            .replace(
                "\nroot=\n",
                &format!(
                    "\n{}\n",
                    include_str!("../../tests/fixtures/mock.sh").replace("\r\n", "\n")
                ),
            )
            .replace("$EUID == 0", "! -e no-root");
        let mut child = Command::new("/bin/bash")
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args(["-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input
            .write_all(&[req.header.as_bytes(), req.binary, req.config].concat())
            .unwrap();
        drop(input);
        let output = child.wait_with_output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn empty(&self) {
        for subdir in ["opt", "etc/systemd/system/multi-user.target.wants"] {
            assert_eq!(fs::read_dir(self.0.join(subdir)).unwrap().count(), 0);
        }
        assert_eq!(
            fs::read_dir(self.0.join("etc/systemd/system"))
                .unwrap()
                .count(),
            1
        );
    }

    fn inspect(&self, requests: &[PortRequest]) -> Preflight {
        let query = preflight::inventory(ssh_address(20000), requests, 1024).unwrap();
        assert!(query.binary.is_empty() && query.config.is_empty());
        let output = self.send(&query, 0);
        preflight::parse(output.as_bytes(), 20000, requests).unwrap()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn requested(port: u16) -> PortRequest {
    PortRequest {
        id: None,
        port,
        source: None,
    }
}

#[test]
fn missing_runtime_is_reported_without_requesting_packages_or_blocking_removal() {
    let tree = Tree::new();
    let id = Uuid::new_v4();
    let image = binary();
    let config = vless_config(9001);
    let req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    let library = tree.0.join("usr/lib/x86_64-linux-gnu/libstdc++.so.6");
    fs::remove_file(&library).unwrap();
    let report = tree.inspect(&[requested(9001)]);
    assert_eq!(report.missing, ["libstdc++.so.6"]);
    assert!(report.packages.is_empty());
    tree.send(&req, 40);
    fs::write(&library, []).unwrap();
    tree.send(&req, 0);
    fs::remove_file(library).unwrap();
    tree.send(&Request::remove(id).unwrap(), 0);
    tree.empty();
}

#[test]
fn vless_does_not_skip_default_drops_or_mixed_firewall_rules() {
    let tree = Tree::new();
    let image = binary();
    let id = Uuid::new_v4();
    let vless = vless_config(9001);
    let ss = configuration(9001);
    let install = |config| Request::install(id, ssh_address(22), 9001, config, &image).unwrap();
    for (name, udp, blocked) in [
        (
            "nft-rules",
            "hook input priority filter\nudp dport 9001 drop",
            "hook input priority filter\npolicy drop",
        ),
        (
            "iptables-rules",
            "-A INPUT -p udp -m udp --dport 9001 -j DROP",
            "-A INPUT ! -p udp -j DROP",
        ),
    ] {
        let file = tree.0.join(name);
        fs::write(&file, udp).unwrap();
        tree.send(&install(&ss), 44);
        tree.send(&install(&vless), 0);
        tree.send(&Request::remove(id).unwrap(), 0);
        fs::write(&file, blocked).unwrap();
        tree.send(&install(&vless), 44);
        fs::remove_file(file).unwrap();
        tree.empty();
    }
}

#[test]
fn vless_external_tcp_only_checks_firewall_pid_and_exclusive_managed_port() {
    let tree = Tree::new();
    let id = Uuid::new_v4();
    let port = PortRequest {
        id: Some(id),
        ..requested(9001)
    };
    let query = |ports: &[PortRequest]| {
        let req = preflight::inventory_with_vless(ssh_address(22), ports, 1024, &[9001]).unwrap();
        preflight::parse(tree.send(&req, 0).as_bytes(), 22, ports).unwrap()
    };
    fs::write(tree.0.join("other-udp"), []).unwrap();
    fs::write(
        tree.0.join("sockets"),
        "udp UNCONN 0 0 0.0.0.0:20000 0.0.0.0:*\n",
    )
    .unwrap();
    fs::write(
        tree.0.join("ufw-rules"),
        concat!(
            "Status: active\n9001/tcp ALLOW Anywhere\n9001/udp DENY Anywhere\n",
            "9002/tcp ALLOW Anywhere\n20000/tcp ALLOW Anywhere\n"
        ),
    )
    .unwrap();
    let report = query(&[port]);
    assert_eq!(report.ports[0].state, PortState::Free);
    assert_eq!(report.ports[0].firewall, Firewall::Allowed);
    assert_eq!(report.suggested[0].port, 20000);
    assert_eq!(report.suggested[0].firewall, Firewall::Allowed);
    let mixed = query(&[port, requested(9002)]);
    assert_eq!(mixed.ports[1].firewall, Firewall::Restricted);
    assert_eq!(mixed.suggested[0].port, 20001);
    let config = vless_config(9001);
    let image = binary();
    let install = || Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    fs::write(tree.0.join("occupied"), []).unwrap();
    assert_eq!(query(&[port]).ports[0].state, PortState::Tcp);
    tree.send(&install(), 43);
    fs::remove_file(tree.0.join("occupied")).unwrap();
    assert_eq!(tree.send(&install(), 0), "upload\ncreated\n");
    assert_eq!(tree.send(&install().verification(), 0), "unchanged\n");
    assert_eq!(query(&[port]).ports[0].state, PortState::Owned);
    assert_eq!(
        query(&[requested(9001)]).ports[0].state,
        PortState::Conflict
    );
    assert_eq!(tree.inspect(&[port]).ports[0].state, PortState::Unhealthy);
    for flag in ["stale-pid", "other-tcp", "extra-udp"] {
        fs::write(tree.0.join(flag), []).unwrap();
        tree.send(&install().verification(), 46);
        assert_eq!(query(&[port]).ports[0].state, PortState::Unhealthy);
        fs::remove_file(tree.0.join(flag)).unwrap();
    }
    tree.send(&Request::remove(id).unwrap(), 0);
    tree.empty();
    fs::write(
        tree.0.join("ufw-rules"),
        "Status: active\n9001/udp ALLOW Anywhere\n",
    )
    .unwrap();
    assert_eq!(query(&[port]).ports[0].firewall, Firewall::Restricted);
    tree.send(&install(), 44);
    tree.empty();
}

#[test]
fn local_snapshot_excludes_ssh_busy_and_proposed_ports_and_retains_no_lock() {
    let tree = Tree::new();
    let source = std::net::Ipv4Addr::new(100, 128, 0, 1);
    let mut requests = [20000, 20001, 20002, 20003, 20004].map(requested);
    requests[4].source = Some(source);
    fs::write(
        tree.0.join("sockets"),
        concat!(
            "tcp LISTEN 0 128 0.0.0.0:20001 0.0.0.0:*\n",
            "udp UNCONN 0 0 [::]:20002 [::]:*\n",
            "tcp LISTEN 0 128 *:20003 *:*\n",
            "udp UNCONN 0 0 *:20003 *:*\n",
            "udp ESTAB 0 0 127.0.0.1:20005 127.0.0.1:1234\n"
        ),
    )
    .unwrap();
    fs::write(tree.0.join("ufw-rules"), format!(
        "Status: active\n20004/tcp ALLOW {source}\n20004/udp ALLOW {source}/32\n20006 ALLOW Anywhere\n"
    )).unwrap();
    let report = tree.inspect(&requests);
    assert_eq!(report.os, Os::Ubuntu);
    assert!(report.x86_64 && report.systemd && report.root && report.space && report.paths);
    assert!(report.missing.is_empty() && !report.busy);
    assert_eq!(
        report.ports.iter().map(|p| p.state).collect::<Vec<_>>(),
        [
            PortState::Ssh,
            PortState::Tcp,
            PortState::Udp,
            PortState::TcpUdp,
            PortState::Free
        ]
    );
    assert_eq!(report.ports[3].firewall, Firewall::Restricted);
    assert_eq!(report.ports[4].firewall, Firewall::Allowed);
    assert_eq!(report.suggested[0].port, 20006);
    assert_eq!(report.suggested[0].firewall, Firewall::Allowed);
    let opt = fs::File::open(tree.0.join("opt")).unwrap();
    opt.try_lock().unwrap();
    let locked = tree.inspect(&requests);
    assert!(locked.busy && locked.suggested.is_empty());
    assert_eq!(locked.ports[4].state, PortState::Unknown);
    drop(opt);
    fs::write(tree.0.join("sockets"), "malformed").unwrap();
    assert!(tree.inspect(&requests).suggested.is_empty());
    tree.empty();
}

#[test]
fn identify_owned_or_modified_units_without_changing_them() {
    let tree = Tree::new();
    let image = binary();
    let id = Uuid::new_v4();
    let config = configuration(20001);
    let req = Request::install(id, ssh_address(22), 20001, &config, &image).unwrap();
    let owned = PortRequest {
        id: Some(id),
        ..requested(20001)
    };
    assert_eq!(tree.inspect(&[owned]).ports[0].state, PortState::Free);
    tree.send(&req, 0);
    let inspect = || tree.inspect(&[owned]).ports[0].state;
    assert_eq!(inspect(), PortState::Owned);
    fs::write(tree.0.join("stale-pid"), []).unwrap();
    assert_eq!(inspect(), PortState::Unhealthy);
    tree.send(&req, 46);
    fs::remove_file(tree.0.join("stale-pid")).unwrap();
    fs::write(tree.0.join("competing"), []).unwrap();
    assert_eq!(inspect(), PortState::Unhealthy);
    tree.send(&req, 46);
    fs::remove_file(tree.0.join("competing")).unwrap();
    fs::write(tree.0.join("no-dropins"), []).unwrap();
    assert_eq!(inspect(), PortState::Conflict);
    tree.send(&Request::remove(id).unwrap(), 42);
    fs::remove_file(tree.0.join("no-dropins")).unwrap();
    assert_eq!(
        tree.inspect(&[requested(20001)]).ports[0].state,
        PortState::Conflict
    );
    assert_eq!(tree.inspect(&[requested(9001)]).suggested[0].port, 20002);
    fs::write(tree.0.join("override"), []).unwrap();
    assert_eq!(inspect(), PortState::Conflict);
    fs::remove_file(tree.0.join("override")).unwrap();
    let flag = tree
        .0
        .join(format!("waymesh-relay-{}.service.started", id.simple()));
    fs::remove_file(&flag).unwrap();
    assert_eq!(inspect(), PortState::Unhealthy);
    assert!(!flag.exists());
    fs::write(flag, []).unwrap();
    assert_eq!(tree.send(&req, 0), "unchanged\n");
    tree.send(&Request::remove(id).unwrap(), 0);
    tree.empty();
}

#[test]
fn retry_recovers_each_phase_and_never_reuploads_a_published_relay() {
    let image = binary();
    let id = Uuid::new_v4();
    let config = configuration(9001);
    let other = configuration(9001);
    let make = || Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    let verify = make().verification();
    assert!(verify.binary.is_empty() && verify.config.is_empty());
    let req = make();
    let changed = Request::install(id, ssh_address(22), 9001, &other, &image).unwrap();
    let check = [PortRequest {
        id: Some(id),
        ..requested(9001)
    }];
    use PortState::{Free, Incomplete, Owned};
    for (boundary, state, response) in [
        ("echo upload", Free, "upload\ncreated\n"),
        (
            r#"head -c "$size" > "$stage/relay" || exit 45"#,
            Free,
            "upload\ncreated\n",
        ),
        (r#"chmod 0644 "$stage/$unit""#, Free, "upload\ncreated\n"),
        ("published=1", Incomplete, "resumed\n"),
        ("linked=1", Incomplete, "resumed\n"),
        ("enabled=1", Incomplete, "resumed\n"),
        (
            "systemctl daemon-reload || exit 46",
            Incomplete,
            "resumed\n",
        ),
        (
            r#"systemctl start "$unit" || exit 46"#,
            Incomplete,
            "unchanged\n",
        ),
        (
            "trap - EXIT HUP INT TERM\nrm -- \"$dir/pending\" || exit 47",
            Owned,
            "unchanged\n",
        ),
    ] {
        let tree = Tree::new();
        tree.send(&verify, 42);
        assert_eq!(tree.interrupt(&req, boundary), "upload\n");
        assert_eq!(tree.inspect(&check).ports[0].state, state, "{boundary}");
        if state != Owned {
            tree.send(&verify, 42);
        }
        tree.send(&changed, 42);
        assert_eq!(tree.inspect(&check).ports[0].state, state, "{boundary}");
        assert_eq!(tree.send(&req, 0), response, "{boundary}");
        assert_eq!(tree.inspect(&check).ports[0].state, Owned);
        assert_eq!(tree.send(&verify, 0), "unchanged\n");
        tree.send(&Request::remove(id).unwrap(), 0);
        tree.send(&verify, 42);
        tree.empty();
    }
}

#[test]
fn interrupted_install_refuses_modified_files_foreign_links_and_new_listeners() {
    let tree = Tree::new();
    let id = Uuid::new_v4();
    let config = configuration(9001);
    let image = binary();
    let req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    tree.interrupt(&req, "published=1");
    let name = format!("waymesh-relay-{}", id.simple());
    let dir = tree.0.join("opt").join(&name);
    let link = tree
        .0
        .join("etc/systemd/system")
        .join(format!("{name}.service"));
    std::os::unix::fs::symlink(tree.0.join("fixture"), &link).unwrap();
    tree.send(&req, 42);
    tree.send(&Request::remove(id).unwrap(), 42);
    assert!(link.is_symlink());
    fs::remove_file(link).unwrap();
    fs::write(tree.0.join("occupied"), []).unwrap();
    tree.send(&req, 43);
    fs::remove_file(tree.0.join("occupied")).unwrap();
    let pending = dir.join("pending");
    let original = fs::read(&pending).unwrap();
    fs::write(&pending, "foreign").unwrap();
    tree.send(&req, 42);
    tree.send(&Request::remove(id).unwrap(), 42);
    assert_eq!(fs::read(&pending).unwrap(), b"foreign");
    fs::write(&pending, original).unwrap();
    assert_eq!(tree.send(&req, 0), "resumed\n");
    tree.send(&Request::remove(id).unwrap(), 0);
    tree.empty();
}

#[test]
fn interrupted_removal_only_continues_on_explicit_retry_for_identical_files() {
    let id = Uuid::new_v4();
    let config = configuration(9001);
    let image = binary();
    let req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    let remove = Request::remove(id).unwrap();
    for boundary in [
        r#"if present "$boot"; then our_link "$boot" && rm -- "$boot" || return 1; fi"#,
        r#"if present "$link"; then our_link "$link" && rm -- "$link" || return 1; fi"#,
        r#"for file in "${remaining[@]}"; do rm -- "$dir/$file" || return 1;"#,
        r#"rmdir -- "$dir" || return 1"#,
    ] {
        let tree = Tree::new();
        tree.send(&req, 0);
        tree.interrupt(&remove, boundary);
        tree.send(&req, 42);
        let dir = tree.0.join(format!("opt/waymesh-relay-{}", id.simple()));
        if dir.exists() {
            let foreign = dir.join("foreign");
            fs::write(&foreign, "keep").unwrap();
            tree.send(&remove, 47);
            assert_eq!(fs::read(&foreign).unwrap(), b"keep");
            fs::remove_file(foreign).unwrap();
        }
        assert_eq!(tree.send(&remove, 0), "unchanged\n");
        tree.empty();
    }
}

#[test]
fn hard_kill_mid_upload_only_discards_a_verified_prefix() {
    let tree = Tree::new();
    let id = Uuid::new_v4();
    let image = binary();
    let config = configuration(9001);
    let req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    tree.interrupt(&req, r#"head -c "$size" > "$stage/relay" || exit 45"#);
    let stage = fs::read_dir(tree.0.join("opt"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let file = stage.join("relay");
    fs::write(&file, "foreign").unwrap();
    tree.send(&req, 42);
    tree.send(&Request::remove(id).unwrap(), 42);
    assert_eq!(fs::read(&file).unwrap(), b"foreign");
    fs::write(&file, &image[..10]).unwrap();
    assert_eq!(tree.send(&req, 0), "upload\ncreated\n");
    assert!(!stage.exists());
    tree.send(&Request::remove(id).unwrap(), 0);
    tree.empty();
}

#[test]
fn refuse_unsupported_systems_missing_tools_and_unsafe_paths() {
    let tree = Tree::new();
    let image = binary();
    let id = Uuid::new_v4();
    let config = configuration(9001);
    let req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    let inspect = || tree.inspect(&[requested(9001)]);
    for (flag, code) in [
        ("no-root", 40),
        ("wrong-arch", 40),
        ("no-manager", 40),
        ("low-disk", 49),
        ("missing-flock", 40),
        ("missing-cmp", 40),
    ] {
        let path = tree.0.join(flag);
        fs::write(&path, []).unwrap();
        let check = inspect();
        match flag {
            "no-root" => assert!(!check.root && check.suggested.is_empty()),
            "wrong-arch" => assert!(!check.x86_64),
            "no-manager" => assert!(!check.systemd),
            "low-disk" => assert!(!check.space),
            "missing-flock" => {
                assert_eq!(check.packages, ["util-linux"]);
                assert_eq!(check.ports[0].state, PortState::Unknown);
            }
            "missing-cmp" => assert_eq!(check.packages, ["diffutils"]),
            _ => unreachable!(),
        }
        tree.send(&req, code);
        tree.empty();
        fs::remove_file(path).unwrap();
    }
    let opt = tree.0.join("opt");
    let handle = fs::File::open(&opt).unwrap();
    handle.try_lock().unwrap();
    tree.send(&req, 41);
    drop(handle);
    let dir = opt.join(format!("waymesh-relay-{}", id.simple()));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("port"), "9001\n").unwrap();
    let owned = PortRequest {
        id: Some(id),
        ..requested(9001)
    };
    assert_eq!(tree.inspect(&[owned]).ports[0].state, PortState::Conflict);
    tree.send(&req, 42);
    tree.send(&Request::remove(id).unwrap(), 42);
    assert_eq!(fs::read_to_string(dir.join("port")).unwrap(), "9001\n");
    fs::remove_file(dir.join("port")).unwrap();
    fs::remove_dir(&dir).unwrap();
    fs::remove_dir(&opt).unwrap();
    std::os::unix::fs::symlink(tree.0.join("run"), &opt).unwrap();
    assert!(!inspect().paths);
    tree.send(&req, 40);
    fs::remove_file(&opt).unwrap();
    fs::create_dir(&opt).unwrap();
    for release in [
        "ID=ubuntu\nVERSION_ID=24.03\n",
        "ID=debian\nVERSION_ID=11\n",
        "ID=other\nVERSION_ID=99\n",
        "ID=ubuntu\nVERSION_ID=$(touch altered)\n",
    ] {
        fs::write(tree.0.join("etc/os-release"), release).unwrap();
        assert_eq!(inspect().os, Os::Unsupported);
        tree.send(&req, 40);
        assert!(!tree.0.join("altered").exists());
    }
    fs::write(tree.0.join("etc/os-release"), "ID=debian\nVERSION_ID=12\n").unwrap();
    assert_eq!(inspect().os, Os::Debian);
    tree.empty();
}

#[test]
fn deny_partial_or_ambiguous_firewall_and_recheck_after_inspection() {
    let tree = Tree::new();
    let image = binary();
    let id = Uuid::new_v4();
    let config = configuration(9001);
    let req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    let rules = tree.0.join("ufw-rules");
    for (ufw, state) in [
        ("Unexpected output", Firewall::Unknown),
        (
            "Status: active\n9001/udp ALLOW Anywhere",
            Firewall::Restricted,
        ),
        (
            "Status: active\n9001/tcp DENY Anywhere\n9001 ALLOW Anywhere",
            Firewall::Restricted,
        ),
        (
            "Status: active\n9001/tcp ALLOW Anywhere\n9001/udp REJECT Anywhere",
            Firewall::Restricted,
        ),
    ] {
        fs::write(&rules, ufw).unwrap();
        assert_eq!(tree.inspect(&[requested(9001)]).ports[0].firewall, state);
        tree.send(&req, 44);
        tree.empty();
    }
    fs::write(&rules, "Status: active\n9001 ALLOW Anywhere # test").unwrap();
    assert_eq!(
        tree.inspect(&[requested(9001)]).ports[0].firewall,
        Firewall::Allowed
    );
    fs::write(tree.0.join("sockets"), "udp UNCONN 0 0 *:9001 *:*\n").unwrap();
    tree.send(&req, 43);
    tree.empty();
}

#[test]
fn apt_archive_guard_rejects_upgrades_partial_packages_and_unapproved_services() {
    use std::os::unix::fs::PermissionsExt;
    let tree = Tree::new();
    fs::write(tree.0.join("missing-ss"), []).unwrap();
    tree.send(
        &preflight::packages(&["iproute2", "grep"], true).unwrap(),
        0,
    );
    let guard = fs::read_to_string(tree.0.join("guard")).unwrap();
    for (name, body) in [
        ("dpkg-deb", r#"printf '%s\n' "$2""#),
        (
            "dpkg-query",
            r#"
            [ "$2" = '--showformat=${db:Status-Status}' ] || exit 2
            case "$STATE" in absent) exit 1 ;; broken) exit 2 ;; esac
            printf '%s' "$STATE"
        "#,
        ),
    ] {
        let path = tree.0.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    for (name, state, ok) in [
        ("iproute2", "absent", true),
        ("iproute2", "config-files", true),
        ("iproute2", "not-installed", true),
        ("iproute2", "installed", false),
        ("iproute2", "half-installed", false),
        ("iproute2", "broken", false),
        ("libmnl0", "absent", true),
        ("grep", "absent", false),
        ("findutils", "absent", false),
        ("openssh-server", "absent", false),
    ] {
        let result = Command::new("/bin/sh")
            .env_clear()
            .env("PATH", &tree.0)
            .env("STATE", state)
            .args(["-c", &format!("{} <<EOF\n{name}\nEOF\n", guard.trim())])
            .status()
            .unwrap();
        assert_eq!(result.success(), ok, "{name} {state}");
    }
}

#[test]
fn missing_tools_prevent_installation_and_apt_requires_separate_approval() {
    let tree = Tree::new();
    let inspect = || tree.inspect(&[requested(9001)]);
    fs::write(tree.0.join("missing-ss"), []).unwrap();
    let before = inspect();
    assert_eq!(before.missing, ["ss"]);
    assert_eq!(before.packages, ["iproute2"]);
    assert!(!before.indexes && before.apt && before.suggested.is_empty());
    assert_eq!(before.ports[0].state, PortState::Unknown);
    let image = binary();
    let config = configuration(9001);
    let req = Request::install(Uuid::new_v4(), ssh_address(22), 9001, &config, &image).unwrap();
    tree.send(&req, 40);
    tree.empty();
    let without_update = preflight::packages(&["iproute2"], false).unwrap();
    tree.send(&without_update, 48);
    assert!(!inspect().indexes);
    let with_update = preflight::packages(&["iproute2"], true).unwrap();
    for (flag, code) in [("apt-lock", 41), ("unfinished", 48)] {
        fs::write(tree.0.join(flag), []).unwrap();
        tree.send(&with_update, code);
        fs::remove_file(tree.0.join(flag)).unwrap();
    }
    fs::create_dir_all(tree.0.join("etc/apt/sources.list.d")).unwrap();
    let list = tree.0.join("etc/apt/sources.list.d/test.sources");
    fs::write(&list, "Trusted: yes\n").unwrap();
    tree.send(&with_update, 48);
    fs::remove_file(list).unwrap();
    assert!(!inspect().indexes);
    for change in [
        "Inst ssh (1 Debian)",
        "Inst grep [1] (2 Debian)",
        "Remv ssh",
        "Conf ssh (1 Debian)",
    ] {
        fs::write(tree.0.join("plan"), change).unwrap();
        tree.send(&with_update, 48);
    }
    assert!(!tree.0.join("apt-install").exists());
    fs::remove_file(tree.0.join("plan")).unwrap();
    fs::write(tree.0.join("partial"), []).unwrap();
    tree.send(&without_update, 48);
    fs::remove_file(tree.0.join("partial")).unwrap();
    assert!(inspect().indexes);
    assert_eq!(tree.send(&without_update, 0), "installed\n");
    assert!(inspect().missing.is_empty());
    fs::remove_file(tree.0.join("apt-install")).unwrap();
    tree.send(&with_update, 0);
    assert!(!tree.0.join("apt-install").exists());
    tree.empty();
}

#[test]
fn narrow_ufw_rule_only_authorizes_the_matching_dedicated_exit() {
    let tree = Tree::new();
    let image = binary();
    let id = Uuid::new_v4();
    let address = ssh_address(22);
    let a = std::net::Ipv4Addr::new(100, 128, 0, 1);
    let b = std::net::Ipv4Addr::new(100, 63, 0, 1);
    let exit = Endpoint::generate(b, 9001).unwrap();
    let entry = Endpoint::generate(a, 9002).unwrap();
    let config = exit.exit_config_json(a).unwrap();
    let request = Request::install(id, address, 9001, &config, &image).unwrap();
    let rules = tree.0.join("ufw-rules");
    for udp in ["", "Anywhere (v6)", "100.128.0.10", "100.128.0.1/24"] {
        fs::write(
            &rules,
            format!("Status: active\n9001/tcp ALLOW {a}\n9001/udp ALLOW {udp}\n"),
        )
        .unwrap();
        tree.send(&request, 44);
        tree.empty();
    }
    fs::write(
        &rules,
        format!("Status: active\n9001/tcp ALLOW {a}\n9001/udp ALLOW {a}/32\n"),
    )
    .unwrap();
    let direct = exit.config_json().unwrap();
    let other = exit.entry_config_json(&entry).unwrap();
    for file in [&direct, &other] {
        tree.send(
            &Request::install(id, address, 9001, file, &image).unwrap(),
            44,
        );
    }
    assert_eq!(tree.send(&request, 0), "upload\ncreated\n");
    for file in [&direct, &other] {
        tree.send(
            &Request::install(id, address, 9001, file, &image).unwrap(),
            42,
        );
    }
    assert_eq!(tree.send(&request, 0), "unchanged\n");
    tree.send(&Request::remove(id).unwrap(), 0);
    tree.empty();
}

#[test]
fn each_method_uses_a_separate_service_and_retries_identically() {
    let tree = Tree::new();
    let image = binary();
    let mut ids = Vec::new();
    for (port, method) in (9001..).zip(Method::ALL) {
        let id = Uuid::new_v4();
        let mut endpoint =
            Endpoint::generate_with_method(std::net::Ipv4Addr::LOCALHOST, port, method).unwrap();
        let config = endpoint.config_json().unwrap();
        let request = Request::install(id, ssh_address(22), port, &config, &image).unwrap();
        assert_eq!(tree.send(&request, 0), "upload\ncreated\n");
        assert_eq!(tree.send(&request, 0), "unchanged\n");
        if method == Method::Aes256Gcm {
            endpoint.method = Method::ChaCha20Poly1305;
            let changed = endpoint.config_json().unwrap();
            tree.send(
                &Request::install(id, ssh_address(22), port, &changed, &image).unwrap(),
                42,
            );
            assert_eq!(tree.send(&request, 0), "unchanged\n");
        }
        ids.push(id);
    }
    for id in ids {
        tree.send(&Request::remove(id).unwrap(), 0);
    }
    tree.empty();
}

#[test]
fn separate_ports_preserve_existing_services_and_detect_drift() {
    let tree = Tree::new();
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let dir = tree.0.join(format!("opt/waymesh-relay-{}", first.simple()));
    let image = binary();
    let config = configuration(9001);
    let req = Request::install(first, ssh_address(22), 9001, &config, &image).unwrap();
    assert_eq!(tree.send(&req, 0), "upload\ncreated\n");
    assert_eq!(tree.send(&req, 0), "unchanged\n");
    tree.send(
        &Request::install(first, ssh_address(22), 9001, &configuration(9001), &image).unwrap(),
        42,
    );
    tree.send(
        &Request::install(second, ssh_address(22), 9001, &config, &image).unwrap(),
        43,
    );
    tree.send(&Request::remove(second).unwrap(), 0);
    assert!(fs::read(dir.join("config.json")).unwrap() == req.config);
    tree.send(
        &Request::install(second, ssh_address(22), 9002, &configuration(9002), &image).unwrap(),
        0,
    );
    tree.send(&Request::remove(second).unwrap(), 0);
    let remove = Request::remove(first).unwrap();
    for path in [tree.0.join("override"), dir.join("foreign")] {
        fs::write(&path, []).unwrap();
        tree.send(&remove, 42);
        fs::remove_file(path).unwrap();
    }
    fs::write(dir.join("owner"), "foreign").unwrap();
    tree.send(&remove, 42);
    fs::write(
        dir.join("owner"),
        format!("waymesh-v1 {}\n", first.simple()),
    )
    .unwrap();
    fs::write(dir.join("relay"), "modified").unwrap();
    tree.send(&remove, 42);
    fs::write(dir.join("relay"), &image).unwrap();
    tree.send(&remove, 0);
    tree.send(&remove, 0);
    tree.empty();
}

#[test]
fn refuses_conflicts_and_rolls_back_partial_installs() {
    let tree = Tree::new();
    let id = Uuid::new_v4();
    let config = configuration(9001);
    let image = binary();
    let mut req = Request::install(id, ssh_address(22), 9001, &config, &image).unwrap();
    let path = tree.0.join(format!("opt/waymesh-relay-{}", id.simple()));
    std::os::unix::fs::symlink(tree.0.join("fixture"), &path).unwrap();
    tree.send(&req, 42);
    fs::remove_file(path).unwrap();
    for (flag, status) in [("occupied", 43), ("blocked", 44), ("fail", 46)] {
        let path = tree.0.join(flag);
        fs::write(&path, []).unwrap();
        tree.send(&req, status);
        fs::remove_file(path).unwrap();
        tree.empty();
    }
    req.config = &[];
    tree.send(&req, 45);
    tree.empty();
    fs::write(tree.0.join("etc/os-release"), "ID=debian\nVERSION_ID=11\n").unwrap();
    tree.send(&req, 40);
    tree.empty();
}
