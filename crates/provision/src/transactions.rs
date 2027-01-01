//! Exercise the real shell transaction with all paths confined to a fresh tree.
//! No relay, init process, firewall or listener is started.
use super::{
    Request, Uuid,
    tests::{binary, configuration},
};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};
use waymesh_link::{Endpoint, Method};

struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("waymesh-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        for subdir in [
            "opt",
            "etc/systemd/system/multi-user.target.wants",
            "run/systemd/system",
        ] {
            fs::create_dir_all(path.join(subdir)).unwrap();
        }
        fs::write(path.join("fixture"), []).unwrap();
        fs::write(
            path.join("etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
        )
        .unwrap();
        Self(path)
    }

    fn send(&self, req: &Request<'_>, code: i32) -> String {
        let script = include_str!("install.sh").replace("\r\n", "\n");
        assert_eq!(script.matches("\nroot=\n").count(), 1);
        let script = script
            .replace(
                "\nroot=\n",
                &format!("\n{}\n", include_str!("mock.sh").replace("\r\n", "\n")),
            )
            .replace("$EUID == 0", "1 == 1");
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
}

impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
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
        let request = Request::install(id, 22, port, &config, &image).unwrap();
        assert_eq!(tree.send(&request, 0), "created\n");
        assert_eq!(tree.send(&request, 0), "unchanged\n");
        if method == Method::Aes256Gcm {
            endpoint.method = Method::ChaCha20Poly1305;
            let changed = endpoint.config_json().unwrap();
            tree.send(
                &Request::install(id, 22, port, &changed, &image).unwrap(),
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
    let req = Request::install(first, 22, 9001, &config, &image).unwrap();
    assert_eq!(tree.send(&req, 0), "created\n");
    assert_eq!(tree.send(&req, 0), "unchanged\n");
    tree.send(
        &Request::install(first, 22, 9001, &configuration(9001), &image).unwrap(),
        42,
    );
    tree.send(
        &Request::install(second, 22, 9001, &config, &image).unwrap(),
        43,
    );
    tree.send(&Request::remove(second).unwrap(), 0);
    assert!(fs::read(dir.join("config.json")).unwrap() == req.config);
    tree.send(
        &Request::install(second, 22, 9002, &configuration(9002), &image).unwrap(),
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
    let mut req = Request::install(id, 22, 9001, &config, &image).unwrap();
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
