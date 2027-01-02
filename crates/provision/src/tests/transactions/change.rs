use super::{
    Endpoint, Method, Protocol, Request, Tree, Uuid, binary, configuration, engine_config, fs,
    requested, ssh_address, vless_config,
};
use crate::{PortState, change::Change};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

struct Fixture {
    tree: Tree,
    id: Uuid,
    change: Uuid,
    old: SecretString,
    new: SecretString,
    image: Vec<u8>,
}

impl Fixture {
    fn new(port: u16) -> Self {
        let fixture = Self {
            tree: Tree::new(),
            id: Uuid::new_v4(),
            change: Uuid::new_v4(),
            old: configuration(9001),
            new: configuration(port),
            image: binary(),
        };
        fixture.tree.send(&fixture.install(9001, &fixture.old), 0);
        fixture
    }

    fn install<'a>(&'a self, port: u16, config: &'a SecretString) -> Request<'a> {
        Request::install(self.id, ssh_address(22), port, config, &self.image).unwrap()
    }

    fn change(&self) -> Change<'_> {
        Change {
            installation_id: self.id,
            change_id: self.change,
            previous: &self.old,
            replacement: &self.new,
            binary: &self.image,
        }
    }

    fn run(&self, decision: &[u8], code: i32, boundary: Option<&str>) -> String {
        let mut req = self.change().request(ssh_address(22), false).unwrap();
        let input = Zeroizing::new([req.config, decision].concat());
        req.config = &input;
        if let Some(boundary) = boundary {
            self.tree.interrupt(&req, boundary)
        } else {
            self.tree.send(&req, code)
        }
    }

    fn reconcile(&self) -> Request<'_> {
        let request = self.change().request(ssh_address(22), true).unwrap();
        assert!(request.config.is_empty() && request.binary.is_empty());
        request
    }

    fn verify(&self, port: u16, config: &SecretString) {
        let req = self.install(port, config);
        assert_eq!(self.tree.send(&req, 0), "unchanged\n");
        assert_eq!(self.tree.send(&req.verification(), 0), "unchanged\n");
        let opt = self.tree.0.join("opt");
        assert_eq!(fs::read_dir(opt).unwrap().count(), 1);
        let unit = format!("waymesh-relay-{}.service.started", self.id.simple());
        let hash = fs::read_to_string(self.tree.0.join(unit)).unwrap();
        if self.tree.0.join("restarts").exists() {
            assert!(
                hash.trim() == format!("{:x}", Sha256::digest(config.expose_secret().as_bytes()))
            );
        }
    }

    fn remove(&self) {
        self.tree.send(&Request::remove(self.id).unwrap(), 0);
        self.tree.empty();
    }
}

#[test]
fn direct_conversion_rotation_and_interrupted_trial_restore_the_exact_transport() {
    let mut f = Fixture::new(9001);
    f.new = vless_config(9001);
    let rules = f.tree.0.join("ufw-rules");
    fs::write(
        &rules,
        "Status: active\n9001/tcp ALLOW Anywhere\n9002/tcp ALLOW Anywhere\n",
    )
    .unwrap();
    f.run(b"commit\n", 97, Some("echo trial"));
    assert_eq!(f.tree.send(&f.reconcile(), 0), "reverted\n");
    // The local SS service is restored, but the firewall still lacks UDP.
    f.tree.send(&f.install(9001, &f.old).verification(), 44);
    f.change = Uuid::new_v4();
    assert_eq!(f.run(b"commit\n", 0, None), "upload\ntrial\ncommitted\n");
    f.verify(9001, &f.new);
    f.old = f.new;
    f.change = Uuid::new_v4();
    f.new = vless_config(9002);
    fs::write(f.tree.0.join("other-udp"), []).unwrap();
    assert_eq!(f.run(b"stop\n", 0, None), "upload\ntrial\nreverted\n");
    f.verify(9001, &f.old);
    f.change = Uuid::new_v4();
    assert_eq!(f.run(b"commit\n", 0, None), "upload\ntrial\ncommitted\n");
    f.verify(9002, &f.new);
    f.old = f.new;
    f.change = Uuid::new_v4();
    f.new = configuration(9002);
    assert_eq!(f.run(b"commit\n", 43, None), "refused\n");
    fs::remove_file(f.tree.0.join("other-udp")).unwrap();
    assert_eq!(f.run(b"commit\n", 44, None), "refused\n");
    fs::remove_file(rules).unwrap();
    assert_eq!(f.run(b"commit\n", 0, None), "upload\ntrial\ncommitted\n");
    f.verify(9002, &f.new);
    f.remove();
}

#[test]
fn same_port_switch_checks_new_socket_then_recovers_the_exact_old_listener() {
    let mut f = Fixture::new(9001);
    for (new, required, conflict) in [
        (engine_config(Protocol::Trojan, 9001), "tcp", None),
        (
            engine_config(Protocol::Tuic, 9001),
            "udp",
            Some("other-udp"),
        ),
        (engine_config(Protocol::Wireguard, 9001), "udp", None),
        (
            engine_config(Protocol::Vmess, 9001),
            "tcp",
            Some("other-tcp"),
        ),
        (
            engine_config(Protocol::Hysteria2, 9001),
            "udp",
            Some("other-udp"),
        ),
        (configuration(9001), "tcp", Some("other-tcp")),
    ] {
        f.change = Uuid::new_v4();
        f.new = new;
        if let Some(flag) = conflict {
            fs::write(f.tree.0.join(flag), []).unwrap();
            assert_eq!(f.run(b"commit\n", 43, None), "refused\n");
            fs::remove_file(f.tree.0.join(flag)).unwrap();
        }
        let other = if required == "tcp" { "udp" } else { "tcp" };
        let rules = f.tree.0.join("ufw-rules");
        fs::write(
            &rules,
            format!("Status: active\n9001/{other} ALLOW Anywhere\n"),
        )
        .unwrap();
        assert_eq!(f.run(b"commit\n", 44, None), "refused\n");
        fs::remove_file(rules).unwrap();
        f.verify(9001, &f.old);
        f.run(b"commit\n", 97, Some("echo trial"));
        assert_eq!(f.tree.send(&f.reconcile(), 0), "reverted\n");
        f.verify(9001, &f.old);
        f.change = Uuid::new_v4();
        assert_eq!(f.run(b"commit\n", 0, None), "upload\ntrial\ncommitted\n");
        assert_eq!(f.tree.send(&f.reconcile(), 0), "committed\n");
        f.verify(9001, &f.new);
        std::mem::swap(&mut f.old, &mut f.new);
    }
    f.remove();
}

#[test]
fn same_port_rotation_restarts_the_same_unit_and_retries_the_new_install() {
    let f = Fixture::new(9001);
    assert_eq!(f.run(b"commit\n", 0, None), "upload\ntrial\ncommitted\n");
    f.verify(9001, &f.new);
    assert_eq!(
        fs::read_to_string(f.tree.0.join("restarts")).unwrap(),
        "9001\n"
    );
    f.tree.send(&f.install(9001, &f.old), 42);
    assert_eq!(f.tree.send(&f.reconcile(), 0), "committed\n");
    f.remove();
}

#[test]
fn failure_eof_and_unexpected_decisions_restore_the_previous_key_and_port() {
    for decision in [b"stop\n".as_slice(), b"", b"commit", b"unexpected\n"] {
        let f = Fixture::new(if decision.is_empty() { 9001 } else { 9002 });
        assert_eq!(f.run(decision, 0, None), "upload\ntrial\nreverted\n");
        f.verify(9001, &f.old);
        assert_eq!(f.tree.send(&f.reconcile(), 0), "reverted\n");
        f.remove();
    }
    let f = Fixture::new(9002);
    fs::write(f.tree.0.join("fail-once"), []).unwrap();
    assert_eq!(f.run(b"commit\n", 46, None), "upload\nrefused\n");
    assert_eq!(
        fs::read_to_string(f.tree.0.join("restarts")).unwrap(),
        "9002\n9001\n"
    );
    f.verify(9001, &f.old);
    f.remove();
}

#[test]
fn reject_busy_ports_wrong_owners_and_changed_binary_before_upload() {
    let f = Fixture::new(9002);
    for (flag, code) in [
        ("low-disk", 49),
        ("blocked", 44),
        ("occupied", 43),
        ("stale-pid", 46),
        ("competing", 46),
        ("override", 42),
    ] {
        let path = f.tree.0.join(flag);
        fs::write(&path, []).unwrap();
        assert_eq!(f.run(b"commit\n", code, None), "refused\n");
        fs::remove_file(path).unwrap();
    }
    let different = configuration(9001);
    let mut image = binary();
    image[63] = 1;
    for change in [
        Change {
            previous: &different,
            ..f.change()
        },
        Change {
            binary: &image,
            ..f.change()
        },
        Change {
            installation_id: Uuid::new_v4(),
            ..f.change()
        },
    ] {
        let req = change.request(ssh_address(22), false).unwrap();
        assert_eq!(f.tree.send(&req, 42), "refused\n");
    }
    let another = Uuid::new_v4();
    let service = Request::install(another, ssh_address(22), 9002, &f.new, &f.image).unwrap();
    f.tree.send(&service, 0);
    assert_eq!(f.run(b"commit\n", 43, None), "refused\n");
    f.tree.send(&Request::remove(another).unwrap(), 0);
    let mut short = f.change().request(ssh_address(22), false).unwrap();
    short.config = &short.config[..5];
    assert_eq!(f.tree.send(&short, 45), "upload\nrefused\n");
    assert!(!f.tree.0.join("restarts").exists());
    f.verify(9001, &f.old);
    f.remove();
}

#[test]
fn hard_interruptions_resolve_only_the_matching_change_and_reserve_both_ports() {
    for (boundary, committed) in [
        ("trap rollback EXIT", false),
        (r#"cat "$dir/$file" > "$journal/old-$file""#, false),
        ("advance trial || exit 47", false),
        (r#"mv -T -- "$journal/new-$file" "$dir/$file""#, false),
        ("echo trial", false),
        (
            r#"mv -T -- "$journal/old-$file" "$dir/$file" || return 1"#,
            false,
        ),
        ("advance commit || exit 47", true),
        (
            r#"rm -f -- "$journal/old-$file" "$journal/new-$file" || return 1"#,
            true,
        ),
    ] {
        let mut f = Fixture::new(9002);
        f.new =
            Endpoint::generate_with_method(std::net::Ipv4Addr::LOCALHOST, 9002, Method::Aes128Gcm)
                .unwrap()
                .config_json()
                .unwrap();
        f.run(
            if committed { b"commit\n" } else { b"stop\n" },
            97,
            Some(boundary),
        );
        f.tree.send(&f.install(9001, &f.old), 42);
        f.tree.send(&f.install(9002, &f.new), 42);
        f.tree.send(&Request::remove(f.id).unwrap(), 42);
        let snapshot = f.tree.inspect(&[requested(9001), requested(9002)]);
        assert!(
            snapshot
                .ports
                .iter()
                .all(|p| p.state == PortState::Conflict)
        );
        let other = Change {
            change_id: Uuid::new_v4(),
            ..f.change()
        };
        f.tree
            .send(&other.request(ssh_address(22), true).unwrap(), 47);
        for _ in 0..2 {
            let reply = f.tree.send(&f.reconcile(), 0);
            assert_eq!(
                reply,
                if committed {
                    "committed\n"
                } else {
                    "reverted\n"
                }
            );
        }
        if committed {
            f.verify(9002, &f.new);
        } else {
            f.verify(9001, &f.old);
        }
        f.remove();
    }
}

#[test]
fn failed_rollback_and_unrecognized_journal_require_explicit_recovery() {
    let f = Fixture::new(9001);
    fs::write(f.tree.0.join("fail"), []).unwrap();
    f.run(b"stop\n", 47, None);
    fs::remove_file(f.tree.0.join("fail")).unwrap();
    let journal = fs::read_dir(f.tree.0.join("opt"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().ends_with(".trial"))
        .unwrap()
        .path();
    let foreign = journal.join("foreign");
    fs::write(&foreign, "keep").unwrap();
    f.tree.send(&f.reconcile(), 47);
    assert_eq!(fs::read(&foreign).unwrap(), b"keep");
    fs::remove_file(foreign).unwrap();
    assert_eq!(f.tree.send(&f.reconcile(), 0), "reverted\n");
    f.verify(9001, &f.old);
    f.remove();
}
