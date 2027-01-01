use super::*;
use russh::keys::ssh_key::public::Ed25519PublicKey;

fn public(n: u8) -> String {
    let key = ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key();
    PublicKey::from(Ed25519PublicKey(key.to_bytes()))
        .to_openssh()
        .unwrap()
}

#[test]
fn parsed_public_keys_only_without_comments_or_options_on_the_wire() {
    let key = public(1);
    let req = key_request(&format!("{key} owner@test\r\n")).unwrap();
    assert_eq!(req.header.as_str(), format!("{key}\n"));
    assert!(!ssh::command(req.script).contains(&key));
    assert_eq!(ssh::command(access_request().script), "exec /usr/bin/id -u");
    for invalid in [
        "".to_owned(),
        "-----BEGIN OPENSSH PRIVATE KEY-----".to_owned(),
        format!("{key} -----BEGIN OPENSSH PRIVATE KEY-----"),
        format!("{key}\n{key}"),
        format!("{key} {key}"),
        format!("{key} $(echo unsafe)"),
        format!("no-pty {key}"),
        format!("{key}\0"),
        format!("{key}="),
        format!("{key}\r"),
        key.replace("ssh-ed25519", "ssh-rsa"),
        key.replace("AAAAC3", "BAAAC3"),
        PublicKey::from(Ed25519PublicKey([0; 32]))
            .to_openssh()
            .unwrap(),
    ] {
        assert!(matches!(key_request(&invalid), Err(Error::PublicKey)));
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs::{self, Permissions},
        io::Write,
        os::unix::fs::{MetadataExt, PermissionsExt, symlink},
        path::{Path, PathBuf},
        process::{Command, Stdio},
    };

    const POLICY: &str = "usedns no
strictmodes yes
pubkeyauthentication yes
permitrootlogin without-password
authenticationmethods any
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
authorizedkeyscommand none
trustedusercakeys none
revokedkeys none
forcecommand none
chrootdirectory none
pubkeyacceptedalgorithms ecdsa-sha2-nistp256,ssh-ed25519
";

    struct Home(PathBuf);

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    impl Home {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("owner-key-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            mode(&path, 0o700);
            fs::write(path.join("policy"), POLICY).unwrap();
            fs::write(
                path.join("sshd"),
                "#!/bin/sh\n[ \"$*\" = '-T -C user=root,addr=192.0.2.3,host=192.0.2.3,laddr=192.0.2.5,lport=22' ] || exit 1\nexec /bin/cat policy\n",
            ).unwrap();
            mode(&path.join("sshd"), 0o700);
            Self(path)
        }

        fn run(&self, n: u8, code: i32) -> String {
            self.inject(n, code, "os.fsync(fd)")
        }

        fn inject(&self, n: u8, code: i32, boundary: &str) -> String {
            let req = key_request(&public(n)).unwrap();
            // Always substitute the temporary home, effective uid and policy
            // provider before starting the real isolated command.
            let script = ssh::command(req.script)
                .replace(r#"HOME = "/root""#, "HOME = os.getcwd()")
                .replace("OWNER = 0", "OWNER = os.geteuid()")
                .replace(
                    "pwd.getpwuid(OWNER).pw_dir == HOME",
                    "os.path.isfile(\"policy\")",
                )
                .replace("/usr/sbin/sshd", "./sshd")
                .replace("os.fsync(fd)", boundary);
            assert!(!script.contains("/root") && !script.contains("/usr/sbin/sshd"));
            let mut child = Command::new("/bin/sh")
                .args(["-c", &script])
                .current_dir(&self.0)
                .env_clear()
                .env("SSH_CONNECTION", "192.0.2.3 50000 192.0.2.5 22")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let _ = child.stdin.take().unwrap().write_all(req.header.as_bytes());
            let result = child.wait_with_output().unwrap();
            assert_eq!(result.status.code(), Some(code));
            assert!(result.stderr.is_empty());
            String::from_utf8(result.stdout).unwrap()
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn creates_private_files_and_retries_preserve_bytes_even_after_interruption() {
        let home = Home::new();
        let folder = home.0.join(".ssh");
        let file = folder.join("authorized_keys");
        assert_eq!(home.run(1, 0), "added\n");
        assert_eq!(folder.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            format!("{}\n", public(1))
        );
        let before = format!("# existing\n{} label", public(1));
        fs::write(&file, &before).unwrap();
        let inode = file.metadata().unwrap().ino();
        assert_eq!(home.run(1, 0), "unchanged\n");
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
        assert!(home.inject(2, 97, "os._exit(97)").is_empty());
        assert_eq!(home.run(2, 0), "unchanged\n");
        assert_eq!(file.metadata().unwrap().ino(), inode);
        assert_eq!(
            fs::read_to_string(file).unwrap(),
            format!("{before}\n{}\n", public(2))
        );
    }

    #[test]
    fn existing_keys_must_use_openssh_field_separators() {
        let home = Home::new();
        let file = home.0.join(".ssh/authorized_keys");
        assert_eq!(home.run(1, 0), "added\n");
        for separator in ["\x0b", "\x0c", "\t", " \t "] {
            let key = public(1).replace(' ', separator);
            let before = format!("\t# comment\n\t {key}\tkeep this\n");
            fs::write(&file, &before).unwrap();
            if separator.contains('\t') {
                assert_eq!(home.run(1, 0), "unchanged\n");
            } else {
                assert!(home.run(1, 50).is_empty());
                assert!(home.run(2, 50).is_empty());
            }
            assert_eq!(fs::read_to_string(&file).unwrap(), before);
        }
    }

    #[test]
    fn refuses_ambiguous_policy_before_creating_a_directory() {
        let home = Home::new();
        for (old, new) in [
            ("strictmodes yes", "strictmodes no"),
            ("without-password", "forced-commands-only"),
            (
                "authorizedkeyscommand none",
                "authorizedkeyscommand /bin/false",
            ),
            (
                "authorizedkeysfile .ssh/authorized_keys",
                "authorizedkeysfile /other",
            ),
            ("pubkeyauthentication yes", "pubkeyauthentication no"),
            ("ssh-ed25519", "ssh-rsa"),
            ("usedns no", "usedns yes"),
        ] {
            fs::write(home.0.join("policy"), POLICY.replace(old, new)).unwrap();
            assert!(home.run(1, 50).is_empty());
            assert!(!home.0.join(".ssh").exists());
        }
        fs::remove_file(home.0.join("sshd")).unwrap();
        assert!(home.run(1, 52).is_empty());
        assert!(!home.0.join(".ssh").exists());
    }

    #[test]
    fn refuses_links_permissions_options_invalid_lines_and_locked_files() {
        let home = Home::new();
        let folder = home.0.join(".ssh");
        let file = folder.join("authorized_keys");
        let second = folder.join("authorized_keys2");
        let other = home.0.join("other");
        fs::create_dir(&other).unwrap();
        mode(&other, 0o700);
        symlink(&other, &folder).unwrap();
        assert!(home.run(1, 50).is_empty());
        assert!(fs::read_dir(&other).unwrap().next().is_none());
        fs::remove_file(&folder).unwrap();
        assert_eq!(home.run(1, 0), "added\n");
        for (path, safe) in [(&home.0, 0o700), (&folder, 0o700), (&file, 0o600)] {
            mode(path, safe | 0o020);
            assert!(home.run(2, 50).is_empty());
            mode(path, safe);
        }
        let lock = fs::File::open(&file).unwrap();
        lock.lock().unwrap();
        assert!(home.run(2, 50).is_empty());
        drop(lock);
        for before in [
            format!("restrict {}\n", public(2)),
            format!("command=\"echo ok\" {}\n", public(1)),
            format!("{}\n{}\n", public(1), public(1)),
            "ssh-rsa invalid\n".to_owned(),
            "private\0data".to_owned(),
        ] {
            fs::write(&file, &before).unwrap();
            assert!(home.run(2, 50).is_empty());
            assert_eq!(fs::read_to_string(&file).unwrap(), before);
        }
        let original = format!("{}\n", public(1));
        fs::write(&file, &original).unwrap();
        symlink("missing", &second).unwrap();
        assert!(home.run(2, 50).is_empty());
        fs::remove_file(&second).unwrap();
        let peer = other.join("peer");
        fs::hard_link(&file, &peer).unwrap();
        assert!(home.run(2, 50).is_empty());
        fs::remove_file(&file).unwrap();
        symlink(&peer, &file).unwrap();
        assert!(home.run(2, 50).is_empty());
        assert_eq!(fs::read_to_string(peer).unwrap(), original);
    }
}
