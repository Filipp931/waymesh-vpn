//! Pinned SSH checks and installation of one or more relays on a Linux VPS.
#![forbid(unsafe_code)]

mod access;
pub mod change;
mod preflight;
mod ssh;
mod trial;

pub use access::{add_owner_key, check_access};
pub use preflight::{
    Firewall, Os, PortReport, PortRequest, PortState, Preflight, install_dependencies, preflight,
    preflight_trial, preflight_trial_with_protocols, preflight_with_protocols,
    preflight_with_vless,
};
pub use ssh::Removal;
pub use trial::{TrialReport, TrialTransport, cleanup_trial, trial, trial_engine, trial_vless};

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use waymesh_engine::Protocol;
use waymesh_link::{RelayRole, public_ipv4};
use zeroize::Zeroizing;

/// A single login method. Authentication never falls back to another method.
pub enum Credential {
    Password(SecretString),
    PrivateKey(SecretString),
}

/// Obtain the fingerprint from the owner after independent verification.
/// Never populate it automatically from an unverified discovery result.
pub struct Target {
    pub address: SocketAddr,
    pub fingerprint: String,
    pub credential: Credential,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallStatus {
    Created,
    Unchanged,
}

/// Fixed messages only. The remote shell, SSH peer and key parser are untrusted.
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Error {
    #[error("Use a unicast IPv4 VPS address and a nonzero SSH port.")]
    Address,
    #[error("Confirm the exact SSH SHA256 fingerprint independently before signing in.")]
    HostKey,
    #[error("SSH connection failed. Check the address, SSH port and supported algorithms.")]
    Connection,
    #[error("Root login failed. Check the password or unencrypted SSH key and SSH policy.")]
    Login,
    #[error(
        "Use one OpenSSH ssh-ed25519 public key without options. An optional short user@host comment is discarded."
    )]
    PublicKey,
    #[error(
        "Cannot confirm safe root key storage or OpenSSH policy. Check /root/.ssh/authorized_keys manually."
    )]
    KeyPolicy,
    #[error(
        "Adding a key requires Python 3, OpenSSH sshd and ssh-keygen on the VPS. No packages were installed."
    )]
    KeyTools,
    #[error("SSH key update unconfirmed. Inspect /root/.ssh/authorized_keys before retrying.")]
    KeyUpdate,
    #[error("Invalid installation ID, relay port, key or Linux x86-64 executable.")]
    Input,
    #[error(
        "Requires root on Debian 12+ or Ubuntu 24.04+ x86-64 with systemd, iproute2 and libstdc++6."
    )]
    Platform,
    #[error("Another installation is in progress.")]
    Busy,
    #[error("Package installation unconfirmed. Check APT and dpkg before retrying preflight.")]
    Packages,
    #[error("Insufficient or unknown free space under /opt or the temporary /run directory.")]
    Space,
    #[error("Existing files, account or service conflict with this installation. Inspect the VPS.")]
    Conflict,
    #[error("The required relay port is already in use. Review the saved installation.")]
    Port,
    #[error("Check the host firewall for the selected listener. Shadowsocks requires TCP and UDP.")]
    Firewall,
    #[error("Incomplete upload or checksum mismatch.")]
    Transfer,
    #[error("Could not verify the required relay listeners. Inspect the service on the VPS.")]
    Service,
    #[error("Cleanup was incomplete. Inspect the affected relay unit on the VPS before retrying.")]
    Cleanup,
    #[error(
        "Cleanup unconfirmed. A listener still occupies the trial port. No unrelated process was stopped. Inspect the VPS and retry cleanup."
    )]
    CleanupListener,
    #[error("SSH command did not finish normally. Verify the installation state before retrying.")]
    Remote,
    #[error("SSH timed out. Verify the installation state before retrying.")]
    Timeout,
}

/// Perform key exchange only. No account or authentication data is sent.
pub async fn discover(address: SocketAddr) -> Result<String, Error> {
    validate_address(address)?;
    ssh::discover(address).await
}

/// Start the relay and check its required local sockets. The caller must
/// separately verify reachability and authentication from outside the VPS.
pub async fn install(
    target: &Target,
    installation_id: Uuid,
    port: u16,
    config: &SecretString,
    binary: &[u8],
) -> Result<InstallStatus, Error> {
    validate_address(target.address)?;
    let request = Request::install(installation_id, target.address, port, config, binary)?;
    ssh::run(target, request).await
}

/// Recheck a previously confirmed deployment under the same lock as install.
/// Never upload data, recreate a missing service or resume a transaction.
pub async fn verify_installed(
    target: &Target,
    installation_id: Uuid,
    port: u16,
    config: &SecretString,
    binary: &[u8],
) -> Result<InstallStatus, Error> {
    validate_address(target.address)?;
    let request = Request::install(installation_id, target.address, port, config, binary)?;
    ssh::run(target, request.verification()).await
}

/// Remove only an intact, matching installation. An absent installation is OK.
pub async fn uninstall(target: &Target, installation_id: Uuid) -> Result<(), Error> {
    Removal::prepare(target, installation_id)
        .await?
        .execute()
        .await
}

fn validate_address(address: SocketAddr) -> Result<(), Error> {
    let IpAddr::V4(ip) = address.ip() else {
        return Err(Error::Address);
    };
    if address.port() == 0
        || ip.octets()[0] == 0
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.octets()[0] >= 224
    {
        return Err(Error::Address);
    }
    Ok(())
}

// The complete request travels over SSH stdin. Never interpolate caller data
// into the shell command, including the installation identifier.
struct Request<'a> {
    script: Script,
    header: Zeroizing<String>,
    binary: &'a [u8],
    config: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Script {
    Access,
    OwnerKey,
    Relay,
    Trial,
    Change,
    Preflight,
    Packages,
}

// Exact input bytes are hashed and delivered over stdin. Only validated
// metadata goes into the installer or change request header.
struct Listener {
    port: u16,
    role: RelayRole,
    engine: Option<(Protocol, Uuid)>,
}

impl Listener {
    fn parse(config: &[u8]) -> Result<Self, Error> {
        if config.len() <= 1024
            && let Ok(plan) = waymesh_link::relay_plan(config)
        {
            return Ok(Self {
                port: plan.listener.addr().port(),
                role: plan.role,
                engine: None,
            });
        }
        let server =
            waymesh_engine::ServerConfig::from_relay_json(config).map_err(|_| Error::Input)?;
        Ok(Self {
            port: server.listen.port(),
            role: RelayRole::Direct,
            engine: Some((server.protocol, server.uuid)),
        })
    }
}

impl Script {
    fn body(self) -> String {
        let action = match self {
            Self::Access => return "exec /usr/bin/id -u".to_owned(),
            Self::OwnerKey => return include_str!("owner_key.py").replace("\r\n", "\n"),
            Self::Relay => include_str!("install.sh"),
            Self::Trial => include_str!("trial.sh"),
            Self::Change => include_str!("change.sh"),
            Self::Preflight => include_str!("preflight.sh"),
            Self::Packages => include_str!("packages.sh"),
        };
        format!("{}\n{action}", include_str!("common.sh")).replace("\r\n", "\n")
    }
}

impl<'a> Request<'a> {
    fn install(
        id: Uuid,
        ssh: SocketAddr,
        port: u16,
        config: &'a SecretString,
        binary: &'a [u8],
    ) -> Result<Self, Error> {
        let config = config.expose_secret().as_bytes();
        if id.is_nil() || port < 1024 || port == ssh.port() || !valid_binary(binary) {
            return Err(Error::Input);
        }
        let plan = Listener::parse(config)?;
        // A bearer UUID must never be reused as public installation metadata.
        if plan.port != port || plan.engine.is_some_and(|(_, uuid)| uuid == id) {
            return Err(Error::Input);
        }
        let source = match plan.role {
            RelayRole::Direct => plan.engine.map_or("-", |(p, _)| p.as_str()).to_owned(),
            RelayRole::Entry { upstream } => {
                let ip = upstream.addr().host().parse().map_err(|_| Error::Input)?;
                check_peer(ssh.ip(), ip)?;
                "-".to_owned()
            }
            RelayRole::Exit { source } => {
                check_peer(ssh.ip(), source)?;
                source.to_string()
            }
        };
        let header = Zeroizing::new(format!(
            "install {} {port} {} {} {:x} {:x} {source}\n",
            id.simple(),
            binary.len(),
            config.len(),
            Sha256::digest(binary),
            Sha256::digest(config)
        ));
        Ok(Self {
            script: Script::Relay,
            header,
            binary,
            config,
        })
    }

    fn verification(mut self) -> Self {
        self.header.replace_range(.."install".len(), "verify");
        self.binary = &[];
        self.config = &[];
        self
    }

    fn remove(id: Uuid) -> Result<Self, Error> {
        if id.is_nil() {
            return Err(Error::Input);
        }
        Ok(Self {
            script: Script::Relay,
            header: Zeroizing::new(format!("remove {}\n", id.simple())),
            binary: &[],
            config: &[],
        })
    }
}

fn valid_binary(binary: &[u8]) -> bool {
    (64..=128 * 1024 * 1024).contains(&binary.len())
        && binary.starts_with(b"\x7fELF\x02\x01\x01")
        && binary[18..20] == [62, 0]
}

fn check_peer(host: IpAddr, peer: Ipv4Addr) -> Result<(), Error> {
    match host {
        IpAddr::V4(ip) if public_ipv4(ip) && public_ipv4(peer) && ip != peer => Ok(()),
        _ => Err(Error::Input),
    }
}

#[cfg(test)]
mod tests;
