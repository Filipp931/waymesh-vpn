//! SSH installation of the Waymesh relay on a dedicated Linux VPS.
#![forbid(unsafe_code)]

mod ssh;

use std::net::{IpAddr, SocketAddr};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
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
    #[error("Invalid installation ID, relay port, key or Linux x86-64 executable.")]
    Input,
    #[error("Requires root on Debian 12+ or Ubuntu 24.04+ x86-64 with systemd and iproute2.")]
    Platform,
    #[error("Another installation is in progress.")]
    Busy,
    #[error("Existing files, account or service conflict with this installation. Inspect the VPS.")]
    Conflict,
    #[error("The relay port is already in use for TCP or UDP. Select another port.")]
    Port,
    #[error(
        "The host firewall needs manual review. Check inbound TCP and UDP for the selected port."
    )]
    Firewall,
    #[error("Incomplete upload or checksum mismatch.")]
    Transfer,
    #[error("Could not start and verify both relay listeners. Inspect the service on the VPS.")]
    Service,
    #[error("Cleanup was incomplete. Inspect waymesh-relay.service on the VPS before retrying.")]
    Cleanup,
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

/// Start the relay and check its local TCP and UDP sockets. The caller must
/// separately verify reachability and authentication from outside the VPS.
pub async fn install(
    target: &Target,
    installation_id: Uuid,
    port: u16,
    config: &SecretString,
    binary: &[u8],
) -> Result<InstallStatus, Error> {
    validate_address(target.address)?;
    let request = Request::install(installation_id, target.address.port(), port, config, binary)?;
    ssh::run(target, request).await
}

/// Remove only an intact, matching installation. An absent installation is OK.
pub async fn uninstall(target: &Target, installation_id: Uuid) -> Result<(), Error> {
    validate_address(target.address)?;
    let request = Request::remove(installation_id)?;
    ssh::run(target, request).await.map(|_| ())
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayConfig<'a> {
    port: u16,
    key: &'a str,
}

// The complete request travels over SSH stdin. Never interpolate caller data
// into the shell command, including the installation identifier.
struct Request<'a> {
    header: Zeroizing<String>,
    binary: &'a [u8],
    config: &'a [u8],
}

impl<'a> Request<'a> {
    fn install(
        id: Uuid,
        ssh_port: u16,
        port: u16,
        config: &'a SecretString,
        binary: &'a [u8],
    ) -> Result<Self, Error> {
        let config = config.expose_secret().as_bytes();
        if id.is_nil()
            || port < 1024
            || port == ssh_port
            || config.len() > 1024
            || !(64..=128 * 1024 * 1024).contains(&binary.len())
            || !binary.starts_with(b"\x7fELF\x02\x01\x01")
            || binary[18..20] != [62, 0]
        {
            return Err(Error::Input);
        }
        let parsed: RelayConfig = serde_json::from_slice(config).map_err(|_| Error::Input)?;
        let mut key = Zeroizing::new([0u8; 32]);
        let len = STANDARD
            .decode_slice(parsed.key, key.as_mut())
            .map_err(|_| Error::Input)?;
        if parsed.port != port || len != 32 || key.iter().all(|byte| *byte == 0) {
            return Err(Error::Input);
        }
        let header = Zeroizing::new(format!(
            "install {} {port} {} {} {:x} {:x}\n",
            id.simple(),
            binary.len(),
            config.len(),
            Sha256::digest(binary),
            Sha256::digest(config)
        ));
        Ok(Self {
            header,
            binary,
            config,
        })
    }

    fn remove(id: Uuid) -> Result<Self, Error> {
        if id.is_nil() {
            return Err(Error::Input);
        }
        Ok(Self {
            header: Zeroizing::new(format!("remove {}\n", id.simple())),
            binary: &[],
            config: &[],
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, target_os = "linux"))]
mod transactions;
