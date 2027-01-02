//! Authenticated local inventory. No relay artifacts, probes or credentials
//! other than the one-use SSH login are needed to inspect the target.

use super::{
    Error, Ipv4Addr, Request, Script, SocketAddr, Target, Uuid, check_peer, ssh, validate_address,
};
use serde::Serialize;
use std::fmt::Write;
use waymesh_engine::Protocol;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub struct PortRequest {
    /// Only a saved installation can claim ownership.
    pub id: Option<Uuid>,
    pub port: u16,
    /// Set only for a dedicated exit, to check narrow source rules.
    pub source: Option<Ipv4Addr>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    Debian,
    Ubuntu,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Free,
    Tcp,
    Udp,
    TcpUdp,
    Ssh,
    Owned,
    Incomplete,
    Unhealthy,
    Conflict,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Firewall {
    Allowed,
    Restricted,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PortReport {
    pub port: u16,
    pub state: PortState,
    pub firewall: Firewall,
}

/// A point-in-time local snapshot. External reachability stays unverified.
#[derive(Debug, Serialize)]
pub struct Preflight {
    pub os: Os,
    pub x86_64: bool,
    pub systemd: bool,
    pub root: bool,
    pub space: bool,
    pub paths: bool,
    pub busy: bool,
    pub apt: bool,
    pub indexes: bool,
    pub missing: Vec<&'static str>,
    pub packages: Vec<&'static str>,
    pub ports: Vec<PortReport>,
    pub suggested: Vec<PortReport>,
}

/// Inspect 1–16 distinct ports and suggest unused alternatives. Never bind,
/// scan, install, switch an existing port or change a firewall.
pub async fn preflight(
    target: &Target,
    ports: &[PortRequest],
    binary_size: usize,
) -> Result<Preflight, Error> {
    preflight_with_protocols(target, ports, binary_size, &[]).await
}

fn vless_subset(ports: &[u16]) -> Result<Vec<(u16, Protocol)>, Error> {
    if ports.len() > 16 {
        return Err(Error::Input);
    }
    Ok(ports.iter().map(|&port| (port, Protocol::Vless)).collect())
}

/// Check only external TCP for the direct VLESS subset. An empty subset
/// preserves the original Shadowsocks inventory and suggestions.
pub async fn preflight_with_vless(
    target: &Target,
    ports: &[PortRequest],
    binary_size: usize,
    vless_ports: &[u16],
) -> Result<Preflight, Error> {
    preflight_with_protocols(target, ports, binary_size, &vless_subset(vless_ports)?).await
}

/// Each engine port has one direct protocol. Omitted ports use Shadowsocks.
/// Alternatives must be free on every outer transport in the request.
pub async fn preflight_with_protocols(
    target: &Target,
    ports: &[PortRequest],
    binary_size: usize,
    protocols: &[(u16, Protocol)],
) -> Result<Preflight, Error> {
    let request = inventory_with_protocols(target.address, ports, binary_size, protocols)?;
    let reply = ssh::exchange(target, request).await?;
    parse(&reply, target.address.port(), ports)
}

/// Inspect candidates for a single expiring trial. It needs one temporary
/// executable in a private tmpfs, regardless of how many alternatives are listed.
pub async fn preflight_trial(
    target: &Target,
    ports: &[PortRequest],
    binary_size: usize,
    vless_ports: &[u16],
) -> Result<Preflight, Error> {
    preflight_trial_with_protocols(target, ports, binary_size, &vless_subset(vless_ports)?).await
}

/// Like `preflight_with_protocols` for one temporary relay. No saved IDs or exits.
pub async fn preflight_trial_with_protocols(
    target: &Target,
    ports: &[PortRequest],
    binary_size: usize,
    protocols: &[(u16, Protocol)],
) -> Result<Preflight, Error> {
    let request = trial_inventory(target.address, ports, binary_size, protocols)?;
    let reply = ssh::exchange(target, request).await?;
    parse(&reply, target.address.port(), ports)
}

pub(super) fn trial_inventory(
    address: SocketAddr,
    ports: &[PortRequest],
    binary_size: usize,
    protocols: &[(u16, Protocol)],
) -> Result<Request<'static>, Error> {
    if ports
        .iter()
        .any(|port| port.id.is_some() || port.source.is_some())
    {
        return Err(Error::Input);
    }
    let mut request = inventory_with_protocols(address, ports, binary_size, protocols)?;
    request.header.replace_range(.."check".len(), "trial");
    Ok(request)
}

#[cfg(test)]
pub(super) fn inventory(
    address: SocketAddr,
    ports: &[PortRequest],
    binary_size: usize,
) -> Result<Request<'static>, Error> {
    inventory_with_protocols(address, ports, binary_size, &[])
}

#[cfg(test)]
pub(super) fn inventory_with_vless(
    address: SocketAddr,
    ports: &[PortRequest],
    binary_size: usize,
    vless_ports: &[u16],
) -> Result<Request<'static>, Error> {
    inventory_with_protocols(address, ports, binary_size, &vless_subset(vless_ports)?)
}

pub(super) fn inventory_with_protocols(
    address: SocketAddr,
    ports: &[PortRequest],
    binary_size: usize,
    protocols: &[(u16, Protocol)],
) -> Result<Request<'static>, Error> {
    validate_address(address)?;
    if !(1..=16).contains(&ports.len())
        || !(64..=128 * 1024 * 1024).contains(&binary_size)
        || protocols.len() > ports.len()
        || protocols.iter().enumerate().any(|(i, (v, _))| {
            protocols[..i].iter().any(|(port, _)| port == v)
                || !ports.iter().any(|p| p.port == *v && p.source.is_none())
        })
    {
        return Err(Error::Input);
    }
    let mut header = Zeroizing::new(format!(
        "check {} {binary_size} {}\n",
        address.port(),
        ports.len()
    ));
    for (i, request) in ports.iter().enumerate() {
        if request.port < 1024
            || request.id.is_some_and(|id| id.is_nil())
            || ports[..i].iter().any(|other| {
                other.port == request.port || (other.id.is_some() && other.id == request.id)
            })
        {
            return Err(Error::Input);
        }
        let id = request
            .id
            .map(|v| v.simple().to_string())
            .unwrap_or_else(|| "-".into());
        let source = if let Some((_, protocol)) = protocols.iter().find(|(p, _)| *p == request.port)
        {
            protocol.to_string()
        } else if let Some(ip) = request.source {
            check_peer(address.ip(), ip)?;
            ip.to_string()
        } else {
            "-".to_owned()
        };
        writeln!(header, "{id} {} {source}", request.port).map_err(|_| Error::Input)?;
    }
    Ok(Request {
        script: Script::Preflight,
        header,
        binary: &[],
        config: &[],
    })
}

// Only known tools can reach the console. Missing system components require
// manual intervention and are deliberately outside the package allowlist.
const TOOLS: &[&str] = &[
    "uname",
    "stat",
    "systemctl",
    "ss",
    "flock",
    "sha256sum",
    "getent",
    "readlink",
    "realpath",
    "cut",
    "cmp",
    "find",
    "rm",
    "rmdir",
    "grep",
    "mktemp",
    "head",
    "cat",
    "chmod",
    "mv",
    "ln",
    "timeout",
];
const PACKAGES: &[(&str, &str)] = &[
    ("ss", "iproute2"),
    ("flock", "util-linux"),
    ("cmp", "diffutils"),
    ("find", "findutils"),
    ("grep", "grep"),
];

fn bit(token: &str) -> Result<bool, Error> {
    match token {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(Error::Remote),
    }
}

fn port_line(line: &str, ssh: u16) -> Result<PortReport, Error> {
    let mut fields = line.split(' ');
    let raw = fields.next().ok_or(Error::Remote)?;
    let port: u16 = raw.parse().map_err(|_| Error::Remote)?;
    if port < 1024 || raw != port.to_string() {
        return Err(Error::Remote);
    }
    let state = match fields.next() {
        Some("free") => PortState::Free,
        Some("tcp") => PortState::Tcp,
        Some("udp") => PortState::Udp,
        Some("tcp_udp") => PortState::TcpUdp,
        Some("ssh") => PortState::Ssh,
        Some("owned") => PortState::Owned,
        Some("incomplete") => PortState::Incomplete,
        Some("unhealthy") => PortState::Unhealthy,
        Some("conflict") => PortState::Conflict,
        Some("unknown") => PortState::Unknown,
        _ => return Err(Error::Remote),
    };
    let firewall = match fields.next() {
        Some("allowed") => Firewall::Allowed,
        Some("restricted") => Firewall::Restricted,
        Some("unknown") => Firewall::Unknown,
        _ => return Err(Error::Remote),
    };
    if (port == ssh) != (state == PortState::Ssh) || fields.next().is_some() {
        return Err(Error::Remote);
    }
    Ok(PortReport {
        port,
        state,
        firewall,
    })
}

pub(super) fn parse(reply: &[u8], ssh: u16, requested: &[PortRequest]) -> Result<Preflight, Error> {
    let mut lines = std::str::from_utf8(reply)
        .map_err(|_| Error::Remote)?
        .strip_suffix('\n')
        .ok_or(Error::Remote)?
        .split('\n');
    let header: Vec<_> = lines.next().ok_or(Error::Remote)?.split(' ').collect();
    let [
        "check",
        os,
        arch,
        systemd,
        root,
        space,
        paths,
        busy,
        apt,
        indexes,
        tools @ ..,
    ] = &header[..]
    else {
        return Err(Error::Remote);
    };
    let os = match *os {
        "debian" => Os::Debian,
        "ubuntu" => Os::Ubuntu,
        "unsupported" => Os::Unsupported,
        _ => return Err(Error::Remote),
    };
    let mut result = Preflight {
        os,
        x86_64: bit(arch)?,
        systemd: bit(systemd)?,
        root: bit(root)?,
        space: bit(space)?,
        paths: bit(paths)?,
        busy: bit(busy)?,
        apt: bit(apt)?,
        indexes: bit(indexes)?,
        missing: vec![],
        packages: vec![],
        ports: vec![],
        suggested: vec![],
    };
    let apt = result.apt && result.root && result.x86_64 && result.systemd && os != Os::Unsupported;
    for tool in tools {
        let name = TOOLS
            .iter()
            .copied()
            .chain(["libstdc++.so.6", "systemd-run"])
            .find(|t| t == tool)
            .ok_or(Error::Remote)?;
        if result.missing.contains(&name) {
            return Err(Error::Remote);
        }
        result.missing.push(name);
        if apt && let Some((_, package)) = PACKAGES.iter().find(|(t, _)| *t == name) {
            result.packages.push(package);
        }
    }
    let snapshot = result.root
        && result.paths
        && !result.busy
        && !result
            .missing
            .iter()
            .any(|name| matches!(*name, "ss" | "flock" | "stat"));
    for request in requested {
        let report = port_line(lines.next().ok_or(Error::Remote)?, ssh)?;
        if report.port != request.port
            || (!snapshot && !matches!(report.state, PortState::Unknown | PortState::Ssh))
            || ((request.id.is_none() || !result.systemd || !result.missing.is_empty())
                && matches!(
                    report.state,
                    PortState::Owned | PortState::Unhealthy | PortState::Incomplete
                ))
        {
            return Err(Error::Remote);
        }
        result.ports.push(report);
    }
    for line in lines {
        let report = port_line(line, ssh)?;
        if !snapshot
            || result.suggested.len() >= requested.len()
            || !(20000..=20127).contains(&report.port)
            || report.state != PortState::Free
            || result
                .ports
                .iter()
                .chain(&result.suggested)
                .any(|p| p.port == report.port)
        {
            return Err(Error::Remote);
        }
        result.suggested.push(report);
    }
    Ok(result)
}

#[cfg(test)]
#[test]
fn installer_and_preflight_require_the_same_tools() {
    let names = include_str!("common.sh")
        .split_once("required=(")
        .unwrap()
        .1
        .split_once(')')
        .unwrap()
        .0;
    assert!(TOOLS.iter().copied().eq(names.split_ascii_whitespace()));
}

/// Separate owner action. Pass only the package names explicitly approved.
/// On error the package manager may have made partial progress. Check again.
pub async fn install_dependencies(
    target: &Target,
    approved: &[&str],
    refresh_indexes: bool,
) -> Result<(), Error> {
    validate_address(target.address)?;
    ssh::exchange(target, packages(approved, refresh_indexes)?)
        .await
        .map(|_| ())
}

pub(super) fn packages(
    approved: &[&str],
    refresh_indexes: bool,
) -> Result<Request<'static>, Error> {
    if approved.is_empty() || approved.len() > PACKAGES.len() {
        return Err(Error::Input);
    }
    for (i, name) in approved.iter().enumerate() {
        if !PACKAGES.iter().any(|(_, p)| p == name) || approved[..i].contains(name) {
            return Err(Error::Input);
        }
    }
    Ok(Request {
        script: Script::Packages,
        header: Zeroizing::new(format!(
            "packages {} {}\n",
            u8::from(refresh_indexes),
            approved.join(" ")
        )),
        binary: &[],
        config: &[],
    })
}
