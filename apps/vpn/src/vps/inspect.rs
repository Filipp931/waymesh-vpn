//! Separate, one-use pinned SSH operations. Nothing here saves a login,
//! reserves a port, installs a relay or changes a saved installation.
use super::*;
use waymesh_provision::{Error as Problem, Firewall, Os, PortRequest, PortState, Preflight};

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Check {
    #[serde(default, deserialize_with = "pro::optional")]
    pro: Option<pro::StepGuard>,
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
    ports: Vec<u16>,
    #[serde(default, deserialize_with = "pro::optional")]
    vless_ports: Option<Vec<u16>>,
    #[serde(default, deserialize_with = "pro::optional")]
    engine_channels: Option<Vec<Channel>>,
    source: Option<Ipv4Addr>,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Dependencies {
    #[serde(default, deserialize_with = "pro::optional")]
    pro: Option<pro::StepGuard>,
    plan_id: Uuid,
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
    packages: Vec<String>,
    refresh_indexes: bool,
}

object_only!(Check);
object_only!(Dependencies);

impl Check {
    // Ports omitted from both forms require both Shadowsocks listeners.
    // A caller can name a protocol, never supply transport or security flags.
    pub(super) fn protocols(&self) -> waymesh_access::Result<Vec<(u16, Protocol)>> {
        let protocols: Vec<_> = match (&self.engine_channels, &self.vless_ports) {
            (Some(_), Some(_)) => return Err(Error::Invalid),
            (Some(channels), None) => channels
                .iter()
                .map(|c| Ok((c.port, c.method.protocol().ok_or(Error::Invalid)?)))
                .collect::<waymesh_access::Result<_>>()?,
            (None, Some(ports)) => ports.iter().map(|p| (*p, Protocol::Vless)).collect(),
            (None, None) => vec![],
        };
        if !(1..=16).contains(&self.ports.len())
            || self
                .ports
                .iter()
                .enumerate()
                .any(|(i, p)| *p < 1024 || *p == self.ssh_port || self.ports[..i].contains(p))
            || protocols.len() > self.ports.len()
            || protocols.iter().enumerate().any(|(i, (p, _))| {
                self.source.is_some()
                    || !self.ports.contains(p)
                    || protocols[..i].iter().any(|(prev, _)| p == prev)
            })
        {
            return Err(Error::Invalid);
        }
        Ok(protocols)
    }
}

fn problem(error: Problem) -> Failure {
    if error == Problem::Input {
        return Error::Invalid.into();
    }
    remote(error)
}

pub(super) async fn check(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<Check>,
) -> Reply {
    let server = input.server;
    let (guard, (target, ports, protocols, saved, drafts, protected)) = app
        .exclusive(owner, move |ctl, token| {
            change::ensure_clean(&ctl.db)?;
            let protocols = input.protocols()?;
            if let Some(pro) = input.pro {
                pro.check_preflight(
                    ctl,
                    token,
                    (input.server, input.ssh_port, &input.fingerprint),
                    &input.ports,
                    &protocols,
                    input.source,
                )?;
            }
            let target = ssh_target(
                input.server,
                input.ssh_port,
                input.fingerprint,
                input.password,
                input.private_key,
            )?;
            if let Some(source) = input.source {
                if input.ports.len() != 1 {
                    return Err(Error::Invalid.into());
                }
                check_source(input.server, source)?;
            }
            let saved = ctl.vault.host(
                &ctl.db,
                token,
                input.server,
                input.ssh_port,
                &target.fingerprint,
            )?;
            if input.ports.iter().any(|p| {
                saved.get(p).is_some_and(|s| {
                    s.identity.method.protocol()
                        != protocols
                            .iter()
                            .find(|(port, _)| port == p)
                            .map(|(_, protocol)| *protocol)
                })
            }) {
                return Err(Error::Conflict.into());
            }
            let ports = input
                .ports
                .into_iter()
                .map(|port| {
                    let id = saved
                        .get(&port)
                        .filter(|p| {
                            p.identity.ssh_port == input.ssh_port
                                && p.identity.role.source() == input.source
                        })
                        .map(|p| p.identity.id);
                    PortRequest {
                        id,
                        port,
                        source: input.source,
                    }
                })
                .collect::<Vec<_>>();
            let drafts = plans::list(&ctl.db)?;
            let protected = pro::protected_trial_ports(&ctl.db, server)?;
            Ok((target, ports, protocols, saved, drafts, protected))
        })
        .await?;
    app.vps.worker.idle().await?;
    if RELAY.is_empty() {
        return Err(Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "This build has no Linux relay payload.",
        ));
    }
    detached(async move {
        let _guard = guard;
        let mut report =
            waymesh_provision::preflight_with_protocols(&target, &ports, RELAY.len(), &protocols)
                .await
                .map_err(problem)?;
        protect(&mut report, &saved);
        // A remotely idle port can belong to a different local wizard,
        // an unfinished batch, a dedicated hop or another SSH socket.
        report.suggested.retain(|p| {
            !protected.contains(&p.port)
                && !saved.values().any(|s| s.identity.ssh_port == p.port)
                && !drafts
                    .iter()
                    .any(|d| d.claims(server, p.port) || d.uses_ssh(server, p.port))
        });
        Ok(Json(json!(report)))
    })
    .await
}

pub(super) async fn dependencies(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<Dependencies>,
) -> Reply {
    let (guard, target) = app
        .exclusive(owner, move |ctl, token| {
            change::ensure_clean(&ctl.db)?;
            if let Some(pro) = input.pro {
                pro.check_packages(
                    ctl,
                    token,
                    input.server,
                    input.ssh_port,
                    &input.fingerprint,
                    input.plan_id,
                )?;
            }
            let target = ssh_target(
                input.server,
                input.ssh_port,
                input.fingerprint,
                input.password,
                input.private_key,
            )?;
            let saved = ctl.vault.host(
                &ctl.db,
                token,
                input.server,
                input.ssh_port,
                &target.fingerprint,
            )?;
            plans::check_packages(
                &ctl.db,
                input.plan_id,
                input.server,
                input.ssh_port,
                &target.fingerprint,
                &saved,
            )?;
            if let Some(record) = saved.values().find(|r| r.identity.id == input.plan_id) {
                // Emergency exit removal can block A without changing its
                // local status. Require the same pair as a relay retry.
                let mut identity = record.identity.clone();
                ctl.vault.port_request(&ctl.db, token, &mut identity)?;
                plans::resolve(&ctl.db, &[identity], false, None)?;
            }
            Ok(target)
        })
        .await?;
    app.vps.worker.idle().await?;
    detached(async move {
        let _guard = guard;
        // The library rejects unknown, duplicate or empty approvals before
        // login. The remote action checks the tools again before invoking APT.
        let approved = input
            .packages
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        waymesh_provision::install_dependencies(&target, &approved, input.refresh_indexes)
            .await
            .map_err(problem)?;
        ok()
    })
    .await
}

pub(super) fn protect(report: &mut Preflight, saved: &store::Saved) {
    // A lost reply can leave a locally reserved port without listeners.
    // A previously confirmed service may have been manually revoked.
    report.suggested.retain(|p| !saved.contains_key(&p.port));
    for port in &mut report.ports {
        if let Some(record) = saved.get(&port.port)
            && (record.removal_pending || (record.verify_only && port.state != PortState::Owned))
        {
            port.state = PortState::Conflict;
        }
    }
}

// The library parser checks the count and exact order of the requested ports.
// Unknown local firewall coverage is expected without active UFW. The installer
// checks blocking rules under lock. A public path still needs both probes.
pub(super) fn require_ready(report: &Preflight) -> Result<(), Problem> {
    if report.os == Os::Unsupported
        || !report.x86_64
        || !report.systemd
        || !report.root
        || !report.missing.is_empty()
    {
        return Err(Problem::Platform);
    }
    if report.busy {
        return Err(Problem::Busy);
    }
    if !report.paths || report.ports.is_empty() {
        return Err(Problem::Conflict);
    }
    if !report.space {
        return Err(Problem::Space);
    }
    for p in &report.ports {
        match p.state {
            PortState::Free | PortState::Owned | PortState::Incomplete => (),
            PortState::Conflict | PortState::Unknown | PortState::Unhealthy => {
                return Err(Problem::Conflict);
            }
            _ => return Err(Problem::Port),
        }
        if p.firewall == Firewall::Restricted {
            return Err(Problem::Firewall);
        }
    }
    Ok(())
}
