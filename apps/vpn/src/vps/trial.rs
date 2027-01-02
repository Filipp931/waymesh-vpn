//! A single short-lived, probe-only attempt. A persisted receipt is the
//! recovery authority even when the owner edits or forgets the original plan.
use super::*;
use axum::extract::rejection::JsonRejection;
use rusqlite::{Connection, params};
use waymesh_provision::{
    Error as Problem, Firewall, PortReport, PortRequest, PortState, Preflight, TrialReport,
    TrialTransport,
};

const OPTION_PORTS: usize = 6;

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Options {
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
    pro: pro::HostGuard,
    port: u16,
    #[serde(default)]
    method: Method,
}
object_only!(Options);

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Attempt {
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
    #[serde(default, deserialize_with = "pro::optional")]
    pro: Option<pro::HostGuard>,
    #[serde(default, deserialize_with = "pro::optional")]
    setup_id: Option<Uuid>,
    channels: Vec<Channel>,
    index: usize,
}
object_only!(Attempt);

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Cleanup {
    id: Uuid,
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    password: Option<String>,
    private_key: Option<String>,
}
object_only!(Cleanup);

#[derive(Serialize)]
pub(super) struct Pending {
    id: Uuid,
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    port: u16,
    #[serde(skip)]
    transport: TrialTransport,
}

pub(super) fn pending(db: &Connection) -> waymesh_access::Result<Vec<Pending>> {
    let mut stmt = db.prepare(
        "SELECT id,server,ssh_port,fingerprint,port,tcp_only,protocol FROM vps_trials ORDER BY rowid",
    )?;
    Ok(stmt
        .query_map([], |row| {
            Ok(Pending {
                id: row
                    .get::<_, String>(0)?
                    .parse()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                server: row
                    .get::<_, String>(1)?
                    .parse()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                ssh_port: row.get(2)?,
                fingerprint: row.get(3)?,
                port: row.get(4)?,
                transport: receipt(row.get(5)?, row.get(6)?)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn ensure_clean(db: &Connection, server: Ipv4Addr) -> waymesh_access::Result<()> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM vps_trials WHERE server=?1)",
        [server.to_string()],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::Conflict);
    }
    Ok(())
}

// A collected systemd unit has no metadata left. Keep the exact protocol
// for a retry, and never guess a listener from a malformed receipt.
fn receipt(tcp_only: Option<bool>, protocol: Option<String>) -> rusqlite::Result<TrialTransport> {
    match (tcp_only, protocol.as_deref()) {
        (Some(true), None | Some("vless")) => Ok(TrialTransport::Vless),
        (Some(false), None) => Ok(TrialTransport::Shadowsocks),
        (None, None) => Ok(TrialTransport::Unknown),
        (None, Some(name)) => name
            .parse::<Protocol>()
            .map(TrialTransport::from)
            .map_err(|_| rusqlite::Error::InvalidQuery),
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

impl Pending {
    fn register(&self, db: &mut Connection) -> waymesh_access::Result<()> {
        // A pre-upgrade binary must treat any unfamiliar pair as Unknown,
        // requiring both listeners to be absent on cleanup.
        let (tcp_only, protocol) = match self.transport {
            TrialTransport::Vless => (Some(true), Some(Protocol::Vless)),
            TrialTransport::Shadowsocks => (Some(false), None),
            TrialTransport::Engine(p) => (None, Some(p)),
            TrialTransport::Unknown => return Err(Error::Invalid),
        };
        let tx = db.transaction()?;
        change::ensure_clean(&tx)?;
        ensure_clean(&tx, self.server)?;
        tx.execute(
            "INSERT INTO vps_trials(id,server,ssh_port,fingerprint,port,tcp_only,protocol)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                self.id.to_string(),
                self.server.to_string(),
                self.ssh_port,
                self.fingerprint,
                self.port,
                tcp_only,
                protocol.map(Protocol::as_str)
            ],
        )?;
        store::commit(tx)
    }
}

async fn clear(app: &App, id: Uuid) -> Result<(), Failure> {
    app.complete(move |ctl| {
        let tx = ctl.db.transaction()?;
        if tx.execute("DELETE FROM vps_trials WHERE id=?1", [id.to_string()])? != 1 {
            return Err(Error::Conflict);
        }
        store::commit(tx)
    })
    .await
}

struct Inventory {
    server: Ipv4Addr,
    saved: store::Saved,
    drafts: Vec<plans::Draft>,
    protected: Vec<u16>,
    // Only the pinned direct wizard can lend its own declared ports.
    declared: Option<plans::TrialPorts>,
}

impl Inventory {
    fn authorize(
        ctl: &mut Control,
        token: &str,
        server: Ipv4Addr,
        target: &Target,
        pro: Option<pro::HostGuard>,
        setup: Option<Uuid>,
    ) -> waymesh_access::Result<Self> {
        change::ensure_clean(&ctl.db)?;
        if !waymesh_link::public_ipv4(server) {
            return Err(Error::Invalid);
        }
        let ssh = target.address.port();
        let pin = &target.fingerprint;
        let mut drafts = plans::list(&ctl.db)?;
        let declared = match (pro, setup) {
            (Some(pro), None) => {
                pro.check_host(ctl, token, server, ssh, pin)?;
                None
            }
            (None, Some(id)) => {
                let i = drafts
                    .iter()
                    .position(|d| d.id == id)
                    .ok_or(Error::Conflict)?;
                Some(drafts.swap_remove(i).trial_ports(server, ssh, pin)?)
            }
            _ => return Err(Error::Invalid),
        };
        let saved = ctl.vault.host(&ctl.db, token, server, ssh, pin)?;
        if saved.contains_key(&ssh) || drafts.iter().any(|d| d.claims(server, ssh)) {
            return Err(Error::Conflict);
        }
        let mut protected = pro::protected_trial_ports(&ctl.db, server)?;
        protected.push(ssh);
        Ok(Self {
            server,
            saved,
            drafts,
            protected,
            declared,
        })
    }

    fn reserved(&self, port: u16) -> bool {
        self.protected.contains(&port)
            || self.saved.contains_key(&port)
            || self.saved.values().any(|p| p.identity.ssh_port == port)
            || self
                .drafts
                .iter()
                .any(|d| d.claims(self.server, port) || d.uses_ssh(self.server, port))
    }

    fn validate(&self, channels: &[Channel], index: usize) -> waymesh_access::Result<()> {
        let simple = self.declared.is_some();
        if index >= channels.len() || channels.len() > Method::COUNT {
            return Err(Error::Invalid);
        }
        for (i, c) in channels.iter().enumerate() {
            if c.port < 1024
                || self
                    .declared
                    .as_ref()
                    .is_some_and(|setup| !c.method.supports(Role::Direct, setup.device))
                || channels[..i]
                    .iter()
                    .any(|prev| prev.method == c.method && (simple || prev.port == c.port))
            {
                return Err(Error::Invalid);
            }
            if self.reserved(c.port)
                || self.declared.as_ref().is_some_and(|setup| {
                    !setup.ports.contains(&c.port) && !(20000..=20127).contains(&c.port)
                })
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    fn alternatives(&self, mut report: Preflight) -> Preflight {
        let mut additional = report.ports.split_off(1);
        additional.append(&mut report.suggested);
        report.suggested = additional
            .into_iter()
            .filter(|p| available(p) && !self.reserved(p.port))
            .take(OPTION_PORTS - 1)
            .collect();
        if self.reserved(report.ports[0].port) {
            report.ports[0].state = PortState::Conflict;
        }
        report
    }

    fn requests(self, port: u16, method: Method) -> (Vec<PortRequest>, Vec<(u16, Protocol)>) {
        let (ports, mut protocols) = self.declared.map_or_else(
            || (vec![port], vec![]),
            |setup| (setup.ports, setup.protocols),
        );
        if ports.contains(&port) {
            // Same-port comparisons may switch the outer socket on each
            // attempt. Recheck this method, not the wizard's initial choice.
            protocols.retain(|(p, _)| *p != port);
            if let Some(protocol) = method.protocol() {
                protocols.push((port, protocol));
            }
        } else if protocols.len() != ports.len()
            || protocols
                .iter()
                .any(|(_, p)| Some(p.transport()) != method.protocol().map(Protocol::transport))
        {
            // Do not widen a mixed wizard's suggestion window or admit an
            // alternative checked for TCP alone to a UDP trial (or vice versa).
            protocols.clear();
        }
        (ports.into_iter().map(request).collect(), protocols)
    }
}

fn available(p: &PortReport) -> bool {
    p.state == PortState::Free && p.firewall != Firewall::Restricted
}

fn request(port: u16) -> PortRequest {
    PortRequest {
        port,
        id: None,
        source: None,
    }
}

fn require_relay(binary: &[u8]) -> Result<(), Failure> {
    if binary.is_empty() {
        return Err(Failure::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "This build has no Linux relay payload.",
        ));
    }
    Ok(())
}

pub(super) async fn options(
    State(app): State<App>,
    owner: Bearer,
    input: Result<Json<Options>, JsonRejection>,
) -> Reply {
    let Json(input) = input.map_err(|_| Error::Invalid)?;
    let port = input.port;
    let (_lease, (target, inventory)) = app
        .exclusive(owner, move |ctl, token| {
            if port < 1024 || port == input.ssh_port {
                return Err(Error::Invalid.into());
            }
            let target = ssh_target(
                input.server,
                input.ssh_port,
                input.fingerprint,
                input.password,
                input.private_key,
            )?;
            let inventory =
                Inventory::authorize(ctl, token, input.server, &target, Some(input.pro), None)?;
            Ok((target, inventory))
        })
        .await?;
    app.vps.worker.idle().await?;
    require_relay(RELAY)?;
    // Request just the starting port and a few slots already in the local
    // preflight suggestion window. No packets are sent to any of these ports.
    let ports: Vec<_> = std::iter::once(port)
        .chain((20000..=20127).filter(|p| *p != port && !inventory.reserved(*p)))
        .take(OPTION_PORTS)
        .map(request)
        .collect();
    let protocols: Vec<_> = ports
        .iter()
        .filter_map(|p| Some((p.port, input.method.protocol()?)))
        .collect();
    let report =
        waymesh_provision::preflight_trial_with_protocols(&target, &ports, RELAY.len(), &protocols)
            .await
            .map_err(remote)?;
    Ok(Json(json!(inventory.alternatives(report))))
}

pub(super) async fn start(
    State(app): State<App>,
    owner: Bearer,
    input: Result<Json<Attempt>, JsonRejection>,
) -> Reply {
    let Json(input) = input.map_err(|_| Error::Invalid)?;
    run(
        app,
        owner,
        input,
        RELAY,
        waymesh_provision::preflight_trial_with_protocols,
        |target, id, port, method, binary| async move {
            match method {
                Method::Shadowsocks(cipher) => {
                    waymesh_provision::trial(&target, id, port, cipher, binary).await
                }
                Method::Engine(protocol) => {
                    waymesh_provision::trial_engine(&target, id, port, protocol, binary).await
                }
            }
        },
    )
    .await
}

// The UI submits the next index only after cleanup. Dropping this request
// before dispatch cancels the read-only inventory. Once dispatched, finish
// this one attempt and its cleanup even if the HTTP connection disappears.
async fn run<F>(
    app: App,
    owner: Bearer,
    input: Attempt,
    binary: &'static [u8],
    inspect_host: impl AsyncFnOnce(
        &Target,
        &[PortRequest],
        usize,
        &[(u16, Protocol)],
    ) -> Result<Preflight, Problem>,
    execute: impl FnOnce(Target, Uuid, u16, Method, &'static [u8]) -> F + Send + 'static,
) -> Reply
where
    F: Future<Output = Result<TrialReport, Problem>> + Send + 'static,
{
    let (lease, (token, target, (ports, protocols), pending, method)) = app
        .exclusive(owner, move |ctl, token| {
            let target = ssh_target(
                input.server,
                input.ssh_port,
                input.fingerprint,
                input.password,
                input.private_key,
            )?;
            let inventory =
                Inventory::authorize(ctl, token, input.server, &target, input.pro, input.setup_id)?;
            inventory.validate(&input.channels, input.index)?;
            let Channel { port, method } = input.channels[input.index];
            let pending = Pending {
                id: Uuid::new_v4(),
                server: input.server,
                ssh_port: input.ssh_port,
                fingerprint: target.fingerprint.clone(),
                port,
                transport: method
                    .protocol()
                    .map_or(TrialTransport::Shadowsocks, TrialTransport::from),
            };
            let ports = inventory.requests(port, method);
            Ok((
                SecretString::from(token.to_owned()),
                target,
                ports,
                pending,
                method,
            ))
        })
        .await?;
    app.vps.worker.idle().await?;
    require_relay(binary)?;
    let mut report = inspect_host(&target, &ports, binary.len(), &protocols)
        .await
        .map_err(remote)?;
    let port = pending.port;
    // A busy declared port must not exclude an independently free alternative.
    report.ports.append(&mut report.suggested);
    report.ports.retain(|p| p.port == port);
    inspect::require_ready(&report).map_err(remote)?;
    if !matches!(&report.ports[..], [p] if available(p)) {
        return Err(Error::Conflict.into());
    }
    detached(async move {
        let _lease = lease;
        let id = pending.id;
        app.complete(move |ctl| {
            ctl.access
                .list_groups(token.expose_secret(), crate::control::now()?)?;
            pending.register(&mut ctl.db)
        })
        .await?;
        let outcome = execute(target, id, port, method, binary).await;
        let clean = !matches!(outcome, Err(Problem::Cleanup | Problem::CleanupListener));
        let report = if clean {
            clear(&app, id).await?;
            outcome.map_err(remote)?
        } else {
            TrialReport::default()
        };
        Ok(Json(json!({
            "cleanup_confirmed":clean,
            "results":[{"id":id,"port":port,"method":method,"cleanup_confirmed":clean,
                "median_ms":report.median_ms,"tcp_ms":report.tcp_ms,"udp_ms":report.udp_ms}]
        })))
    })
    .await
}

pub(super) async fn cleanup(
    State(app): State<App>,
    owner: Bearer,
    input: Result<Json<Cleanup>, JsonRejection>,
) -> Reply {
    let Json(input) = input.map_err(|_| Error::Invalid)?;
    recover(app, owner, input, |target, row| async move {
        waymesh_provision::cleanup_trial(&target, row.id, row.port, row.transport).await
    })
    .await
}

async fn recover<F>(
    app: App,
    owner: Bearer,
    input: Cleanup,
    execute: impl FnOnce(Target, Pending) -> F + Send + 'static,
) -> Reply
where
    F: Future<Output = Result<(), Problem>> + Send + 'static,
{
    let id = input.id;
    let (lease, (target, row)) = app
        .exclusive(owner, move |ctl, _| {
            let row = pending(&ctl.db)?
                .into_iter()
                .find(|r| r.id == id)
                .ok_or(Error::NotFound)?;
            if (row.server, row.ssh_port, &row.fingerprint)
                != (input.server, input.ssh_port, &input.fingerprint)
            {
                return Err(Error::Conflict.into());
            }
            let target = ssh_target(
                row.server,
                row.ssh_port,
                row.fingerprint.clone(),
                input.password,
                input.private_key,
            )?;
            Ok((target, row))
        })
        .await?;
    app.vps.worker.idle().await?;
    detached(async move {
        let _lease = lease;
        execute(target, row).await.map_err(remote)?;
        clear(&app, id).await?;
        Ok(Json(json!({"ok":true,"cleanup_confirmed":true})))
    })
    .await
}

#[cfg(test)]
mod tests;
