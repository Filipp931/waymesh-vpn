//! Optional context on the normal owner operations. Call under the same VPS
//! lease as execution, after owner authentication. Never accept a reviewed
//! step or installation descriptor supplied by the browser as authority.
use super::*;

#[derive(Clone, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct HostGuard {
    pub(crate) version: u32,
    pub(crate) host_id: String,
}
object_only!(HostGuard);

impl HostGuard {
    pub(in crate::vps) fn check_host(
        &self,
        ctl: &mut Control,
        token: &str,
        server: Ipv4Addr,
        ssh: u16,
        pin: &str,
    ) -> Result<()> {
        ctl.access.list_groups(token, crate::control::now()?)?;
        let board = Snapshot::current(&ctl.db, self.version)?;
        let mut hosts = board
            .plan
            .hosts
            .iter()
            .filter(|h| h.server == server.to_string());
        let host = hosts.next().ok_or(Error::Conflict)?;
        require(
            hosts.next().is_none()
                && host.id == self.host_id
                && host.ssh_port == u32::from(ssh)
                && host.fingerprint == pin,
        )?;
        super::super::check_host(server, ssh, pin).map_err(|_| Error::Invalid)?;
        let saved = ctl.vault.host(&ctl.db, token, server, ssh, pin)?;
        require(
            !saved.contains_key(&ssh)
                && !board
                    .plan
                    .channels
                    .iter()
                    .any(|c| c.host_id == self.host_id && c.port == host.ssh_port)
                && !plans::list(&ctl.db)?.iter().any(|d| d.claims(server, ssh)),
        )
    }
}

#[derive(Clone, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct StepGuard {
    version: u32,
    channel_id: String,
    action: String,
}
object_only!(StepGuard);

#[derive(Clone, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct ConnectionGuard {
    version: u32,
    group_id: String,
}
object_only!(ConnectionGuard);

fn current(ctl: &mut Control, token: &str, version: u32) -> Result<Review> {
    ctl.access.list_groups(token, crate::control::now()?)?;
    let board = Snapshot::current(&ctl.db, version)?;
    let report = board.plan.review(ctl, token, version, true)?;
    require(report.valid)?;
    Ok(report)
}

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Conflict)
}

impl StepGuard {
    fn resolve(&self, ctl: &mut Control, token: &str, mutation: bool) -> Result<(Step, Identity)> {
        let report = current(ctl, token, self.version)?;
        let mut step = report
            .steps
            .into_iter()
            .find(|s| {
                if mutation {
                    s.action != Action::Keep
                } else {
                    s.channel_id == self.channel_id
                }
            })
            .ok_or(Error::Conflict)?;
        require(
            step.channel_id == self.channel_id && serde_json::json!(step.action) == self.action,
        )?;
        let expected = step.expected.take().ok_or(Error::Conflict)?;
        // A read-only inventory can inspect the entry's sockets before B
        // exists. No reservation may ever use the placeholder exit ID.
        if mutation {
            require(!matches!(expected.role, Role::Entry{exit_id} if exit_id.is_nil()))?;
        }
        Ok((step, expected))
    }

    pub(in crate::vps) fn check_preflight(
        &self,
        ctl: &mut Control,
        token: &str,
        (server, ssh, pin): (Ipv4Addr, u16, &str),
        ports: &[u16],
        source: Option<Ipv4Addr>,
    ) -> Result<()> {
        let (_, expected) = self.resolve(ctl, token, false)?;
        require(
            target(&expected, server, ssh, pin)
                && ports == [expected.port]
                && source == expected.role.source(),
        )
    }

    pub(in crate::vps) fn check_packages(
        &self,
        ctl: &mut Control,
        token: &str,
        server: Ipv4Addr,
        ssh: u16,
        pin: &str,
        plan_id: Uuid,
    ) -> Result<()> {
        let (step, expected) = self.resolve(ctl, token, true)?;
        require(
            step.action == Action::Resume
                && target(&expected, server, ssh, pin)
                && step.setup_id.or(step.installation_id) == Some(plan_id),
        )
    }

    pub(in crate::vps) fn check_probe(
        &self,
        ctl: &mut Control,
        token: &str,
        id: Uuid,
    ) -> Result<()> {
        let (step, expected) = self.resolve(ctl, token, false)?;
        require(
            matches!(step.action, Action::Keep | Action::Verify)
                && step.installation_id == Some(id)
                && expected.role.source().is_none(),
        )
    }

    pub(in crate::vps) fn check_setup(
        &self,
        ctl: &mut Control,
        token: &str,
        ids: &[Identity],
    ) -> Result<()> {
        let (step, expected) = self.resolve(ctl, token, true)?;
        require(step.action == Action::Create && matches_request(expected, ids))
    }

    pub(in crate::vps) fn check_install(
        &self,
        ctl: &mut Control,
        token: &str,
        ids: &[Identity],
        setup: Option<Uuid>,
        resume: Option<Uuid>,
    ) -> Result<()> {
        let (step, expected) = self.resolve(ctl, token, true)?;
        require(
            step.action == Action::Resume
                && step.setup_id == setup
                && step.installation_id == resume
                && matches_request(expected, ids),
        )
    }
}

fn target(expected: &Identity, server: Ipv4Addr, ssh: u16, pin: &str) -> bool {
    expected.server == server && expected.ssh_port == ssh && expected.fingerprint == pin
}

fn matches_request(mut expected: Identity, ids: &[Identity]) -> bool {
    let [id] = ids else { return false };
    // Setup creates a candidate UUID. A retry resolves the original ID from
    // the authenticated vault and checks it against the explicit resume ID.
    expected.id = id.id;
    expected == *id
}

impl ConnectionGuard {
    pub(in crate::vps) fn check_connection(
        &self,
        ctl: &mut Control,
        token: &str,
        ids: &[Uuid],
        mode: Option<worker::Mode>,
    ) -> Result<()> {
        let group = current(ctl, token, self.version)?
            .connection
            .ok_or(Error::Conflict)?;
        require(
            group.group_id == self.group_id
                && group.ids == ids
                && match mode {
                    Some(mode) => {
                        ids.len() >= 2 && serde_json::json!(mode) == serde_json::json!(group.mode)
                    }
                    None => ids.len() == 1,
                },
        )
    }
}
