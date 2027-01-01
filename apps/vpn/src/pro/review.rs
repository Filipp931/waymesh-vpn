//! Compare the entire board against authenticated vault descriptors and
//! wizard checkpoints. This does no network I/O and releases no keys.
use std::collections::{BTreeMap, BTreeSet};

use super::check::{Issue, Issues};
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Action {
    Create,
    Resume,
    Verify,
    Keep,
    Blocked,
}

#[derive(Serialize)]
pub(super) struct Step {
    pub channel_id: String,
    host_id: String,
    role: String,
    pub action: Action,
    depends_on: Option<String>,
    pub installation_id: Option<Uuid>,
    pub setup_id: Option<Uuid>,
    source: Option<Ipv4Addr>,
    exit_id: Option<Uuid>,
    #[serde(skip)]
    pub expected: Option<Identity>,
}

#[derive(Serialize)]
pub(super) struct ConnectionPlan {
    pub group_id: String,
    pub mode: worker::Mode,
    pub ids: Vec<Uuid>,
}

#[derive(Serialize)]
pub(super) struct Review {
    version: u32,
    saved: bool,
    pub valid: bool,
    issues: Vec<Issue>,
    pub steps: Vec<Step>,
    pub extra: Vec<Uuid>,
    preview: Vec<String>,
    pub connection: Option<ConnectionPlan>,
}

struct Inventory<'a> {
    ctl: &'a Control,
    token: &'a str,
    hosts: BTreeMap<&'a str, (&'a Host, Ipv4Addr, store::Saved)>,
    drafts: Vec<plans::Draft>,
}

impl<'a> Inventory<'a> {
    fn read(ctl: &'a Control, token: &'a str, plan: &'a Plan, issues: &mut Issues) -> Result<Self> {
        let drafts = plans::list(&ctl.db)?;
        let mut hosts = BTreeMap::new();
        for (i, h) in plan.hosts.iter().enumerate() {
            if issues.affects(&format!("hosts[{i}]")) {
                continue;
            }
            let ip = h.server.parse().map_err(|_| Error::Invalid)?;
            let ssh = u16::try_from(h.ssh_port).map_err(|_| Error::Invalid)?;
            match ctl.vault.host(&ctl.db, token, ip, ssh, &h.fingerprint) {
                Ok(saved) => {
                    if saved.contains_key(&ssh) || drafts.iter().any(|d| d.claims(ip, ssh)) {
                        issues.add(
                            format!("hosts[{i}].ssh_port"),
                            "reserved",
                            "This SSH port is already reserved for a channel.",
                        );
                    } else {
                        hosts.insert(h.id.as_str(), (h, ip, saved));
                    }
                }
                Err(Error::Conflict) => issues.add(
                    format!("hosts[{i}].fingerprint"),
                    "pin",
                    "The SSH fingerprint differs from a saved host or setup.",
                ),
                Err(e) => return Err(e),
            }
        }
        Ok(Self {
            ctl,
            token,
            hosts,
            drafts,
        })
    }

    fn installation(&self, channel: &Channel) -> Option<Uuid> {
        let (_, _, saved) = self.hosts.get(channel.host_id.as_str())?;
        Some(saved.get(&u16::try_from(channel.port).ok()?)?.identity.id)
    }

    fn compare(&self, step: &mut Step, channel: &Channel, peer: Option<&Channel>) -> Result<()> {
        let (h, ip, saved) = self
            .hosts
            .get(channel.host_id.as_str())
            .ok_or(Error::Conflict)?;
        let port = u16::try_from(channel.port).map_err(|_| Error::Conflict)?;
        if saved.values().any(|p| p.identity.ssh_port == port)
            || self.drafts.iter().any(|d| d.uses_ssh(*ip, port))
        {
            return Err(Error::Conflict);
        }
        let role = match channel.role.as_str() {
            "direct" => Role::Direct,
            "exit" => {
                let entry = peer.ok_or(Error::Conflict)?;
                let source = self
                    .hosts
                    .get(entry.host_id.as_str())
                    .ok_or(Error::Conflict)?
                    .1;
                step.source = Some(source);
                Role::Exit {
                    source,
                    entry_id: self.installation(entry),
                }
            }
            "entry" => {
                let exit = peer.ok_or(Error::Conflict)?;
                step.exit_id = self.installation(exit);
                // The new UUID comes from B's durable reservation. A placeholder
                // is usable only for this offline comparison, never for execution.
                Role::Entry {
                    exit_id: step.exit_id.unwrap_or_default(),
                }
            }
            _ => return Err(Error::Conflict),
        };
        let mut expected = Identity {
            id: self.installation(channel).unwrap_or_default(),
            server: *ip,
            ssh_port: h.ssh_port.try_into().map_err(|_| Error::Conflict)?,
            port,
            method: channel.method().ok_or(Error::Conflict)?,
            fingerprint: h.fingerprint.clone(),
            device: false,
            role,
        };
        let db = &self.ctl.db;
        if let Some(record) = saved.get(&port) {
            if record.identity != expected || record.removal_pending || expected.id.is_nil() {
                return Err(Error::Conflict);
            }
            let current = store::get(db, expected.id)?;
            if current.relay_matches == Some(false) {
                return Err(Error::Conflict);
            }
            step.action = match (
                current.status.as_str(),
                current.confirmed,
                current.installed,
            ) {
                ("ready", true, true) => {
                    if !matches!(role, Role::Exit { .. }) {
                        self.ctl.vault.client(db, self.token, &current)?;
                    }
                    Action::Keep
                }
                ("failed", true, true) if !matches!(role, Role::Exit { .. }) => Action::Verify,
                ("pending" | "failed", false, _) => {
                    let request = self.ctl.vault.port_request(db, self.token, &mut expected)?;
                    plans::for_install(
                        db,
                        std::slice::from_ref(&expected),
                        &[request],
                        false,
                        Some(expected.id),
                        None,
                    )?;
                    Action::Resume
                }
                _ => return Err(Error::Conflict),
            };
            step.installation_id = Some(expected.id);
        } else {
            if matches!(
                role,
                Role::Exit {
                    entry_id: Some(_),
                    ..
                }
            ) {
                return Err(Error::Conflict);
            }
            // A setup may reserve the same port or the exit binding. Never
            // take over a batch, a changed payload or a differently pinned setup.
            let draft = self
                .drafts
                .iter()
                .find(|d| d.claims(*ip, port) || step.exit_id.is_some_and(|id| d.claims_exit(id)));
            if let Some(d) = draft {
                let id = d.id;
                let request = self.ctl.vault.port_request(db, self.token, &mut expected)?;
                plans::for_install(
                    db,
                    std::slice::from_ref(&expected),
                    &[request],
                    false,
                    None,
                    Some(id),
                )?;
                step.setup_id = Some(id);
                step.action = Action::Resume;
            } else {
                if let Some(id) = step.exit_id
                    && store::get(db, id)?.status == "ready"
                {
                    self.ctl.vault.port_request(db, self.token, &mut expected)?;
                }
                step.action = Action::Create;
            }
        }
        step.expected = Some(expected);
        Ok(())
    }

    // Only list known, unused desktop services for manual inspection. This
    // output is never a removal request or evidence that removal is safe.
    fn extras(&self, steps: &[Step]) -> Result<Vec<Uuid>> {
        let used: BTreeSet<_> = steps.iter().filter_map(|s| s.installation_id).collect();
        let mut extra = vec![];
        for (_, _, saved) in self.hosts.values() {
            for p in saved.values() {
                let id = &p.identity;
                if !used.contains(&id.id)
                    && id.role == Role::Direct
                    && !id.device
                    && !p.removal_pending
                    && !self.drafts.iter().any(|d| d.claims(id.server, id.port))
                {
                    let record = store::get(&self.ctl.db, id.id)?;
                    if record.confirmed && record.status == "ready" {
                        extra.push(id.id);
                    }
                }
            }
        }
        extra.sort_unstable();
        Ok(extra)
    }
}

impl Plan {
    pub(super) fn review(
        &self,
        ctl: &Control,
        token: &str,
        version: u32,
        saved: bool,
    ) -> Result<Review> {
        let mut issues = self.validate();
        let inventory = Inventory::read(ctl, token, self, &mut issues)?;
        let mut order = self.channels.iter().enumerate().collect::<Vec<_>>();
        order.sort_by_key(|(_, c)| match c.role.as_str() {
            "exit" => 0,
            "entry" => 2,
            _ => 1,
        });
        let mut steps = Vec::<Step>::new();
        for (i, c) in order {
            let path = format!("channels[{i}]");
            let mut step = Step {
                channel_id: c.id.clone(),
                host_id: c.host_id.clone(),
                role: c.role.clone(),
                action: Action::Blocked,
                depends_on: c.exit_id.clone(),
                installation_id: None,
                setup_id: None,
                source: None,
                exit_id: None,
                expected: None,
            };
            let peer = self.channels.iter().find(|other| match c.role.as_str() {
                "entry" => c.exit_id.as_ref() == Some(&other.id),
                "exit" => other.exit_id.as_ref() == Some(&c.id),
                _ => false,
            });
            if !issues.affects(&path) && inventory.hosts.contains_key(c.host_id.as_str()) {
                if c.role == "entry"
                    && !steps.iter().any(|s| {
                        c.exit_id.as_ref() == Some(&s.channel_id) && s.action != Action::Blocked
                    })
                {
                    issues.add(
                        format!("{path}.exit_id"),
                        "dependency",
                        "Resolve the exit before deploying this entry.",
                    );
                } else {
                    match inventory.compare(&mut step, c, peer) {
                        Ok(()) => (),
                        Err(Error::Conflict | Error::Denied) => issues.add(
                            format!("{path}.port"),
                            "conflict",
                            "A saved service, port or setup conflicts with this channel. Inspect the VPS before continuing.",
                        ),
                        Err(error) => return Err(error),
                    }
                }
            }
            steps.push(step);
        }
        let valid = issues.0.is_empty() && steps.iter().all(|s| s.action != Action::Blocked);
        let extra = if valid {
            inventory.extras(&steps)?
        } else {
            vec![]
        };
        let connection = if valid && saved {
            self.connection(&steps)
        } else {
            None
        };
        Ok(Review {
            version,
            saved,
            valid,
            issues: issues.0,
            steps,
            extra,
            connection,
            preview: self
                .rules
                .iter()
                .filter(|r| r.kind == "domain")
                .map(|r| r.id.clone())
                .collect(),
        })
    }

    fn connection(&self, steps: &[Step]) -> Option<ConnectionPlan> {
        let rule = self.rules.iter().find(|r| r.kind == "default")?;
        let group = self.groups.iter().find(|g| g.id == rule.group_id)?;
        let ids = group
            .channels
            .iter()
            .map(|key| {
                steps
                    .iter()
                    .find(|s| &s.channel_id == key && s.action == Action::Keep)?
                    .installation_id
            })
            .collect::<Option<_>>()?;
        Some(ConnectionPlan {
            group_id: group.id.clone(),
            mode: group.mode()?,
            ids,
        })
    }
}
