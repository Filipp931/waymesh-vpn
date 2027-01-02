//! A wizard checkpoint or unfinished batch contains public inputs only. The vault
//! remains the sole authority for installation IDs and credentials.
use std::net::Ipv4Addr;

use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use waymesh_access::{Error, Result};

use super::{Identity, Kind, Method, RELAY_DIGEST, Role, Settings, store};

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Port {
    port: u16,
    method: Method,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Draft {
    pub id: Uuid,
    server: Ipv4Addr,
    ssh_port: u16,
    fingerprint: String,
    channels: Vec<Port>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    setup: Option<Settings>,
    #[serde(skip)]
    relay_changed: bool,
}

pub(super) struct TrialPorts {
    pub ports: Vec<u16>,
    pub device: bool,
    pub protocols: Vec<(u16, waymesh_engine::Protocol)>,
}

impl Draft {
    pub(super) fn trial_ports(&self, server: Ipv4Addr, ssh: u16, pin: &str) -> Result<TrialPorts> {
        self.check_payload()?;
        let setup = self.setup.ok_or(Error::Conflict)?;
        if self.server != server
            || self.ssh_port != ssh
            || self.fingerprint != pin
            || setup.role != Kind::Direct
            || setup.source.is_some()
            || setup.exit_id.is_some()
        {
            return Err(Error::Conflict);
        }
        Ok(TrialPorts {
            ports: self.channels.iter().map(|c| c.port).collect(),
            device: setup.device,
            protocols: self
                .channels
                .iter()
                .filter_map(|c| Some((c.port, c.method.protocol()?)))
                .collect(),
        })
    }

    pub(super) fn claims(&self, server: Ipv4Addr, port: u16) -> bool {
        self.server == server && self.channels.iter().any(|c| c.port == port)
    }

    pub(super) fn uses_ssh(&self, server: Ipv4Addr, port: u16) -> bool {
        self.server == server && self.ssh_port == port
    }

    pub(super) fn claims_exit(&self, exit: Uuid) -> bool {
        self.setup.and_then(|s| s.exit_id) == Some(exit)
    }

    fn new(identities: &[Identity], setup: Option<Settings>) -> Result<Self> {
        let first = identities.first().ok_or(Error::Invalid)?;
        Ok(Self {
            id: Uuid::new_v4(),
            server: first.server,
            ssh_port: first.ssh_port,
            fingerprint: first.fingerprint.clone(),
            channels: identities
                .iter()
                .map(|id| Port {
                    port: id.port,
                    method: id.method,
                })
                .collect(),
            setup,
            relay_changed: false,
        })
    }

    fn overlaps(&self, identities: &[Identity]) -> bool {
        identities.iter().any(|id| {
            self.claims(id.server, id.port)
                || matches!(id.role, Role::Entry {exit_id} if self.claims_exit(exit_id))
        })
    }

    fn check_payload(&self) -> Result<()> {
        if self.relay_changed {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

fn settings(first: &Identity, batch: bool) -> Settings {
    let (role, exit_id) = match first.role {
        Role::Direct => (Kind::Direct, None),
        Role::Entry { exit_id } => (Kind::Entry, Some(exit_id)),
        Role::Exit { .. } => (Kind::Exit, None),
    };
    Settings {
        batch,
        device: first.device,
        role,
        source: first.role.source(),
        exit_id,
    }
}

fn take_setup(tx: &Transaction<'_>, id: Uuid) -> Result<Draft> {
    let draft = list(tx)?
        .into_iter()
        .find(|d| d.id == id && d.setup.is_some())
        .ok_or(Error::Conflict)?;
    if tx.execute("DELETE FROM vps_plans WHERE id=?1", [id.to_string()])? != 1 {
        return Err(Error::Conflict);
    }
    Ok(draft)
}

// Each edit changes the ID. A stale browser cannot overwrite or approve a
// later edit. Leave the prior checkpoint intact if validation or writing fails.
pub(super) fn save_setup(
    db: &mut Connection,
    identities: &[Identity],
    setup: Settings,
    replace: Option<Uuid>,
) -> Result<Uuid> {
    let draft = Draft::new(identities, Some(setup))?;
    let tx = db.transaction()?;
    super::change::ensure_clean(&tx)?;
    if let Some(id) = replace {
        take_setup(&tx, id)?.check_payload()?;
    }
    if list(&tx)?.iter().any(|d| d.overlaps(identities)) {
        return Err(Error::Conflict);
    }
    draft.insert(&tx)?;
    store::commit(tx)?;
    Ok(draft.id)
}

// For single installations this runs inside the same transaction as the
// encrypted key and (for an entry) the permanent exit binding.
pub(super) fn consume_single(tx: &Transaction<'_>, id: Uuid, identity: &Identity) -> Result<()> {
    let mut expected = Draft::new(
        std::slice::from_ref(identity),
        Some(settings(identity, false)),
    )?;
    expected.id = id;
    if take_setup(tx, id)? != expected {
        return Err(Error::Conflict);
    }
    Ok(())
}

pub(super) fn for_install(
    db: &Connection,
    ids: &[Identity],
    ports: &[waymesh_provision::PortRequest],
    batch: bool,
    resume: Option<Uuid>,
    setup: Option<Uuid>,
) -> Result<Option<Draft>> {
    let first = ids.first().ok_or(Error::Invalid)?;
    if let Some(id) = setup {
        if resume.is_some() || ports.iter().any(|port| port.id.is_some()) {
            return Err(Error::Conflict);
        }
        let mut expected = Draft::new(ids, Some(settings(first, batch)))?;
        expected.id = id;
        if !list(db)?.contains(&expected) {
            return Err(Error::Conflict);
        }
        return Ok(Some(expected));
    }
    // A retry must identify the original installation. A fresh wizard may
    // never claim a replacement at a port last seen free in another tab.
    if (!batch && ports.first().and_then(|p| p.id) != resume)
        || (!batch && resume.is_some() && store::get(db, first.id)?.status == "ready")
        || (!batch && resume.is_none() && list(db)?.iter().any(|d| d.overlaps(ids)))
        || (batch && resume.is_none() && ports.iter().any(|p| p.id.is_some()))
    {
        return Err(Error::Conflict);
    }
    resolve(db, ids, batch, if batch { resume } else { None })
}

pub(super) fn check_packages(
    db: &Connection,
    id: Uuid,
    server: Ipv4Addr,
    ssh: u16,
    pin: &str,
    saved: &store::Saved,
) -> Result<()> {
    if let Some(plan) = list(db)?.into_iter().find(|p| p.id == id) {
        if plan.server != server || plan.ssh_port != ssh || plan.fingerprint != pin {
            return Err(Error::Conflict);
        }
        return plan.check_payload();
    }
    if saved
        .values()
        .any(|p| p.identity.id == id && p.identity.ssh_port == ssh && !p.removal_pending)
        && store::get(db, id)?.status != "ready"
    {
        return Ok(());
    }
    Err(Error::Conflict)
}

pub(super) fn public(db: &Connection) -> Result<Vec<Value>> {
    Ok(list(db)?
        .into_iter()
        .map(|draft| {
            let mut data = json!(draft);
            if draft.relay_changed {
                data["relay_changed"] = true.into();
            }
            data
        })
        .collect())
}

pub(super) fn list(db: &Connection) -> Result<Vec<Draft>> {
    let mut statement = db.prepare("SELECT id,plan,relay_digest FROM vps_plans ORDER BY rowid")?;
    Ok(statement
        .query_map([], |row| {
            let mut draft: Draft = serde_json::from_slice(&row.get::<_, Vec<u8>>(1)?)
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            draft.relay_changed = row.get::<_, Vec<u8>>(2)? != *RELAY_DIGEST;
            if draft.id.to_string() != row.get::<_, String>(0)?
                || !(1..=16).contains(&draft.channels.len())
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok(draft)
        })?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn check_pin(db: &Connection, server: Ipv4Addr, ssh_port: u16, pin: &str) -> Result<()> {
    if list(db)?
        .iter()
        .any(|d| d.server == server && d.ssh_port == ssh_port && d.fingerprint != pin)
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

pub(super) fn resolve(
    db: &Connection,
    identities: &[Identity],
    batch: bool,
    resume: Option<Uuid>,
) -> Result<Option<Draft>> {
    let first = identities.first().ok_or(Error::Invalid)?;
    let mut draft = Draft::new(identities, None)?;
    for saved in list(db)? {
        if !saved.overlaps(identities) {
            continue;
        }
        if saved.setup.is_some() {
            return Err(Error::Conflict);
        }
        // A single-channel retry may complete one step, never change the
        // saved method or turn an unstarted desktop port into a device key.
        draft.id = saved.id;
        let same = if batch {
            draft == saved && resume == Some(saved.id)
        } else {
            first.role == Role::Direct
                && !first.device
                && first.ssh_port == saved.ssh_port
                && first.fingerprint == saved.fingerprint
                && saved.channels.contains(&draft.channels[0])
        };
        if !same {
            return Err(Error::Conflict);
        }
        saved.check_payload()?;
        return Ok(batch.then_some(saved));
    }
    if resume.is_some() {
        return Err(Error::Conflict);
    }
    Ok(batch.then_some(draft))
}

impl Draft {
    fn bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| Error::Storage)
    }

    fn insert(&self, tx: &Transaction<'_>) -> Result<()> {
        tx.execute(
            "INSERT INTO vps_plans(id,plan,relay_digest) VALUES (?1,?2,?3)",
            params![self.id.to_string(), self.bytes()?, RELAY_DIGEST.as_slice()],
        )?;
        Ok(())
    }

    pub fn start(mut self, db: &mut Connection) -> Result<Uuid> {
        let tx = db.transaction()?;
        super::change::ensure_clean(&tx)?;
        if let Some(settings) = self.setup {
            if !settings.batch {
                return Ok(self.id);
            }
            // Atomically promote a wizard to an immutable batch. A stale
            // wizard ID can no longer edit, forget or start this batch.
            if take_setup(&tx, self.id)? != self {
                return Err(Error::Conflict);
            }
            self.id = Uuid::new_v4();
            self.setup = None;
        } else if list(&tx)?.contains(&self) {
            return Ok(self.id);
        }
        self.insert(&tx)?;
        store::commit(tx)?;
        Ok(self.id)
    }
}

pub(super) fn forget(db: &mut Connection, id: Uuid) -> Result<()> {
    let tx = db.transaction()?;
    if tx.execute("DELETE FROM vps_plans WHERE id=?1", [id.to_string()])? != 1 {
        return Err(Error::NotFound);
    }
    store::commit(tx)
}

// Removal invalidates the revoked step before any remote command. Keep
// other steps in order, even after a timeout or interrupted removal.
pub(super) fn revoke(tx: &Transaction<'_>, identity: &Identity) -> Result<()> {
    for mut draft in list(tx)? {
        if draft.setup.and_then(|s| s.exit_id) == Some(identity.id) {
            take_setup(tx, draft.id)?;
            continue;
        }
        if draft.server == identity.server && draft.channels.iter().any(|p| p.port == identity.port)
        {
            draft.channels.retain(|p| p.port != identity.port);
            if draft.channels.is_empty() {
                tx.execute("DELETE FROM vps_plans WHERE id=?1", [draft.id.to_string()])?;
            } else {
                // A stale tab must not be able to approve packages for, or
                // forget, a different list of ports. Preserve the digest.
                let old = draft.id;
                draft.id = Uuid::new_v4();
                tx.execute(
                    "UPDATE vps_plans SET id=?2, plan=?3 WHERE id=?1",
                    params![old.to_string(), draft.id.to_string(), draft.bytes()?],
                )?;
            }
        }
    }
    Ok(())
}
