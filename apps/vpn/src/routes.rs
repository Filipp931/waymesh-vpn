//! Single-writer routing configuration. The access database owns the control
//! counter. Updating this table and that counter in one transaction keeps
//! archive checkpoints meaningful for routing-only changes too.
use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use waymesh_access::{Error, Result};
use waymesh_policy::{Decision, Health, Policy, Request};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub policy: Policy,
    pub health: Vec<Health>,
}

impl Routing {
    pub fn contains(&self, group: &str) -> bool {
        self.policy.groups.iter().any(|g| g.id == group)
    }

    pub fn validate(&self) -> std::result::Result<(), waymesh_policy::Error> {
        Self::validate_samples(&self.policy, &self.health)
    }

    pub fn validate_samples(
        policy: &Policy,
        health: &[Health],
    ) -> std::result::Result<(), waymesh_policy::Error> {
        policy.validate()?;
        let ids: BTreeSet<_> = policy.channels.iter().map(|c| c.id).collect();
        let mut seen = BTreeSet::new();
        // Validate even samples for channels outside the group being previewed.
        for h in health {
            if !ids.contains(&h.id)
                || !seen.insert(h.id)
                || h.loss_bp > 10_000
                || (h.online && (h.rtt_ms == 0 || h.mbps == 0))
            {
                return Err(waymesh_policy::Error::InvalidHealth { id: h.id });
            }
        }
        Ok(())
    }

    pub fn install(db: &mut Connection) -> Result<()> {
        let request: Request =
            serde_json::from_str(include_str!("../../../crates/policy/examples/route.json"))
                .map_err(|_| Error::Storage)?;
        let initial = Self {
            policy: request.policy,
            health: request.health,
        };
        initial.validate().map_err(|_| Error::Storage)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS routing (
                 id INTEGER PRIMARY KEY CHECK(id=1),
                 revision INTEGER NOT NULL CHECK(revision>0),
                 body TEXT NOT NULL
             ) STRICT;",
        )?;
        tx.execute(
            "INSERT INTO routing VALUES(1,?1,?2) ON CONFLICT(id) DO NOTHING",
            params![initial.policy.revision, initial.encode()?],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn read(db: &Connection) -> Result<Self> {
        let (revision, body): (u32, String) =
            db.query_row("SELECT revision,body FROM routing WHERE id=1", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
        let value: Self = serde_json::from_str(&body).map_err(|_| Error::Storage)?;
        if value.policy.revision != revision || value.validate().is_err() {
            return Err(Error::Storage);
        }
        Ok(value)
    }

    fn encode(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|_| Error::Storage)
    }

    pub fn save(mut self, db: &mut Connection) -> Result<Self> {
        let current = self.policy.revision;
        self.policy.revision = current.checked_add(1).ok_or(Error::Conflict)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(
            "UPDATE routing SET revision=?1,body=?2 WHERE id=1 AND revision=?3",
            params![self.policy.revision, self.encode()?, current],
        )? != 1
        {
            return Err(Error::Conflict);
        }
        if tx.execute("UPDATE control SET revision=revision+1 WHERE id=1", [])? != 1 {
            return Err(Error::Storage);
        }
        tx.commit()?;
        Ok(self)
    }
}

#[derive(Serialize)]
pub struct Preview {
    decision: Decision,
    paths: Vec<PathCount>,
    denied: u32,
}

#[derive(Serialize)]
struct PathCount {
    path: Vec<u32>,
    count: u32,
}

pub fn simulate(mut request: Request) -> Preview {
    let decision = request.resolve();
    // A caller can recheck one binding, but the histogram concerns new flows.
    request.binding = None;
    let mut counts = BTreeMap::new();
    let mut denied = 0;
    for _ in 0..100 {
        match request.resolve() {
            Decision::Routed { path, .. } => *counts.entry(path).or_default() += 1,
            Decision::Denied { .. } => denied += 1,
        }
        request.seq = request.seq.wrapping_add(1);
    }
    let paths = counts
        .into_iter()
        .map(|(path, count)| PathCount { path, count })
        .collect();
    Preview {
        decision,
        paths,
        denied,
    }
}
