//! Owner-only desired state. Saving and reviewing never start a VPS operation.
use std::net::Ipv4Addr;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    routing::{get, post},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use waymesh_access::Error;

use super::{Identity, Method, Role, plans, store, worker};
use crate::{
    api::{Bearer, Failure},
    control::Control,
    http::App,
};

#[path = "pro/check.rs"]
mod check;
#[path = "pro/guard.rs"]
mod guard;
#[path = "pro/review.rs"]
mod review;
#[cfg(test)]
#[path = "pro/tests.rs"]
mod tests;

pub(super) use guard::protected_trial_ports;
pub(crate) use guard::{ConnectionGuard, HostGuard, StepGuard};
pub(super) use guard::{Edit, managed};
use review::{Action, Review, Step};

type Result<T, E = Error> = std::result::Result<T, E>;

const FORMAT: u32 = 1;
const BODY_LIMIT: usize = 96 * 1024;

pub(crate) fn router() -> Router<App> {
    Router::new()
        .route("/pro", get(load).post(save))
        .route("/pro/review", post(inspect))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

// Reject positional arrays as well as duplicate or unknown keys at every
// level. No untyped JSON, credentials, approvals or generated installation IDs.
macro_rules! document {
    ($name:ident { $($fields:tt)* }) => {
        #[derive(Clone, Deserialize, Serialize)]
        #[serde(remote = "Self", deny_unknown_fields)]
        struct $name { $($fields)* }
        object_only!($name);
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                Self::serialize(self, serializer)
            }
        }
    };
}

document!(Snapshot {
    version: u32,
    plan: Plan,
});

document!(Plan {
    schema: u32,
    hosts: Vec<Host>,
    channels: Vec<Channel>,
    groups: Vec<Group>,
    rules: Vec<Rule>,
});

document!(Host {
    id: String,
    name: String,
    server: String,
    ssh_port: u32,
    fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    zone: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    zone_source: String,
});

document!(Channel {
    id: String,
    name: String,
    host_id: String,
    port: u32,
    method: String,
    role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_id: Option<String>,
});

document!(Group {
    id: String,
    name: String,
    mode: String,
    channels: Vec<String>,
});

document!(Rule {
    id: String,
    kind: String,
    group_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    value: String,
});

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Request {
    version: u32,
    #[serde(default, deserialize_with = "optional")]
    plan: Option<Plan>,
}
object_only!(Request);

// Only omission selects the durable plan. A malformed candidate must never
// accidentally produce a valid review of a different document.
pub(super) fn optional<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl Snapshot {
    fn empty() -> Self {
        Self {
            version: 0,
            plan: Plan {
                schema: FORMAT,
                hosts: vec![],
                channels: vec![],
                groups: vec![],
                rules: vec![],
            },
        }
    }

    fn read(db: &Connection) -> Result<Self> {
        if !db.table_exists(None, "pro_plan")? {
            return Ok(Self::empty());
        }
        let row: Option<(u32, Vec<u8>)> = db
            .query_row("SELECT version,body FROM pro_plan WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        // The table and its first row are created in the same commit.
        let (version, bytes) = row.ok_or(Error::Storage)?;
        if version == 0 || bytes.len() > BODY_LIMIT {
            return Err(Error::Storage);
        }
        let plan: Plan = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
        plan.storable().map_err(|_| Error::Storage)?;
        Ok(Self { version, plan })
    }

    fn current(db: &Connection, expected: u32) -> Result<Self> {
        let board = Self::read(db)?;
        if board.version != expected {
            return Err(Error::Conflict);
        }
        Ok(board)
    }

    fn write(mut self, db: &mut Connection) -> Result<Self> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::change::ensure_clean(&tx)?;
        self.write_in(&tx)?;
        store::commit(tx)?;
        Ok(self)
    }

    fn body(&self) -> Result<Vec<u8>> {
        self.plan.storable()?;
        let body = serde_json::to_vec(&self.plan).map_err(|_| Error::Storage)?;
        if body.len() > BODY_LIMIT {
            return Err(Error::Invalid);
        }
        Ok(body)
    }

    fn write_in(&mut self, tx: &Transaction<'_>) -> Result<()> {
        let body = self.body()?;
        Self::current(tx, self.version)?;
        let next = self.version.checked_add(1).ok_or(Error::Conflict)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS pro_plan(
                id INTEGER PRIMARY KEY CHECK(id=1),
                version INTEGER NOT NULL CHECK(version>0),
                body BLOB NOT NULL
            ) STRICT;",
        )?;
        if tx.execute(
            "INSERT INTO pro_plan(id,version,body) VALUES(1,?1,?2)
             ON CONFLICT(id) DO UPDATE SET version=excluded.version,body=excluded.body
             WHERE version=?3",
            params![next, body, self.version],
        )? != 1
        {
            return Err(Error::Conflict);
        }
        self.version = next;
        Ok(())
    }
}

type Reply<T> = std::result::Result<Json<T>, Failure>;

async fn load(State(app): State<App>, owner: Bearer) -> Reply<Snapshot> {
    app.owner(owner, |ctl, _| Ok(Snapshot::read(&ctl.db)?))
        .await
        .map(Json)
}

async fn save(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<Snapshot>,
) -> Reply<Snapshot> {
    // All VPS operations hold this same lease through remote work and cleanup.
    let (_lease, snapshot) = app
        .exclusive(owner, move |ctl, _| Ok(input.write(&mut ctl.db)?))
        .await?;
    Ok(Json(snapshot))
}

async fn inspect(
    State(app): State<App>,
    owner: Bearer,
    Json(input): Json<Request>,
) -> Reply<Review> {
    let (_lease, mut report) = app
        .exclusive(owner, move |ctl, token| {
            let board = Snapshot::current(&ctl.db, input.version)?;
            let saved = input.plan.is_none();
            let plan = input.plan.unwrap_or(board.plan);
            plan.bounded()?;
            Ok(plan.review(ctl, token, board.version, saved)?)
        })
        .await?;
    if app.vps.worker.idle().await.is_err() {
        report.extra.clear();
    }
    Ok(Json(report))
}
