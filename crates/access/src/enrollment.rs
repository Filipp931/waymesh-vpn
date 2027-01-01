use std::net::IpAddr;

use rusqlite::{Connection, OptionalExtension, Row, params};
use secrecy::ExposeSecret;
use uuid::Uuid;

use crate::{
    AccessStore, Claim, Device, DeviceProof, DeviceStatus, Error, Invite, InvitePreview,
    PROOF_WINDOW_SECS, Profile, Result,
    auth::{INVITE, new_token, token_hash},
    check_time,
    db::{commit_change, read_id, revision},
    groups::person,
};

pub const MAX_INVITE_TTL_SECS: i64 = 7 * 24 * 60 * 60;

const DEVICE: &str =
    "SELECT d.id,i.person_id,d.public_key,d.model,d.os,d.peer_ip,d.requested_at,d.status,d.updated_at
     FROM devices d JOIN invites i ON i.id=d.invite_id";

fn read_device(r: &Row<'_>) -> rusqlite::Result<Device> {
    let status = match r.get::<_, String>(7)?.as_str() {
        "pending" => DeviceStatus::Pending,
        "approved" => DeviceStatus::Approved,
        "rejected" => DeviceStatus::Rejected,
        "revoked" => DeviceStatus::Revoked,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(Device {
        id: read_id(r, 0)?,
        person_id: read_id(r, 1)?,
        public_key: r.get(2)?,
        model: r.get(3)?,
        os: r.get(4)?,
        peer_ip: r
            .get::<_, String>(5)?
            .parse()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        requested_at: r.get(6)?,
        status,
        updated_at: r.get(8)?,
    })
}

fn device(db: &Connection, id: Uuid) -> Result<Device> {
    db.query_row(
        &format!("{DEVICE} WHERE d.id=?1"),
        [id.to_string()],
        read_device,
    )
    .optional()?
    .ok_or(Error::NotFound)
}

impl AccessStore {
    pub fn issue_invite(
        &mut self,
        token: &str,
        person_id: Uuid,
        ttl_secs: i64,
        now: i64,
    ) -> Result<Invite> {
        let tx = self.owner_change(token, now)?;
        if !(1..=MAX_INVITE_TTL_SECS).contains(&ttl_secs) {
            return Err(Error::Invalid);
        }
        person(&tx, person_id)?;
        let token = new_token(INVITE)?;
        let hash = token_hash(token.expose_secret(), INVITE).ok_or(Error::Crypto)?;
        let expires_at = now + ttl_secs;
        let id = Uuid::new_v4();
        tx.execute(
            "INSERT INTO invites(id,token_hash,person_id,created_at,expires_at)
             VALUES (?1,?2,?3,?4,?5)",
            params![id.to_string(), hash, person_id.to_string(), now, expires_at],
        )?;
        commit_change(tx)?;
        Ok(Invite {
            id,
            token,
            expires_at,
        })
    }

    pub fn cancel_invite(&mut self, token: &str, invite_id: Uuid, now: i64) -> Result<()> {
        let tx = self.owner_change(token, now)?;
        if tx.execute(
            "UPDATE invites SET cancelled_at=?2 WHERE id=?1 AND cancelled_at IS NULL
             AND expires_at>?2 AND NOT EXISTS(SELECT 1 FROM devices WHERE invite_id=?1)",
            params![invite_id.to_string(), now],
        )? != 1
        {
            return Err(Error::InvalidInvite);
        }
        commit_change(tx)
    }

    /// Safe for GET, link previewers and repeated scans. No state transition.
    pub fn preview_invite(&self, invite: &str, now: i64) -> Result<InvitePreview> {
        check_time(now)?;
        let hash = token_hash(invite, INVITE).ok_or(Error::InvalidInvite)?;
        self.db
            .query_row(
                "SELECT expires_at FROM invites i WHERE token_hash=?1 AND created_at<=?2
             AND expires_at>?2 AND cancelled_at IS NULL
             AND NOT EXISTS(SELECT 1 FROM devices WHERE invite_id=i.id)",
                params![hash, now],
                |r| {
                    Ok(InvitePreview {
                        expires_at: r.get(0)?,
                    })
                },
            )
            .optional()?
            .ok_or(Error::InvalidInvite)
    }

    /// Only a byte-identical signed retry while pending and unexpired is idempotent.
    /// The observed IP and acceptance time remain those of the first claim.
    pub fn claim(
        &mut self,
        invite: &str,
        claim: &Claim,
        peer_ip: IpAddr,
        now: i64,
    ) -> Result<Device> {
        check_time(now)?;
        let token = token_hash(invite, INVITE).ok_or(Error::InvalidInvite)?;
        let hash = claim.verify(invite)?;
        let tx = self.write()?;
        let invite_id: String = tx
            .query_row(
                "SELECT id FROM invites WHERE token_hash=?1 AND created_at<=?2 AND expires_at>?2
             AND cancelled_at IS NULL",
                params![token, now],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::InvalidInvite)?;

        let existing: Option<(Uuid, [u8; 32])> = tx
            .query_row(
                "SELECT id,claim_hash FROM devices WHERE invite_id=?1",
                [&invite_id],
                |r| Ok((read_id(r, 0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((id, previous)) = existing {
            let existing = device(&tx, id)?;
            return if hash == previous && existing.status == DeviceStatus::Pending {
                Ok(existing)
            } else {
                Err(Error::Replay)
            };
        }
        let id = Uuid::new_v4();
        if tx.execute(
            "INSERT INTO devices(id,invite_id,request_id,claim_hash,public_key,model,os,
                                 peer_ip,requested_at,status,updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'pending',?9)
             ON CONFLICT DO NOTHING",
            params![
                id.to_string(),
                invite_id,
                claim.request_id.to_string(),
                hash,
                claim.public_key,
                claim.model,
                claim.os,
                peer_ip.to_string(),
                now
            ],
        )? != 1
        {
            return Err(Error::Replay);
        }
        let created = device(&tx, id)?;
        commit_change(tx)?;
        Ok(created)
    }

    pub fn list_devices(&mut self, token: &str, now: i64) -> Result<Vec<Device>> {
        let tx = self.owner_read(token, now)?;
        let mut stmt = tx.prepare(&format!("{DEVICE} ORDER BY d.requested_at,d.id"))?;
        Ok(stmt
            .query_map([], read_device)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn approve(&mut self, token: &str, device_id: Uuid, now: i64) -> Result<Device> {
        self.transition(token, device_id, DeviceStatus::Approved, now)
    }

    pub fn reject(&mut self, token: &str, device_id: Uuid, now: i64) -> Result<Device> {
        self.transition(token, device_id, DeviceStatus::Rejected, now)
    }

    pub fn revoke(&mut self, token: &str, device_id: Uuid, now: i64) -> Result<Device> {
        self.transition(token, device_id, DeviceStatus::Revoked, now)
    }

    fn transition(
        &mut self,
        token: &str,
        id: Uuid,
        next: DeviceStatus,
        now: i64,
    ) -> Result<Device> {
        let tx = self.owner_change(token, now)?;
        let current = device(&tx, id)?;
        let next = match (current.status, next) {
            (DeviceStatus::Pending, DeviceStatus::Approved) => "approved",
            (DeviceStatus::Pending, DeviceStatus::Rejected) => "rejected",
            (DeviceStatus::Approved, DeviceStatus::Revoked) => "revoked",
            _ => return Err(Error::Conflict),
        };
        tx.execute(
            "UPDATE devices SET status=?1,updated_at=?2 WHERE id=?3",
            params![next, now, id.to_string()],
        )?;
        let updated = device(&tx, id)?;
        commit_change(tx)?;
        Ok(updated)
    }

    /// Read live rights and consume a fresh proof in a single serialized transaction.
    pub fn profile(&mut self, proof: &DeviceProof, now: i64) -> Result<Profile> {
        check_time(now)?;
        let tx = self.write()?;
        let device = match device(&tx, proof.device_id) {
            Err(Error::NotFound) => return Err(Error::InvalidProof),
            other => other?,
        };
        proof.verify(&device.public_key, now)?;
        if matches!(
            device.status,
            DeviceStatus::Rejected | DeviceStatus::Revoked
        ) {
            return Err(Error::Denied);
        }
        // A worker can obtain its timestamp before another connection prunes.
        // Never allow validation to move behind a committed pruning boundary.
        if tx.execute(
            "UPDATE control SET profile_time=?1 WHERE id=1 AND profile_time<=?1",
            [now],
        )? != 1
        {
            return Err(Error::InvalidProof);
        }
        tx.execute("DELETE FROM profile_nonces WHERE valid_until<?1", [now])?;
        if tx.execute(
            "INSERT INTO profile_nonces(device_id,nonce,valid_until) VALUES (?1,?2,?3)
             ON CONFLICT DO NOTHING",
            params![
                device.id.to_string(),
                proof.nonce.to_string(),
                proof.issued_at + PROOF_WINDOW_SECS
            ],
        )? != 1
        {
            return Err(Error::Replay);
        }
        if device.status == DeviceStatus::Pending {
            // A proof observed before approval must not become usable after approval.
            tx.commit()?;
            return Err(Error::Pending);
        }
        let control_revision = revision(&tx)?;
        let profile = tx.query_row(
            "SELECT p.group_id,p.membership_version,g.version,g.policy_group
             FROM people p JOIN groups g ON g.id=p.group_id WHERE p.id=?1",
            [device.person_id.to_string()],
            |r| {
                Ok(Profile {
                    device_id: device.id,
                    person_id: device.person_id,
                    group_id: read_id(r, 0)?,
                    membership_version: crate::db::read_version(r, 1)?,
                    group_version: crate::db::read_version(r, 2)?,
                    policy_group: r.get(3)?,
                    control_revision,
                })
            },
        )?;
        tx.commit()?;
        Ok(profile)
    }
}
