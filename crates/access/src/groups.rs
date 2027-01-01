use rusqlite::{Connection, OptionalExtension, Row, params};
use uuid::Uuid;

use crate::{
    AccessStore, Error, Group, GroupRights, Person, Result,
    db::{commit_change, read_id},
    validate_label,
};

fn validate_rights(rights: &GroupRights) -> Result<()> {
    let id = &rights.policy_group;
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn read_group(r: &Row<'_>) -> rusqlite::Result<Group> {
    Ok(Group {
        id: read_id(r, 0)?,
        name: r.get(1)?,
        rights: GroupRights {
            policy_group: r.get(2)?,
        },
        version: crate::db::read_version(r, 3)?,
        updated_at: r.get(4)?,
    })
}

fn read_person(r: &Row<'_>) -> rusqlite::Result<Person> {
    Ok(Person {
        id: read_id(r, 0)?,
        name: r.get(1)?,
        group_id: read_id(r, 2)?,
        membership_version: crate::db::read_version(r, 3)?,
        updated_at: r.get(4)?,
    })
}

fn group(db: &Connection, id: Uuid) -> Result<Group> {
    db.query_row(
        "SELECT id,name,policy_group,version,updated_at FROM groups WHERE id=?1",
        [id.to_string()],
        read_group,
    )
    .optional()?
    .ok_or(Error::NotFound)
}

pub(crate) fn person(db: &Connection, id: Uuid) -> Result<Person> {
    db.query_row(
        "SELECT id,name,group_id,membership_version,updated_at FROM people WHERE id=?1",
        [id.to_string()],
        read_person,
    )
    .optional()?
    .ok_or(Error::NotFound)
}

impl AccessStore {
    pub fn create_group(
        &mut self,
        token: &str,
        name: &str,
        rights: &GroupRights,
        now: i64,
    ) -> Result<Group> {
        let tx = self.owner_change(token, now)?;
        validate_label(name)?;
        validate_rights(rights)?;
        let id = Uuid::new_v4();
        if tx.execute(
            "INSERT INTO groups(id,name,policy_group,version,updated_at)
             VALUES (?1,?2,?3,1,?4) ON CONFLICT(name) DO NOTHING",
            params![id.to_string(), name, rights.policy_group, now],
        )? != 1
        {
            return Err(Error::Conflict);
        }
        let created = group(&tx, id)?;
        commit_change(tx)?;
        Ok(created)
    }

    pub fn update_group(
        &mut self,
        token: &str,
        group_id: Uuid,
        expected_version: u64,
        rights: &GroupRights,
        now: i64,
    ) -> Result<Group> {
        let tx = self.owner_change(token, now)?;
        validate_rights(rights)?;
        let current = group(&tx, group_id)?;
        if current.version != expected_version {
            return Err(Error::Conflict);
        }
        if current.rights == *rights {
            return Ok(current);
        }
        tx.execute(
            "UPDATE groups SET policy_group=?1,version=version+1,updated_at=?2 WHERE id=?3",
            params![rights.policy_group, now, group_id.to_string()],
        )?;
        let updated = group(&tx, group_id)?;
        commit_change(tx)?;
        Ok(updated)
    }

    pub fn list_groups(&mut self, token: &str, now: i64) -> Result<Vec<Group>> {
        let tx = self.owner_read(token, now)?;
        let mut stmt = tx.prepare(
            "SELECT id,name,policy_group,version,updated_at FROM groups ORDER BY name,id",
        )?;
        Ok(stmt
            .query_map([], read_group)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn create_person(
        &mut self,
        token: &str,
        name: &str,
        group_id: Uuid,
        now: i64,
    ) -> Result<Person> {
        let tx = self.owner_change(token, now)?;
        validate_label(name)?;
        group(&tx, group_id)?;
        let id = Uuid::new_v4();
        tx.execute(
            "INSERT INTO people(id,name,group_id,membership_version,updated_at)
             VALUES (?1,?2,?3,1,?4)",
            params![id.to_string(), name, group_id.to_string(), now],
        )?;
        let created = person(&tx, id)?;
        commit_change(tx)?;
        Ok(created)
    }

    /// The next successful profile request on every approved device observes the move.
    pub fn move_person(
        &mut self,
        token: &str,
        person_id: Uuid,
        expected_version: u64,
        group_id: Uuid,
        now: i64,
    ) -> Result<Person> {
        let tx = self.owner_change(token, now)?;
        let current = person(&tx, person_id)?;
        if current.membership_version != expected_version {
            return Err(Error::Conflict);
        }
        if current.group_id == group_id {
            return Ok(current);
        }
        group(&tx, group_id)?;
        tx.execute(
            "UPDATE people SET group_id=?1,membership_version=membership_version+1,updated_at=?2
             WHERE id=?3",
            params![group_id.to_string(), now, person_id.to_string()],
        )?;
        let updated = person(&tx, person_id)?;
        commit_change(tx)?;
        Ok(updated)
    }

    pub fn list_people(&mut self, token: &str, now: i64) -> Result<Vec<Person>> {
        let tx = self.owner_read(token, now)?;
        let mut stmt = tx.prepare(
            "SELECT id,name,group_id,membership_version,updated_at FROM people ORDER BY name,id",
        )?;
        Ok(stmt
            .query_map([], read_person)?
            .collect::<rusqlite::Result<_>>()?)
    }
}
