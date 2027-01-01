use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand_core::{OsRng, RngCore};
use rusqlite::{Connection, OptionalExtension, params};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{AccessStore, Error, Result, Session, check_time, db::commit_change};

pub const SESSION_TTL_SECS: i64 = 12 * 60 * 60;
const SESSION: &str = "wms_";
pub(crate) const INVITE: &str = "wmi_";

pub(crate) fn new_token(prefix: &str) -> Result<SecretString> {
    let mut random = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(random.as_mut())
        .map_err(|_| Error::Crypto)?;
    let mut token = String::with_capacity(prefix.len() + 43);
    token.push_str(prefix);
    URL_SAFE_NO_PAD.encode_string(random.as_slice(), &mut token);
    Ok(token.into())
}

pub(crate) fn token_hash(token: &str, prefix: &str) -> Option<[u8; 32]> {
    (token.len() == prefix.len() + 43 && token.starts_with(prefix))
        .then(|| Sha256::digest(token.as_bytes()).into())
}

pub(crate) fn authorize(db: &Connection, token: &str, now: i64) -> Result<()> {
    check_time(now)?;
    let hash = token_hash(token, SESSION).ok_or(Error::Unauthorized)?;
    let valid: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sessions
            WHERE token_hash=?1 AND created_at<=?2 AND expires_at>?2)",
        params![hash, now],
        |r| r.get(0),
    )?;
    valid.then_some(()).ok_or(Error::Unauthorized)
}

fn hash_password(password: &str) -> Result<Zeroizing<String>> {
    if password.len() > 1024 || password.trim().chars().count() < 15 {
        return Err(Error::WeakPassword);
    }
    let mut salt = [0u8; 16];
    OsRng.try_fill_bytes(&mut salt).map_err(|_| Error::Crypto)?;
    let salt = SaltString::encode_b64(&salt).map_err(|_| Error::Crypto)?;
    let params = Params::new(65536, 3, 1, None).map_err(|_| Error::Crypto)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let hash = argon
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| Error::Crypto)?;
    Ok(Zeroizing::new(hash.to_string()))
}

impl AccessStore {
    /// Local setup only. Do not mount bootstrap on the public listener.
    pub fn bootstrap_owner(&mut self, password: &str, now: i64) -> Result<()> {
        check_time(now)?;
        let tx = self.write()?;
        if tx.query_row("SELECT EXISTS(SELECT 1 FROM owner)", [], |r| {
            r.get::<_, bool>(0)
        })? {
            return Err(Error::AlreadyInitialized);
        }
        let hash = hash_password(password)?;
        tx.execute(
            "INSERT INTO owner(id,password_phc,created_at) VALUES (1,?1,?2)",
            params![hash.as_str(), now],
        )?;
        commit_change(tx)
    }

    /// Serialize checks so parallel guesses cannot bypass the persisted cooldown.
    pub fn login(&mut self, password: &str, now: i64) -> Result<Session> {
        check_time(now)?;
        let tx = self.write()?;
        let tx = authenticate_password(tx, password, now)?;
        let token = new_token(SESSION)?;
        let digest = token_hash(token.expose_secret(), SESSION).ok_or(Error::Crypto)?;
        let expires_at = now + SESSION_TTL_SECS;
        tx.execute(
            "UPDATE owner SET failed_attempts=0,blocked_until=0 WHERE id=1",
            [],
        )?;
        tx.execute("DELETE FROM sessions WHERE expires_at<=?1", [now])?;
        tx.execute(
            "INSERT INTO sessions(token_hash,created_at,expires_at) VALUES (?1,?2,?3)",
            params![digest, now, expires_at],
        )?;
        tx.commit()?;
        Ok(Session { token, expires_at })
    }

    pub fn logout(&mut self, token: &str, now: i64) -> Result<()> {
        let tx = self.owner_change(token, now)?;
        let hash = token_hash(token, SESSION).ok_or(Error::Unauthorized)?;
        tx.execute("DELETE FROM sessions WHERE token_hash=?1", [hash])?;
        tx.commit()?;
        Ok(())
    }

    /// Changing the owner's password invalidates *all* sessions, including this one.
    pub fn change_password(
        &mut self,
        token: &str,
        current: &str,
        next: &str,
        now: i64,
    ) -> Result<()> {
        let tx = self.owner_change(token, now)?;
        let tx = authenticate_password(tx, current, now)?;
        let next = hash_password(next)?;
        tx.execute(
            "UPDATE owner SET password_phc=?1,failed_attempts=0,blocked_until=0 WHERE id=1",
            [next.as_str()],
        )?;
        tx.execute("DELETE FROM sessions", [])?;
        commit_change(tx)
    }
}

fn authenticate_password<'a>(
    tx: rusqlite::Transaction<'a>,
    password: &str,
    now: i64,
) -> Result<rusqlite::Transaction<'a>> {
    let (phc, failures, blocked): (String, u32, i64) = tx
        .query_row(
            "SELECT password_phc,failed_attempts,blocked_until FROM owner WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(Error::Unauthorized)?;
    let phc = Zeroizing::new(phc);
    if now < blocked {
        return Err(Error::Throttled);
    }
    let hash = PasswordHash::new(&phc).map_err(|_| Error::Storage)?;
    if password.len() > 1024
        || Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_err()
    {
        let (attempts, until) = if failures >= 4 {
            (0, now + 60)
        } else {
            (failures + 1, 0)
        };
        tx.execute(
            "UPDATE owner SET failed_attempts=?1,blocked_until=?2 WHERE id=1",
            params![attempts, until],
        )?;
        tx.commit()?;
        return Err(Error::Unauthorized);
    }

    Ok(tx)
}
