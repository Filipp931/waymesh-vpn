//! Two separate owner actions. Neither provisions a relay or generates keys.
use crate::{Error, InstallStatus, Request, Script, Target, ssh, validate_address};
use russh::keys::PublicKey;
use zeroize::Zeroizing;

/// Confirm pinned root login and the ability to run a read-only command.
pub async fn check_access(target: &Target) -> Result<(), Error> {
    validate_address(target.address)?;
    ssh::exchange(target, access_request()).await.map(|_| ())
}

pub(super) fn access_request() -> Request<'static> {
    Request {
        script: Script::Access,
        header: Zeroizing::default(),
        binary: &[],
        config: &[],
    }
}

/// Append one owner-supplied key. A successful response only confirms the
/// file contents. Test a new login separately before relying on this key.
pub async fn add_owner_key(target: &Target, line: &str) -> Result<InstallStatus, Error> {
    validate_address(target.address)?;
    let request = key_request(line)?;
    match ssh::exchange(target, request).await {
        Ok(reply) if reply == b"added\n" => Ok(InstallStatus::Created),
        Ok(reply) if reply == b"unchanged\n" => Ok(InstallStatus::Unchanged),
        Err(Error::Timeout | Error::Remote) | Ok(_) => Err(Error::KeyUpdate),
        Err(error) => Err(error),
    }
}

pub(super) fn key_request(line: &str) -> Result<Request<'static>, Error> {
    let line = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if line.len() > 256 || !line.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(Error::PublicKey);
    }
    let mut fields = line.split_ascii_whitespace();
    let (Some("ssh-ed25519"), Some(blob), comment, None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(Error::PublicKey);
    };
    if blob.len() != 68
        || comment.is_some_and(|s| {
            s.len() > 128
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-+@".contains(&b))
        })
    {
        return Err(Error::PublicKey);
    }
    // Parse the binary SSH blob, reject noncanonical encodings and invalid
    // or weak public keys. Never forward a comment, options or raw input.
    let canonical = format!("ssh-ed25519 {blob}");
    let key = PublicKey::from_openssh(&canonical).map_err(|_| Error::PublicKey)?;
    let ed = key.key_data().ed25519().ok_or(Error::PublicKey)?;
    let verifying =
        ed25519_dalek::VerifyingKey::from_bytes(ed.as_ref()).map_err(|_| Error::PublicKey)?;
    if verifying.is_weak() || key.to_openssh().map_err(|_| Error::PublicKey)? != canonical {
        return Err(Error::PublicKey);
    }
    Ok(Request {
        script: Script::OwnerKey,
        header: Zeroizing::new(format!("{canonical}\n")),
        binary: &[],
        config: &[],
    })
}

#[cfg(test)]
mod tests;
