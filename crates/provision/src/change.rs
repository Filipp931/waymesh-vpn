//! Change an owner-managed listener without moving its installation or exit.

use std::{net::SocketAddr, time::Duration};

use russh::{ChannelMsg, client};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use tokio::time::timeout;
use uuid::Uuid;
use waymesh_link::RelayRole;
use zeroize::Zeroizing;

use crate::{
    Error, Listener, Request, Script, Target, check_peer, ssh, valid_binary, validate_address,
};

/// Keep both encrypted profiles and the unique change ID until the outcome
/// has been confirmed and saved. The executable is checked, never uploaded.
pub struct Change<'a> {
    pub installation_id: Uuid,
    pub change_id: Uuid,
    pub previous: &'a SecretString,
    pub replacement: &'a SecretString,
    pub binary: &'a [u8],
}

#[derive(Debug, Eq, PartialEq)]
pub enum Outcome {
    /// New files, service and required local listeners verified.
    Committed,
    /// Previous files, service and required local listeners verified.
    Reverted,
    /// A new request failed before changing the service, or the server
    /// verified rollback after a local startup or upload failure.
    Unchanged(Error),
}

impl<'a> Change<'a> {
    /// Start a fresh change once. Probe the replacement over authenticated
    /// TCP and UDP during the callback. False or timeout requests rollback.
    /// On Err keep both profiles and call reconcile, never replay run.
    pub async fn run<F: Future<Output = bool>>(
        &self,
        target: &Target,
        probe: impl FnOnce() -> F,
    ) -> Result<Outcome, Error> {
        let request = match self.request(target.address, false) {
            Ok(request) => request,
            Err(error) => return Ok(Outcome::Unchanged(error)),
        };
        let session = match ssh::authenticate(target).await {
            Ok(session) => session,
            Err(error) => return Ok(Outcome::Unchanged(error)),
        };
        transact(session, request, probe).await
    }

    /// Resolve an interrupted change with the same IDs and file digests.
    /// Never start a new trial or upload a configuration. An uncommitted
    /// trial is restored, even if the new process had already started.
    pub async fn reconcile(&self, target: &Target) -> Result<Outcome, Error> {
        let request = self.request(target.address, true)?;
        transact(ssh::authenticate(target).await?, request, || async {
            false
        })
        .await
    }

    pub(super) fn request(
        &self,
        address: SocketAddr,
        reconcile: bool,
    ) -> Result<Request<'a>, Error> {
        validate_address(address)?;
        let old = self.previous.expose_secret().as_bytes();
        let new = self.replacement.expose_secret().as_bytes();
        if self.installation_id.is_nil()
            || self.change_id.is_nil()
            || self.change_id == self.installation_id
            || !valid_binary(self.binary)
            || old == new
        {
            return Err(Error::Input);
        }
        let previous = Listener::parse(old)?;
        let replacement = Listener::parse(new)?;
        for secret in [previous.vless_uuid, replacement.vless_uuid]
            .into_iter()
            .flatten()
        {
            if secret == self.installation_id || secret == self.change_id {
                return Err(Error::Input);
            }
        }
        let old_port = previous.port;
        let port = replacement.port;
        if [old_port, port].contains(&address.port()) {
            return Err(Error::Input);
        }
        match (previous.role, replacement.role) {
            (RelayRole::Direct, RelayRole::Direct) => {}
            (RelayRole::Entry { upstream: a }, RelayRole::Entry { upstream: b })
                if a.addr() == b.addr() && a.method() == b.method() && a.key() == b.key() =>
            {
                check_peer(
                    address.ip(),
                    a.addr().host().parse().map_err(|_| Error::Input)?,
                )?;
            }
            _ => return Err(Error::Input),
        }
        let transports = match (
            previous.vless_uuid.is_some(),
            replacement.vless_uuid.is_some(),
        ) {
            (false, false) => "",
            (false, true) => " ss vless",
            (true, false) => " vless ss",
            (true, true) => " vless vless",
        };
        let header = Zeroizing::new(format!(
            "{} {} {} {old_port} {port} {} {:x} {:x} {:x}{transports}\n",
            if reconcile { "reconcile" } else { "change" },
            self.installation_id.simple(),
            self.change_id.simple(),
            new.len(),
            Sha256::digest(self.binary),
            Sha256::digest(old),
            Sha256::digest(new),
        ));
        Ok(Request {
            script: Script::Change,
            header,
            binary: &[],
            config: if reconcile { &[] } else { new },
        })
    }
}

async fn transact<F: Future<Output = bool>>(
    session: client::Handle<ssh::HostKey>,
    request: Request<'_>,
    probe: impl FnOnce() -> F,
) -> Result<Outcome, Error> {
    let session = ssh::Session(session.into());
    timeout(
        Duration::from_secs(150),
        execute(&session.0, request, probe),
    )
    .await
    .map_err(|_| Error::Timeout)?
}

async fn execute<F: Future<Output = bool>>(
    session: &client::Handle<ssh::HostKey>,
    request: Request<'_>,
    probe: impl FnOnce() -> F,
) -> Result<Outcome, Error> {
    let remote = |_: russh::Error| Error::Remote;
    let mut channel = session.channel_open_session().await.map_err(remote)?;
    channel
        .exec(true, ssh::command(Script::Change))
        .await
        .map_err(remote)?;
    channel
        .data(request.header.as_bytes())
        .await
        .map_err(remote)?;
    let reconcile = request.config.is_empty();
    if reconcile {
        channel.eof().await.map_err(remote)?;
    }
    let mut output = Vec::new();
    let mut received = 0;
    let mut status = None;
    let mut uploaded = false;
    let mut decision = None;
    let mut probe = Some(probe);
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Close) | None => break,
            Some(ChannelMsg::Failure | ChannelMsg::ExitSignal { .. }) => return Err(Error::Remote),
            Some(ChannelMsg::ExitStatus { exit_status }) if status.is_none() => {
                status = Some(exit_status);
            }
            Some(ChannelMsg::ExitStatus { .. }) => return Err(Error::Remote),
            Some(ChannelMsg::ExtendedData { data, .. }) => received += data.len(),
            Some(ChannelMsg::Data { data }) => {
                received += data.len();
                if received > 4096 {
                    return Err(Error::Remote);
                }
                output.extend_from_slice(&data);
                match output.as_slice() {
                    b"upload\n" if !reconcile && !uploaded && status.is_none() => {
                        channel.data(request.config).await.map_err(remote)?;
                        uploaded = true;
                    }
                    b"upload\ntrial\n" if uploaded && decision.is_none() && status.is_none() => {
                        let check = probe.take().ok_or(Error::Remote)?;
                        let ok = timeout(Duration::from_secs(15), check())
                            .await
                            .unwrap_or(false);
                        let answer = if ok { "commit\n" } else { "stop\n" };
                        channel.data(answer.as_bytes()).await.map_err(remote)?;
                        channel.eof().await.map_err(remote)?;
                        decision = Some(ok);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        if received > 4096 {
            return Err(Error::Remote);
        }
    }
    match (status, output.as_slice()) {
        (Some(0), b"committed\n") if reconcile => Ok(Outcome::Committed),
        (Some(0), b"reverted\n") if reconcile => Ok(Outcome::Reverted),
        (Some(0), b"upload\ntrial\ncommitted\n") if decision == Some(true) => {
            Ok(Outcome::Committed)
        }
        (Some(0), b"upload\ntrial\nreverted\n") if decision.is_some() => Ok(Outcome::Reverted),
        (Some(40..=46 | 49), b"refused\n" | b"upload\nrefused\n") if !reconcile => {
            Ok(Outcome::Unchanged(ssh::status_error(status)))
        }
        _ => Err(ssh::status_error(status)),
    }
}

#[cfg(test)]
mod tests;
