use std::{net::SocketAddr, sync::Arc, time::Duration};

use russh::{
    ChannelMsg, Disconnect, client,
    keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key},
};
use secrecy::ExposeSecret;
use tokio::{sync::oneshot, time::timeout};

use crate::{Credential, Error, InstallStatus, Request, Script, Target};

const HANDSHAKE: Duration = Duration::from_secs(15);
const TRANSACTION: Duration = Duration::from_secs(150);

pub(super) enum HostKey {
    Discover(Option<oneshot::Sender<String>>),
    Confirmed(String),
}

impl client::Handler for HostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        presented: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = presented else {
            return Ok(false);
        };
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        match self {
            Self::Discover(sender) => {
                if let Some(tx) = sender.take() {
                    let _ = tx.send(fingerprint);
                }
                // Refuse the connection before SSH user authentication.
                Ok(false)
            }
            Self::Confirmed(expected) => Ok(*expected == fingerprint),
        }
    }
    // russh's default rekey handler requires the identical host key.
}

async fn connect(address: SocketAddr, key: HostKey) -> Result<client::Handle<HostKey>, Error> {
    let mut config = client::Config::default();
    // A non-interactive package operation can be quiet for the entire SSH
    // command. Authentication still has its own shorter deadline.
    config.inactivity_timeout = Some(TRANSACTION);
    // Keep an authenticated channel live during quiet service startup or
    // collection. Absolute transaction deadlines still bound every request.
    config.keepalive_interval = Some(Duration::from_secs(25));
    config.keepalive_max = 6;
    config.max_channels = 1;
    config.channel_buffer_size = 8;
    client::connect(Arc::new(config), address, key)
        .await
        .map_err(|e| match e {
            russh::Error::UnknownKey => Error::HostKey,
            _ => Error::Connection,
        })
}

pub(super) async fn discover(address: SocketAddr) -> Result<String, Error> {
    let (tx, mut rx) = oneshot::channel();
    let result = timeout(HANDSHAKE, connect(address, HostKey::Discover(Some(tx))))
        .await
        .map_err(|_| Error::Timeout)?;
    rx.try_recv()
        .map_err(|_| result.err().unwrap_or(Error::HostKey))
}

async fn login(target: &Target) -> Result<client::Handle<HostKey>, Error> {
    if target.fingerprint.len() != 50 || !target.fingerprint.starts_with("SHA256:") {
        return Err(Error::HostKey);
    }
    let mut session = connect(
        target.address,
        HostKey::Confirmed(target.fingerprint.clone()),
    )
    .await?;
    let result = match &target.credential {
        Credential::Password(password) => {
            if !(1..=4096).contains(&password.expose_secret().len()) {
                return Err(Error::Login);
            }
            session
                .authenticate_password("root", password.expose_secret())
                .await
        }
        Credential::PrivateKey(key) => {
            if key.expose_secret().len() > 64 * 1024 {
                return Err(Error::Login);
            }
            let key = decode_secret_key(key.expose_secret(), None).map_err(|_| Error::Login)?;
            let hash = if key.algorithm().is_rsa() {
                Some(
                    session
                        .best_supported_rsa_hash()
                        .await
                        .map_err(|_| Error::Login)?
                        .flatten()
                        .ok_or(Error::Login)?,
                )
            } else {
                None
            };
            session
                .authenticate_publickey("root", PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                .await
        }
    };
    if !result.map_err(|_| Error::Login)?.success() {
        return Err(Error::Login);
    }
    Ok(session)
}

pub(super) async fn authenticate(target: &Target) -> Result<client::Handle<HostKey>, Error> {
    timeout(HANDSHAKE, login(target))
        .await
        .map_err(|_| Error::Timeout)?
}

// An aborted caller cannot await a disconnect. Request one on drop as well
// as on normal completion. Remote expiry is independent of this best effort.
pub(super) struct Session(pub(super) Arc<client::Handle<HostKey>>);

impl Drop for Session {
    fn drop(&mut self) {
        // Dropping russh's handle alone may leave the channel alive.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let session = self.0.clone();
            runtime.spawn(async move {
                let _ = timeout(
                    Duration::from_secs(2),
                    session.disconnect(Disconnect::ByApplication, "", ""),
                )
                .await;
            });
        }
    }
}

/// A pinned, authenticated session for one removal. Dropping it before
/// execution leaves the VPS intact if the local intent cannot be saved.
pub struct Removal {
    session: client::Handle<HostKey>,
    request: Request<'static>,
}

impl Removal {
    pub async fn prepare(target: &Target, installation_id: uuid::Uuid) -> Result<Self, Error> {
        crate::validate_address(target.address)?;
        let request = Request::remove(installation_id)?;
        let session = authenticate(target).await?;
        Ok(Self { session, request })
    }

    pub async fn execute(self) -> Result<(), Error> {
        transact(self.session, self.request).await.map(|_| ())
    }
}

pub(super) async fn run(target: &Target, request: Request<'_>) -> Result<InstallStatus, Error> {
    match exchange(target, request).await?.as_slice() {
        b"upload\ncreated\n" | b"resumed\n" => Ok(InstallStatus::Created),
        b"unchanged\n" => Ok(InstallStatus::Unchanged),
        _ => Err(Error::Remote),
    }
}

pub(super) async fn exchange(target: &Target, request: Request<'_>) -> Result<Vec<u8>, Error> {
    transact(authenticate(target).await?, request).await
}

async fn transact(
    session: client::Handle<HostKey>,
    request: Request<'_>,
) -> Result<Vec<u8>, Error> {
    timeout(TRANSACTION, async {
        let result = execute(&session, request).await;
        let _ = session.disconnect(Disconnect::ByApplication, "", "").await;
        result
    })
    .await
    .map_err(|_| Error::Timeout)?
}

pub(super) fn command(script: Script) -> String {
    if script == Script::Access {
        return script.body();
    }
    // All command text is shipped with this crate. Normalize Windows checkouts.
    let body = script.body().replace('\'', "'\\''");
    if script == Script::OwnerKey {
        return format!(
            r#"test -x /usr/bin/python3 && test -x /usr/sbin/sshd && test -x /usr/bin/ssh-keygen || exit 52
exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C SSH_CONNECTION="$SSH_CONNECTION" /usr/bin/timeout -k 2 20 /usr/bin/python3 -I -S -B -c '{body}'"#
        );
    }
    let seconds = if script == Script::Trial { 150 } else { 120 };
    format!(
        "exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C /usr/bin/timeout -k 15 {seconds} /bin/bash -c '{body}'"
    )
}

async fn execute(
    session: &client::Handle<HostKey>,
    request: Request<'_>,
) -> Result<Vec<u8>, Error> {
    let channel = session
        .channel_open_session()
        .await
        .map_err(|_| Error::Remote)?;
    channel
        .exec(true, command(request.script))
        .await
        .map_err(|_| Error::Remote)?;
    let (mut reader, writer) = channel.split();
    // Send only metadata until the pinned installer requests a fresh upload.
    // A retry can verify the exact files without sending either file again.
    if !request.header.is_empty() {
        writer
            .data(request.header.as_bytes())
            .await
            .map_err(|_| Error::Remote)?;
    }
    let install = !request.binary.is_empty();
    if !install {
        writer.eof().await.map_err(|_| Error::Remote)?;
    }
    let upload = async {
        writer.data(request.binary).await?;
        writer.data(request.config).await?;
        writer.eof().await
    };
    tokio::pin!(upload);
    let mut sent = (!install).then_some(true);
    let mut output = Vec::new();
    let mut received = 0;
    let mut status = None;
    // A preflight refusal can arrive before the first SSH window is drained.
    loop {
        let message = tokio::select! {
            result = &mut upload, if sent.is_none() && output == b"upload\n" => {
                sent = Some(result.is_ok());
                continue;
            }
            message = reader.wait() => message,
        };
        match message {
            Some(ChannelMsg::Close) | None => break,
            Some(ChannelMsg::Failure | ChannelMsg::ExitSignal { .. }) => return Err(Error::Remote),
            Some(ChannelMsg::ExitStatus { exit_status }) if status.is_none() => {
                status = Some(exit_status)
            }
            Some(ChannelMsg::ExitStatus { .. }) => return Err(Error::Remote),
            Some(ChannelMsg::Data { data }) => {
                received += data.len();
                if received > 4096 {
                    return Err(Error::Remote);
                }
                output.extend_from_slice(&data);
            }
            Some(ChannelMsg::ExtendedData { data, .. }) => {
                received += data.len();
                if received > 4096 {
                    return Err(Error::Remote);
                }
            }
            _ => {}
        }
    }
    match (status, output.as_slice()) {
        (Some(0), b"0\n") if request.script == Script::Access => Ok(output),
        (Some(0), b"added\n" | b"unchanged\n") if request.script == Script::OwnerKey => Ok(output),
        (Some(50), _) if request.script == Script::OwnerKey => Err(Error::KeyPolicy),
        (Some(52), _) if request.script == Script::OwnerKey => Err(Error::KeyTools),
        _ if request.script == Script::OwnerKey => Err(Error::KeyUpdate),
        (Some(0), _) if request.script == Script::Preflight => Ok(output),
        (Some(0), b"installed\n") if request.script == Script::Packages => Ok(output),
        (Some(0), b"upload\ncreated\n") if install && sent == Some(true) => Ok(output),
        (Some(0), b"resumed\n") if install => Ok(output),
        (Some(0), b"unchanged\n") if request.script == Script::Relay => Ok(output),
        _ => Err(status_error(status)),
    }
}

pub(super) fn status_error(status: Option<u32>) -> Error {
    match status {
        Some(40) => Error::Platform,
        Some(41) => Error::Busy,
        Some(42) => Error::Conflict,
        Some(43) => Error::Port,
        Some(44) => Error::Firewall,
        Some(45) => Error::Transfer,
        Some(46) => Error::Service,
        Some(47) => Error::Cleanup,
        Some(48) => Error::Packages,
        Some(49) => Error::Space,
        Some(124 | 137) => Error::Timeout,
        _ => Error::Remote,
    }
}
