//! One committed owner snapshot per mutually authenticated connection.
//! The caller supplies approved streams, a Tokio timer and pre-encrypted
//! publications. A forwarding hop copies opaque TLS bytes in both directions.

use std::{io, sync::Arc, time::Duration};

use rustls::{
    ClientConfig, CommonState, RootCertStore, ServerConfig,
    client::{Resumption, verify_server_name},
    crypto::ring,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::{NoServerSessionStorage, ParsedCertificate, WebPkiClientVerifier},
    version::TLS13,
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

use crate::{
    owner::{Head, Mirror, Owner, OwnerError},
    signed::{MAX_RECORD_BYTES, owner_spki},
};

const PROTOCOL: &[u8] = b"waymesh-owner/1";
const DEADLINE: Duration = Duration::from_secs(10);
type Cert = CertificateDer<'static>;

#[expect(
    deprecated,
    reason = "use the workspace TLS provider on MSVC without CMake"
)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    ring::default_provider().into()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("invalid delivery identity, trust root or pins")]
    Identity,
    #[error("TLS authentication, protocol or peer mismatch")]
    Peer,
    #[error("wrong network, signing key or delivery binding")]
    Scope,
    #[error(transparent)]
    Owner(#[from] OwnerError),
    #[error("no committed snapshot")]
    Empty,
    #[error("owner head changed during delivery")]
    Changed,
    #[error(transparent)]
    Record(#[from] crate::Error),
    #[error("invalid snapshot length or receipt")]
    Frame,
    #[error("delivery rejected by peer")]
    Rejected,
    #[error("delivery path denied or invalid")]
    Path,
    #[error("delivery stream unavailable or interrupted")]
    Io,
    #[error("delivery deadline exceeded")]
    Timeout,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::InvalidData => Self::Peer,
            io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::Unsupported => Self::Path,
            _ => Self::Io,
        }
    }
}

/// Independently provision both endpoints. Use distinct TLS keys, leaf-first
/// chains, a nonzero rotation counter and a fresh mirror leaf per node.
pub struct Credentials {
    pub network: Uuid,
    /// The public Ed25519 verification key, separate from both TLS identities.
    pub owner_key: [u8; 32],
    pub generation: u64,
    pub root: Cert,
    pub chain: Vec<Cert>,
    pub key: PrivateKeyDer<'static>,
    pub peer: Cert,
    pub peer_name: ServerName<'static>,
}

struct Binding {
    scope: (Uuid, [u8; 32]),
    peer: Cert,
    mirror: [u8; 32],
    tag: [u8; 32],
}

impl Binding {
    fn new(c: &Credentials, sender: bool) -> Result<(Self, Arc<RootCertStore>), Error> {
        if c.network.is_nil() || c.generation == 0 {
            return Err(Error::Identity);
        }
        let local = c.chain.first().ok_or(Error::Identity)?;
        let peer = ParsedCertificate::try_from(&c.peer).map_err(|_| Error::Identity)?;
        verify_server_name(&peer, &c.peer_name).map_err(|_| Error::Identity)?;
        let local_key = ParsedCertificate::try_from(local)
            .map_err(|_| Error::Identity)?
            .subject_public_key_info();
        let mut roots = RootCertStore::empty();
        roots.add(c.root.clone()).map_err(|_| Error::Identity)?;
        let peer_key = peer.subject_public_key_info();
        let ca_key = ParsedCertificate::try_from(&c.root)
            .map_err(|_| Error::Identity)?
            .subject_public_key_info();
        let signer = owner_spki(c.owner_key).map_err(|_| Error::Identity)?;
        if local_key == peer_key
            || local_key == ca_key
            || peer_key == ca_key
            || [local_key.as_ref(), peer_key.as_ref(), ca_key.as_ref()].contains(&signer.as_slice())
        {
            return Err(Error::Identity);
        }
        let (owner, mirror) = if sender {
            (local, &c.peer)
        } else {
            (&c.peer, local)
        };
        let mirror = Sha256::digest(mirror).into();
        let tag = Sha256::new()
            .chain_update(PROTOCOL)
            .chain_update(c.network.as_bytes())
            .chain_update(c.owner_key)
            .chain_update(c.generation.to_be_bytes())
            .chain_update(Sha256::digest(&c.root))
            .chain_update(Sha256::digest(owner))
            .chain_update(mirror)
            .finalize()
            .into();
        Ok((
            Self {
                scope: (c.network, c.owner_key),
                peer: c.peer.clone(),
                mirror,
                tag,
            },
            Arc::new(roots),
        ))
    }

    fn authenticate(&self, state: &CommonState) -> Result<(), Error> {
        if state.alpn_protocol() != Some(PROTOCOL)
            || state.peer_certificates().and_then(|chain| chain.first()) != Some(&self.peer)
        {
            return Err(Error::Peer);
        }
        Ok(())
    }

    fn receipt(&self, head: Head) -> [u8; 72] {
        let mut bytes = [0; 72];
        bytes[..32].copy_from_slice(&self.mirror);
        bytes[32..40].copy_from_slice(&head.version.to_be_bytes());
        bytes[40..].copy_from_slice(&head.hash);
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Direct,
    Relayed,
}

/// Acknowledges volatile storage only. The mirror ID is SHA-256 of its DER leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Receipt {
    pub network: Uuid,
    pub mirror: [u8; 32],
    pub head: Head,
    pub route: Route,
}

pub struct Sender {
    binding: Binding,
    name: ServerName<'static>,
    tls: TlsConnector,
}

impl Sender {
    pub fn new(c: Credentials) -> Result<Self, Error> {
        let (binding, roots) = Binding::new(&c, true)?;
        let mut client = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| Error::Identity)?
            .with_root_certificates(roots)
            .with_client_auth_cert(c.chain, c.key)
            .map_err(|_| Error::Identity)?;
        client.alpn_protocols = vec![PROTOCOL.to_vec()];
        client.resumption = Resumption::disabled();
        client.enable_early_data = false;
        Ok(Self {
            binding,
            name: c.peer_name,
            tls: TlsConnector::from(Arc::new(client)),
        })
    }

    /// Dial only the pre-approved routes for this mirror. Network failure or
    /// timeout permits one fresh relayed attempt with identical authentication.
    /// Owner store reads are synchronous. Serialize writes during delivery.
    pub async fn deliver<S, F>(
        &self,
        owner: &mut Owner,
        mut dial: impl FnMut(Route) -> F,
    ) -> Result<Receipt, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        F: Future<Output = io::Result<S>>,
    {
        if owner.scope() != self.binding.scope {
            return Err(Error::Scope);
        }
        let mut route = Route::Direct;
        loop {
            let result = timeout(DEADLINE, async {
                let stream = dial(route).await?;
                self.send(owner, stream, route).await
            })
            .await
            .unwrap_or(Err(Error::Timeout));
            match result {
                Err(Error::Io | Error::Timeout) if route == Route::Direct => route = Route::Relayed,
                _ => return result,
            }
        }
    }

    async fn send<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        owner: &mut Owner,
        stream: S,
        route: Route,
    ) -> Result<Receipt, Error> {
        let mut tls = self.tls.connect(self.name.clone(), stream).await?;
        self.binding.authenticate(tls.get_ref().1)?;
        // Wait for the mirror to finish client authentication and confirm scope.
        if response(&mut tls).await? != self.binding.tag {
            return Err(Error::Scope);
        }
        let record = owner.latest()?.ok_or(Error::Empty)?;
        let bytes = record.to_bytes();
        tls.write_all(&self.binding.tag).await?;
        tls.write_u32(bytes.len() as u32).await?;
        tls.write_all(&bytes).await?;
        tls.flush().await?;

        // Read the independent checkpoint again after pushing the full record.
        let head = owner.head()?;
        if head != Head::of(&record) {
            return Err(Error::Changed);
        }
        tls.write_u64(head.version).await?;
        tls.write_all(&head.hash).await?;
        tls.flush().await?;
        if response(&mut tls).await? != self.binding.receipt(head) {
            return Err(Error::Frame);
        }
        if owner.head()? != head {
            return Err(Error::Changed);
        }
        Ok(Receipt {
            network: self.binding.scope.0,
            mirror: self.binding.mirror,
            head,
            route,
        })
    }
}

// A deliberate TLS close_notify before the reply indicates rejection.
// Truncated transport without close_notify remains a retryable I/O failure.
async fn response<const N: usize>(tls: &mut (impl AsyncRead + Unpin)) -> Result<[u8; N], Error> {
    let mut buf = [0; N];
    let len = tls.read(&mut buf).await?;
    if len == 0 {
        return Err(Error::Rejected);
    }
    tls.read_exact(&mut buf[len..]).await?;
    Ok(buf)
}

pub struct Receiver {
    binding: Binding,
    tls: TlsAcceptor,
}

impl Receiver {
    pub fn new(c: Credentials) -> Result<Self, Error> {
        let (binding, roots) = Binding::new(&c, false)?;
        let provider = provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(|_| Error::Identity)?;
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| Error::Identity)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(c.chain, c.key)
            .map_err(|_| Error::Identity)?;
        server.alpn_protocols = vec![PROTOCOL.to_vec()];
        server.send_tls13_tickets = 0;
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.max_early_data_size = 0;
        Ok(Self {
            binding,
            tls: TlsAcceptor::from(Arc::new(server)),
        })
    }

    /// Deliver into a staged mirror when the old image must keep serving.
    /// Only a new verified snapshot resets readiness. A failed transfer can
    /// have reached volatile storage before its acknowledgement was lost.
    pub async fn receive<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mirror: &mut Mirror,
        stream: S,
    ) -> Result<Head, Error> {
        if mirror.scope()? != self.binding.scope {
            return Err(Error::Scope);
        }
        timeout(DEADLINE, async {
            let mut tls = self.tls.accept(stream).await?;
            let result = async {
                self.binding.authenticate(tls.get_ref().1)?;
                tls.write_all(&self.binding.tag).await?;
                tls.flush().await?;
                let mut tag = [0; 32];
                tls.read_exact(&mut tag).await?;
                if tag != self.binding.tag {
                    return Err(Error::Scope);
                }
                let len = tls.read_u32().await? as usize;
                if !(1..=MAX_RECORD_BYTES).contains(&len) {
                    return Err(Error::Frame);
                }
                let mut bytes = vec![0; len];
                tls.read_exact(&mut bytes).await?;
                let version = tls.read_u64().await?;
                let mut hash = [0; 32];
                tls.read_exact(&mut hash).await?;
                let head = mirror.catch_up(&bytes, Head { version, hash })?;
                tls.write_all(&self.binding.receipt(head)).await?;
                tls.flush().await?;
                mirror.confirm_current(head)?;
                Ok(head)
            }
            .await;
            if result.is_err() {
                let _ = tls.shutdown().await;
            }
            result
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

#[cfg(test)]
mod tests;
