//! Authenticated Raft channels over caller-provided byte streams.
//!
//! All voters are trusted to run Raft correctly. The host provisions keys,
//! protects the latest pin set and generation, and fences replaced processes.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
    time::Duration,
};

use protobuf::Message as _;
use raft::eraftpb::{EntryType, Message, MessageType};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    client::Resumption,
    crypto::ring,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::{NoServerSessionStorage, ParsedCertificate, WebPkiClientVerifier},
    version::TLS13,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use uuid::Uuid;

use super::{Envelope, MAX_ENTRY_BYTES, Replica};

const PROTOCOL: &[u8] = b"waymesh-raft/1";
const DEADLINE: Duration = Duration::from_secs(10);
// One normal entry and enough room for every permitted protobuf tag and varint.
const MAX_FRAME: usize = MAX_ENTRY_BYTES + 256;

#[expect(
    deprecated,
    reason = "use the workspace's conventional TLS provider on MSVC without CMake"
)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    ring::default_provider().into()
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Error {
    #[error("invalid voter pins, trust root or local identity")]
    Identity,
    #[error("TLS authentication, protocol or peer mismatch")]
    Peer,
    #[error("wrong replication scope or generation")]
    Scope,
    #[error("invalid Raft frame")]
    Frame,
    #[error("stream failed or ended unexpectedly")]
    Io,
    #[error("replication deadline exceeded")]
    Timeout,
    #[error("replication channel closed")]
    Closed,
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Binding {
    generation: u64,
    digest: [u8; 32],
}

// The in-process driver can pass envelopes directly. A bound voter must go
// through the channel even when another voter lives in the same process.
#[derive(Eq, PartialEq)]
pub(super) enum Route {
    Local,
    Outbound(Binding),
    Inbound(Binding),
}

impl Route {
    pub(super) fn inbound(binding: Option<Binding>) -> Self {
        binding.map_or(Self::Local, Self::Inbound)
    }

    pub(super) fn outbound(binding: Option<Binding>) -> Self {
        binding.map_or(Self::Local, Self::Outbound)
    }
}

struct Scope {
    network: Uuid,
    owner: Option<[u8; 32]>,
    local: u64,
    voters: Arc<BTreeSet<u64>>,
    binding: Binding,
}

/// TLS credentials and a complete, independently provisioned trust roster.
pub struct Endpoint {
    scope: Arc<Scope>,
    pins: BTreeMap<u64, CertificateDer<'static>>,
    client: TlsConnector,
    server: TlsAcceptor,
}

impl Endpoint {
    /// Bind a replica before draining messages. Supply one unique leaf and
    /// public key per voter, including the local leaf first in `chain`.
    /// Drain pending Raft events before binding or rotating. Replacing
    /// any pin requires a higher generation. Re-establish the
    /// independently trusted generation after reopening a journal.
    pub fn new(
        replica: &mut Replica,
        generation: u64,
        root: CertificateDer<'static>,
        pins: Vec<(u64, CertificateDer<'static>)>,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, Error> {
        let local = replica.node.raft.id;
        let network = replica.state.network_id();
        let owner = replica.state.owner_key();
        if generation == 0 || replica.healthy().is_err() {
            return Err(Error::Scope);
        }
        if pins.len() != replica.voters.len() {
            return Err(Error::Identity);
        }
        let pins = BTreeMap::from_iter(pins);
        if pins.keys().ne(replica.voters.iter()) || pins.get(&local) != chain.first() {
            return Err(Error::Identity);
        }
        let ca_key = ParsedCertificate::try_from(&root)
            .map_err(|_| Error::Identity)?
            .subject_public_key_info();
        let mut keys = HashSet::from([ca_key]);
        if let Some(pin) = owner {
            let key = crate::signed::owner_spki(pin).map_err(|_| Error::Identity)?;
            if !keys.insert(key.into()) {
                return Err(Error::Identity);
            }
        }
        let mut hash = Sha256::new()
            .chain_update(PROTOCOL)
            .chain_update(network.as_bytes())
            .chain_update(generation.to_be_bytes())
            .chain_update(Sha256::digest(&root))
            .chain_update([u8::from(owner.is_some())])
            .chain_update(owner.unwrap_or_default());
        for (id, cert) in &pins {
            let parsed = ParsedCertificate::try_from(cert).map_err(|_| Error::Identity)?;
            if !keys.insert(parsed.subject_public_key_info()) {
                return Err(Error::Identity);
            }
            hash.update(id.to_be_bytes());
            hash.update(Sha256::digest(cert));
        }
        let binding = Binding {
            generation,
            digest: hash.finalize().into(),
        };
        // drain() stamps envelopes with the current binding. Never stamp
        // pending events from an unbound or older generation with a new one.
        if replica.binding != Some(binding)
            && (replica.node.has_ready()
                || replica
                    .binding
                    .is_some_and(|old| generation <= old.generation))
        {
            return Err(Error::Scope);
        }

        let provider = provider();
        let mut roots = RootCertStore::empty();
        roots.add(root).map_err(|_| Error::Identity)?;
        let roots = Arc::new(roots);
        let verifier = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .map_err(|_| Error::Identity)?;
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| Error::Identity)?
            .with_root_certificates(roots)
            .with_client_auth_cert(chain.clone(), key.clone_key())
            .map_err(|_| Error::Identity)?;
        client.alpn_protocols = vec![PROTOCOL.to_vec()];
        client.resumption = Resumption::disabled();
        client.enable_early_data = false;
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|_| Error::Identity)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|_| Error::Identity)?;
        server.alpn_protocols = vec![PROTOCOL.to_vec()];
        server.send_tls13_tickets = 0;
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.max_early_data_size = 0;

        replica.binding = Some(binding);
        Ok(Self {
            scope: Arc::new(Scope {
                network,
                owner,
                local,
                voters: replica.voters.clone(),
                binding,
            }),
            pins,
            client: TlsConnector::from(Arc::new(client)),
            server: TlsAcceptor::from(Arc::new(server)),
        })
    }

    /// Check the server name against its certificate as well as the exact peer pin.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        peer: u64,
        server_name: &str,
    ) -> Result<Channel<S>, Error> {
        if peer == self.scope.local || !self.pins.contains_key(&peer) {
            return Err(Error::Peer);
        }
        let name = ServerName::try_from(server_name.to_owned()).map_err(|_| Error::Peer)?;
        timeout(DEADLINE, async {
            let tls = self
                .client
                .connect(name, stream)
                .await
                .map_err(|_| Error::Peer)?;
            self.bind(tls.into(), Some(peer)).await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Derive the peer ID from the authenticated client leaf.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> Result<Channel<S>, Error> {
        timeout(DEADLINE, async {
            let tls = self.server.accept(stream).await.map_err(|_| Error::Peer)?;
            self.bind(tls.into(), None).await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn bind<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: TlsStream<S>,
        expected: Option<u64>,
    ) -> Result<Channel<S>, Error> {
        let (_, state) = stream.get_ref();
        if state.alpn_protocol() != Some(PROTOCOL) {
            return Err(Error::Peer);
        }
        let leaf = state
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or(Error::Peer)?;
        let (&peer, _) = self
            .pins
            .iter()
            .find(|(_, pin)| *pin == leaf)
            .ok_or(Error::Peer)?;
        if peer == self.scope.local || expected.is_some_and(|id| id != peer) {
            return Err(Error::Peer);
        }

        // TLS 1.3 client completion alone doesn't confirm that the server
        // accepted the client. Exchange the binding inside the protected stream.
        // The acceptor replies only after it has verified the initiator.
        let hello = |from: u64, to: u64| {
            let mut bytes = [0; 48];
            bytes[..32].copy_from_slice(&self.scope.binding.digest);
            bytes[32..40].copy_from_slice(&from.to_be_bytes());
            bytes[40..].copy_from_slice(&to.to_be_bytes());
            bytes
        };
        let local = hello(self.scope.local, peer);
        if expected.is_some() {
            stream.write_all(&local).await?;
            stream.flush().await?;
        }
        let mut remote = [0; 48];
        stream.read_exact(&mut remote).await?;
        if remote != hello(peer, self.scope.local) {
            return Err(Error::Scope);
        }
        if expected.is_none() {
            stream.write_all(&local).await?;
            stream.flush().await?;
        }
        Ok(Channel {
            stream: Some(stream),
            scope: self.scope.clone(),
            peer,
        })
    }
}

/// A verified, ordered channel to one distinct voter. A failed operation
/// or cancellation after polling consumes the stream. Reconnect before retrying.
pub struct Channel<S> {
    stream: Option<TlsStream<S>>,
    scope: Arc<Scope>,
    peer: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    pub fn peer(&self) -> u64 {
        self.peer
    }

    pub async fn send(&mut self, message: &Envelope) -> Result<(), Error> {
        let mut stream = self.stream.take().ok_or(Error::Closed)?;
        if message.route != Route::Outbound(self.scope.binding)
            || message.network_id != self.scope.network
            || message.owner_key != self.scope.owner
            || message.voters != self.scope.voters
        {
            return Err(Error::Scope);
        }
        self.scope
            .validate(&message.inner, self.scope.local, self.peer)?;
        let bytes = message.inner.write_to_bytes().map_err(|_| Error::Frame)?;
        if bytes.len() > MAX_FRAME {
            return Err(Error::Frame);
        }
        timeout(DEADLINE, async {
            stream.write_u32(bytes.len() as u32).await?;
            stream.write_all(&bytes).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| Error::Timeout)??;
        self.stream = Some(stream);
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Envelope, Error> {
        let mut stream = self.stream.take().ok_or(Error::Closed)?;
        let bytes = timeout(DEADLINE, async {
            let len = stream.read_u32().await? as usize;
            if !(1..=MAX_FRAME).contains(&len) {
                return Err(Error::Frame);
            }
            let mut bytes = vec![0; len];
            stream.read_exact(&mut bytes).await?;
            Ok(bytes)
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let inner = Message::parse_from_bytes(&bytes).map_err(|_| Error::Frame)?;
        self.scope.validate(&inner, self.peer, self.scope.local)?;
        // Protobuf normally accepts duplicate singular fields and alternate
        // encodings. Require the exact representation emitted by this version.
        if inner.write_to_bytes().map_err(|_| Error::Frame)? != bytes {
            return Err(Error::Frame);
        }
        self.stream = Some(stream);
        Ok(Envelope {
            network_id: self.scope.network,
            owner_key: self.scope.owner,
            route: Route::Inbound(self.scope.binding),
            voters: self.scope.voters.clone(),
            inner,
        })
    }
}

impl Scope {
    fn validate(&self, m: &Message, from: u64, to: u64) -> Result<(), Error> {
        if m.from != from || m.to != to {
            return Err(Error::Peer);
        }
        if m.term == 0
            || m.term == u64::MAX
            || m.log_term > m.term
            || m.commit_term > m.term
            || m.index == u64::MAX
            || m.commit == u64::MAX
            || m.snapshot.is_some()
            || m.request_snapshot != 0
            || !m.context.is_empty()
            || m.priority != 0
            || m.deprecated_priority != 0
            || m.unknown_fields().iter().next().is_some()
        {
            return Err(Error::Frame);
        }
        let kind = m.msg_type.enum_value().map_err(|_| Error::Frame)?;
        if !allowed_fields(m, kind) {
            return Err(Error::Frame);
        }
        if let Some(entry) = m.entries.first() {
            if entry.entry_type.enum_value() != Ok(EntryType::EntryNormal)
                || entry.index != m.index + 1
                || entry.index == u64::MAX
                || entry.term == 0
                || entry.term < m.log_term
                || entry.term > m.term
                || !entry.context.is_empty()
                || entry.sync_log
                || entry.unknown_fields().iter().next().is_some()
                || entry.data.len() > MAX_ENTRY_BYTES
            {
                return Err(Error::Frame);
            }
            if !entry.data.is_empty() {
                crate::validate_entry(self.network, self.owner, &entry.data)
                    .map_err(|_| Error::Frame)?;
            }
        }
        Ok(())
    }
}

fn allowed_fields(m: &Message, kind: MessageType) -> bool {
    use MessageType::*;
    let log_pair = (m.index == 0) == (m.log_term == 0);
    let commit_pair = (m.commit == 0) == (m.commit_term == 0);
    if kind == MsgAppend {
        return m.entries.len() <= 1
            && log_pair
            && !m.reject
            && m.reject_hint == 0
            && m.commit_term == 0;
    }
    if !m.entries.is_empty() {
        return false;
    }
    if kind == MsgAppendResponse {
        return m.commit_term == 0
            && m.commit <= m.index
            && if m.reject {
                m.reject_hint <= m.index && (m.reject_hint == 0) == (m.log_term == 0)
            } else {
                m.reject_hint == 0 && m.log_term == 0
            };
    }
    if m.reject_hint != 0 {
        return false;
    }
    match kind {
        MsgHeartbeat | MsgHeartbeatResponse => {
            !m.reject && m.index == 0 && m.log_term == 0 && m.commit_term == 0
        }
        MsgRequestPreVote | MsgRequestVote => {
            !m.reject
                && log_pair
                && commit_pair
                && m.commit <= m.index
                && m.commit_term <= m.log_term
        }
        MsgRequestPreVoteResponse | MsgRequestVoteResponse => {
            m.index == 0 && m.log_term == 0 && commit_pair && (m.reject || m.commit == 0)
        }
        _ => false,
    }
}

#[cfg(test)]
pub(super) mod tests;
