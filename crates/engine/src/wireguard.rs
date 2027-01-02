//! One isolated userspace endpoint per credential. Sail owns WireGuard
//! sessions, keys and packet handling. The host owns the outer UDP socket.
use std::{
    collections::HashSet,
    io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
};

use base64::prelude::*;
use sail::{
    embed::{
        Address, Config, DatagramRecv, DatagramSend, Datagrams, HostOutbound, HostStream, Options,
        SessionInfo, Verdict, Via,
    },
    protocol::wireguard::crypto,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use tokio::{net::UdpSocket, sync::Mutex};
use zeroize::Zeroizing;

use crate::{
    ClientConfig, Egress, Error, ServerConfig, client_options, config::log_options, server_limits,
};

// Each pair owns a separate userspace stack. The host routes neither /32.
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 2);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 1);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Keys {
    #[serde(serialize_with = "write", deserialize_with = "read")]
    private_key: SecretString,
    peer_public_key: String,
}

impl ClientConfig {
    /// Two validated profiles with the same relay key would compete for
    /// that peer's current UDP endpoint, even across different outer ports.
    pub fn shares_wireguard_peer(&self, other: &Self) -> bool {
        matches!((&self.wireguard, &other.wireguard), (Some(a), Some(b))
            if a.peer_public_key == b.peer_public_key)
    }
}

fn write<S: Serializer>(s: &SecretString, output: S) -> Result<S::Ok, S::Error> {
    output.serialize_str(s.expose_secret())
}

fn read<'de, D: Deserializer<'de>>(input: D) -> Result<SecretString, D::Error> {
    String::deserialize(input).map(SecretString::from)
}

pub(crate) fn read_keys<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Keys>, D::Error> {
    // Struct deserialization alone would also accept a positional array.
    struct Object;
    impl<'de> serde::de::Visitor<'de> for Object {
        type Value = Keys;
        fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
            out.write_str("a WireGuard key object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Keys, A::Error> {
            Keys::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    input.deserialize_map(Object).map(Some)
}

pub(crate) fn pair() -> (Keys, Keys) {
    let (client_key, client_public) = sail::generate::wireguard_keypair();
    let (server_key, server_public) = sail::generate::wireguard_keypair();
    (
        Keys {
            private_key: client_key.into(),
            peer_public_key: server_public,
        },
        Keys {
            private_key: server_key.into(),
            peer_public_key: client_public,
        },
    )
}

fn decode(s: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut bytes = Zeroizing::new([0; 32]);
    if BASE64_STANDARD
        .decode_slice(s, bytes.as_mut())
        .map_err(|_| Error::Config)?
        != 32
    {
        return Err(Error::Config);
    }
    Ok(bytes)
}

impl Keys {
    fn endpoint(&self, carrier: &Carrier) -> Result<Value, Error> {
        let private = decode(self.private_key.expose_secret())?;
        let public = decode(&self.peer_public_key)?;
        let mut canonical = private.clone();
        crypto::clamp(&mut canonical);
        if canonical != private
            || crypto::public_key(&private) == *public
            || crypto::dh(&private, &public).map(Zeroizing::new).is_none()
        {
            return Err(Error::Config);
        }
        let (tag, local, allowed, remote) = carrier.params();
        Ok(json!({
            "type": "wireguard", "tag": tag, "system": false, "detour": "outer",
            "address": [format!("{local}/32")],
            "private_key": self.private_key.expose_secret(),
            "peers": [{
                "address": remote.ip(), "port": remote.port(),
                "public_key": self.peer_public_key, "allowed_ips": [allowed]
            }]
        }))
    }
}

pub(crate) fn client(config: &ClientConfig) -> Result<(Options, Config), Error> {
    if !config.server_name.is_empty() || !config.ca_pem.is_empty() {
        return Err(Error::Config);
    }
    let carrier = Arc::new(Carrier::Client(config.endpoint));
    let endpoint = config
        .wireguard
        .as_ref()
        .ok_or(Error::Config)?
        .endpoint(&carrier)?;
    let options = client_options()
        .admit(|sess| {
            // This instance exposes only the host's dynamic packet bridge
            // under this tag. Its admission snapshot may omit the type.
            if sess.inbound_tag == "packets" {
                Verdict::Accept
            } else {
                Verdict::reject("no peer-initiated sessions")
            }
        })
        .outbound_kind("waymesh-wire", move |_| Ok(carrier.clone()))?
        .outbound_kind("waymesh-peer", |_| Ok(Arc::new(ClientPath)))?;
    let document = json!({
        "log": log_options(),
        "endpoints": [endpoint],
        "outbounds": [
            {"type": "waymesh-peer", "tag": "relay"},
            {"type": "waymesh-wire", "tag": "outer"}
        ],
        "route": {
            "rules": [{"inbound": ["peer"], "action": "reject", "method": "drop"}],
            "final": "relay"
        }
    });
    Ok((options, Config::Json(document.to_string())))
}

pub(crate) fn server(
    config: &ServerConfig,
    policy: Egress,
    socket: Option<UdpSocket>,
) -> Result<(Options, Config), Error> {
    if !config.certificate_pem.is_empty() || !config.key_pem.expose_secret().is_empty() {
        return Err(Error::Config);
    }
    let keys = config.wireguard.as_ref().ok_or(Error::Config)?;
    let carrier = Arc::new(Carrier::Server(socket.map(Arc::new)));
    let endpoint = keys.endpoint(&carrier)?;
    let gate = Arc::new(policy.wireguard(keys.peer_public_key.clone(), CLIENT));
    let options = server_limits()?
        .outbound_kind("waymesh-egress", move |_| Ok(gate.clone()))?
        .outbound_kind("waymesh-wire", move |_| Ok(carrier.clone()))?;
    let document = json!({
        "log": log_options(),
        "endpoints": [endpoint],
        "outbounds": [
            {"type": "waymesh-egress", "tag": "gated"},
            {"type": "waymesh-wire", "tag": "outer"}
        ],
        "route": {"final": "gated"}
    });
    Ok((options, Config::Json(document.to_string())))
}

enum Carrier {
    Client(SocketAddr),
    Server(Option<Arc<UdpSocket>>),
}

impl Carrier {
    fn params(&self) -> (&'static str, Ipv4Addr, String, SocketAddr) {
        match self {
            Self::Client(addr) => ("peer", CLIENT, "0.0.0.0/0".into(), *addr),
            // Sail requires an initial address for a detour. The unspecified
            // address is a local marker that Wire refuses to send to. The
            // server learns the client's address from the authenticated handshake.
            Self::Server(_) => (
                "in",
                SERVER,
                format!("{CLIENT}/32"),
                (Ipv4Addr::UNSPECIFIED, 1).into(),
            ),
        }
    }
}

type Task<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

// Sail matches replies on an active WireGuard UDP flow by its local socket.
// Check the remote socket too, even for an authenticated relay. A TUN flow
// may legitimately send to more than one target.
struct ClientPath;

impl HostOutbound for ClientPath {
    fn stream<'a>(&'a self, session: &'a SessionInfo, via: &'a Via) -> Task<'a, HostStream> {
        Box::pin(via.stream("peer", session))
    }

    fn datagrams<'a>(&'a self, session: &'a SessionInfo, via: &'a Via) -> Task<'a, Datagrams> {
        Box::pin(async move {
            let Datagrams { send, recv } = via.datagrams("peer", session).await?;
            let asked = Arc::new(Mutex::new(HashSet::new()));
            Ok(Datagrams {
                send: Box::new(Tracked(send, asked.clone())),
                recv: Box::new(Tracked(recv, asked)),
            })
        })
    }
}

struct Tracked<T>(T, Arc<Mutex<HashSet<SocketAddr>>>);

impl DatagramSend for Tracked<Box<dyn DatagramSend>> {
    fn send_to<'a>(&'a mut self, data: &'a [u8], to: &'a Address) -> Task<'a, ()> {
        Box::pin(async move {
            let Address::Ip(addr) = to else {
                return Err(io::ErrorKind::PermissionDenied.into());
            };
            let mut asked = self.1.lock().await;
            if !asked.contains(addr) && asked.len() >= crate::egress::MAX_TARGETS {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.0.send_to(data, to).await?;
            asked.insert(*addr);
            Ok(())
        })
    }

    fn close(&mut self) -> Task<'_, ()> {
        self.0.close()
    }
}

impl DatagramRecv for Tracked<Box<dyn DatagramRecv>> {
    fn recv_from<'a>(&'a mut self, data: &'a mut [u8]) -> Task<'a, (usize, Address)> {
        Box::pin(async move {
            loop {
                let (size, from) = self.0.recv_from(data).await?;
                if let Address::Ip(addr) = from
                    && self.1.lock().await.contains(&addr)
                {
                    return Ok((size, from));
                }
            }
        })
    }
}

impl HostOutbound for Carrier {
    fn stream<'a>(&'a self, _: &'a SessionInfo, _: &'a Via) -> Task<'a, HostStream> {
        Box::pin(async { Err(io::ErrorKind::PermissionDenied.into()) })
    }

    fn datagrams<'a>(&'a self, session: &'a SessionInfo, _: &'a Via) -> Task<'a, Datagrams> {
        Box::pin(async move {
            let (tag, _, _, remote) = self.params();
            if session.inbound_tag != tag
                || session.user.is_some()
                || session.id != 0
                || !session.inbound_type.is_empty()
                || session.destination != Address::Ip(remote)
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let (socket, peer) = match self {
                Self::Client(addr) => {
                    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
                    socket.connect(*addr).await?;
                    (Arc::new(socket), Some(*addr))
                }
                Self::Server(Some(socket)) => (socket.clone(), None),
                Self::Server(None) => return Err(io::ErrorKind::NotConnected.into()),
            };
            let wire = Wire(socket, peer);
            Ok(Datagrams {
                recv: Box::new(wire.clone()),
                send: Box::new(wire),
            })
        })
    }
}

#[derive(Clone)]
struct Wire(Arc<UdpSocket>, Option<SocketAddr>);

impl DatagramRecv for Wire {
    fn recv_from<'a>(&'a mut self, data: &'a mut [u8]) -> Task<'a, (usize, Address)> {
        Box::pin(async move {
            let (n, from) = match self.1 {
                Some(peer) => (self.0.recv(data).await?, peer),
                None => self.0.recv_from(data).await?,
            };
            Ok((n, Address::Ip(from)))
        })
    }
}

impl DatagramSend for Wire {
    fn send_to<'a>(&'a mut self, data: &'a [u8], to: &'a Address) -> Task<'a, ()> {
        Box::pin(async move {
            let Address::Ip(addr) = to else {
                return Err(io::ErrorKind::PermissionDenied.into());
            };
            let SocketAddr::V4(v4) = addr else {
                return Err(io::ErrorKind::PermissionDenied.into());
            };
            if v4.ip().is_unspecified()
                || v4.ip().is_multicast()
                || v4.ip().is_broadcast()
                || v4.port() == 0
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            match self.1 {
                Some(peer) if peer == *addr => self.0.send(data).await?,
                Some(_) => return Err(io::ErrorKind::PermissionDenied.into()),
                None => self.0.send_to(data, *addr).await?,
            };
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEADLINE, Protocol, generate_pair_for};
    use tokio::time::{Duration, sleep, timeout};

    async fn listening() -> (ClientConfig, crate::Server) {
        let addr = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let (client, relay) = generate_pair_for(Protocol::Wireguard, addr, addr).unwrap();
        let relay = relay.start(Egress::ProbesOnly).await.unwrap();
        (client, relay)
    }

    #[tokio::test]
    async fn authenticated_key_is_bound_to_its_single_inner_address() {
        let (config, relay) = listening().await;
        // Model a peer that has valid credentials but sends from another
        // address. Production credentials cannot set this field.
        let (options, document) = config.settings().unwrap();
        let Config::Json(text) = document else {
            unreachable!()
        };
        let mut document: Value = serde_json::from_str(&text).unwrap();
        document["endpoints"][0]["address"] = json!(["10.78.0.3/32"]);
        let client = crate::Client(
            crate::start(options, Config::Json(document.to_string()))
                .await
                .unwrap(),
        );
        let result = timeout(Duration::from_millis(300), client.probe()).await;
        assert!(!matches!(result, Ok(Ok(()))));
        assert!(relay.instance.connections().await.unwrap().is_empty());
        client.stop().await.unwrap();
        config.probe().await.unwrap();
        relay.stop().await.unwrap();
    }

    #[tokio::test]
    async fn only_requested_udp_sources_reach_an_active_flow() {
        use waymesh_link::{PROBE_ADDR, PROBE_LEN};
        let (config, relay) = listening().await;
        let client = config.start().await.unwrap();
        let socket = client.dial_udp(PROBE_ADDR, DEADLINE).await.unwrap();
        let mut reply = [0; PROBE_LEN];
        socket.send(&[4; PROBE_LEN]).await.unwrap();
        timeout(DEADLINE, socket.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [4; PROBE_LEN]);
        let peer = relay
            .instance
            .connections()
            .await
            .unwrap()
            .into_iter()
            .find(|c| {
                c.network == sail::embed::Network::Udp && c.destination == Address::Ip(PROBE_ADDR)
            })
            .unwrap()
            .source;
        assert_eq!(peer.ip(), CLIENT);
        let unsolicited = relay
            .instance
            .dial_udp("in", Address::Ip(peer), DEADLINE)
            .await
            .unwrap();
        unsolicited.send(&[5; PROBE_LEN]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), socket.recv_from(&mut reply))
                .await
                .is_err()
        );
        socket.send(&[6; PROBE_LEN]).await.unwrap();
        timeout(DEADLINE, socket.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [6; PROBE_LEN]);
        drop((socket, unsolicited));
        client.stop().await.unwrap();
        relay.stop().await.unwrap();
    }

    #[tokio::test]
    async fn relay_cannot_start_a_session_on_the_client() {
        let (config, relay) = listening().await;
        let client = config.start().await.unwrap();
        client.probe().await.unwrap();

        // Only this test can use the relay's private instance to inject
        // unsolicited traffic through an already authenticated WireGuard peer.
        let target = Address::Ip((CLIENT, 7654).into());
        let datagram = relay
            .instance
            .dial_udp("in", target.clone(), DEADLINE)
            .await
            .unwrap();
        datagram.send(b"unsolicited").await.unwrap();
        let _stream = relay.instance.dial_tcp("in", target, DEADLINE).await;
        timeout(DEADLINE, async {
            loop {
                let info = client.0.admission().unwrap().unwrap();
                if info
                    .host_refused
                    .get("no peer-initiated sessions")
                    .copied()
                    .unwrap_or_default()
                    >= 2
                {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        client.probe().await.unwrap();
        client.stop().await.unwrap();
        relay.stop().await.unwrap();
    }
}
