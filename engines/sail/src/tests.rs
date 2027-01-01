use super::*;
use sail::embed::{HandshakeOutcome, InboundHandshakeEvent, InboundTcpObserver};
use serde_json::json;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;
use waymesh_policy::{Channel, Edge, Group, Health, Member, Policy, Stage, Strategy};

mod handover;

const LIMIT: Duration = Duration::from_secs(5);

fn key() -> SecretString {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut bytes[..]).unwrap();
    STANDARD.encode(&bytes[..]).into()
}

fn endpoint(id: u32) -> Endpoint {
    Endpoint {
        id,
        tag: format!("hop-{id}"),
        node: format!("node-{id}"),
        server: ([127, 0, 0, 1], 8000 + id as u16).into(),
        key: key(),
    }
}

// One extra healthy channel exists but belongs to no stage in this group.
fn fixture(count: u32) -> (Request, Credentials) {
    let endpoints: Vec<_> = (1..=count + 1).map(endpoint).collect();
    let group = Group {
        id: "local".into(),
        stages: (1..=count)
            .map(|id| Stage {
                strategy: Strategy::Priority,
                members: vec![Member {
                    id,
                    tier: 0,
                    weight: 1,
                    enabled: true,
                }],
            })
            .collect(),
        edges: (1..count).map(|from| Edge { from, to: from + 1 }).collect(),
    };
    let request = Request {
        group: group.id.clone(),
        policy: Policy {
            revision: 1,
            channels: endpoints
                .iter()
                .map(|e| Channel {
                    id: e.id,
                    tag: e.tag.clone(),
                    node: e.node.clone(),
                    name: e.tag.clone(),
                    enabled: true,
                })
                .collect(),
            groups: vec![group],
        },
        health: endpoints
            .iter()
            .map(|e| Health {
                id: e.id,
                online: true,
                rtt_ms: 1,
                mbps: 1,
                loss_bp: 0,
            })
            .collect(),
        seq: 0,
        site: 0,
        binding: None,
        down_edges: vec![],
    };
    let credentials = Credentials {
        group: request.group.clone(),
        revision: 1,
        endpoints,
    };
    (request, credentials)
}

#[test]
fn emits_only_selected_outbounds_with_ordered_detours() {
    for count in [1, 2, 3] {
        let (request, credentials) = fixture(count);
        let plan = compile(&request, &credentials).unwrap();
        let config = plan.config().unwrap();
        embed::check(&config, &options())
            .map_err(Error::from)
            .unwrap();
        let Config::Json(document) = config else {
            panic!("expected in-memory configuration")
        };
        let json: serde_json::Value = serde_json::from_str(&document).unwrap();
        assert_eq!(json["route"]["final"], format!("hop-{count}"));
        let outbounds = json["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), count as usize);
        assert!(json.get("inbounds").is_none());
        for (i, outbound) in outbounds.iter().enumerate() {
            assert_eq!(outbound["tag"], format!("hop-{}", i + 1));
            assert_eq!(outbound["type"], "shadowsocks");
            if i == 0 {
                assert!(outbound.get("detour").is_none());
            } else {
                assert_eq!(outbound["detour"], format!("hop-{i}"));
            }
        }
        let debug = format!("{plan:?} {credentials:?}");
        for e in &credentials.endpoints {
            assert!(!debug.contains(e.key.expose_secret()));
            assert!(!debug.contains(&e.server.to_string()));
            assert_eq!(document.contains(e.key.expose_secret()), e.id <= count);
        }
    }
}

#[test]
fn rejects_stale_scope_and_unauthorized_paths() {
    let (mut request, mut credentials) = fixture(2);
    credentials.group = "other".into();
    assert_eq!(compile(&request, &credentials).unwrap_err(), Error::Scope);
    credentials.group = request.group.clone();
    credentials.revision += 1;
    assert_eq!(compile(&request, &credentials).unwrap_err(), Error::Scope);
    credentials.revision -= 1;
    request.binding = Some(Binding {
        revision: 1,
        group: request.group.clone(),
        path: vec![1, 3],
    });
    assert!(matches!(
        compile(&request, &credentials),
        Err(Error::Denied(_))
    ));
    request.binding = None;
    request.down_edges.push(Edge { from: 1, to: 2 });
    assert!(matches!(
        compile(&request, &credentials),
        Err(Error::Denied(_))
    ));
}

#[test]
fn rejects_missing_malformed_ambiguous_or_misbound_exit_credentials() {
    let (request, mut credentials) = fixture(2);
    let rejected = |creds: &Credentials| {
        assert_eq!(compile(&request, creds).unwrap_err(), Error::Credentials(2));
    };
    for bad in [
        String::new(),
        "invalid".into(),
        STANDARD.encode([1; 31]),
        STANDARD.encode([1; 33]),
        STANDARD.encode([0; 32]),
    ] {
        credentials.endpoints[1].key = bad.into();
        rejected(&credentials);
    }
    credentials.endpoints[1] = endpoint(2);
    credentials.endpoints[1].node = "other".into();
    rejected(&credentials);
    credentials.endpoints[1] = endpoint(2);
    credentials.endpoints[1].tag = "other".into();
    rejected(&credentials);
    credentials.endpoints[1] = endpoint(2);
    credentials.endpoints[1].server.set_port(0);
    rejected(&credentials);
    credentials.endpoints[1].server = credentials.endpoints[0].server;
    rejected(&credentials);
    credentials.endpoints[1] = endpoint(2);
    credentials.endpoints.push(endpoint(2));
    rejected(&credentials);
    credentials.endpoints.pop();
    credentials.endpoints.remove(1);
    rejected(&credentials);
}

struct Handshakes(mpsc::Sender<HandshakeOutcome>);

impl InboundTcpObserver for Handshakes {
    fn on_handshake(&self, event: &InboundHandshakeEvent<'_>) {
        let _ = self.0.try_send(event.outcome);
    }
}

// Sail binds its own sockets. Ask the OS for a free port, then retry a bind
// collision if another listener won the race before Instance::start.
async fn start_hop(
    hop: &mut Endpoint,
    allowed: SocketAddr,
) -> (Instance, mpsc::Receiver<HandshakeOutcome>) {
    assert!(allowed.ip().is_loopback());
    for _ in 0..5 {
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        hop.server = reservation.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(1);
        let instance =
            Instance::new(options().inbound_tcp_observer(Arc::new(Handshakes(tx)))).unwrap();
        let config = Config::Json(
            json!({
                "log": {"disabled": true},
                "inbounds": [{
                    "type": "shadowsocks", "tag": "incoming",
                    "listen": "127.0.0.1", "listen_port": hop.server.port(),
                    "method": METHOD, "password": hop.key.expose_secret()
                }],
                "outbounds": [{"type": "direct", "tag": "next"}],
                "route": {"rules": [
                    {"ip_cidr": ["127.0.0.1/32"], "port": [allowed.port()], "outbound": "next"},
                    {"action": "reject"}
                ]}
            })
            .to_string(),
        );
        drop(reservation);
        match instance.start(config).await {
            Ok(()) => return (instance, rx),
            Err(e) if e.to_string().contains("Address already in use") => {
                instance.stop().await.unwrap();
            }
            Err(e) => panic!("test hop failed to start ({:?})", e.kind()),
        }
    }
    panic!("failed to acquire an ephemeral port")
}

async fn assert_destination(instance: &Instance, target: SocketAddr) {
    let live = instance.connections().await.unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].inbound_tag, "incoming");
    assert_eq!(live[0].destination, Address::from(target));
}

#[tokio::test]
async fn two_encrypted_hops_relay_tcp_and_a_stopped_entry_cannot_be_bypassed() {
    timeout(Duration::from_secs(20), async {
        let (request, mut credentials) = fixture(2);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (exit, mut exit_auth) = start_hop(&mut credentials.endpoints[1], target).await;
        let exit_addr = credentials.endpoints[1].server;
        let (entry, mut entry_auth) = start_hop(&mut credentials.endpoints[0], exit_addr).await;
        let plan = compile(&request, &credentials).unwrap();
        let mut connection = plan.dial_tcp(target, LIMIT).await.unwrap();
        assert_eq!(connection.binding().path, [1, 2]);
        let payload = vec![0x5a; 65_537];
        let mut echoed = vec![0; payload.len()];
        let client = async {
            connection.stream().write_all(&payload).await.unwrap();
            connection.stream().read_exact(&mut echoed).await.unwrap();
        };
        let echo = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut data = vec![0; payload.len()];
            socket.read_exact(&mut data).await.unwrap();
            socket.write_all(&data).await.unwrap();
            socket
        };
        let ((), socket) = timeout(LIMIT, async { tokio::join!(client, echo) })
            .await
            .unwrap();
        assert!(echoed == payload);
        assert_eq!(entry_auth.recv().await, Some(HandshakeOutcome::Ok));
        assert_eq!(exit_auth.recv().await, Some(HandshakeOutcome::Ok));
        assert_destination(&entry, exit_addr).await;
        assert_destination(&exit, target).await;
        connection.close().await.unwrap();
        drop(socket);
        entry.stop().await.unwrap();

        // Both exit and destination are still listening. Any bypass gives a
        // working dial, so require a hard failure here.
        let retry = compile(&request, &credentials)
            .unwrap()
            .dial_tcp(target, LIMIT)
            .await;
        assert!(matches!(retry, Err(Error::Engine(_))));
        exit.stop().await.unwrap();
        assert_no_pending_connection(listener);
    })
    .await
    .expect("loopback test exceeded its deadline");
}

#[tokio::test]
async fn server_rejects_well_formed_but_incorrect_key() {
    timeout(LIMIT, async {
        let (request, mut credentials) = fixture(1);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (server, mut auth) = start_hop(&mut credentials.endpoints[0], target).await;
        reject_wrong_key(&request, &mut credentials, &listener, &mut auth).await;
        server.stop().await.unwrap();
        assert_no_pending_connection(listener);
    })
    .await
    .expect("authentication test exceeded its deadline");
}

async fn reject_wrong_key(
    request: &Request,
    credentials: &mut Credentials,
    listener: &TcpListener,
    auth: &mut mpsc::Receiver<HandshakeOutcome>,
) {
    let correct = std::mem::replace(&mut credentials.endpoints[0].key, key());
    let mut connection = compile(request, credentials)
        .unwrap()
        .dial_tcp(listener.local_addr().unwrap(), LIMIT)
        .await
        .unwrap();
    credentials.endpoints[0].key = correct;
    connection.stream().write_all(b"reject this").await.unwrap();
    // Sail drains a refused connection before it reports the outcome.
    // On this version SS2022 reports a failed AEAD open as IoError(Other).
    connection.stream().shutdown().await.unwrap();
    tokio::select! {
        result = auth.recv() => assert_eq!(result, Some(HandshakeOutcome::IoError(std::io::ErrorKind::Other))),
        _ = listener.accept() => panic!("a failed handshake reached the destination"),
    }
    connection.close().await.unwrap();
}

// All potential diallers have stopped. The listener is nonblocking, so
// inspecting the kernel queue needs no sleep or timing assumption.
fn assert_no_pending_connection(listener: TcpListener) {
    assert_eq!(
        listener.into_std().unwrap().accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn stopped_exit_cannot_turn_the_entry_into_an_exit() {
    timeout(LIMIT, async {
        let (request, mut credentials) = fixture(2);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (exit, _) = start_hop(&mut credentials.endpoints[1], target).await;
        let exit_addr = credentials.endpoints[1].server;
        let (entry, mut entry_auth) = start_hop(&mut credentials.endpoints[0], exit_addr).await;
        exit.stop().await.unwrap();

        let mut connection = compile(&request, &credentials)
            .unwrap()
            .dial_tcp(target, LIMIT)
            .await
            .unwrap();
        // The optimistic handshake can return a stream before the downstream
        // dial finishes. The stream must fail to return application bytes.
        let failed_io = async {
            connection.stream().write_all(b"request").await?;
            connection.stream().read_exact(&mut [0_u8]).await
        };
        assert!(failed_io.await.is_err());
        assert_eq!(entry_auth.recv().await, Some(HandshakeOutcome::Ok));
        connection.close().await.unwrap();
        entry.stop().await.unwrap();
        assert_no_pending_connection(listener);
    })
    .await
    .expect("stopped exit test exceeded its deadline");
}
