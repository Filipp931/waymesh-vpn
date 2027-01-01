//! A test host drives the coordinator. Both generations implement the same
//! logical channel. Each has a distinct listener, random key and observer.
use super::*;
use tokio::net::TcpStream;
use waymesh_migration::{
    Coordinator, Error as MigrationError, Event, Grant, Mode, Node, Ticket, Uuid,
};

const OLD: Node = Node([1; 32]);
const NEW: Node = Node([2; 32]);

struct Gateway {
    identity: Node,
    credentials: Credentials,
    instance: Instance,
    auth: mpsc::Receiver<HandshakeOutcome>,
}

impl Gateway {
    async fn start(identity: Node, destination: SocketAddr) -> Self {
        let (_, mut credentials) = fixture(1);
        let (instance, auth) = start_hop(&mut credentials.endpoints[0], destination).await;
        Self {
            identity,
            credentials,
            instance,
            auth,
        }
    }
}

struct Network {
    request: Request,
    old: Gateway,
    new: Gateway,
    app: TcpListener,
}

impl Network {
    async fn connect(&mut self, node: Node) -> Stream {
        // The fixture provisions one independent key for each synthetic identity.
        let server = match node {
            OLD => &mut self.old,
            NEW => &mut self.new,
            _ => panic!("unprovisioned identity"),
        };
        let mut client = compile(&self.request, &server.credentials)
            .unwrap()
            .dial_tcp(self.app.local_addr().unwrap(), LIMIT)
            .await
            .unwrap();
        // The dial alone can succeed before authentication. Trigger the
        // handshake and wait for evidence from the selected server.
        client.stream().write_all(b"!").await.unwrap();
        assert_eq!(server.auth.recv().await, Some(HandshakeOutcome::Ok));
        let (mut peer, _) = self.app.accept().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), b'!');
        let mut stream = Stream {
            client,
            peer,
            observed: server.identity,
        };
        stream.echo(b"application probe").await;
        stream
    }
}

// Keep both ends of this exact TCP conversation across the routing change.
struct Stream {
    observed: Node,
    client: Connection,
    peer: TcpStream,
}

impl Stream {
    async fn echo(&mut self, bytes: &[u8]) {
        let mut buf = vec![0; bytes.len()];
        self.client.stream().write_all(bytes).await.unwrap();
        self.peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, bytes);
        self.peer.write_all(&buf).await.unwrap();
        buf.fill(0);
        self.client.stream().read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, bytes);
    }

    async fn close(self) {
        self.client.close().await.unwrap();
    }
}

fn deliver(c: &mut Coordinator, grant: &Grant) -> Ticket {
    let ticket = c.publish(c.revision(), grant).unwrap();
    for event in [Event::Downloaded, Event::Applied] {
        c.report(c.revision(), &ticket, event).unwrap();
    }
    assert_eq!(c.client(grant.device).unwrap().serving.unwrap().node, OLD);
    ticket
}

async fn replace(mode: Mode) {
    let app = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = app.local_addr().unwrap();
    let (request, _) = fixture(1);
    let grant = Grant {
        network_id: Uuid::from_u128(1),
        device: Uuid::from_u128(2),
        server: request.policy.channels[0].node.clone(),
        group: request.group.clone(),
        access_revision: 1,
    };
    let mut net = Network {
        request,
        old: Gateway::start(OLD, target).await,
        new: Gateway::start(NEW, target).await,
        app,
    };
    let mut c = Coordinator::new(1, OLD, [grant.clone()]).unwrap();
    let first = c.open(c.revision(), &grant).unwrap();
    assert_eq!(first.target.node, OLD);
    let mut original = net.connect(first.target.node).await;
    assert_destination(&net.old.instance, target).await;

    c.plan(c.revision(), NEW, [grant.clone()]).unwrap();
    let failed = deliver(&mut c, &grant);
    assert_eq!(failed.target.node, NEW);
    reject_wrong_key(
        &net.request,
        &mut net.new.credentials,
        &net.app,
        &mut net.new.auth,
    )
    .await;
    c.report(c.revision(), &failed, Event::Failed).unwrap();
    original.echo(b"candidate failed").await;
    let fallback = c.open(c.revision(), &grant).unwrap();
    assert_eq!(fallback.target, first.target);
    net.connect(fallback.target.node).await.close().await;
    c.close(c.revision(), &fallback).unwrap();

    let retry = deliver(&mut c, &grant);
    assert_eq!(
        c.report(c.revision(), &failed, Event::PathVerified(NEW)),
        Err(MigrationError::Stale)
    );
    let probe = net.connect(retry.target.node).await;
    assert_destination(&net.new.instance, target).await;
    let verified = Event::PathVerified(probe.observed);
    probe.close().await;
    c.report(c.revision(), &retry, verified).unwrap();
    let second = c.open(c.revision(), &grant).unwrap();
    assert_eq!(second.target, retry.target);
    assert_eq!(second.target.node, NEW);
    let mut current = net.connect(second.target.node).await;
    original.echo(b"still pinned after cutover").await;
    assert_eq!(
        c.retire(c.revision(), Mode::Graceful),
        Err(MigrationError::InUse)
    );
    let impact = c.impact().unwrap();
    assert!(impact.devices.is_empty());
    assert_eq!(impact.sessions, std::slice::from_ref(&first));

    match mode {
        Mode::Graceful => {
            original.close().await;
            c.close(c.revision(), &first).unwrap();
            assert_eq!(c.retire(c.revision(), mode).unwrap(), Default::default());
            net.old.instance.stop().await.unwrap();
        }
        Mode::Emergency => {
            assert_eq!(c.retire(c.revision(), mode).unwrap(), impact);
            assert!(!c.is_bound(&first));
            net.old.instance.stop().await.unwrap();
            // Stopping the old server closes this socket. There is no replay
            // or transparent transfer of an established TCP stream.
            assert!(original.client.stream().read_u8().await.is_err());
            original.close().await;
        }
    }
    assert!(c.is_bound(&second));
    current.echo(b"old listener stopped").await;
    let third = c.open(c.revision(), &grant).unwrap();
    assert_eq!(third.target, second.target);
    net.connect(third.target.node).await.close().await;
    c.close(c.revision(), &third).unwrap();
    current.close().await;
    c.close(c.revision(), &second).unwrap();
    net.new.instance.stop().await.unwrap();
    assert_no_pending_connection(net.app);
}

#[tokio::test]
async fn verified_replacement_preserves_old_tcp_until_drain() {
    timeout(Duration::from_secs(20), replace(Mode::Graceful))
        .await
        .unwrap();
}

#[tokio::test]
async fn emergency_stop_breaks_only_the_old_tcp_stream() {
    timeout(Duration::from_secs(20), replace(Mode::Emergency))
        .await
        .unwrap();
}
