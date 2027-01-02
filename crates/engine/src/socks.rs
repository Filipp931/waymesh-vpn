//! A private SOCKS5 pair over verified TLS. Sail's SOCKS handlers do the
//! authentication. UoT v2 keeps datagrams inside this TLS connection and
//! avoids opening a separate, remotely selected UDP relay.
use std::{io, net::SocketAddr, pin::Pin, sync::Arc};

use sail::{
    adapter::{InboundStreamHandler, InboundTransport},
    config::model::CertificateStore,
    embed::{
        Accepted, Address, HostInbound, HostOutbound, HostStream, NewSession, Options, SessionInfo,
        User, Via,
    },
    protocol::socks::inbound::StreamHandler as SocksServer,
    session::Session,
    transport::{
        tls::{
            ClientOptions, TlsClient, TlsVersionRange, inbound::StreamHandler as TlsServer,
            roots::Roots,
        },
        uot,
    },
    user::{self, Passwords, UserRegistry},
};
use secrecy::ExposeSecret;
use serde_json::{Value, json};

use crate::{ClientConfig, Error, ServerConfig};

const DEVICE: &str = "device";
const TRANSPORT: &str = "waymesh-socks-tls";
type Task<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

fn versions() -> Result<TlsVersionRange, Error> {
    TlsVersionRange::parse(Some("1.3"), Some("1.3")).map_err(|_| Error::Config)
}

pub(crate) fn client(
    options: Options,
    config: &ClientConfig,
    password: &str,
) -> Result<(Options, Vec<Value>), Error> {
    // The common config validator has already parsed the in-memory CA.
    // Keep platform socket protection on the physical dial via Sail.
    let roots = Roots::of(CertificateStore::None).map_err(|_| Error::Config)?;
    let tls = TlsClient::with_options(
        &[],
        Some(&config.ca_pem),
        false,
        None,
        &roots,
        None,
        &ClientOptions {
            versions: versions()?,
            pins: None,
        },
    )
    .map_err(|_| Error::Config)?;
    let endpoint = config.endpoint;
    let connector = Arc::new(Connector {
        tls,
        endpoint,
        name: config.server_name.clone(),
    });
    let options = options.outbound_kind(TRANSPORT, move |_| Ok(connector.clone()))?;
    let relay = json!({
        "type": "socks", "tag": "relay", "version": "5", "detour": "secured",
        "server": endpoint.ip(), "server_port": endpoint.port(),
        "username": DEVICE, "password": password, "udp_over_tcp": true
    });
    let secured = json!({"type": TRANSPORT, "tag": "secured"});
    let physical = json!({
        "type": "redirect", "tag": "physical",
        "server": endpoint.ip(), "server_port": endpoint.port()
    });
    Ok((options, vec![relay, secured, physical]))
}

struct Connector {
    tls: TlsClient,
    endpoint: SocketAddr,
    name: String,
}

impl HostOutbound for Connector {
    fn stream<'a>(&'a self, session: &'a SessionInfo, via: &'a Via) -> Task<'a, HostStream> {
        Box::pin(async move {
            if session.destination != Address::Ip(self.endpoint) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let socket = via.stream("physical", session).await?;
            let stream = self
                .tls
                .connect(&self.name, socket, None, None)
                .await
                .map_err(|_| io::ErrorKind::PermissionDenied)?;
            Ok(HostStream::new(stream))
        })
    }
}

pub(crate) fn server(
    options: Options,
    config: &ServerConfig,
    password: &str,
) -> Result<(Options, Value), Error> {
    // Load only the validated inline certificate and matching private key.
    let tls = Arc::new(
        TlsServer::new(
            config.certificate_pem.clone(),
            config.key_pem.expose_secret().to_owned(),
            Vec::new(),
            versions()?,
        )
        .map_err(|_| Error::Config)?,
    );
    let identity = UserRegistry::default().bind(DEVICE);
    let users = Passwords::from([(DEVICE.to_owned(), (password.to_owned(), Some(identity)))]);
    let socks = Arc::new(
        SocksServer::new(users, Default::default(), None)
            .requiring_auth(true)
            .with_udp(false),
    );
    let options = options.inbound_kind(TRANSPORT, move |ctx| {
        Ok(Arc::new(Listener {
            tls: tls.clone(),
            socks: socks.clone(),
            device: ctx.user(DEVICE),
        }))
    })?;
    let inbound = json!({
        "type": TRANSPORT, "tag": "in", "listen": config.listen.ip(),
        "listen_port": config.listen.port(), "udp_timeout": "120s"
    });
    Ok((options, inbound))
}

#[derive(Clone)]
struct Listener {
    tls: Arc<TlsServer>,
    socks: Arc<SocksServer>,
    device: User,
}

impl HostInbound for Listener {
    fn serve(&self, connection: Accepted) -> Task<'static, ()> {
        let listener = self.clone();
        Box::pin(async move {
            let session = Session {
                source: connection.source,
                local_addr: connection.local,
                inbound_tag: "in".into(),
                ..Session::default()
            };
            let denied = io::ErrorKind::PermissionDenied;
            let InboundTransport::Stream(stream, session) = listener
                .tls
                .handle(session, Box::new(connection.stream))
                .await
                .map_err(|_| denied)?
            else {
                return Err(denied.into());
            };
            let InboundTransport::Stream(stream, session) = listener
                .socks
                .handle(session, stream)
                .await
                .map_err(|_| denied)?
            else {
                return Err(denied.into());
            };
            if user::name(&session.user) != Some(DEVICE)
                || !(matches!(session.destination, Address::Ip(_))
                    || session.destination == uot::magic_destination())
            {
                return Err(denied.into());
            }
            // Sail dispatches a UoT stream as its own UDP session. Both
            // paths retain the authenticated user and the relay egress gate.
            let request = NewSession::new(session.destination).user(listener.device);
            connection
                .sessions
                .tcp(request, stream)
                .await
                .map_err(|_| denied)?;
            Ok(())
        })
    }
}
