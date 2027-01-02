use std::{io, net::SocketAddr, sync::Arc, time::Duration};

// SS2022 keeps an encrypted record across Pending. Retry the same input
// slice until it is written. Tokio's copy helper may append to that slice.
pub(super) use shadowsocks::relay::tcprelay::utils::copy_bidirectional;
use shadowsocks::{
    ProxyClientStream, ProxyListener, ServerConfig,
    context::SharedContext,
    net::{AcceptOpts, ConnectOpts},
    relay::{socks5::Address, tcprelay::proxy_stream::ProxyServerStream},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};
use waymesh_link::{PROBE_ADDR, PROBE_LEN, RelayRole};

use crate::{
    Route,
    egress::{EXIT_ADDR, Frame, HEADER_LEN},
};

const MAX_CONNECTIONS: usize = 512;
const HANDSHAKE: Duration = Duration::from_secs(10);
type ExitStream = ProxyClientStream<shadowsocks::net::TcpStream>;

pub async fn bind(context: SharedContext, config: &ServerConfig) -> io::Result<ProxyListener> {
    let mut opts = AcceptOpts::default();
    opts.tcp.nodelay = true;
    ProxyListener::bind_with_opts(context, config, opts).await
}

pub async fn run(listener: ProxyListener, route: Arc<Route>) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
            incoming = listener.accept(), if tasks.len() < MAX_CONNECTIONS => {
                match incoming {
                    Ok((stream, peer)) if route.accepts(peer) => {
                        tasks.spawn(forward(stream, route.clone()));
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

pub async fn connect_target(addr: SocketAddr) -> io::Result<TcpStream> {
    let stream = timeout(HANDSHAKE, TcpStream::connect(addr)).await??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub async fn connect_exit(
    context: SharedContext,
    config: &ServerConfig,
    addr: SocketAddr,
) -> io::Result<ExitStream> {
    let header = Frame::Request.header(addr)?;
    let mut opts = ConnectOpts::default();
    opts.tcp.nodelay = true;
    timeout(HANDSHAKE, async {
        let mut stream =
            ProxyClientStream::connect_with_opts(context, config, EXIT_ADDR, &opts).await?;
        // The library sends its handshake on first write. Send nonempty
        // metadata immediately, even when the target speaks first.
        stream.write_all(&header).await?;
        let mut reply = [0; HEADER_LEN];
        stream.read_exact(&mut reply).await?;
        if Frame::Reply.address(&reply)? != addr {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(stream)
    })
    .await?
}

async fn destination(
    stream: &mut ProxyServerStream<TcpStream>,
    role: &RelayRole,
) -> io::Result<SocketAddr> {
    let Address::SocketAddress(addr) = stream.handshake().await? else {
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    if !matches!(role, RelayRole::Exit { .. }) {
        return Ok(addr);
    }
    if addr != EXIT_ADDR {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut header = [0; HEADER_LEN];
    stream.read_exact(&mut header).await?;
    Frame::Request.address(&header)
}

pub async fn forward(stream: ProxyServerStream<TcpStream>, route: Arc<Route>) -> io::Result<()> {
    forward_with(stream, route, connect_exit, connect_target).await
}

pub(super) async fn forward_with(
    mut stream: ProxyServerStream<TcpStream>,
    route: Arc<Route>,
    connect_exit: impl AsyncFnOnce(SharedContext, &ServerConfig, SocketAddr) -> io::Result<ExitStream>,
    connect_target: impl AsyncFnOnce(SocketAddr) -> io::Result<TcpStream>,
) -> io::Result<()> {
    let target = timeout(HANDSHAKE, destination(&mut stream, &route.role)).await??;
    if target != PROBE_ADDR && (route.probe_only || !route.policy.allows(target)) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if matches!(route.role, RelayRole::Exit { .. }) {
        timeout(HANDSHAKE, stream.write_all(&Frame::Reply.header(target)?)).await??;
    }
    if let Some(config) = route.upstream()? {
        let mut exit = connect_exit(route.client.clone(), config, target).await?;
        let copy = copy_bidirectional(&mut stream, &mut exit);
        if target == PROBE_ADDR {
            timeout(HANDSHAKE, copy).await??;
        } else {
            copy.await?;
        }
    } else if target == PROBE_ADDR {
        timeout(HANDSHAKE, async {
            let mut nonce = [0; PROBE_LEN];
            stream.read_exact(&mut nonce).await?;
            stream.write_all(&nonce).await?;
            if route.probe_only {
                // The probing client closes first. Keep TIME_WAIT on its
                // ephemeral port so deployment can reuse this listener.
                let _ = stream.read(&mut [0]).await;
            }
            Ok::<_, io::Error>(())
        })
        .await??;
    } else {
        let mut upstream = connect_target(target).await?;
        copy_bidirectional(&mut stream, &mut upstream).await?;
    }
    Ok(())
}
