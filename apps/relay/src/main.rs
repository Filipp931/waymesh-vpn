//! Linux-only owner relay. Bind both protocols before accepting any traffic.
#![forbid(unsafe_code)]

mod egress;
mod udp;

use std::{
    env,
    fs::File,
    io::{self, Read},
    process::ExitCode,
    time::Duration,
};

use shadowsocks::{
    ProxyListener, ProxySocket, ServerConfig,
    config::ServerType,
    context::{Context, SharedContext},
    net::AcceptOpts,
    relay::{socks5::Address, tcprelay::proxy_stream::ProxyServerStream},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};
use waymesh_link::{PROBE_ADDR, PROBE_LEN, relay_config};
use zeroize::Zeroizing;

use egress::Egress;

const MAX_CONFIG: u64 = 4096;
const MAX_CONNECTIONS: usize = 512;
const HANDSHAKE: Duration = Duration::from_secs(10);

fn main() -> ExitCode {
    if let Err(message) = run() {
        eprintln!("{message}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run() -> Result<(), &'static str> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let usage = "usage: waymesh-relay --config FILE | --check FILE";
    let [mode, path] = args.as_slice() else {
        return Err(usage);
    };
    if mode != "--check" && mode != "--config" {
        return Err(usage);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CONFIG as usize + 1));
    let invalid = "invalid or unreadable relay configuration";
    File::open(path)
        .and_then(|file| file.take(MAX_CONFIG + 1).read_to_end(&mut bytes))
        .map_err(|_| invalid)?;
    if bytes.len() as u64 > MAX_CONFIG {
        return Err(invalid);
    }
    let config = relay_config(&bytes).map_err(|_| invalid)?;
    drop(bytes);
    if mode == "--check" {
        return Ok(());
    }
    if !cfg!(target_os = "linux") {
        return Err("waymesh-relay requires Linux");
    }
    tokio::runtime::Runtime::new()
        .map_err(|_| "cannot start relay runtime")?
        .block_on(async { Relay::bind(&config).await?.serve(Egress::default()).await })
        .map_err(|_| "relay unavailable")
}

struct Relay {
    tcp: ProxyListener,
    udp: udp::Listener,
}

impl Relay {
    async fn bind(config: &ServerConfig) -> io::Result<Self> {
        let context = Context::new_shared(ServerType::Server);
        let tcp = bind_tcp(context.clone(), config).await?;
        let udp = ProxySocket::bind(context, config).await?;
        Ok(Self { tcp, udp })
    }

    async fn serve(self, policy: Egress) -> io::Result<()> {
        tokio::select! {
            result = tcp_loop(self.tcp, policy) => result,
            result = udp::run(self.udp, policy) => result,
        }
    }
}

async fn bind_tcp(context: SharedContext, config: &ServerConfig) -> io::Result<ProxyListener> {
    // Send the final encrypted chunk without waiting for a delayed ACK on the previous one.
    let mut opts = AcceptOpts::default();
    opts.tcp.nodelay = true;
    ProxyListener::bind_with_opts(context, config, opts).await
}

async fn tcp_loop(listener: ProxyListener, policy: Egress) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => (),
            incoming = listener.accept(), if tasks.len() < MAX_CONNECTIONS => {
                match incoming {
                    Ok((stream, _)) => { tasks.spawn(forward(stream, policy)); }
                    Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

async fn connect_target(addr: std::net::SocketAddr) -> io::Result<TcpStream> {
    let stream = timeout(HANDSHAKE, TcpStream::connect(addr)).await??;
    // A target may wait for the full request before sending any reply.
    stream.set_nodelay(true)?;
    Ok(stream)
}

async fn forward(mut stream: ProxyServerStream<TcpStream>, policy: Egress) -> io::Result<()> {
    let target = timeout(HANDSHAKE, stream.handshake()).await??;
    match target {
        Address::SocketAddress(addr) if policy.allows(addr) => {
            let mut upstream = connect_target(addr).await?;
            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
        }
        Address::SocketAddress(PROBE_ADDR) => {
            timeout(HANDSHAKE, async {
                let mut nonce = [0; PROBE_LEN];
                stream.read_exact(&mut nonce).await?;
                stream.write_all(&nonce).await
            })
            .await??;
        }
        _ => return Err(io::ErrorKind::PermissionDenied.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
