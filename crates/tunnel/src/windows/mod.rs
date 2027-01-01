mod driver;
mod filters;
mod routes;

use crate::{
    Error,
    plan::{Session, TUN_IP},
};
use shadowsocks_service::{
    config::ServerInstanceConfig,
    local::{
        context::ServiceContext,
        loadbalancing::PingBalancerBuilder,
        tun::{Tun, TunBuilder},
    },
    shadowsocks::config::Mode,
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, UdpSocket},
    sync::oneshot,
    time::{sleep, timeout},
};
use uuid::Uuid;
use waymesh_link::{Endpoint, PROBE_ADDR, PROBE_LEN};

pub(super) async fn run(
    endpoint: Endpoint,
    mut shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
) -> Result<(), Error> {
    let (tun, luid, plan) = tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(()),
        result = prepare(&endpoint) => result?,
    };
    if shutdown.try_recv() != Err(oneshot::error::TryRecvError::Empty) {
        return Ok(());
    }

    let data = tun.run();
    tokio::pin!(data);
    let mut session = Session::arm(routes::System::new(endpoint.port), plan, luid)?;
    let control = async {
        // Both echoes use ordinary sockets bound to the Wintun address.
        // They exercise injection, forwarding, relay authentication and return.
        timeout(Duration::from_secs(8), echo())
            .await
            .map_err(|_| Error::Relay)?
            .map_err(|_| Error::Relay)?;
        session.maintain()?;
        if ready.send(()).is_err() {
            return Ok(());
        }
        loop {
            sleep(Duration::from_secs(10)).await;
            session.maintain()?;
        }
    };
    let result = tokio::select! {
        biased;
        _ = shutdown => Ok(()),
        _ = &mut data => Err(Error::Stopped),
        result = control => result,
    };
    session.close()?;
    result
}

async fn prepare(endpoint: &Endpoint) -> Result<(Tun, u64, crate::plan::Plan), Error> {
    let locked_driver = driver::lock()?;
    let plan = routes::survey(endpoint.server)?;
    endpoint.probe().await.map_err(|_| Error::Relay)?;
    let name = format!("Waymesh-{}", Uuid::new_v4().simple());
    if routes::find(&name).is_some() {
        return Err(Error::Conflict);
    }
    let mut server = endpoint.server_config().map_err(|_| Error::Relay)?;
    server.set_mode(Mode::TcpAndUdp);
    let context = Arc::new(ServiceContext::new());
    let mut pool = PingBalancerBuilder::new(context.clone(), Mode::TcpAndUdp);
    pool.add_server(ServerInstanceConfig::with_server_config(server));
    let balancer = pool.build().await.map_err(|_| Error::Relay)?;
    let mut builder = TunBuilder::new(context, balancer);
    builder.mode(Mode::TcpAndUdp);
    builder.udp_capacity(1024);
    builder.name(&name);
    builder.address(
        format!("{TUN_IP}/30")
            .parse()
            .map_err(|_| Error::Interface)?,
    );
    // No destination. tun would otherwise install a default route itself.
    let tun = builder.build().await.map_err(|_| Error::Interface)?;
    drop(locked_driver);
    let luid = routes::find(&name).ok_or(Error::Interface)?;
    timeout(Duration::from_secs(5), async {
        while !routes::preferred(luid) {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| Error::Interface)?;
    Ok((tun, luid, plan))
}

fn nonce() -> [u8; PROBE_LEN] {
    let mut buf = [0; PROBE_LEN];
    for chunk in buf.chunks_exact_mut(16) {
        chunk.copy_from_slice(Uuid::new_v4().as_bytes());
    }
    buf
}

async fn echo() -> io::Result<()> {
    let bind = SocketAddr::from((TUN_IP, 0));
    let tcp = async {
        let socket = TcpSocket::new_v4()?;
        socket.bind(bind)?;
        let mut stream = socket.connect(PROBE_ADDR).await?;
        let sent = nonce();
        let mut reply = [0; PROBE_LEN];
        stream.write_all(&sent).await?;
        stream.read_exact(&mut reply).await?;
        if reply != sent {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        Ok(())
    };
    let udp = async {
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(PROBE_ADDR).await?;
        let sent = nonce();
        socket.send(&sent).await?;
        let mut buf = [0; PROBE_LEN + 1];
        let len = socket.recv(&mut buf).await?;
        if buf[..len] != sent {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        Ok(())
    };
    tokio::try_join!(tcp, udp)?;
    Ok(())
}
