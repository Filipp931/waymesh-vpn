mod driver;
mod filters;
mod routes;

use crate::{
    Error, PoolMode, PoolStatus,
    plan::{Plan, Session, TUN_IP},
    pool::{self, Pool, Samples},
    proxy::{Probes, Proxy},
};
use shadowsocks_service::{
    local::tun::{Tun, TunBuilder},
    shadowsocks::config::Mode,
};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, UdpSocket},
    sync::{oneshot, watch},
    time::{sleep, timeout},
};
use uuid::Uuid;
use waymesh_link::{Endpoint, PROBE_ADDR, PROBE_LEN};

pub(super) async fn run(
    endpoints: Vec<Endpoint>,
    mode: PoolMode,
    mut shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
    status: watch::Sender<Option<PoolStatus>>,
) -> Result<(), Error> {
    let mut pool = Pool::new(mode);
    let Prepared {
        tun,
        luid,
        plan,
        probes,
        initial,
    } = tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(()),
        result = prepare(&endpoints, &pool) => result?,
    };
    if shutdown.try_recv() != Err(oneshot::error::TryRecvError::Empty) {
        return Ok(());
    }

    let data = tun.run();
    tokio::pin!(data);
    let mut session = Session::arm(routes::System::new(), plan, luid)?;
    let probes = &probes;
    let control = pool.supervise(
        || pool::measure(&endpoints),
        initial,
        ready,
        status,
        || session.maintain(),
        |index| async move {
            let Ok(socket) = probes.select(index).await else {
                return false;
            };
            matches!(
                timeout(Duration::from_secs(8), echo(socket)).await,
                Ok(Ok(()))
            )
        },
    );
    let result = pool::drive(shutdown, control, &mut data).await;
    session.close()?;
    result
}

struct Prepared<'a> {
    tun: Tun,
    luid: u64,
    plan: Plan,
    probes: Probes<'a, UdpSocket>,
    initial: Samples,
}

async fn prepare<'a>(endpoints: &'a [Endpoint], pool: &Pool) -> Result<Prepared<'a>, Error> {
    let locked_driver = driver::lock()?;
    let plan = routes::survey(endpoints)?;
    let initial = pool::measure(endpoints).await;
    let first = pool
        .candidates(&initial)
        .first()
        .copied()
        .ok_or(Error::Relay)?;
    let name = format!("Waymesh-{}", Uuid::new_v4().simple());
    if routes::find(&name).is_some() {
        return Err(Error::Conflict);
    }
    let proxy = Proxy::new(endpoints, first).await?;
    let balancer = proxy.handle();
    let mut builder = TunBuilder::new(balancer.context(), balancer);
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
    let probes = proxy
        .bind_probes(async || UdpSocket::bind((TUN_IP, 0)).await)
        .await?;
    Ok(Prepared {
        tun,
        luid,
        plan,
        probes,
        initial,
    })
}

fn nonce() -> [u8; PROBE_LEN] {
    let mut buf = [0; PROBE_LEN];
    for chunk in buf.chunks_exact_mut(16) {
        chunk.copy_from_slice(Uuid::new_v4().as_bytes());
    }
    buf
}

async fn echo(socket: &UdpSocket) -> io::Result<()> {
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
        let sent = nonce();
        socket.send_to(&sent, PROBE_ADDR).await?;
        let mut buf = [0; PROBE_LEN + 1];
        loop {
            // A late reply to an earlier challenge must neither confirm nor
            // fail this round. The outer deadline still bounds the wait.
            let (len, from) = socket.recv_from(&mut buf).await?;
            if from == PROBE_ADDR && buf[..len] == sent {
                return Ok::<(), io::Error>(());
            }
        }
    };
    // Let both sends finish on the same selection, even on an early TCP error.
    let (tcp, udp) = tokio::join!(tcp, udp);
    tcp.and(udp)
}
