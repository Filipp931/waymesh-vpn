mod driver;
mod filters;
mod routes;

use crate::{
    Error, PoolMode, PoolStatus,
    packets::{self, Bridge, Switch},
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
use waymesh_engine::ChannelEndpoint;
use waymesh_link::{PROBE_ADDR, PROBE_LEN};

pub(super) async fn run(
    endpoints: Vec<ChannelEndpoint>,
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
        initial,
    } = tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(()),
        result = prepare(&endpoints, &pool) => result?,
    };
    if shutdown.try_recv() != Err(oneshot::error::TryRecvError::Empty) {
        return Ok(());
    }

    // Both branches keep the same adapter and transaction through changes
    // and outages. The driver handle must outlive session.close().
    match tun {
        Device::Classic(tun, probes) => {
            let data = tun.run();
            tokio::pin!(data);
            let mut session = Session::arm(routes::System::new(), plan, luid)?;
            let control = pool.supervise(
                || pool::measure(&endpoints),
                initial,
                ready,
                status,
                || session.maintain(),
                |index, retry| probes.verify(index, retry, echo),
            );
            let result = pool::drive(shutdown, control, &mut data).await;
            session.close()?;
            result
        }
        Device::Packets(mut tun, bridge, probes) => {
            let mut session = Session::arm(routes::System::new(), plan, luid)?;
            let mut maintain = || session.maintain();
            let channels = &endpoints;
            // This future owns the only switch sender. Cancellation signals
            // the packet pump to retire its current attachment before rollback.
            let control = async move {
                pool.supervise(
                    || probes.selector().measure(),
                    initial,
                    ready,
                    status,
                    &mut maintain,
                    |index, retry| probes.verify(index, retry, echo),
                )
                .await
            };
            let result = bridge.drive(channels, &mut tun, shutdown, control).await;
            session.close()?;
            result
        }
    }
}

enum Device {
    Classic(Box<Tun>, Probes<UdpSocket>),
    Packets(tun::AsyncDevice, Bridge, Probes<UdpSocket, Switch>),
}

struct Prepared {
    tun: Device,
    luid: u64,
    plan: Plan,
    initial: Samples,
}

async fn prepare(endpoints: &[ChannelEndpoint], pool: &Pool) -> Result<Prepared, Error> {
    let (locked_driver, dll) = driver::lock()?;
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
    let classic: Option<Vec<_>> = endpoints
        .iter()
        .map(|endpoint| match endpoint {
            ChannelEndpoint::Shadowsocks(ss) => Some(ss.clone()),
            ChannelEndpoint::Vless(_) => None,
        })
        .collect();
    let bind = async || UdpSocket::bind((TUN_IP, 0)).await;
    // No destination. Otherwise tun would install a default route itself.
    let (tun, luid) = if let Some(ss) = classic {
        let proxy = Proxy::new(&ss, first).await?;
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
        let tun = builder.build().await.map_err(|_| Error::Interface)?;
        let luid = preferred(&name).await?;
        (
            Device::Classic(Box::new(tun), proxy.bind_probes(bind).await?),
            luid,
        )
    } else {
        let mut config = tun::Configuration::default();
        config
            .tun_name(&name)
            .address(TUN_IP)
            .netmask((255, 255, 255, 252))
            .layer(tun::Layer::L3)
            .up()
            .platform_config(|windows| windows.wintun_file(dll));
        let tun = tun::create_as_async(&config).map_err(|_| Error::Interface)?;
        let luid = preferred(&name).await?;
        let (switch, bridge) = packets::bridge();
        let probes = Probes::bind(endpoints.len(), switch, bind).await?;
        (Device::Packets(tun, bridge, probes), luid)
    };
    drop(locked_driver);
    Ok(Prepared {
        tun,
        luid,
        plan,
        initial,
    })
}

async fn preferred(name: &str) -> Result<u64, Error> {
    let luid = routes::find(name).ok_or(Error::Interface)?;
    timeout(Duration::from_secs(5), async {
        while !routes::preferred(luid) {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| Error::Interface)?;
    Ok(luid)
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
