//! A private, authenticated in-process Sail client and relay.
//!
//! The only input here is a typed Waymesh credential. Sail modules compiled
//! into the library are not a list of supported user configurations.
#![forbid(unsafe_code)]

mod channel;
mod config;
mod egress;
mod http;
mod protocol;
mod socks;
mod wireguard;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use sail::embed::{self, Config, Instance, Options, RunDir, State};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, timeout},
};
use waymesh_link::{PROBE_ADDR, PROBE_LEN};

pub use channel::ChannelEndpoint;
pub use config::{ClientConfig, ServerConfig, generate_pair, generate_pair_for};
pub use egress::{Egress, allows_public};
pub use protocol::{Protocol, Transport};
pub use sail::embed::{
    Address, DialDatagram, DialStream, TunPacketFlow, TunPacketReceiver, TunPacketSender,
};

const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum Error {
    #[error("invalid private relay configuration")]
    Config,
    #[error("could not generate relay credentials")]
    Credentials,
    #[error("embedded network engine failed ({0:?})")]
    Engine(embed::ErrorKind),
    #[error("authenticated relay probe failed")]
    Probe,
    #[error("packet tunnel did not stop cleanly")]
    Cleanup,
}

impl From<embed::Error> for Error {
    fn from(err: embed::Error) -> Self {
        // Sail's diagnostic message may include an endpoint or credentials.
        Self::Engine(err.kind())
    }
}

impl From<rcgen::Error> for Error {
    fn from(_: rcgen::Error) -> Self {
        Self::Credentials
    }
}

/// Sail's own build inventory, independent of Waymesh's configuration API.
pub fn compiled_features() -> Vec<&'static str> {
    sail::control::features()
}

fn base_options() -> Options {
    Options::new().run_dir(RunDir::Off).log_lines(0)
}

fn client_options() -> Options {
    base_options().dynamic_tun(true)
}

pub(crate) fn server_limits() -> Result<Options, Error> {
    Ok(base_options().settings_json(
        r#"{"set":[
        "inbound.max_connections=512",
        "inbound.max_handshakes=128",
        "inbound.max_handshakes_per_source=64",
        "inbound.handshake_timeout=10s"
    ]}"#,
    )?)
}

fn server_options(policy: Egress) -> Result<Options, Error> {
    Ok(server_limits()?.outbound_kind("waymesh-egress", move |_| Ok(Arc::new(policy.device())))?)
}

async fn start(options: Options, document: Config) -> Result<Instance, Error> {
    let instance = Instance::new(options)?;
    if let Err(error) = instance.start(document).await {
        instance.stop().await?;
        return Err(error.into());
    }
    Ok(instance)
}

#[must_use]
pub struct Client(Instance);

#[must_use]
pub struct Server {
    instance: Instance,
    // Reserve the local refusal port for the lifetime of the Sail/1 inbound.
    // Never listen or accept data on this socket.
    _reject: Option<tokio::net::TcpSocket>,
}

impl ClientConfig {
    pub async fn start(&self) -> Result<Client, Error> {
        let (options, document) = self.settings()?;
        if self.protocol == Protocol::Wireguard {
            // A fresh instance starts a new handshake. Respect the responder's
            // minimum spacing on consecutive probes with the same peer key.
            let rate = sail::protocol::wireguard::timers::INITIATIONS_PER_SECOND;
            tokio::time::sleep(Duration::from_secs(1) / rate).await;
        }
        start(options, document).await.map(Client)
    }

    /// Check authenticated application traffic in both directions. No target
    /// outside the owner's relay is contacted by this challenge.
    pub async fn probe(&self) -> Result<(), Error> {
        let client = self.start().await?;
        let result = client.probe().await;
        client.stop().await?;
        result
    }

    /// Measure independent TCP and UDP challenges with a fresh engine.
    pub async fn measure_probe(&self) -> Result<(Option<Duration>, Option<Duration>), Error> {
        let client = self.start().await?;
        let result = client.measure_probe().await;
        client.stop().await?;
        result
    }
}

impl ServerConfig {
    pub async fn start(&self, policy: Egress) -> Result<Server, Error> {
        if policy == Egress::Relay && !cfg!(target_os = "linux") {
            return Err(Error::Config);
        }
        if self.protocol == Protocol::Wireguard {
            self.validate()?;
            let socket = tokio::net::UdpSocket::bind(self.listen)
                .await
                .map_err(|_| Error::Engine(embed::ErrorKind::Io))?;
            let (options, document) = crate::wireguard::server(self, policy, Some(socket))?;
            let instance = start(options, document).await?;
            return Ok(Server {
                instance,
                _reject: None,
            });
        }
        let reject = if self.protocol == Protocol::Sail {
            let socket = tokio::net::TcpSocket::new_v4().map_err(|_| Error::Config)?;
            socket
                .bind((std::net::Ipv4Addr::LOCALHOST, 0).into())
                .map_err(|_| Error::Config)?;
            Some(socket)
        } else {
            None
        };
        let port = reject
            .as_ref()
            .map(|socket| socket.local_addr().map(|a| a.port()))
            .transpose()
            .map_err(|_| Error::Config)?;
        let (options, document) = self.settings(policy, port)?;
        let instance = start(options, document).await?;
        Ok(Server {
            instance,
            _reject: reject,
        })
    }
}

impl Server {
    pub fn is_running(&self) -> bool {
        matches!(self.instance.state(), State::Running { .. })
    }

    /// Wait for a running relay to end. Monitor this alongside shutdown.
    pub async fn wait(&self) -> Result<(), Error> {
        let mut states = self.instance.states();
        loop {
            match states.borrow_and_update().clone() {
                State::Stopped => return Ok(()),
                State::Failed(err) => return Err(err.into()),
                _ => {}
            }
            states
                .changed()
                .await
                .map_err(|_| Error::Engine(embed::ErrorKind::NotRunning))?;
        }
    }

    pub async fn stop(self) -> Result<(), Error> {
        Ok(self.instance.stop().await?)
    }
}

impl Client {
    pub fn is_running(&self) -> bool {
        matches!(self.0.state(), State::Running { .. })
    }

    pub async fn dial_tcp(
        &self,
        target: SocketAddr,
        deadline: Duration,
    ) -> Result<DialStream, Error> {
        Ok(self.0.dial_tcp("relay", target.into(), deadline).await?)
    }

    pub async fn dial_udp(
        &self,
        target: SocketAddr,
        deadline: Duration,
    ) -> Result<DialDatagram, Error> {
        Ok(self.0.dial_udp("relay", target.into(), deadline).await?)
    }

    pub async fn probe(&self) -> Result<(), Error> {
        timeout(DEADLINE, async {
            tokio::try_join!(self.probe_tcp(), self.probe_udp())
        })
        .await
        .map_err(|_| Error::Probe)??;
        Ok(())
    }

    /// An absent duration means that challenge failed or expired. Keep the
    /// other challenge running so the owner can see which transport failed.
    pub async fn measure_probe(&self) -> Result<(Option<Duration>, Option<Duration>), Error> {
        async fn measure(probe: impl Future<Output = Result<(), Error>>) -> Option<Duration> {
            let start = Instant::now();
            timeout(DEADLINE, probe).await.ok()?.ok()?;
            Some(start.elapsed())
        }
        if !self.is_running() {
            return Err(Error::Probe);
        }
        Ok(tokio::join!(
            measure(self.probe_tcp()),
            measure(self.probe_udp())
        ))
    }

    async fn probe_tcp(&self) -> Result<(), Error> {
        let mut tcp = [0; PROBE_LEN];
        getrandom::fill(&mut tcp).map_err(|_| Error::Probe)?;
        let mut stream = self.dial_tcp(PROBE_ADDR, DEADLINE).await?;
        stream.write_all(&tcp).await.map_err(|_| Error::Probe)?;
        let mut reply = [0; PROBE_LEN];
        stream
            .read_exact(&mut reply)
            .await
            .map_err(|_| Error::Probe)?;
        if tcp != reply {
            return Err(Error::Probe);
        }
        Ok(())
    }

    async fn probe_udp(&self) -> Result<(), Error> {
        let mut udp = [0; PROBE_LEN];
        getrandom::fill(&mut udp).map_err(|_| Error::Probe)?;
        let socket = self.dial_udp(PROBE_ADDR, DEADLINE).await?;
        socket.send(&udp).await.map_err(|_| Error::Probe)?;
        let mut reply = [0; PROBE_LEN + 1];
        let (n, source) = socket
            .recv_from(&mut reply)
            .await
            .map_err(|_| Error::Probe)?;
        if source != Address::Ip(PROBE_ADDR) || n != PROBE_LEN || reply[..n] != udp {
            return Err(Error::Probe);
        }
        Ok(())
    }

    /// Attach only Sail's in-memory IP stack. The host owns the adapter,
    /// packet pumps, route exclusions, DNS and firewall transaction.
    pub async fn attach_tun(&self, mtu: u16, capacity: usize) -> Result<TunPacketFlow, Error> {
        let config = serde_json::json!({
            "type": "tun", "tag": "packets",
            "address": [format!("{}/30", waymesh_link::desktop::TUN_IP)], "mtu": mtu,
        });
        let (reservation, flow) = self
            .0
            .prepare_tun_packets(&config.to_string(), capacity)
            .await?;
        reservation.commit().await?;
        Ok(flow)
    }

    pub async fn detach_tun(&self) -> Result<(), Error> {
        if !self.0.detach_tun().await?.clean() {
            return Err(Error::Cleanup);
        }
        Ok(())
    }

    pub async fn stop(self) -> Result<(), Error> {
        Ok(self.0.stop().await?)
    }
}
