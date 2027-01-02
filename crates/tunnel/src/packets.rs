//! A single Wintun device, with one active Sail attachment at a time.
//! The selector can only refer to the original validated endpoints by index.
use crate::{
    Error,
    pool::{Samples, measure_with_attached},
    proxy::Selector,
};
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time::timeout,
};
use waymesh_engine::{ChannelEndpoint, Client, Protocol, TunPacketFlow};

pub(crate) const MTU: u16 = 1400;
const QUEUE: usize = 256;
const STOP: Duration = Duration::from_secs(10);

struct Selection {
    index: usize,
    restart: bool,
    ready: oneshot::Sender<()>,
}

enum Command {
    Select(Selection),
    Measure(oneshot::Sender<Samples>),
}

pub(crate) struct Switch(mpsc::Sender<Command>);
pub(crate) struct Bridge(mpsc::Receiver<Command>);

pub(crate) fn bridge() -> (Switch, Bridge) {
    let (tx, rx) = mpsc::channel(1);
    (Switch(tx), Bridge(rx))
}

impl Switch {
    /// Ask the owner of the actual attachment. The last confirmed index
    /// can differ after a failed TUN check or a cancelled switch.
    pub async fn measure(&self) -> Samples {
        let (reply, result) = oneshot::channel();
        if self.0.send(Command::Measure(reply)).await.is_err() {
            return Samples::default();
        }
        result.await.unwrap_or_default()
    }
}

impl Selector for Switch {
    async fn select(&self, index: usize, restart: bool) -> Result<(), Error> {
        let (ready, ack) = oneshot::channel();
        self.0
            .send(Command::Select(Selection {
                index,
                restart,
                ready,
            }))
            .await
            .map_err(|_| Error::Stopped)?;
        ack.await.map_err(|_| Error::Relay)
    }
}

struct Attached {
    index: usize,
    client: Client,
    flow: TunPacketFlow,
}

impl Attached {
    async fn open(index: usize, endpoint: &ChannelEndpoint) -> Result<Self, Error> {
        let client = endpoint.start().await.map_err(|_| Error::Relay)?;
        match client.attach_tun(MTU, QUEUE).await {
            Ok(flow) => Ok(Self {
                index,
                client,
                flow,
            }),
            Err(_) => {
                client.stop().await.map_err(|_| Error::Cleanup)?;
                Err(Error::Relay)
            }
        }
    }

    async fn close(self) -> Result<(), Error> {
        // The pump has been dropped. Keep its flow alive through detach so a
        // deliberate shutdown does not signal a broken bridge to the stack.
        let detached = self.client.detach_tun().await;
        let stopped = self.client.stop().await;
        detached.and(stopped).map_err(|_| Error::Cleanup)
    }
}

/// Wintun reads and writes a single packet at a time. Never split a short
/// write or let backpressure in one direction prevent delivery in the other.
async fn pump(
    device: &mut (impl AsyncRead + AsyncWrite + Unpin),
    flow: &mut TunPacketFlow,
) -> Result<(), Error> {
    let (mut driver_rx, mut driver_tx) = tokio::io::split(device);
    let up = async {
        let mut bytes = vec![0; u16::MAX as usize];
        loop {
            let len = driver_rx
                .read(&mut bytes)
                .await
                .map_err(|_| Error::Interface)?;
            if len == 0 {
                return Err(Error::Interface);
            }
            if bytes[0] >> 4 == 4 {
                flow.uplink
                    .send(bytes[..len].to_vec())
                    .await
                    .map_err(|_| Error::Relay)?;
            }
            tokio::task::consume_budget().await;
        }
    };
    let down = async {
        while let Some(bytes) = flow.downlink.recv().await {
            if bytes.first().is_none_or(|b| b >> 4 != 4) {
                continue;
            }
            if driver_tx
                .write(&bytes)
                .await
                .map_err(|_| Error::Interface)?
                != bytes.len()
            {
                return Err(Error::Interface);
            }
        }
        Err(Error::Relay)
    };
    tokio::select! {
        result = up => result,
        result = down => result,
    }
}

impl Bridge {
    /// Poll the packet pump concurrently with probes. Serialize the round
    /// with replacement so a probe never races detach or a new handshake.
    async fn next(
        &mut self,
        endpoints: &[ChannelEndpoint],
        wireguard: Option<(usize, &Client)>,
    ) -> Result<Option<Selection>, Error> {
        while let Some(command) = self.0.recv().await {
            match command {
                Command::Select(request) => return Ok(Some(request)),
                Command::Measure(mut reply) => {
                    let samples = tokio::select! {
                        biased;
                        _ = reply.closed() => continue,
                        samples = measure_with_attached(endpoints, wireguard) => samples,
                    };
                    let _ = reply.send(samples);
                    // A restarted peer may have lost its session. Retire
                    // first so the next round can safely try a new socket.
                    if wireguard.is_some_and(|(index, _)| samples[index].is_none()) {
                        return Err(Error::Relay);
                    }
                }
            }
        }
        Ok(None)
    }

    // Never open a second stack when we could not confirm retirement of
    // the first. Keep the supervisor alive to renew leases and publish an
    // outage. Only shutdown (or a failed host check) may release the guard.
    async fn refuse_until_stop(mut self) -> Result<(), Error> {
        while let Some(request) = self.0.recv().await {
            drop(request);
        }
        Err(Error::Cleanup)
    }

    async fn serve(
        mut self,
        endpoints: &[ChannelEndpoint],
        device: &mut (impl AsyncRead + AsyncWrite + Unpin),
    ) -> Result<(), Error> {
        let mut pending = self.next(endpoints, None).await?;
        while let Some(request) = pending.take() {
            let Some(endpoint) = endpoints
                .get(request.index)
                .filter(|_| !request.ready.is_closed())
            else {
                drop(request);
                pending = self.next(endpoints, None).await?;
                continue;
            };
            let mut active = match Attached::open(request.index, endpoint).await {
                Ok(active) => active,
                Err(Error::Relay) => {
                    drop(request);
                    pending = self.next(endpoints, None).await?;
                    continue;
                }
                Err(_) => {
                    drop(request);
                    return self.refuse_until_stop().await;
                }
            };
            let mut result = Ok(());
            if request.ready.send(()).is_ok() {
                let wireguard = matches!(
                    endpoint,
                    ChannelEndpoint::Vless(config) if config.protocol == Protocol::Wireguard
                )
                .then_some((active.index, &active.client));
                let data = pump(device, &mut active.flow);
                tokio::pin!(data);
                loop {
                    tokio::select! {
                        biased;
                        change = self.next(endpoints, wireguard) => match change {
                            Ok(Some(next)) if next.ready.is_closed() => continue,
                            Ok(Some(next)) if next.index == active.index && !next.restart && active.client.is_running() => {
                                // Keep pumping on ordinary health rounds.
                                let _ = next.ready.send(());
                            }
                            Ok(next) => {
                                pending = next;
                                break;
                            }
                            Err(error) => {
                                result = Err(error);
                                break;
                            }
                        },
                        ended = &mut data => {
                            result = ended;
                            break;
                        }
                    }
                }
            }
            if active.close().await.is_err() {
                drop(pending);
                return self.refuse_until_stop().await;
            }
            if result == Err(Error::Interface) {
                return result;
            }
            // A failed stack can be restarted by the next authenticated
            // round. No packets go anywhere without an active attachment.
            if pending.is_none() {
                pending = self.next(endpoints, None).await?;
            }
        }
        Ok(())
    }

    /// Dropping control releases its only Switch. Await both the attachment
    /// and the driver's pending reader before the owner can disarm filters.
    pub async fn drive(
        self,
        endpoints: &[ChannelEndpoint],
        device: &mut (impl AsyncRead + AsyncWrite + Unpin),
        shutdown: oneshot::Receiver<()>,
        control: impl Future<Output = Result<(), Error>>,
    ) -> Result<(), Error> {
        let result = async {
            let data = self.serve(endpoints, device);
            tokio::pin!(data);
            let outcome = tokio::select! {
                biased;
                _ = shutdown => Ok(()),
                result = control => result,
                result = &mut data => return result.and(Err(Error::Stopped)),
            };
            timeout(STOP, data).await.map_err(|_| Error::Cleanup)??;
            outcome
        }
        .await;
        device.shutdown().await.map_err(|_| Error::Cleanup)?;
        result
    }
}

#[cfg(test)]
mod tests;
