//! Both local processes authenticate the peer before this single-use exchange.
use crate::Error;
use secrecy::ExposeSecret;
use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{oneshot, watch},
    time::{sleep, timeout},
};
use waymesh_engine::{ChannelEndpoint, ClientConfig, Protocol};
use waymesh_link::{Endpoint, Method};
use waymesh_tunnel::{MAX_ENDPOINTS, PoolMode, PoolStatus, validate_channels};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"WMW4";
const HEADER: usize = 6;
const RECORD: usize = 7;
const MAX_CONFIG: usize = 4096;
const MAX_FRAME: usize = HEADER + MAX_ENDPOINTS * (RECORD + 2 + MAX_CONFIG) + 1;
const END: u8 = 0xfe;
const READY: u8 = 1;
const STOP: u8 = 2;
const DONE: u8 = 3;
const FAILURES: [Error; 13] = [
    Error::Tunnel,
    Error::Cleanup,
    Error::Install,
    Error::Driver,
    Error::Conflict,
    Error::Interface,
    Error::Routing,
    Error::Filtering,
    Error::Relay,
    Error::Unavailable,
    Error::Consent,
    Error::Identity,
    Error::Pipe,
];
const FIRST_FAILURE: u8 = 4;
const HANDSHAKE: Duration = Duration::from_secs(10);

const UPDATE: u8 = FIRST_FAILURE + FAILURES.len() as u8;

pub(super) struct Request {
    pub endpoints: Vec<ChannelEndpoint>,
    pub mode: PoolMode,
}

pub(super) type Reports = watch::Sender<Option<PoolStatus>>;

// Stable WMW4 values, independent of enum order. Methods 1–3 are reserved
// for Shadowsocks. Code 4 still uses the original VLESS JSON byte for byte.
fn config_method(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Vless => 4,
        Protocol::Trojan => 5,
        Protocol::Vmess => 6,
        Protocol::Hysteria2 => 7,
        Protocol::Tuic => 8,
        Protocol::Anytls => 9,
        Protocol::Sail => 10,
        Protocol::Http => 11,
        Protocol::Socks => 12,
        Protocol::Wireguard => 13,
    }
}

fn encode(request: &Request) -> Result<Zeroizing<Vec<u8>>, Error> {
    validate_channels(&request.endpoints).map_err(|_| Error::Pipe)?;
    // Reserve all space before copying credentials to avoid reallocating keys.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FRAME));
    bytes.extend_from_slice(MAGIC);
    bytes.push(match request.mode {
        PoolMode::Quality => 1,
        PoolMode::Priority => 2,
        PoolMode::RoundRobin => 3,
    });
    bytes.push(request.endpoints.len() as u8);
    for endpoint in &request.endpoints {
        let std::net::SocketAddr::V4(addr) = endpoint.address() else {
            return Err(Error::Pipe);
        };
        bytes.extend_from_slice(&addr.ip().octets());
        bytes.extend_from_slice(&addr.port().to_be_bytes());
        match endpoint {
            ChannelEndpoint::Shadowsocks(ss) => {
                bytes.push(match ss.method {
                    Method::Aes256Gcm => 1,
                    Method::Aes128Gcm => 2,
                    Method::ChaCha20Poly1305 => 3,
                });
                bytes.extend_from_slice(ss.key.expose_secret().as_bytes());
            }
            ChannelEndpoint::Vless(client) => {
                let config = client.config_json().map_err(|_| Error::Pipe)?;
                let json = config.expose_secret().as_bytes();
                if json.len() > MAX_CONFIG {
                    return Err(Error::Pipe);
                }
                bytes.push(config_method(client.protocol));
                bytes.extend_from_slice(&(json.len() as u16).to_be_bytes());
                bytes.extend_from_slice(json);
            }
        }
    }
    bytes.push(END);
    Ok(bytes)
}

async fn receive(pipe: &mut (impl AsyncRead + Unpin)) -> Result<Request, Error> {
    let mut header = [0; HEADER];
    pipe.read_exact(&mut header)
        .await
        .map_err(|_| Error::Pipe)?;
    let count = usize::from(header[5]);
    if &header[..4] != MAGIC || !(1..=MAX_ENDPOINTS).contains(&count) {
        return Err(Error::Pipe);
    }
    let mode = match header[4] {
        1 => PoolMode::Quality,
        2 => PoolMode::Priority,
        3 => PoolMode::RoundRobin,
        _ => return Err(Error::Pipe),
    };
    let mut endpoints = Vec::with_capacity(count);
    for _ in 0..count {
        let mut bytes = [0; RECORD];
        pipe.read_exact(&mut bytes).await.map_err(|_| Error::Pipe)?;
        let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
        let port = u16::from_be_bytes([bytes[4], bytes[5]]);
        if (4..=13).contains(&bytes[6]) {
            let len = usize::from(pipe.read_u16().await.map_err(|_| Error::Pipe)?);
            if !(1..=MAX_CONFIG).contains(&len) {
                return Err(Error::Pipe);
            }
            let mut json = Zeroizing::new(vec![0; len]);
            pipe.read_exact(&mut json).await.map_err(|_| Error::Pipe)?;
            let config = ClientConfig::from_json(&json).map_err(|_| Error::Pipe)?;
            // Both processes run the same pinned binary. Reject positional
            // arrays, alternate encodings and divergence from the route pin.
            if config_method(config.protocol) != bytes[6]
                || config.endpoint != (ip, port).into()
                || config
                    .config_json()
                    .map_err(|_| Error::Pipe)?
                    .expose_secret()
                    .as_bytes()
                    != &json[..]
            {
                return Err(Error::Pipe);
            }
            endpoints.push(config.into());
            continue;
        }
        let method = match bytes[6] {
            1 => Method::Aes256Gcm,
            2 => Method::Aes128Gcm,
            3 => Method::ChaCha20Poly1305,
            _ => return Err(Error::Pipe),
        };
        // The method determines the exact key size. There is no wire length.
        let mut key = Zeroizing::new(vec![0; method.encoded_key_len()]);
        pipe.read_exact(&mut key).await.map_err(|_| Error::Pipe)?;
        let key = str::from_utf8(&key).map_err(|_| Error::Pipe)?;
        endpoints.push(
            Endpoint::with_method(ip, port, key.into(), method)
                .map_err(|_| Error::Pipe)?
                .into(),
        );
    }
    if !matches!(pipe.read_u8().await, Ok(END)) {
        return Err(Error::Pipe);
    }
    validate_channels(&endpoints).map_err(|_| Error::Pipe)?;
    Ok(Request { endpoints, mode })
}

// All indices are relative to the authenticated request. No UUIDs, addresses
// or free-form strings ever travel back in the status stream.
struct Health {
    count: usize,
    last: Option<PoolStatus>,
    selected: Option<(u8, u32)>,
}

impl Health {
    fn new(request: &Request) -> Self {
        Self {
            count: request.endpoints.len(),
            last: None,
            selected: None,
        }
    }

    fn check(&mut self, status: PoolStatus) -> Result<(), Error> {
        let PoolStatus {
            active,
            healthy_mask,
            latency_ms,
            switches,
        } = status;
        let path_valid = match (active, latency_ms) {
            (None, None) => self.last.is_some() && healthy_mask == 0,
            (Some(i), Some(1..=5000)) => {
                usize::from(i) < self.count && healthy_mask & (1 << i) != 0
            }
            _ => false,
        };
        if !path_valid
            || healthy_mask >> self.count != 0
            || self.count == 1 && switches != 0
            || match self.last {
                None => switches != 0,
                Some(last) => switches < last.switches,
            }
        {
            return Err(Error::Pipe);
        }
        if let Some(index) = active {
            // An outage hides the selection but does not erase it. Compare
            // with the last *selected* report in case updates coalesced.
            if let Some((previous, count)) = self.selected
                && index != previous
                && switches == count
                && switches != u32::MAX
            {
                return Err(Error::Pipe);
            }
            self.selected = Some((index, switches));
        }
        self.last = Some(status);
        Ok(())
    }

    fn encode(&mut self, status: PoolStatus) -> Result<[u8; 9], Error> {
        let tag = if self.last.is_none() { READY } else { UPDATE };
        self.check(status)?;
        let mut bytes = [0; 9];
        bytes[0] = tag;
        bytes[1] = status.active.map_or(0, |i| i + 1);
        bytes[2] = status.healthy_mask;
        bytes[3..5].copy_from_slice(&status.latency_ms.unwrap_or(0).to_be_bytes());
        bytes[5..].copy_from_slice(&status.switches.to_be_bytes());
        Ok(bytes)
    }

    async fn read(
        &mut self,
        pipe: &mut (impl AsyncRead + Unpin),
        tag: u8,
    ) -> Result<PoolStatus, Error> {
        if tag != if self.last.is_none() { READY } else { UPDATE } {
            return Err(Error::Pipe);
        }
        // Once the tag has been consumed, finish the bounded payload even if
        // STOP crosses this report. Never parse a payload byte as DONE.
        let mut bytes = [0; 8];
        timeout(HANDSHAKE, pipe.read_exact(&mut bytes))
            .await
            .map_err(|_| Error::Pipe)?
            .map_err(|_| Error::Pipe)?;
        let latency = u16::from_be_bytes([bytes[2], bytes[3]]);
        let status = PoolStatus {
            active: bytes[0].checked_sub(1),
            healthy_mask: bytes[1],
            latency_ms: (latency != 0).then_some(latency),
            switches: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        };
        self.check(status)?;
        Ok(status)
    }
}

async fn send(pipe: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<(), Error> {
    timeout(HANDSHAKE, pipe.write_all(bytes))
        .await
        .map_err(|_| Error::Pipe)?
        .map_err(|_| Error::Pipe)
}

/// Only the immediate owner sends a request. EOF always means stop.
pub(super) async fn control(
    mut pipe: impl AsyncRead + AsyncWrite + Unpin,
    request: Request,
    mut shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
    reports: Reports,
) -> Result<(), Error> {
    let mut health = Health::new(&request);
    tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(()),
        result = async { send(&mut pipe, &encode(&request)?).await } => result?,
    }
    drop(request);
    let mut ready = Some(ready);
    let startup = sleep(Duration::from_secs(75));
    tokio::pin!(startup);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = &mut startup, if ready.is_some() => return Err(Error::Tunnel),
            status = pipe.read_u8() => match status {
                Ok(tag @ (READY | UPDATE)) => {
                    reports.send_replace(Some(health.read(&mut pipe, tag).await?));
                    if let Some(signal) = ready.take() {
                        if signal.send(()).is_err() { break; }
                        // The bootstrap polls this future inside serve. End
                        // this poll before a buffered UPDATE can overwrite
                        // the READY snapshot in its single-slot watch.
                        tokio::task::yield_now().await;
                    }
                }
                Ok(code) if code >= FIRST_FAILURE => {
                    return Err(FAILURES.into_iter().nth((code - FIRST_FAILURE) as usize).unwrap_or(Error::Pipe));
                }
                _ => return Err(Error::Pipe),
            }
        }
    }
    send(&mut pipe, &[STOP]).await.map_err(|_| Error::Cleanup)?;
    timeout(Duration::from_secs(25), async {
        loop {
            match pipe.read_u8().await {
                Ok(DONE) => return Ok(()),
                Ok(tag @ (READY | UPDATE)) => {
                    health
                        .read(&mut pipe, tag)
                        .await
                        .map_err(|_| Error::Cleanup)?;
                }
                _ => return Err(Error::Cleanup),
            }
        }
    })
    .await
    .map_err(|_| Error::Cleanup)?
}

pub(super) async fn serve<F, Fut>(
    mut pipe: impl AsyncRead + AsyncWrite + Unpin,
    start: F,
) -> Result<(), Error>
where
    F: FnOnce(Request, oneshot::Receiver<()>, oneshot::Sender<()>, Reports) -> Fut,
    Fut: Future<Output = Result<(), Error>>,
{
    let request = timeout(HANDSHAKE, receive(&mut pipe))
        .await
        .map_err(|_| Error::Pipe)??;
    // Never start if the peer has already closed or cancelled, even when a
    // complete frame was queued before disconnect.
    tokio::select! {
        biased;
        input = pipe.read_u8() => {
            if !matches!(input, Ok(STOP)) { return Err(Error::Pipe); }
            return finish(&mut pipe, Ok(())).await;
        }
        () = std::future::ready(()) => (),
    }
    let mut health = Health::new(&request);
    let (stop, shutdown) = oneshot::channel();
    let (ready, mut signal) = oneshot::channel();
    let (reports, mut changes) = watch::channel(None);
    let task = start(request, shutdown, ready, reports);
    tokio::pin!(task);
    let mut awaiting_ready = true;
    let mut reporting = true;
    let result = loop {
        tokio::select! {
            biased;
            input = pipe.read_u8() => {
                let _ = stop.send(());
                let result = task.await;
                if !matches!(input, Ok(STOP)) { return Err(Error::Pipe); }
                break result;
            }
            // Consume readiness before resuming the child controller.
            result = &mut signal, if awaiting_ready => {
                awaiting_ready = false;
                if result.is_err() { continue; }
            }
            // A busy child can spend the entire cooperative budget in the
            // packet loop. Drain its pending report first on the next poll.
            result = changes.changed(), if health.last.is_some() && reporting => {
                if result.is_err() {
                    reporting = false;
                    continue;
                }
            }
            result = &mut task => break result,
        }
        let status = *changes.borrow_and_update();
        let reply = async {
            let frame = health.encode(status.ok_or(Error::Pipe)?)?;
            send(&mut pipe, &frame).await
        };
        if reply.await.is_err() {
            let _ = stop.send(());
            break task.await.and(Err(Error::Pipe));
        }
    };
    finish(&mut pipe, result).await
}

async fn finish(
    pipe: &mut (impl AsyncRead + AsyncWrite + Unpin),
    result: Result<(), Error>,
) -> Result<(), Error> {
    let code = match result {
        Ok(()) => DONE,
        Err(ref e) => FIRST_FAILURE + FAILURES.iter().position(|f| f == e).unwrap_or(0) as u8,
    };
    send(pipe, &[code]).await?;
    // Keep an overlapped write alive until the controller releases its end.
    let _ = timeout(HANDSHAKE, pipe.read_u8()).await;
    result
}

#[cfg(test)]
mod tests;
