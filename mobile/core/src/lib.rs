//! Singleton for one native TUN or a datagram socket paired with a packet provider.
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(unsafe_code)]

mod dns;
#[allow(unsafe_code)]
mod ffi;
mod packet;
mod tcp;
mod udp;

use std::{
    collections::{HashMap, hash_map::Entry},
    fs::File,
    io::{self, Read, Write},
    panic::catch_unwind,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI32, Ordering},
    },
    thread,
};

use serde::Deserialize;
use shadowsocks::{
    ServerConfig,
    config::ServerType,
    context::{Context, SharedContext},
};
use tokio::{
    io::unix::AsyncFd,
    runtime::Builder,
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use waymesh_link::{Endpoint, Method};

use packet::{Flow, Packet};

const MAX_PROFILE: usize = 4096;
const MAX_TCP: usize = 64;
const MAX_UDP: usize = 64;
const MAX_RESOLVERS: usize = 4;
const STOPPED: i32 = 0;
const STARTING: i32 = 1;
const ONLINE: i32 = 2;
const INVALID_PROFILE: i32 = -1;
const INVALID_FD: i32 = -2;
const BUSY: i32 = -3;
const START_FAILED: i32 = -4;
const PROBE_FAILED: i32 = -5;
const TUNNEL_FAILED: i32 = -6;

static STATUS: AtomicI32 = AtomicI32::new(STOPPED);
static SESSION: Mutex<Option<Session>> = Mutex::new(None);

struct Session {
    stop: oneshot::Sender<()>,
    thread: thread::JoinHandle<()>,
}

#[derive(Deserialize)]
#[serde(tag = "format", deny_unknown_fields)]
enum Profile {
    #[serde(rename = "waymesh-client/v1")]
    Legacy {
        server: String,
        port: u16,
        key: String,
    },
    #[serde(rename = "waymesh-client/v2")]
    Explicit {
        server: String,
        port: u16,
        key: String,
        method: Method,
    },
}

fn profile(json: &[u8]) -> Option<Endpoint> {
    if json.len() > MAX_PROFILE || !json.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    let (server, port, key, method) = match serde_json::from_slice::<Profile>(json).ok()? {
        Profile::Legacy { server, port, key } => (server, port, key, Method::Aes256Gcm),
        Profile::Explicit {
            server,
            port,
            key,
            method,
        } => (server, port, key, method),
    };
    let address = server.parse::<std::net::Ipv4Addr>().ok()?;
    // Only the isolated test relay binds loopback.
    if !(1..224).contains(&address.octets()[0]) || (!cfg!(test) && address.is_loopback()) {
        return None;
    }
    Endpoint::with_method(address, port, key.into(), method).ok()
}

fn start(fd: i32, json: &[u8]) -> i32 {
    let Some(endpoint) = profile(json) else {
        return INVALID_PROFILE;
    };
    let mut slot = SESSION.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_some() {
        return BUSY;
    }
    let Ok(file) = ffi::duplicate(fd) else {
        return INVALID_FD;
    };
    let (stop, cancelled) = oneshot::channel();
    STATUS.store(STARTING, Ordering::Release);
    let worker = thread::Builder::new()
        .name("waymesh".into())
        .spawn(move || {
            let result = catch_unwind(std::panic::AssertUnwindSafe(|| {
                let Ok(rt) = Builder::new_current_thread().enable_all().build() else {
                    return TUNNEL_FAILED;
                };
                rt.block_on(async {
                    tokio::select! {
                        biased;
                        _ = cancelled => STOPPED,
                        result = tunnel(file, endpoint) => result,
                    }
                })
            }));
            STATUS.store(result.unwrap_or(TUNNEL_FAILED), Ordering::Release);
        });
    let Ok(thread) = worker else {
        STATUS.store(STOPPED, Ordering::Release);
        return START_FAILED;
    };
    *slot = Some(Session { stop, thread });
    0
}

fn stop() {
    let mut slot = SESSION.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(session) = slot.take() {
        let _ = session.stop.send(());
        let _ = session.thread.join();
    }
    STATUS.store(STOPPED, Ordering::Release);
}

struct Relay {
    context: SharedContext,
    config: ServerConfig,
}

async fn tunnel(file: File, endpoint: Endpoint) -> i32 {
    let Some(device) = ffi::register(file) else {
        return TUNNEL_FAILED;
    };
    if endpoint.probe().await.is_err() {
        return PROBE_FAILED;
    }
    let Ok(config) = endpoint.server_config() else {
        return TUNNEL_FAILED;
    };
    let relay = Arc::new(Relay {
        context: Context::new_shared(ServerType::Local),
        config,
    });
    STATUS.store(ONLINE, Ordering::Release);
    let (output, mut outgoing) = mpsc::channel::<Packet>(128);
    let writer = async {
        while let Some(packet) = outgoing.recv().await {
            let n = device
                .async_io(tokio::io::Interest::WRITABLE, |mut f| f.write(&packet))
                .await?;
            if n != packet.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        Ok::<(), io::Error>(())
    };
    let _ = tokio::try_join!(dispatch(&device, relay, output), writer);
    TUNNEL_FAILED
}

async fn dispatch(
    device: &AsyncFd<File>,
    relay: Arc<Relay>,
    output: mpsc::Sender<Packet>,
) -> io::Result<()> {
    enum Task {
        Tcp(Flow),
        Udp(udp::Route),
    }
    let mut tcp = HashMap::<Flow, mpsc::Sender<Packet>>::new();
    let mut datagrams = HashMap::<udp::Route, mpsc::Sender<udp::Request>>::new();
    let mut tasks = JoinSet::new();
    let mut resolver_count = 0;
    let mut udp_count = 0;
    let mut buf = [0; packet::MTU + 1];
    loop {
        let n = tokio::select! {
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                match done? {
                    Task::Tcp(key) => { tcp.remove(&key); }
                    Task::Udp(route) => {
                        datagrams.remove(&route);
                        match route {
                            udp::Route::Resolver(_) => resolver_count -= 1,
                            udp::Route::Flow(_) => udp_count -= 1,
                        }
                    }
                }
                continue;
            }
            n = device.async_io(tokio::io::Interest::READABLE, |mut f| f.read(&mut buf)) => n?,
        };
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let Some((key, initial, body)) = packet::decode(&buf[..n]) else {
            continue;
        };
        if !key.tcp {
            let route = udp::Route::new(key, body);
            let tx = match datagrams.entry(route) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let (count, limit, capacity) = match route {
                        udp::Route::Resolver(_) => {
                            (&mut resolver_count, MAX_RESOLVERS, dns::MAX_PENDING)
                        }
                        udp::Route::Flow(_) => (&mut udp_count, MAX_UDP, 16),
                    };
                    if *count >= limit {
                        continue;
                    }
                    *count += 1;
                    let (tx, rx) = mpsc::channel(capacity);
                    let outbound = output.clone();
                    let server = relay.clone();
                    tasks.spawn(async move {
                        udp::run(route, rx, outbound, server).await;
                        Task::Udp(route)
                    });
                    entry.insert(tx)
                }
            };
            if let Ok(permit) = tx.try_reserve() {
                permit.send((key.source, body.to_vec()));
            }
            continue;
        }
        if let Some(tx) = tcp.get(&key) {
            if let Ok(permit) = tx.try_reserve() {
                permit.send(body.to_vec());
            }
            continue;
        }
        if !initial || tcp.len() >= MAX_TCP {
            continue;
        }
        let (tx, rx) = mpsc::channel(16);
        let _ = tx.try_send(body.to_vec());
        tcp.insert(key, tx);
        let outbound = output.clone();
        let server = relay.clone();
        tasks.spawn(async move {
            let _ = tcp::run(key, rx, outbound, server).await;
            Task::Tcp(key)
        });
    }
}

#[cfg(test)]
mod tests;
