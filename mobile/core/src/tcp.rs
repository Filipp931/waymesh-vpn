use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use shadowsocks::ProxyClientStream;
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp::{Socket, SocketBuffer, State},
    time::Instant as Tick,
    wire::{HardwareAddress, IpCidr},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::{Instant, sleep, sleep_until, timeout},
};

use crate::{Flow, Packet, Relay, packet::MTU};

const CONNECT: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(300);
const WINDOW: usize = 32 * 1024;

// Each task receives only one validated four-tuple. Its single listener can
// never claim a second flow to the same destination.
struct Tun {
    input: Option<Packet>,
    output: mpsc::Sender<Packet>,
}

struct Rx(Packet);
struct Tx<'a>(&'a mpsc::Sender<Packet>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        let _ = self.0.try_send(frame);
        result
    }
}

impl Device for Tun {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }

    fn receive(&mut self, _: Tick) -> Option<(Rx, Tx<'_>)> {
        self.input.take().map(|p| (Rx(p), Tx(&self.output)))
    }

    fn transmit(&mut self, _: Tick) -> Option<Tx<'_>> {
        Some(Tx(&self.output))
    }
}

fn tick() -> Tick {
    std::time::Instant::now().into()
}

pub async fn run(
    key: Flow,
    mut input: mpsc::Receiver<Packet>,
    output: mpsc::Sender<Packet>,
    relay: Arc<Relay>,
) -> io::Result<()> {
    let mut tun = Tun {
        input: input.recv().await,
        output,
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = getrandom::u64().map_err(|_| io::ErrorKind::Other)?;
    let mut iface = Interface::new(config, &mut tun, tick());
    iface.update_ip_addrs(|ips| {
        let _ = ips.push(IpCidr::new((*key.target.ip()).into(), 0));
    });
    let mut socket = Socket::new(
        SocketBuffer::new(vec![0; WINDOW]),
        SocketBuffer::new(vec![0; WINDOW]),
    );
    socket.set_timeout(Some(IDLE.into()));
    socket.set_nagle_enabled(false);
    socket
        .listen(key.target)
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(socket);

    // Complete the device handshake before allocating a network connection.
    let ready = timeout(CONNECT, async {
        loop {
            let now = tick();
            iface.poll(now, &mut tun, &mut sockets);
            match sockets.get::<Socket>(handle).state() {
                State::Established | State::CloseWait => return true,
                State::SynReceived => (),
                _ => return false,
            }
            let delay = iface
                .poll_delay(now, &sockets)
                .map_or(CONNECT, Duration::from);
            tokio::select! {
                _ = sleep(delay) => (),
                packet = input.recv() => {
                    let Some(packet) = packet else { return false; };
                    tun.input = Some(packet);
                }
            }
        }
    })
    .await;
    if !matches!(ready, Ok(true)) {
        return Ok(());
    }

    let result: io::Result<()> = async {
        let mut stream = timeout(CONNECT, async {
            let mut stream = ProxyClientStream::connect(
                relay.context.clone(), &relay.config, SocketAddr::V4(key.target),
            ).await?;
            // Shadowsocks sends the address on first write. This explicitly
            // supports protocols where the far end speaks first.
            let _ = stream.write(&[]).await?;
            Ok::<_, io::Error>(stream)
        }).await??;
        let (mut reader, mut writer) = tokio::io::split(&mut stream);
        let mut upstream = vec![0; 8192];
        let mut downstream = vec![0; 8192];
        let (mut start, mut end) = (0, 0);
        let mut write_closed = false;
        let mut expires = Instant::now() + IDLE;
        loop {
            let now = tick();
            iface.poll(now, &mut tun, &mut sockets);
            let delay = iface.poll_delay(now, &sockets).map_or(IDLE, Duration::from);
            let socket = sockets.get_mut::<Socket>(handle);
            if !socket.is_open() { return Ok(()); }
            if start == end && socket.can_recv() {
                start = 0;
                end = socket.recv_slice(&mut upstream).map_err(|_| io::ErrorKind::ConnectionReset)?;
            }
            if !write_closed && !socket.may_recv() && start == end {
                timeout(CONNECT, writer.shutdown()).await??;
                write_closed = true;
            }
            let space = (socket.send_capacity() - socket.send_queue()).min(downstream.len());
            tokio::select! {
                _ = sleep_until(expires) => return Err(io::ErrorKind::TimedOut.into()),
                _ = sleep(delay) => (),
                next = input.recv() => {
                    let Some(packet) = next else { return Ok(()); };
                    tun.input = Some(packet);
                }
                sent = writer.write(&upstream[start..end]), if start < end => {
                    let n = sent?;
                    if n == 0 { return Err(io::ErrorKind::WriteZero.into()); }
                    start += n;
                    expires = Instant::now() + IDLE;
                }
                received = reader.read(&mut downstream[..space]), if socket.can_send() => {
                    let n = received?;
                    if n == 0 {
                        socket.close();
                    } else {
                        let sent = socket.send_slice(&downstream[..n]).map_err(|_| io::ErrorKind::BrokenPipe)?;
                        if sent != n { return Err(io::ErrorKind::WriteZero.into()); }
                        expires = Instant::now() + IDLE;
                    }
                }
            }
        }
    }.await;
    if result.is_err() {
        sockets.get_mut::<Socket>(handle).abort();
        iface.poll(tick(), &mut tun, &mut sockets);
    }
    result
}
