//! The peer process is authenticated before this single-use exchange starts.
use crate::Error;
use secrecy::ExposeSecret;
use std::{net::Ipv4Addr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::oneshot,
    time::{sleep, timeout},
};
use waymesh_link::{Endpoint, Method};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"WMW2";
const HEADER: usize = 4 + 4 + 2 + 1;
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

fn encode(endpoint: &Endpoint) -> Result<Zeroizing<Vec<u8>>, Error> {
    endpoint.validate().map_err(|_| Error::Pipe)?;
    let key = endpoint.key.expose_secret().as_bytes();
    let mut bytes = Zeroizing::new(vec![0; HEADER + key.len()]);
    bytes[..4].copy_from_slice(MAGIC);
    bytes[4..8].copy_from_slice(&endpoint.server.octets());
    bytes[8..10].copy_from_slice(&endpoint.port.to_be_bytes());
    bytes[10] = match endpoint.method {
        Method::Aes256Gcm => 1,
        Method::Aes128Gcm => 2,
        Method::ChaCha20Poly1305 => 3,
    };
    bytes[HEADER..].copy_from_slice(key);
    Ok(bytes)
}

async fn receive(pipe: &mut (impl AsyncRead + Unpin)) -> Result<Endpoint, Error> {
    let mut bytes = [0; HEADER];
    pipe.read_exact(&mut bytes).await.map_err(|_| Error::Pipe)?;
    if &bytes[..4] != MAGIC {
        return Err(Error::Pipe);
    }
    let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
    let port = u16::from_be_bytes([bytes[8], bytes[9]]);
    let method = match bytes[10] {
        1 => Method::Aes256Gcm,
        2 => Method::Aes128Gcm,
        3 => Method::ChaCha20Poly1305,
        _ => return Err(Error::Pipe),
    };
    // The method determines the exact padded base64 size. No peer-supplied length.
    let mut key = Zeroizing::new(vec![0; method.encoded_key_len()]);
    pipe.read_exact(&mut key).await.map_err(|_| Error::Pipe)?;
    let key = str::from_utf8(&key).map_err(|_| Error::Pipe)?;
    Endpoint::with_method(ip, port, key.into(), method).map_err(|_| Error::Pipe)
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
    endpoint: Endpoint,
    mut shutdown: oneshot::Receiver<()>,
    ready: oneshot::Sender<()>,
) -> Result<(), Error> {
    tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(()),
        result = async { send(&mut pipe, &encode(&endpoint)?).await } => result?,
    }
    drop(endpoint);
    let mut ready = Some(ready);
    let startup = sleep(Duration::from_secs(75));
    tokio::pin!(startup);
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = &mut startup, if ready.is_some() => return Err(Error::Tunnel),
            status = pipe.read_u8() => match status {
                Ok(READY) => {
                    if ready.take().ok_or(Error::Pipe)?.send(()).is_err() { break; }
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
        // Readiness and cancellation can cross in flight.
        let mut status = pipe.read_u8().await;
        if ready.is_some() && matches!(status, Ok(READY)) {
            status = pipe.read_u8().await;
        }
        match status {
            Ok(DONE) => Ok(()),
            _ => Err(Error::Cleanup),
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
    F: FnOnce(Endpoint, oneshot::Receiver<()>, oneshot::Sender<()>) -> Fut,
    Fut: Future<Output = Result<(), Error>>,
{
    let endpoint = timeout(HANDSHAKE, receive(&mut pipe))
        .await
        .map_err(|_| Error::Pipe)??;
    // Never start if the peer has already closed or cancelled, even when a
    // complete frame was queued before disconnect.
    tokio::select! {
        biased;
        input = pipe.read_u8() => {
            if !matches!(input, Ok(STOP)) { return Err(Error::Pipe); }
            return send(&mut pipe, &[DONE]).await;
        }
        () = std::future::ready(()) => (),
    }
    let (stop, shutdown) = oneshot::channel();
    let (ready, mut signal) = oneshot::channel();
    let task = start(endpoint, shutdown, ready);
    tokio::pin!(task);
    let mut awaiting_ready = true;
    let result = loop {
        tokio::select! {
            biased;
            input = pipe.read_u8() => {
                let _ = stop.send(());
                let result = task.await;
                if !matches!(input, Ok(STOP)) { return Err(Error::Pipe); }
                break result;
            }
            result = &mut task => break result,
            result = &mut signal, if awaiting_ready => {
                awaiting_ready = false;
                if result.is_ok() && send(&mut pipe, &[READY]).await.is_err() {
                    let _ = stop.send(());
                    task.await?;
                    return Err(Error::Pipe);
                }
            }
        }
    };
    let code = match result {
        Ok(()) => DONE,
        Err(ref e) => FIRST_FAILURE + FAILURES.iter().position(|f| f == e).unwrap_or(0) as u8,
    };
    send(&mut pipe, &[code]).await?;
    // Keep an overlapped write alive until the controller releases its end.
    let _ = timeout(HANDSHAKE, pipe.read_u8()).await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn fixture() -> Endpoint {
        Endpoint::new(
            Ipv4Addr::new(192, 0, 2, 10),
            12345,
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn versioned_frame_requires_exact_key_for_each_method() {
        for (method, tag, len) in [
            (Method::Aes256Gcm, 1, 44),
            (Method::Aes128Gcm, 2, 24),
            (Method::ChaCha20Poly1305, 3, 44),
        ] {
            let mut endpoint =
                Endpoint::generate_with_method(Ipv4Addr::LOCALHOST, 12345, method).unwrap();
            let wire = encode(&endpoint).unwrap();
            assert_eq!(wire.len(), HEADER + len);
            assert_eq!(wire[10], tag);
            let decoded = receive(&mut &wire[..]).await.unwrap();
            assert_eq!(decoded.method, method);
            assert!(decoded.key.expose_secret() == endpoint.key.expose_secret());
            for n in 0..wire.len() {
                assert!(receive(&mut &wire[..n]).await.is_err());
            }
            endpoint.method = if len == 24 {
                Method::Aes256Gcm
            } else {
                Method::Aes128Gcm
            };
            assert!(encode(&endpoint).is_err());
        }
    }

    #[tokio::test]
    async fn malformed_or_incomplete_request_never_starts() {
        let wire = encode(&fixture()).unwrap();
        for index in [0, 3, 8, 10, HEADER, wire.len() - 1] {
            let mut bad = wire.clone();
            bad[index] = if index == 8 { 0 } else { 255 };
            assert!(receive(&mut &bad[..]).await.is_err());
        }
        let mut old = wire.clone();
        old[..4].copy_from_slice(b"WMW1");
        old.remove(10);
        assert!(receive(&mut &old[..]).await.is_err());
        let (mut owner, peer) = duplex(128);
        owner.write_all(b"wrong").await.unwrap();
        drop(owner);
        assert_eq!(
            serve(peer, |_, _, _| async { panic!("unexpected start") }).await,
            Err(Error::Pipe)
        );
    }

    #[tokio::test]
    async fn stale_or_surplus_input_does_not_launch() {
        for extra in [None, Some(99)] {
            let (mut owner, peer) = duplex(128);
            owner.write_all(&encode(&fixture()).unwrap()).await.unwrap();
            if let Some(byte) = extra {
                owner.write_u8(byte).await.unwrap();
            }
            drop(owner);
            assert_eq!(
                serve(peer, |_, _, _| async { panic!("unexpected start") }).await,
                Err(Error::Pipe)
            );
        }
    }

    #[tokio::test]
    async fn failures_propagate_before_readiness_across_both_hops() {
        for (error, expected) in FAILURES.into_iter().zip(FAILURES) {
            let (owner, broker) = duplex(128);
            let (proxy, worker) = duplex(128);
            let (_stop, shutdown) = oneshot::channel();
            let (ready, signal) = oneshot::channel();
            let (result, _, _) = tokio::join!(
                control(owner, fixture(), shutdown, ready),
                serve(broker, |e, s, r| control(proxy, e, s, r)),
                serve(worker, |_, _, _| async move { Err(error) })
            );
            assert_eq!(result, Err(expected));
            assert!(signal.await.is_err());
        }
    }

    #[tokio::test]
    async fn already_cancelled_request_cannot_send_key() {
        let (owner, mut peer) = duplex(128);
        let (stop, shutdown) = oneshot::channel();
        let (ready, _signal) = oneshot::channel();
        drop(stop);
        control(owner, fixture(), shutdown, ready).await.unwrap();
        assert!(peer.read_u8().await.is_err());
    }

    #[tokio::test]
    async fn cancellation_waits_for_cleanup() {
        let (owner, peer) = duplex(128);
        let (stop, shutdown) = oneshot::channel();
        let (ready, signal) = oneshot::channel();
        let client = control(owner, fixture(), shutdown, ready);
        let worker = serve(peer, |endpoint, shutdown, ready| async move {
            assert_eq!(endpoint.server, fixture().server);
            assert_eq!(endpoint.port, fixture().port);
            assert!(endpoint.key.expose_secret() == fixture().key.expose_secret());
            ready.send(()).unwrap();
            shutdown.await.unwrap();
            Err(Error::Cleanup)
        });
        let (client, worker, ()) = tokio::join!(client, worker, async {
            signal.await.unwrap();
            stop.send(()).unwrap();
        });
        assert_eq!(client, Err(Error::Cleanup));
        assert_eq!(worker, Err(Error::Cleanup));
    }

    #[tokio::test]
    async fn parent_loss_or_unrecognized_command_requests_shutdown() {
        for command in [None, Some(99), Some(STOP)] {
            let (mut owner, peer) = duplex(128);
            let worker = serve(peer, |_, shutdown, ready| async move {
                ready.send(()).unwrap();
                shutdown.await.unwrap();
                Ok(())
            });
            let (result, ()) = tokio::join!(worker, async move {
                owner.write_all(&encode(&fixture()).unwrap()).await.unwrap();
                assert_eq!(owner.read_u8().await.unwrap(), READY);
                if let Some(byte) = command {
                    owner.write_u8(byte).await.unwrap();
                    if byte == STOP {
                        assert_eq!(owner.read_u8().await.unwrap(), DONE);
                    }
                }
            });
            assert_eq!(result.is_ok(), command == Some(STOP));
        }
    }
}
