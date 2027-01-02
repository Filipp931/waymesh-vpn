//! One pinned SSH channel owns one short-lived, probe-only direct relay.
use std::{net::IpAddr, sync::Arc, time::Duration};

use russh::{Channel, ChannelMsg, client};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use tokio::time::timeout;
use uuid::{Uuid, Variant, Version};
use waymesh_engine::{ChannelEndpoint, Protocol};
use waymesh_link::{Endpoint, Method};

use crate::{Error, Script, Target, ssh, valid_binary, validate_address};

/// Each median requires three successful authenticated exchanges. The pair
/// measures the slower transport in each round. No measurement survives
/// unless the server confirms cleanup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrialReport {
    pub median_ms: Option<u64>,
    pub tcp_ms: Option<u64>,
    pub udp_ms: Option<u64>,
}

type Sample = (Option<Duration>, Option<Duration>);

/// Persist this together with the trial port. A collected unit no longer
/// has a description from which to identify the required listeners.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrialTransport {
    Shadowsocks,
    Vless,
    Engine(Protocol),
    /// Old receipts without a recorded transport require both ports free
    /// unless the transient unit can still identify the transport.
    Unknown,
}

impl From<Protocol> for TrialTransport {
    fn from(protocol: Protocol) -> Self {
        match protocol {
            Protocol::Vless => Self::Vless,
            other => Self::Engine(other),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Action<'a> {
    Start(&'a Trial<'a>),
    Cleanup(u16, TrialTransport),
}

impl TrialReport {
    fn from_samples(samples: [Sample; 3]) -> Self {
        fn median([a, b, c]: [Option<Duration>; 3]) -> Option<u64> {
            let mut values = [a?, b?, c?];
            values.sort_unstable();
            Some(values[1].as_millis() as u64)
        }
        Self {
            median_ms: median(samples.map(|(tcp, udp)| tcp.zip(udp).map(|(a, b)| a.max(b)))),
            tcp_ms: median(samples.map(|(tcp, _)| tcp)),
            udp_ms: median(samples.map(|(_, udp)| udp)),
        }
    }

    async fn measure(endpoint: &ChannelEndpoint) -> Self {
        let mut samples = [(None, None); 3];
        for sample in &mut samples {
            *sample = endpoint.measure_probe().await.unwrap_or_default();
        }
        Self::from_samples(samples)
    }
}

pub(super) struct Trial<'a> {
    endpoint: ChannelEndpoint,
    config: SecretString,
    binary: &'a [u8],
}

impl<'a> Trial<'a> {
    pub(super) fn shadowsocks(endpoint: Endpoint, binary: &'a [u8]) -> Result<Self, Error> {
        Ok(Self {
            config: endpoint.config_json().map_err(|_| Error::Input)?,
            endpoint: endpoint.into(),
            binary,
        })
    }

    pub(super) fn engine(
        protocol: Protocol,
        server: std::net::Ipv4Addr,
        port: u16,
        binary: &'a [u8],
    ) -> Result<Self, Error> {
        let (client, relay) = waymesh_engine::generate_pair_for(
            protocol,
            (server, port).into(),
            (std::net::Ipv4Addr::UNSPECIFIED, port).into(),
        )
        .map_err(|_| Error::Input)?;
        Ok(Self {
            config: relay.config_json().map_err(|_| Error::Input)?,
            endpoint: client.into(),
            binary,
        })
    }
}

fn validate_id(id: Uuid) -> Result<(), Error> {
    if id.get_version() != Some(Version::Random) || id.get_variant() != Variant::RFC4122 {
        return Err(Error::Input);
    }
    Ok(())
}

/// Use a fresh, unpredictable UUIDv4 per attempt. Retain the ID before
/// calling. Cancellation or Error::Cleanup requires an explicit cleanup
/// check with that same ID. An unreachable probe is a report with no pair
/// median, separate from a failure to start or verify removal.
pub async fn trial(
    target: &Target,
    id: Uuid,
    port: u16,
    method: Method,
    binary: &[u8],
) -> Result<TrialReport, Error> {
    let server = validate_trial(target, id, port, binary)?;
    let endpoint =
        Endpoint::generate_with_method(server, port, method).map_err(|_| Error::Input)?;
    let test = Trial::shadowsocks(endpoint, binary)?;
    exchange(target, id, Action::Start(&test), TrialReport::measure).await
}

/// Run a single direct VLESS TLS + XUDP trial. Both credentials are
/// generated locally for this attempt only. See `trial` for cleanup rules.
pub async fn trial_vless(
    target: &Target,
    id: Uuid,
    port: u16,
    binary: &[u8],
) -> Result<TrialReport, Error> {
    trial_engine(target, id, port, Protocol::Vless, binary).await
}

/// Run a single probe-only attempt with a fresh private engine pair.
/// Persist `protocol.into()` before dispatch for use with `cleanup_trial`.
pub async fn trial_engine(
    target: &Target,
    id: Uuid,
    port: u16,
    protocol: Protocol,
    binary: &[u8],
) -> Result<TrialReport, Error> {
    let server = validate_trial(target, id, port, binary)?;
    let test = Trial::engine(protocol, server, port, binary)?;
    exchange(target, id, Action::Start(&test), TrialReport::measure).await
}

fn validate_trial(
    target: &Target,
    id: Uuid,
    port: u16,
    binary: &[u8],
) -> Result<std::net::Ipv4Addr, Error> {
    validate_address(target.address)?;
    validate_id(id)?;
    let IpAddr::V4(server) = target.address.ip() else {
        return Err(Error::Address);
    };
    if port < 1024 || port == target.address.port() || !valid_binary(binary) {
        return Err(Error::Input);
    }
    Ok(server)
}

/// A fresh pinned login. No binary or config is sent, and nothing is
/// created or resumed. Only Ok(()) confirms cleanup on a retry.
pub async fn cleanup_trial(
    target: &Target,
    id: Uuid,
    port: u16,
    transport: TrialTransport,
) -> Result<(), Error> {
    validate_address(target.address)?;
    validate_id(id)?;
    if port < 1024 || port == target.address.port() {
        return Err(Error::Input);
    }
    exchange(
        target,
        id,
        Action::Cleanup(port, transport),
        TrialReport::measure,
    )
    .await
    .map(|_| ())
}

async fn exchange(
    target: &Target,
    id: Uuid,
    action: Action<'_>,
    measure: impl AsyncFnOnce(&ChannelEndpoint) -> TrialReport,
) -> Result<TrialReport, Error> {
    let session = ssh::Session(Arc::new(ssh::authenticate(target).await?));
    // Let the transient unit expire (120 s), systemd collect it and the
    // remote shell confirm absence (150 s + 15 s kill grace).
    timeout(Duration::from_secs(170), async {
        let channel = session
            .0
            .channel_open_session()
            .await
            .map_err(|_| Error::Remote)?;
        channel
            .exec(true, ssh::command(Script::Trial))
            .await
            .map_err(|_| Error::Remote)?;
        interact(channel, id, action, measure).await
    })
    .await
    .map_err(|_| Error::Cleanup)?
}

pub(super) fn header(id: Uuid, action: Action<'_>) -> String {
    let id = id.simple();
    match action {
        Action::Start(test) => format!(
            "trial {id} {} {} {:x}{}\n",
            test.endpoint.address().port(),
            test.binary.len(),
            Sha256::digest(test.binary),
            match &test.endpoint {
                ChannelEndpoint::Shadowsocks(_) => String::new(),
                ChannelEndpoint::Vless(config) => format!(" {}", config.protocol),
            }
        ),
        Action::Cleanup(port, transport) => {
            let mode = match transport {
                TrialTransport::Shadowsocks => "ss",
                TrialTransport::Vless => "vless",
                TrialTransport::Engine(protocol) => protocol.as_str(),
                TrialTransport::Unknown => "unknown",
            };
            format!("cleanup {id} {port} {mode}\n")
        }
    }
}

async fn interact(
    channel: Channel<client::Msg>,
    id: Uuid,
    action: Action<'_>,
    measure: impl AsyncFnOnce(&ChannelEndpoint) -> TrialReport,
) -> Result<TrialReport, Error> {
    let (mut reader, writer) = channel.split();
    writer
        .data(header(id, action).as_bytes())
        .await
        .map_err(|_| Error::Cleanup)?;
    let test = match action {
        Action::Start(test) => Some(test),
        Action::Cleanup(..) => {
            writer.eof().await.map_err(|_| Error::Cleanup)?;
            None
        }
    };
    // Drain both directions even during large uploads and slow probes.
    // A lost status never turns into a positive cleanup acknowledgement.
    let upload = async {
        let test = test.ok_or(Error::Cleanup)?;
        writer.data(test.binary).await.map_err(|_| Error::Cleanup)?;
        writer
            .data(test.config.expose_secret().as_bytes())
            .await
            .map_err(|_| Error::Cleanup)?;
        writer
            .data(b"\n".as_slice())
            .await
            .map_err(|_| Error::Cleanup)
    };
    let measure = async {
        let test = test.ok_or(Error::Cleanup)?;
        let report = measure(&test.endpoint).await;
        writer.eof().await.map_err(|_| Error::Cleanup)?;
        Ok::<_, Error>(report)
    };
    tokio::pin!(upload, measure);
    let mut output = Vec::new();
    let mut received = 0;
    let mut status = None;
    let mut sent = None;
    let mut report = None;
    let mut refused = false;
    loop {
        let message = tokio::select! {
            result = &mut upload, if test.is_some() && sent.is_none() && output == b"upload\n" => {
                // Expiry can race a blocked upload. Drain the cleanup marker
                // and exit status, but never probe after a failed write.
                sent = Some(result.is_ok());
                continue;
            }
            result = &mut measure, if sent == Some(true) && report.is_none() && output == b"upload\nready\n" => {
                report = Some(result);
                continue;
            }
            _ = writer.eof(), if sent == Some(true) && !refused && output == b"upload\nrefused\n" => {
                refused = true;
                continue;
            }
            message = reader.wait() => message,
        };
        match message {
            None | Some(ChannelMsg::Close) => break,
            Some(ChannelMsg::ExitStatus { exit_status }) if status.is_none() => {
                status = Some(exit_status);
            }
            Some(
                ChannelMsg::ExitStatus { .. } | ChannelMsg::Failure | ChannelMsg::ExitSignal { .. },
            ) => {
                return Err(Error::Cleanup);
            }
            Some(ChannelMsg::Data { data }) => {
                received += data.len();
                output.extend_from_slice(&data);
            }
            Some(ChannelMsg::ExtendedData { data, .. }) => received += data.len(),
            _ => {}
        }
        if received > 4096 {
            return Err(Error::Cleanup);
        }
    }
    if test.is_none() {
        return match (status, output.as_slice()) {
            (Some(0), b"clean\n") => Ok(TrialReport::default()),
            (Some(47), b"occupied\n") => Err(Error::CleanupListener),
            _ => Err(Error::Cleanup),
        };
    }
    match (status, output.as_slice()) {
        (Some(0), b"upload\nready\nclean\n") => report.ok_or(Error::Cleanup)?,
        (Some(40..=45 | 49), b"") => Err(ssh::status_error(status)),
        (
            Some(46),
            b"clean\n"
            | b"upload\nclean\n"
            | b"upload\nrefused\nclean\n"
            | b"upload\nready\nclean\n",
        ) => Err(Error::Service),
        _ => Err(Error::Cleanup),
    }
}

#[cfg(test)]
mod tests;
