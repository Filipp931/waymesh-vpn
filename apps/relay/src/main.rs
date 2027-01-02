//! Linux-only owner relay with a single authenticated listener profile.
#![forbid(unsafe_code)]

mod egress;
mod tcp;
mod udp;

use std::{
    env,
    fs::File,
    io::{self, BufRead, Read, Write},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use shadowsocks::{ProxyListener, ProxySocket, ServerConfig, config::ServerType, context::Context};
use waymesh_engine::{Egress as EngineEgress, ServerConfig as EngineConfig};
use waymesh_link::{RelayPlan, RelayRole, relay_plan};
use zeroize::Zeroizing;

use egress::{Egress, Route};

const MAX_CONFIG: u64 = 4096;

fn main() -> ExitCode {
    // Even an unexpected engine panic must not expose a credential to journald.
    std::panic::set_hook(Box::new(|_| eprintln!("relay failure")));
    if let Err(message) = run() {
        eprintln!("{message}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run() -> Result<(), &'static str> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let usage = "usage: waymesh-relay --config FILE | --check FILE | --probe-only PORT";
    let [mode, path] = args.as_slice() else {
        return Err(usage);
    };
    if mode == "--probe-only" && cfg!(target_os = "linux") {
        let port = path.to_str().and_then(|s| s.parse().ok()).ok_or(usage)?;
        return probes(port).map_err(|_| "temporary relay unavailable");
    }
    if mode != "--check" && mode != "--config" {
        return Err(usage);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CONFIG as usize + 1));
    let invalid = "invalid or unreadable relay configuration";
    File::open(path)
        .and_then(|file| file.take(MAX_CONFIG + 1).read_to_end(&mut bytes))
        .map_err(|_| invalid)?;
    if bytes.len() as u64 > MAX_CONFIG {
        return Err(invalid);
    }
    let plan = Config::parse(&bytes, None).map_err(|_| invalid)?;
    drop(bytes);
    if mode == "--check" {
        return Ok(());
    }
    if !cfg!(target_os = "linux") {
        return Err("waymesh-relay requires Linux");
    }
    tokio::runtime::Runtime::new()
        .map_err(|_| "cannot start relay runtime")?
        .block_on(plan.serve(false))
        .map_err(|_| "relay unavailable")
}

enum Config {
    Shadowsocks(Box<RelayPlan>),
    Engine(Box<EngineConfig>),
}

impl Config {
    fn parse(bytes: &[u8], trial: Option<u16>) -> io::Result<Self> {
        let invalid = io::ErrorKind::InvalidData;
        if let Ok(plan) = relay_plan(bytes) {
            if let Some(port) = trial
                && (bytes.len() > 1024
                    || plan.listener.addr().port() != port
                    || !matches!(plan.role, RelayRole::Direct))
            {
                return Err(invalid.into());
            }
            return Ok(Self::Shadowsocks(Box::new(plan)));
        }
        let config = EngineConfig::from_relay_json(bytes).map_err(|_| invalid)?;
        if trial.is_some_and(|port| port != config.listen.port()) {
            return Err(invalid.into());
        }
        Ok(Self::Engine(Box::new(config)))
    }

    async fn serve(self, trial: bool) -> io::Result<()> {
        match self {
            Self::Shadowsocks(plan) => {
                let relay = Relay::bind(&plan.listener).await?;
                if !trial {
                    return relay.serve(Route::new(plan.role, Egress::default())).await;
                }
                tokio::select! {
                    result = trial_stop() => result,
                    result = relay.serve(Route::probes()) => result,
                }
            }
            Self::Engine(config) => {
                let policy = if trial {
                    EngineEgress::ProbesOnly
                } else {
                    EngineEgress::Relay
                };
                let unavailable = io::ErrorKind::Other;
                let server = config.start(policy).await.map_err(|_| unavailable)?;
                let result = tokio::select! {
                    result = trial_stop(), if trial => result,
                    result = terminate(), if !trial => result,
                    _ = server.wait() => Err(unavailable.into()),
                };
                server.stop().await.map_err(|_| unavailable)?;
                result
            }
        }
    }
}

#[cfg(unix)]
async fn terminate() -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    signal(SignalKind::terminate())?.recv().await;
    Ok(())
}

#[cfg(not(unix))]
async fn terminate() -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

// A single direct config line over SSH stdin. EOF (including SSH loss) or
// any further byte ends the trial. The service manager also bounds upload.
fn probe_config(input: impl BufRead, port: u16) -> io::Result<Config> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CONFIG as usize + 1));
    input.take(MAX_CONFIG + 1).read_until(b'\n', &mut bytes)?;
    if bytes.pop() != Some(b'\n') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Config::parse(&bytes, Some(port))
}

fn probes(port: u16) -> io::Result<()> {
    let config = probe_config(io::stdin().lock(), port)?;
    tokio::runtime::Runtime::new()?.block_on(config.serve(true))
}

async fn trial_stop() -> io::Result<()> {
    let (stop, closed) = tokio::sync::oneshot::channel();
    // A blocking stdin read must not hold up runtime shutdown at expiry.
    std::thread::Builder::new().spawn(move || {
        let _ = io::stdin().read(&mut [0]);
        let _ = stop.send(());
    })?;
    io::stdout().write_all(b"ready\n")?;
    io::stdout().flush()?;
    tokio::select! {
        _ = closed => Ok(()),
        _ = tokio::time::sleep(Duration::from_secs(30)) => Err(io::ErrorKind::TimedOut.into()),
    }
}

struct Relay {
    tcp: ProxyListener,
    udp: udp::Listener,
}

impl Relay {
    async fn bind(config: &ServerConfig) -> io::Result<Self> {
        let context = Context::new_shared(ServerType::Server);
        let tcp = tcp::bind(context.clone(), config).await?;
        let udp = ProxySocket::bind(context, config).await?;
        Ok(Self { tcp, udp })
    }

    async fn serve(self, route: Arc<Route>) -> io::Result<()> {
        tokio::select! {
            result = tcp::run(self.tcp, route.clone()) => result,
            result = udp::run(self.udp, route) => result,
        }
    }
}

#[cfg(test)]
mod tests;
