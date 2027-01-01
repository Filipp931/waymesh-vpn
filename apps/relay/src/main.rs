//! Linux-only owner relay. Bind both protocols before accepting any traffic.
#![forbid(unsafe_code)]

mod egress;
mod tcp;
mod udp;

use std::{
    env,
    fs::File,
    io::{self, Read},
    process::ExitCode,
    sync::Arc,
};

use shadowsocks::{ProxyListener, ProxySocket, ServerConfig, config::ServerType, context::Context};
use waymesh_link::relay_plan;
use zeroize::Zeroizing;

use egress::{Egress, Route};

const MAX_CONFIG: u64 = 4096;

fn main() -> ExitCode {
    if let Err(message) = run() {
        eprintln!("{message}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run() -> Result<(), &'static str> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let usage = "usage: waymesh-relay --config FILE | --check FILE";
    let [mode, path] = args.as_slice() else {
        return Err(usage);
    };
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
    let plan = relay_plan(&bytes).map_err(|_| invalid)?;
    drop(bytes);
    if mode == "--check" {
        return Ok(());
    }
    if !cfg!(target_os = "linux") {
        return Err("waymesh-relay requires Linux");
    }
    tokio::runtime::Runtime::new()
        .map_err(|_| "cannot start relay runtime")?
        .block_on(async {
            Relay::bind(&plan.listener)
                .await?
                .serve(Route::new(plan.role, Egress::default()))
                .await
        })
        .map_err(|_| "relay unavailable")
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
