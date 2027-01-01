#![forbid(unsafe_code)]

mod api;
mod control;
#[cfg(windows)]
mod desktop;
mod geo;
mod http;
mod routes;
mod vps;

use std::{
    io::{self, Read, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::{Parser, Subcommand};
use control::Control;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Waymesh VPN, access control and offline route simulation"
)]
#[cfg_attr(
    windows,
    command(after_help = "Double-click vpn.exe to set up and open the local console.")
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Set up a new local owner with a hidden password prompt.
    Init {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Read one UTF-8 password from a private input pipe.
        #[arg(long)]
        stdin: bool,
    },
    /// Open the local management UI on IPv4 loopback.
    Serve {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 8787)]
        port: u16,
        /// Enable a separate guest-only listener for this HTTPS origin.
        #[arg(long)]
        public_origin: Option<String>,
        #[arg(long, requires = "public_origin")]
        guest_port: Option<u16>,
        /// Check the GeoRU registry daily while this server runs.
        #[arg(long)]
        auto_georu: bool,
    },
    /// Recover into a new private directory using independently trusted metadata.
    Restore {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        checkpoint: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        network: Uuid,
    },
}

fn password(stdin: bool) -> Result<Zeroizing<String>, &'static str> {
    if !stdin {
        return confirmed_password(hidden_prompt)?.ok_or("Passwords differ");
    }
    let mut value = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .take(1027)
        .read_to_string(&mut value)
        .map_err(|_| "Cannot read the password from stdin")?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.contains(['\n', '\r']) {
        return Err("Supply a single password line");
    }
    Ok(value)
}

fn hidden_prompt(prompt: &str) -> Result<Zeroizing<String>, &'static str> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|_| "Cannot read the password from the terminal")
}

fn confirmed_password(
    mut prompt: impl FnMut(&str) -> Result<Zeroizing<String>, &'static str>,
) -> Result<Option<Zeroizing<String>>, &'static str> {
    let value = prompt("New owner password (15+ characters): ")?;
    let confirm = prompt("Repeat password: ")?;
    Ok((value == confirm).then_some(value))
}

fn data_directory(dir: Option<PathBuf>) -> Result<PathBuf, &'static str> {
    dir.or_else(|| dirs::data_local_dir().map(|base| base.join("Waymesh")))
        .ok_or("Pass --data-dir with a private local directory")
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().command {
        Command::Init { data_dir, stdin } => {
            let value = password(stdin)?;
            Control::initialize(data_directory(data_dir)?, &value)?;
            println!("Owner initialized. Run vpn serve with the same data directory.");
        }
        Command::Serve {
            data_dir,
            port,
            public_origin,
            guest_port,
            auto_georu,
        } => {
            let control = Control::open(data_directory(data_dir)?)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            runtime.block_on(http::serve(
                control,
                port,
                public_origin,
                guest_port.unwrap_or(8788),
                auto_georu,
                |_| {},
            ))?;
        }
        Command::Restore {
            data_dir,
            archive,
            checkpoint,
            key,
            network,
        } => {
            Control::restore(data_dir, archive, checkpoint, key, network)?;
            println!("Recovered into a new directory. Preserve its new recovery key.");
        }
    }
    io::stdout().flush()?;
    Ok(())
}

fn main() -> ExitCode {
    if let Some(code) = waymesh_worker::worker_main_or_none() {
        return code;
    }
    #[cfg(windows)]
    if std::env::args_os().len() == 1 {
        return desktop::run();
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Waymesh: {error}");
            ExitCode::FAILURE
        }
    }
}
