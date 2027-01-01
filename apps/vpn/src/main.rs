#![forbid(unsafe_code)]

mod api;
mod control;
mod http;
mod routes;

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
#[command(version, about = "Waymesh access control and offline route simulation")]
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
    let mut value = Zeroizing::new(String::new());
    if stdin {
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
    } else {
        *value = rpassword::prompt_password("New owner password (15+ characters): ")
            .map_err(|_| "Cannot read the password from the terminal")?;
        let confirm = Zeroizing::new(
            rpassword::prompt_password("Repeat password: ")
                .map_err(|_| "Cannot read the password from the terminal")?,
        );
        if value != confirm {
            return Err("Passwords differ");
        }
    }
    Ok(value)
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
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Waymesh: {error}");
            ExitCode::FAILURE
        }
    }
}
