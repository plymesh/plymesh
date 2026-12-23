use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;
use std::{env, io};

use aws_lc_rs::rand::fill;
use plymesh_relay::config::{Config, Log};
use plymesh_relay::server::Server;
use plymesh_relay::state::StateDir;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
Usage:
  plymesh-relay run <config.toml>   Run the relay
  plymesh-relay id <config.toml>    Print the relay's node ID, creating its key if needed
  plymesh-relay token               Generate a random access token
  plymesh-relay --version";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["run", path] => run(Path::new(path)),
        ["id", path] => print_id(Path::new(path)),
        ["token"] => print_token(),
        ["--version"] => {
            println!("plymesh-relay {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["--help" | "help"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_id(path: &Path) -> io::Result<()> {
    let config = Config::load(path)?;
    println!("{}", StateDir::open(&config.state_dir)?.key()?.node_id());
    Ok(())
}

fn print_token() -> io::Result<()> {
    let mut bytes = [0; 32];
    fill(&mut bytes).map_err(|_| io::Error::other("no random numbers available"))?;
    println!("{}", bytes.map(|b| format!("{b:02x}")).concat());
    Ok(())
}

fn start_logging(log: &Log) -> io::Result<()> {
    let filter = EnvFilter::try_new(&log.filter).map_err(io::Error::other)?;
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(io::stderr().is_terminal());
    match log.json {
        true => builder.json().init(),
        false => builder.init(),
    }
    Ok(())
}

#[tokio::main]
async fn run(path: &Path) -> io::Result<()> {
    let config = Config::load(path)?;
    start_logging(&config.log)?;
    let server = Server::new(&config)?;
    server.run(stopped()?).await;
    Ok(())
}

/// Completes when the system or the user asks the program to stop.
#[cfg(unix)]
fn stopped() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// Completes when the system or the user asks the program to stop.
#[cfg(windows)]
fn stopped() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
    let (mut c, mut b) = (ctrl_c()?, ctrl_break()?);
    let (mut close, mut shutdown) = (ctrl_close()?, ctrl_shutdown()?);
    Ok(async move {
        tokio::select! {
            _ = c.recv() => {}
            _ = b.recv() => {}
            _ = close.recv() => {}
            _ = shutdown.recv() => {}
        }
    })
}
