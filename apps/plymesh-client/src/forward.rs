//! Makes TCP services of one computer available on another one.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use plymesh_local::{App, Event, Kind, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, split};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};

use crate::own::{Own, stopped};

const APP: &str = "plymesh/forward";
/// For reaching the service.
const CONNECT: Duration = Duration::from_secs(10);
const BUFFER: usize = 32 * 1024;
/// What the other side gets if the service cannot be reached.
const NO_SERVICE: u64 = 1;

/// A service that other nodes can use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    /// A host and a port.
    pub target: String,
}

impl std::str::FromStr for Service {
    type Err = String;

    /// `name=host:port`, or `name=port` for this computer.
    fn from_str(s: &str) -> Result<Self, String> {
        let (name, target) = s.split_once('=').ok_or(format!("{s:?} has no \"=\""))?;
        let target = match target.parse::<u16>() {
            Ok(port) => format!("127.0.0.1:{port}"),
            Err(_) => target.to_owned(),
        };
        let has_port = target.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0)
        });
        if !plymesh_local::format::is_name(name) || !has_port {
            return Err(format!("{s:?} is not like \"web=127.0.0.1:8080\""));
        }
        Ok(Self { name: name.into(), target })
    }
}

/// Lets `nodes` use the services, as long as the client runs. Returns after everything is
/// ready, and something to wait for the end.
pub async fn share(
    own: &Own,
    services: Vec<Service>,
    nodes: Vec<String>,
) -> io::Result<impl Future<Output = io::Error> + use<>> {
    let (app, events) = own.start(APP, nodes).await?;
    for s in &services {
        app.accept(&s.name, Kind::Stream).await?;
    }
    let targets = services.into_iter().map(|s| (s.name, s.target)).collect();
    Ok(serve(app, events, targets))
}

async fn serve(
    app: App,
    mut events: mpsc::UnboundedReceiver<Event>,
    targets: HashMap<String, String>,
) -> io::Error {
    let app = Arc::new(app);
    while let Some(event) = events.recv().await {
        let Event::Stream { ticket, name, .. } = event else { continue };
        let Some(target) = targets.get(&name).cloned() else { continue };
        let app = app.clone();
        tokio::spawn(async move {
            let service = match timeout(CONNECT, TcpStream::connect(&target)).await {
                Ok(Ok(s)) => s,
                e => {
                    let error = e.map_or_else(|_| "timeout".into(), |e| e.unwrap_err().to_string());
                    warn!(target, error, "cannot reach the service");
                    let _ = app.reset(&ticket, NO_SERVICE).await;
                    return;
                }
            };
            match app.open(&ticket).await {
                Ok(stream) => carry(&app, service, stream).await,
                Err(error) => debug!(%error, "the stream is gone"),
            }
        });
    }
    stopped()
}

/// Connections to `listener` reach a service that `node` shares. Returns when the client stops.
pub async fn forward(
    own: &Own,
    listener: TcpListener,
    node: String,
    name: String,
) -> io::Result<impl Future<Output = io::Error> + use<>> {
    let (app, mut events) = own.start(APP, Vec::new()).await?;
    // Tell the user about mistakes now, and not with the first connection.
    let peers = app.peers().await?;
    if !peers.iter().any(|p| p.name == node || p.node == node) {
        return Err(io::Error::other(format!("there is no node {node:?} in the list")));
    }
    let app = Arc::new(app);
    let accept = async move {
        loop {
            let connection = match listener.accept().await {
                Ok((c, _)) => c,
                Err(error) => {
                    warn!(%error, "cannot accept a connection");
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (app, node, name) = (app.clone(), node.clone(), name.clone());
            tokio::spawn(async move {
                match app.connect(&node, &name, Kind::Stream).await {
                    Ok(stream) => carry(&app, connection, stream).await,
                    Err(error) => {
                        warn!(%error, node, name, "cannot reach the service");
                        abort(&connection);
                    }
                }
            });
        }
    };
    Ok(async move {
        tokio::select! {
            () = async { while events.recv().await.is_some() {} } => stopped(),
            () = accept => unreachable!("accepts forever"),
        }
    })
}

/// The program on the other end should notice that this is not the usual end.
fn abort(connection: &TcpStream) {
    let _ = connection.set_zero_linger();
}

/// Until both directions have ended, or one of them breaks.
async fn carry(app: &App, mut connection: TcpStream, stream: Stream) {
    let _ = connection.set_nodelay(true);
    let ticket = stream.ticket().to_owned();
    let (mut from_node, mut to_node) = split(stream);
    let (mut from_program, mut to_program) = connection.split();
    let up = async {
        let mut buf = vec![0; BUFFER];
        loop {
            // Only this tells the difference between the end and a program that has crashed.
            let len = from_program.read(&mut buf).await.map_err(|_| true)?;
            if len == 0 {
                // If the node is gone, the other direction shows it.
                let _ = to_node.shutdown().await;
                return Ok(());
            }
            if to_node.write_all(&buf[..len]).await.is_err() {
                return Ok(());
            }
        }
    };
    let down = async {
        let mut buf = vec![0; BUFFER];
        loop {
            let len = from_node.read(&mut buf).await.map_err(|_| false)?;
            if len == 0 {
                break;
            }
            to_program.write_all(&buf[..len]).await.map_err(|_| true)?;
        }
        // It looks the same if the connection to the node was lost.
        app.check_end(&ticket).await.map_err(|_| false)?;
        let _ = to_program.shutdown().await;
        Ok(())
    };
    match tokio::try_join!(up, down) {
        Ok(_) => {}
        Err(is_program) => {
            if is_program {
                let _ = app.reset(&ticket, 0).await;
            }
            abort(&connection);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_are_checked() {
        let service =
            |name: &str, target: &str| Service { name: name.into(), target: target.into() };
        assert_eq!("web=8080".parse(), Ok(service("web", "127.0.0.1:8080")));
        assert_eq!("web=nas.local:80".parse(), Ok(service("web", "nas.local:80")));
        assert_eq!("v6=[::1]:80".parse(), Ok(service("v6", "[::1]:80")));
        for bad in ["web", "=80", "web=", "web=host", "web=:80", "web=host:0", "web=host:70000"] {
            assert!(bad.parse::<Service>().is_err(), "{bad}");
        }
    }
}
