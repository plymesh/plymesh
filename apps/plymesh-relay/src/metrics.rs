//! Tells monitoring programs how much the relay is used, in the text format of Prometheus.
//!
//! Neither nodes nor their addresses are mentioned, only networks.

use std::fmt::{Display, Write};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};

use crate::core::{Core, Count};

const MAX_REQUEST: usize = 8192;
const MAX_CONNECTIONS: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(5);

/// What the core does not know.
#[derive(Debug, Clone, Copy, Default)]
pub struct Transport {
    /// TCP and WebSocket.
    pub connections: usize,
    /// Packets for UDP and TCP that were dropped because too many were waiting.
    pub congested: [u64; 2],
}

type Part = (&'static str, fn(&Count) -> u64);

struct Page(String);

impl Page {
    fn describe(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP plymesh_relay_{name} {help}");
        let _ = writeln!(self.0, "# TYPE plymesh_relay_{name} {kind}");
    }

    fn value(&mut self, name: &str, labels: &[(&str, &dyn Display)], value: impl Display) {
        // Nothing in here needs to be escaped.
        let labels: Vec<_> = labels.iter().map(|(k, v)| format!("{k}=\"{v}\"")).collect();
        let labels = if labels.is_empty() { String::new() } else { labels.join(",") };
        let (open, close) = if labels.is_empty() { ("", "") } else { ("{", "}") };
        let _ = writeln!(self.0, "plymesh_relay_{name}{open}{labels}{close} {value}");
    }

    fn single(&mut self, name: &str, kind: &str, help: &str, value: impl Display) {
        self.describe(name, kind, help);
        self.value(name, &[], value);
    }
}

pub fn render(core: &Core, transport: &Transport) -> String {
    let mut page = Page(String::new());
    let p = &mut page;
    p.describe("info", "gauge", "Version of the program.");
    p.value("info", &[("version", &env!("CARGO_PKG_VERSION"))], 1);
    let (settings, sessions) = (core.settings(), core.sessions());
    p.single("sessions", "gauge", "Nodes that are connected.", sessions);
    p.single("max_sessions", "gauge", "Nodes that may register.", settings.sessions);
    let streams = transport.connections;
    p.single("stream_connections", "gauge", "Open TCP and WebSocket connections.", streams);
    p.single(
        "limit_bytes_per_second",
        "gauge",
        "What the relay passes on at most, or 0 for no limit.",
        settings.total_rate,
    );
    p.single(
        "misdirected_packets_total",
        "counter",
        "Packets from nodes that are not registered, or for such nodes.",
        core.misdirected(),
    );
    p.describe("congested_packets_total", "counter", "Packets that could not be sent in time.");
    for (name, count) in ["udp", "stream"].iter().zip(transport.congested) {
        p.value("congested_packets_total", &[("transport", name)], count);
    }

    let mut groups = core.usage();
    groups.sort_by_key(|(group, ..)| group.to_string());
    p.describe("nodes", "gauge", "Registered nodes.");
    for (group, _, nodes, _) in &groups {
        p.value("nodes", &[("group", group)], nodes);
    }
    p.describe("max_nodes", "gauge", "Nodes that may register.");
    for (group, limits, ..) in &groups {
        p.value("max_nodes", &[("group", group)], limits.nodes);
    }
    let help = "What all nodes of the group may send together, or 0 for no limit.";
    p.describe("group_limit_bytes_per_second", "gauge", help);
    for (group, limits, ..) in &groups {
        p.value("group_limit_bytes_per_second", &[("group", group)], limits.rate);
    }
    let parts: [Part; 2] = [("packets", |c| c.packets), ("bytes", |c| c.bytes)];
    for (unit, of) in parts {
        let name = format!("forwarded_{unit}_total");
        p.describe(&name, "counter", "Passed on to other nodes.");
        for (group, _, _, usage) in &groups {
            p.value(&name, &[("group", group)], of(&usage.forwarded));
        }
    }
    for (unit, of) in parts {
        let name = format!("over_limit_{unit}_total");
        p.describe(&name, "counter", "Dropped because this limit was reached.");
        for (group, _, _, usage) in &groups {
            for (limit, count) in ["node", "group", "relay", "peer"].iter().zip(&usage.over_limit) {
                p.value(&name, &[("group", group), ("limit", limit)], of(count));
            }
        }
    }
    peers(core, p);
    page.0
}

/// Connections to other relays.
fn peers(core: &Core, p: &mut Page) {
    let peers: Vec<_> = core.peers().collect();
    if peers.is_empty() {
        return;
    }
    p.describe("peer_up", "gauge", "Whether this relay is connected to the other one.");
    for peer in &peers {
        p.value("peer_up", &[("peer", &peer.name)], u8::from(peer.remote.is_some()));
    }
    let help = "Time for an answer from the other relay.";
    p.describe("peer_round_trip_seconds", "gauge", help);
    for peer in &peers {
        if let Some(time) = peer.round_trip_time {
            p.value("peer_round_trip_seconds", &[("peer", &peer.name)], time.as_secs_f64());
        }
    }
    let help = "What may be exchanged in each direction, or 0 for no limit.";
    p.describe("peer_limit_bytes_per_second", "gauge", help);
    for peer in &peers {
        p.value("peer_limit_bytes_per_second", &[("peer", &peer.name)], peer.rate);
    }
    let parts: [Part; 2] = [("packets", |c| c.packets), ("bytes", |c| c.bytes)];
    for (unit, of) in parts {
        let name = format!("peer_{unit}_total");
        p.describe(&name, "counter", "Exchanged with the other relay.");
        for peer in &peers {
            for (direction, count) in [("sent", peer.usage.sent), ("received", peer.usage.received)]
            {
                let labels: [(&str, &dyn Display); 2] =
                    [("peer", &peer.name), ("direction", &direction)];
                p.value(&name, &labels, of(&count));
            }
        }
    }
}

/// Answers requests with what comes back for each question.
pub async fn serve(listener: TcpListener, questions: mpsc::Sender<oneshot::Sender<String>>) {
    let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(place) = places.clone().acquire_owned().await else { return };
        match listener.accept().await {
            Ok((stream, addr)) => {
                let questions = questions.clone();
                tokio::spawn(async move {
                    let result = timeout(TIMEOUT, answer(stream, questions)).await;
                    debug!(%addr, ?result, "served metrics");
                    drop(place);
                });
            }
            Err(error) => {
                warn!(%error, "accepting a connection for metrics failed");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn answer(
    mut stream: TcpStream,
    questions: mpsc::Sender<oneshot::Sender<String>>,
) -> std::io::Result<()> {
    let mut request = Vec::new();
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        if request.len() >= MAX_REQUEST || stream.read_buf(&mut request).await? == 0 {
            return Ok(());
        }
    }
    let line = request.split(|b| *b == b'\r').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let mut words = line.split(' ');
    let (method, target) = (words.next(), words.next().unwrap_or_default());
    let (status, body) = match (method, target.split('?').next()) {
        (Some("GET"), Some("/metrics")) => {
            let (question, page) = oneshot::channel();
            let _ = questions.send(question).await;
            let Ok(page) = page.await else { return Ok(()) };
            ("200 OK", page)
        }
        (Some("GET"), _) => ("404 Not Found", "See /metrics\n".into()),
        _ => ("405 Method Not Allowed", String::new()),
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(&[head.as_bytes(), body.as_bytes()].concat()).await?;
    stream.shutdown().await
}
