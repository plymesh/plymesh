//! Tells monitoring programs how much the relay is used, in the text format of Prometheus.
//!
//! Neither nodes nor their addresses are mentioned, only networks and groups.

use std::fmt::{Display, Write};
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::Time;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};

use crate::core::{Core, Count, LinkState};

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
        // Names from a service can have any characters except for control characters.
        let escape = |v: &dyn Display| v.to_string().replace('\\', "\\\\").replace('"', "\\\"");
        let labels: Vec<_> =
            labels.iter().map(|(k, v)| format!("{k}=\"{}\"", escape(*v))).collect();
        let labels = if labels.is_empty() { String::new() } else { labels.join(",") };
        let (open, close) = if labels.is_empty() { ("", "") } else { ("{", "}") };
        let _ = writeln!(self.0, "plymesh_relay_{name}{open}{labels}{close} {value}");
    }

    fn single(&mut self, name: &str, kind: &str, help: &str, value: impl Display) {
        self.describe(name, kind, help);
        self.value(name, &[], value);
    }
}

pub fn render(core: &Core, transport: &Transport, now: Time) -> String {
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

    let name = |group| match core.name_of(&group) {
        Some(name) => format!("callback/{name}"),
        None => group.to_string(),
    };
    let groups = core.usage().into_iter().map(|(g, limits, n, usage)| (name(g), limits, n, usage));
    let mut groups: Vec<_> = groups.collect();
    groups.sort_by(|a, b| a.0.cmp(&b.0));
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
    mesh(core, p, now);
    page.0
}

/// Connections to other relays.
fn peers(core: &Core, p: &mut Page) {
    let peers = core.peers();
    if peers.is_empty() {
        return;
    }
    p.describe("peer_up", "gauge", "Whether packets can get to the other relay.");
    for peer in &peers {
        p.value("peer_up", &[("peer", &peer.name)], u8::from(peer.is_up));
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

/// Relays that pass on packets for each other.
fn mesh(core: &Core, p: &mut Page, now: Time) {
    if let Some(transit) = core.transit() {
        let help = "Relays that packets for the other relay pass on their way.";
        p.describe("peer_route", "gauge", help);
        for peer in core.peers() {
            if let Some(between) = &peer.between {
                let labels: [(&str, &dyn Display); 2] =
                    [("peer", &peer.name), ("through", &between.join(","))];
                p.value("peer_route", &labels, between.len());
            }
        }
        let help = "What this relay passes on between others at most, or 0 for no limit.";
        p.single("transit_limit_bytes_per_second", "gauge", help, transit.rate);
        let parts: [Part; 2] = [("packets", |c| c.packets), ("bytes", |c| c.bytes)];
        for (unit, of) in parts {
            let name = format!("transit_{unit}_total");
            p.single(&name, "counter", "Passed on between other relays.", of(&transit.passed));
            let name = format!("transit_over_limit_{unit}_total");
            let help = "Dropped between other relays because of a limit.";
            p.single(&name, "counter", help, of(&transit.over_limit));
        }
    }
    let Some(c) = core.controller() else { return };
    let name = |i: usize| c.relays()[i].name.as_str();
    p.describe("mesh_relay_up", "gauge", "Whether the relay reports to this controller.");
    for (relay, is_up) in c.seen(now) {
        p.value("mesh_relay_up", &[("relay", &relay.name)], u8::from(is_up));
    }
    let links = c.links(now);
    let mut values = |metric: &str, help: &str, of: &dyn Fn(&LinkState) -> Option<f64>| {
        p.describe(metric, "gauge", help);
        for l in &links {
            let labels: [(&str, &dyn Display); 2] =
                [("from", &name(l.between.0)), ("to", &name(l.between.1))];
            of(l).into_iter().for_each(|value| p.value(metric, &labels, value));
        }
    };
    let help = "Whether the two relays are connected.";
    values("mesh_link_up", help, &|l| Some(f64::from(u8::from(l.is_up))));
    let help = "Time for an answer between the two relays.";
    values("mesh_link_round_trip_seconds", help, &|l| Some(f64::from(l.quality?.micros) / 1e6));
    let help = "Part of the packets that get lost on the way there and back.";
    values("mesh_link_loss_ratio", help, &|l| Some(f64::from(l.quality?.loss) / 1e4));
    let help = "Relays between the two. The first route is used, the second one if that fails.";
    p.describe("mesh_route", "gauge", help);
    for ((from, to), routes) in c.routes() {
        for (between, kind) in routes.iter().zip(["main", "backup"]) {
            let through = between.iter().map(|i| name(*i)).collect::<Vec<_>>().join(",");
            let labels: [(&str, &dyn Display); 4] =
                [("from", &name(from)), ("to", &name(to)), ("kind", &kind), ("through", &through)];
            p.value("mesh_route", &labels, between.len());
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
