//! A minimal node for testing the relay, without I/O or a clock.
#![allow(dead_code)]

use std::sync::Arc;

use plymesh_proto::attempt::Attempt;
use plymesh_proto::control::{
    Access, Document, FromRelay, RELAY_PROTOCOL, Refusal, ToRelay, feature, split,
};
use plymesh_proto::handshake::{Config, Purpose};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::issuer::{IssuerKey, Permit};
use plymesh_proto::session::{Event, PathId, Session, destination};
use plymesh_proto::{RelayAddress, Relayed, Time};

pub const NOW: u64 = 1_800_000_000;
pub const TOKEN: &[u8] = b"0123456789abcdef";

pub fn key() -> Arc<SecretKey> {
    Arc::new(SecretKey::generate().unwrap())
}

/// Valid from an hour before to an hour after [`NOW`].
pub fn unsigned(node: NodeId, serial: u64) -> Permit {
    Permit::new(node, serial, NOW - 3600, NOW + 3600)
}

pub fn permit(issuer: &IssuerKey, node: NodeId) -> Vec<u8> {
    issuer.permit(&unsigned(node, 1)).unwrap()
}

pub struct Client {
    pub key: Arc<SecretKey>,
    pub attempt: Attempt,
    pub session: Option<(Session, PathId)>,
    pub messages: Vec<FromRelay>,
    pub relayed: Vec<(RelayAddress, Vec<u8>)>,
    pub closed: Option<u16>,
    pub outgoing: Vec<Vec<u8>>,
    requests: u32,
}

impl Client {
    /// Like the first version, without any features.
    pub fn new(key: Arc<SecretKey>, relay: NodeId, now: Time) -> Self {
        Self::with_features(key, relay, &[], now)
    }

    pub fn with_features(key: Arc<SecretKey>, relay: NodeId, features: &[u8], now: Time) -> Self {
        let config = Config::new(key.clone(), Purpose::Relay, RELAY_PROTOCOL).unwrap();
        let config = config.with_params(&feature::encode(features)).unwrap();
        Self {
            key,
            attempt: Attempt::connect(config, relay, now).unwrap(),
            session: None,
            messages: Vec::new(),
            relayed: Vec::new(),
            closed: None,
            outgoing: Vec::new(),
            requests: 0,
        }
    }

    pub fn node(&self) -> NodeId {
        self.key.node_id()
    }

    pub fn seal(&mut self, msg: &ToRelay, now: Time) -> Vec<u8> {
        let (session, path) = self.session.as_mut().expect("not connected");
        session.seal(*path, &msg.encode().unwrap(), now).unwrap()
    }

    pub fn send(&mut self, msg: &ToRelay, now: Time) {
        let packet = self.seal(msg, now);
        self.outgoing.push(packet);
    }

    pub fn request(&mut self) -> u32 {
        self.requests += 1;
        self.requests
    }

    pub fn register(&mut self, access: Access, now: Time) -> u32 {
        let request = self.request();
        self.send(&ToRelay::Register { request, access }, now);
        request
    }

    pub fn upload(&mut self, document: Document, data: &[u8], now: Time) -> u32 {
        let request = self.request();
        for part in split(request, document, data).unwrap() {
            self.send(&part, now);
        }
        request
    }

    /// Wants guests, or no more of them.
    pub fn host(&mut self, address: RelayAddress, on: bool, now: Time) -> u32 {
        let request = self.request();
        self.send(&ToRelay::Host { request, address, on }, now);
        request
    }

    pub fn relay(&mut self, from: RelayAddress, to: RelayAddress, packet: &[u8]) {
        let relayed = Relayed { destination: to, source: from, packet };
        self.outgoing.push(relayed.encode().unwrap());
    }

    pub fn receive(&mut self, packet: &[u8], now: Time) {
        if let Ok(r) = Relayed::decode(packet) {
            return self.relayed.push((r.source, r.packet.to_vec()));
        }
        if destination(packet).is_none() {
            if let Some((s, _)) = &mut self.session
                && s.on_reset(packet)
            {
                self.session = None;
            } else if let Some(e) = self.attempt.receive(packet, now).unwrap() {
                let mut session = e.session;
                let path = session.open_path().unwrap();
                self.session = Some((session, path));
            }
            return;
        }
        let Some((s, _)) = &mut self.session else { return };
        match s.open(packet, now).map(|r| r.event) {
            Ok(Event::Data(data)) => {
                let msg = FromRelay::decode(&data).unwrap().unwrap();
                if let FromRelay::Ping { nonce, .. } = msg {
                    self.send(&ToRelay::Pong { nonce }, now);
                }
                self.messages.push(msg);
            }
            Ok(Event::Closed(code)) => self.closed = Some(code),
            _ => {}
        }
    }

    pub fn poll(&mut self, now: Time) -> Vec<Vec<u8>> {
        let mut out = std::mem::take(&mut self.outgoing);
        out.extend(std::iter::from_fn(|| self.attempt.poll(now)));
        if let Some((s, path)) = &mut self.session {
            out.extend(std::iter::from_fn(|| s.poll(*path, now).unwrap()));
        }
        out
    }

    /// The answer to a request, if there was one.
    pub fn answer(&self, wanted: u32) -> Option<&FromRelay> {
        self.messages.iter().rev().find(|m| match m {
            FromRelay::Registered { request, .. }
            | FromRelay::Found { request, .. }
            | FromRelay::Refused { request, .. }
            | FromRelay::Accepted { request } => *request == wanted,
            _ => false,
        })
    }

    pub fn registered(&self, request: u32) -> Option<RelayAddress> {
        match self.answer(request) {
            Some(FromRelay::Registered { address, .. }) => Some(*address),
            _ => None,
        }
    }

    pub fn refused(&self, request: u32) -> Option<Refusal> {
        match self.answer(request) {
            Some(FromRelay::Refused { reason, .. }) => Some(*reason),
            _ => None,
        }
    }
}
