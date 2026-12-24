//! Nodes that use several network interfaces at the same time.
//!
//! For each interface other than the one its session uses, a node can attach a way. It gets
//! further addresses that lead there, so other nodes can choose on which interface their
//! packets arrive. Everything else belongs to the session: a way ends with it, and what is
//! sent there counts towards the same limits.

use aws_lc_rs::digest::{SHA256, digest};
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{FromRelay, MAX_WAYS};
use plymesh_proto::{RelayAddress, Time};

use super::{Core, IDLE_TIMEOUT};

pub struct Way {
    number: u8,
    pub remote: Remote,
    last_seen: Time,
    addresses: Vec<RelayAddress>,
}

/// A further address of a node.
#[derive(Clone, Copy)]
pub struct Extra {
    /// The one that it registered.
    pub base: RelayAddress,
    pub way: u8,
}

impl Core {
    /// Proves that a node receives packets at `remote`.
    fn token(&self, id: u64, remote: &Remote) -> u64 {
        let text = format!("{id} {remote}");
        let tag = digest(&SHA256, &[&self.secret[..], text.as_bytes()].concat());
        u64::from_be_bytes(tag.as_ref()[..8].try_into().expect("SHA-256 is 32 bytes"))
    }

    /// A node wants to be reached at `remote`, too, where this message came from.
    pub(super) fn on_attach(
        &mut self,
        id: u64,
        remote: Remote,
        (number, base): (u8, RelayAddress),
        token: u64,
        now: Time,
    ) {
        let Some(c) = self.clients.get(&id) else { return };
        let Some(r) = self.registrations.get(&base).filter(|r| r.client == id) else { return };
        // A connection would end if the session left it.
        if !(1..=MAX_WAYS).contains(&number) || !remote.is_udp() {
            return;
        }
        let extra = self.key.extra_relay_address(r.group.scope(), &c.node, number);
        let is_taken = |e: &Extra| (e.base, e.way) != (base, number);
        if self.registrations.contains_key(&extra) || self.extras.get(&extra).is_some_and(is_taken)
        {
            return;
        }
        if !c.ways.iter().any(|w| w.number == number && w.remote == remote) {
            let expected = self.token(id, &remote);
            if token != expected {
                let challenge = FromRelay::Challenge { way: number, token: expected };
                return self.send_to(id, remote, &challenge, now);
            }
            self.vacate(&remote, id, now);
            self.remotes.insert(remote, id);
            let Some(c) = self.clients.get_mut(&id) else { return };
            match c.ways.iter_mut().find(|w| w.number == number) {
                Some(w) => {
                    let old = std::mem::replace(&mut w.remote, remote);
                    self.release(id, &old);
                }
                None => {
                    let addresses = Vec::new();
                    c.ways.push(Way { number, remote, last_seen: now, addresses });
                }
            }
        }
        let Some(c) = self.clients.get_mut(&id) else { return };
        let Some(w) = c.ways.iter_mut().find(|w| w.number == number) else { return };
        w.last_seen = now;
        if !w.addresses.contains(&extra) {
            w.addresses.push(extra);
            self.extras.insert(extra, Extra { base, way: number });
        }
        self.send_to(id, remote, &FromRelay::Attached { way: number, address: base, extra }, now);
    }

    pub(super) fn detach(&mut self, id: u64, number: u8) {
        self.retain_ways(id, |w| w.number != number, |_| true);
    }

    /// A registration has ended, and with it all further addresses.
    pub(super) fn detach_address(&mut self, id: u64, base: RelayAddress) {
        self.retain_ways(id, |_| true, |e| e.base != base);
    }

    pub(super) fn detach_silent(&mut self, id: u64, now: Time) {
        self.retain_ways(id, |w| now < w.last_seen + IDLE_TIMEOUT, |_| true);
    }

    fn retain_ways(
        &mut self,
        id: u64,
        way: impl Fn(&Way) -> bool,
        address: impl Fn(&Extra) -> bool,
    ) {
        let Some(c) = self.clients.get_mut(&id) else { return };
        let mut gone = Vec::new();
        let extras = &mut self.extras;
        c.ways.retain_mut(|w| {
            let stays = way(w);
            w.addresses.retain(|a| {
                let stays = stays && extras.get(a).is_some_and(&address);
                if !stays {
                    extras.remove(a);
                }
                stays
            });
            let stays = !w.addresses.is_empty();
            if !stays {
                gone.push(w.remote);
            }
            stays
        });
        for remote in gone {
            self.release(id, &remote);
        }
    }

    /// A client does not use a network address any more, at least not for the reason it did.
    pub(super) fn release(&mut self, id: u64, remote: &Remote) {
        let uses = self.clients.get(&id).is_some_and(|c| {
            c.remote == *remote
                || c.previous == Some(*remote)
                || c.ways.iter().any(|w| w.remote == *remote)
        });
        if !uses && self.remotes.get(remote) == Some(&id) {
            self.remotes.remove(remote);
        }
    }

    /// Someone else has proven to have this network address, so other clients do not.
    pub(super) fn vacate(&mut self, remote: &Remote, id: u64, now: Time) {
        let Some(other) = self.remotes.get(remote).copied().filter(|o| *o != id) else { return };
        if self.clients.get(&other).is_some_and(|c| c.remote == *remote) {
            return self.remove(other, None, now);
        }
        if let Some(c) = self.clients.get_mut(&other) {
            c.previous.take_if(|r| r == remote);
        }
        self.retain_ways(other, |w| w.remote != *remote, |_| true);
        self.remotes.remove(remote);
    }

    /// The client that has an address, the registration, and the network address to use.
    pub(super) fn find(&self, address: &RelayAddress) -> Option<(RelayAddress, Remote)> {
        let extra = self.extras.get(address);
        let base = extra.map_or(*address, |e| e.base);
        let c = self.clients.get(&self.registrations.get(&base)?.client)?;
        let remote = match extra {
            Some(e) => c.ways.iter().find(|w| w.number == e.way)?.remote,
            None => c.remote,
        };
        Some((base, remote))
    }
}
