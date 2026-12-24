//! Using several network interfaces with one relay at the same time.
//!
//! The session uses one of them. For each of the others, the relay gives this node further
//! addresses that lead there, so connections have paths over every interface. If the session
//! has to move to one of these, the further addresses are not needed there any more.

use std::time::Duration;

use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{MAX_WAYS, ToRelay};
use plymesh_proto::{RelayAddress, Time};

use super::{Change, MAX_PINGS, Online, PING_AGAIN, PING_INTERVAL, RESEND, Relay, State};
use crate::nics::Nics;

/// How long the addresses of a way stay when the session has moved there, so that connections
/// can change to the usual ones without an interruption.
const OVERLAP: Duration = Duration::from_secs(5);

/// An interface with addresses of its own.
pub(super) struct Extra {
    number: u8,
    remote: Remote,
    /// Shows the relay that packets arrive here.
    token: u64,
    /// Those that lead here, each with the registered one it belongs to.
    addresses: Vec<(RelayAddress, RelayAddress)>,
    /// When to ask for them (again).
    due: Time,
    /// Without an answer.
    tries: u32,
    /// The session uses this way itself.
    until: Option<Time>,
}

/// An address of this node at a relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub local: RelayAddress,
    /// The registered one if this is a further one.
    pub base: Option<RelayAddress>,
    /// Where packets from there have to be sent.
    pub link: Remote,
}

impl Online {
    /// The way over which packets from this address go. The relay accepts others, too, but
    /// paths differ in what happens to packets on the way.
    pub(super) fn link_of(&self, local: RelayAddress) -> Remote {
        let leads_here = |e: &&Extra| e.addresses.iter().any(|(_, extra)| *extra == local);
        self.extras.iter().find(leads_here).map_or(self.remote, |e| e.remote)
    }

    /// Uses the interfaces that lead to the relay, which was heard from now.
    pub(super) fn add_extras(&mut self, nics: &Nics, now: Time) {
        // While the session is moving, the relay does not know where it will be.
        if !self.knows_ways || !self.announced || self.moving || !self.remote.is_udp() {
            return;
        }
        let own = nics.interface_of(&self.remote);
        for w in &self.others {
            let works = w.pings == 0 && w.observed.is_some();
            if !works {
                continue;
            }
            if let Some(e) = self.extras.iter_mut().find(|e| e.remote == w.remote) {
                // It did not work, but does so again.
                if e.tries > MAX_PINGS {
                    e.due = now;
                }
                continue;
            }
            // The system may have chosen the same one for the usual socket.
            if own.is_some() && nics.interface_of(&w.remote) == own {
                continue;
            }
            let is_unused = |n: &u8| self.extras.iter().all(|e| e.number != *n);
            let Some(number) = (1..=MAX_WAYS).find(is_unused) else { return };
            self.extras.push(Extra {
                number,
                remote: w.remote,
                token: 0,
                addresses: Vec::new(),
                due: now,
                tries: 0,
                until: None,
            });
        }
    }
}

impl Relay {
    /// All addresses of this node there, if it is connected.
    pub fn addresses(&self) -> Vec<Address> {
        let State::Online(o) = &self.state else { return Vec::new() };
        let own = self.registrations.iter().filter_map(|r| r.address);
        let own = own.map(|local| Address { local, base: None, link: o.remote });
        let extras = o.extras.iter().flat_map(|e| {
            let address = |(base, local): &(_, _)| Address {
                local: *local,
                base: Some(*base),
                link: e.remote,
            };
            e.addresses.iter().map(address)
        });
        own.chain(extras).collect()
    }

    /// Asks for addresses, and gives them back when they are not needed.
    pub(super) fn update_extras(&mut self, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        if o.extras.is_empty() {
            return;
        }
        let mut messages = Vec::new();
        let mut has_changed = false;
        o.extras.retain_mut(|e| {
            e.until = match e.remote == o.remote {
                true => e.until.or(Some(now + OVERLAP)),
                false => None,
            };
            let is_gone = !self.nics.has_socket_of(&e.remote);
            let stays = !is_gone && e.until.is_none_or(|at| now < at);
            if !stays {
                has_changed |= !e.addresses.is_empty();
                messages.push((o.remote, ToRelay::Detach { way: e.number }));
            }
            stays
        });
        let own: Vec<_> = self.registrations.iter().filter_map(|r| r.address).collect();
        for e in o.extras.iter_mut().filter(|e| e.until.is_none() && now >= e.due) {
            if e.tries == MAX_PINGS {
                has_changed |= !e.addresses.is_empty();
                e.addresses.clear();
            }
            e.due = now + if e.tries < MAX_PINGS { RESEND * (1 << e.tries) } else { PING_INTERVAL };
            e.tries = (e.tries + 1).min(MAX_PINGS + 1);
            let attach =
                |a: &RelayAddress| ToRelay::Attach { way: e.number, address: *a, token: e.token };
            messages.extend(own.iter().map(|a| (e.remote, attach(a))));
        }
        if has_changed {
            self.changes.push_back(Change::Addresses);
        }
        messages.iter().for_each(|(to, m)| self.send_to(*to, m, now));
    }

    pub(super) fn on_challenge(&mut self, from: Remote, number: u8, token: u64, now: Time) {
        let State::Online(o) = &mut self.state else { return };
        let is_meant = |e: &&mut Extra| e.number == number && e.remote == from;
        // The same again would not help.
        if let Some(e) = o.extras.iter_mut().find(is_meant).filter(|e| e.token != token) {
            (e.token, e.due) = (token, now);
        }
    }

    pub(super) fn on_attached(
        &mut self,
        from: Remote,
        number: u8,
        (base, extra): (RelayAddress, RelayAddress),
        now: Time,
    ) {
        let own: Vec<_> = self.registrations.iter().filter_map(|r| r.address).collect();
        let State::Online(o) = &mut self.state else { return };
        let is_meant = |e: &&mut Extra| e.number == number && e.remote == from;
        let Some(e) = o.extras.iter_mut().find(is_meant) else { return };
        if !own.contains(&base) {
            return;
        }
        if !e.addresses.contains(&(base, extra)) {
            e.addresses.retain(|(b, _)| *b != base);
            e.addresses.push((base, extra));
            self.changes.push_back(Change::Addresses);
        }
        if own.iter().all(|a| e.addresses.iter().any(|(b, _)| b == a)) {
            (e.tries, e.due) = (0, now + PING_INTERVAL);
        }
    }

    /// Another address was registered, or one is gone.
    pub(super) fn on_registrations_changed(&mut self, now: Time) {
        let own: Vec<_> = self.registrations.iter().filter_map(|r| r.address).collect();
        let State::Online(o) = &mut self.state else { return };
        for e in &mut o.extras {
            e.addresses.retain(|(base, _)| own.contains(base));
            e.due = now;
        }
        self.changes.push_back(Change::Addresses);
    }
}

impl Online {
    pub(super) fn has_extra(&self, address: RelayAddress) -> bool {
        self.extras.iter().flat_map(|e| &e.addresses).any(|(_, extra)| *extra == address)
    }

    /// Makes sure that the ways still work.
    pub(super) fn check_extras(&mut self, now: Time) {
        for e in self.extras.iter_mut().filter(|e| e.tries == 0) {
            e.due = e.due.min(now.max(e.due.saturating_sub(PING_INTERVAL) + PING_AGAIN));
        }
    }

    pub(super) fn extras_due(&self) -> Option<Time> {
        self.extras.iter().map(|e| e.until.unwrap_or(e.due)).min()
    }
}
