//! One network that this node belongs to, with its files. Nothing here talks to others.
//!
//! The directory of a network contains what the network key has signed (`certificate`, `permit`,
//! `roster`, `revocations`), and what this node knows beyond that (`network.json`).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use plymesh::proto::Error;
use plymesh::proto::issuer::{Invalid, Permit, RevocationList, claimed_issuer};
use plymesh::{Access, NodeId, RelayAddr};
use plymesh_client_commands::Code;
use plymesh_client_commands::message::wrong;
use plymesh_network::{
    Entry, MAX_SUBNETS, Member, NetworkId, NetworkRelay, Papers, Roster, Subnet, range,
};
use plymesh_system::files::{create_private, error, write};
use serde::{Deserialize, Serialize};

pub const NETWORK_FILE: &str = "network.json";
const CERTIFICATE_FILE: &str = "certificate";
const PERMIT_FILE: &str = "permit";
const ROSTER_FILE: &str = "roster";
const REVOCATIONS_FILE: &str = "revocations";

#[derive(Default, Clone, Serialize, Deserialize)]
struct Saved {
    /// On this computer, where another network may have the name that everybody else uses.
    name: String,
    id: String,
    /// Where others could be reached without a relay.
    #[serde(default)]
    addresses: BTreeMap<String, Vec<SocketAddr>>,
    /// Subnets that others may use through this computer, if somebody agrees.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    offered: Vec<String>,
    /// Those that this computer uses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    used: Vec<Used>,
    /// This computer takes no part at the moment.
    #[serde(default)]
    is_paused: bool,
    /// Others cannot connect to this computer, whatever the configuration says.
    #[serde(default)]
    denies_incoming: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Used {
    subnet: String,
    /// Through this member.
    node: String,
}

/// What a new member gets.
#[derive(Default)]
pub struct Admitted {
    pub papers: Papers,
    pub roster: Vec<u8>,
    pub revocations: Vec<u8>,
    /// Of the program that manages the network.
    pub addresses: Vec<SocketAddr>,
    /// The user does not want others to connect to this computer.
    pub deny_incoming: bool,
}

pub struct Network {
    directory: PathBuf,
    own: NodeId,
    pub id: NetworkId,
    pub papers: Papers,
    /// What the certificate says.
    pub member: Member,
    pub roster: Roster,
    pub signed_roster: Vec<u8>,
    revocations: RevocationList,
    pub signed_revocations: Vec<u8>,
    saved: Saved,
    /// Its relays are still necessary for saying goodbye.
    pub is_leaving: bool,
}

fn failed(e: Error) -> io::Error {
    io::Error::other(e)
}

fn address(relay: &NetworkRelay) -> RelayAddr {
    let mut addr = RelayAddr::new(relay.node, "");
    addr.hosts.clone_from(&relay.hosts);
    addr
}

impl Network {
    // Files

    pub fn load(directory: &Path, own: NodeId) -> io::Result<Self> {
        let read = |file: &str| {
            let path = directory.join(file);
            fs::read(&path).map_err(|e| error(&path, &e))
        };
        let optional = |file: &str| match read(file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            other => other.map(Some),
        };
        let saved: Saved = serde_json::from_slice(&read(NETWORK_FILE)?)?;
        let id: NetworkId = saved.id.parse().map_err(failed)?;
        let papers = Papers { certificate: read(CERTIFICATE_FILE)?, permit: read(PERMIT_FILE)? };
        // Whether it is valid now is not important here, because it can be renewed.
        let member = Member::open(&papers.certificate, &id, &own).map_err(failed)?;
        let signed_roster = read(ROSTER_FILE)?;
        let roster = Roster::verify(&signed_roster, &id).map_err(failed)?;
        let signed_revocations = optional(REVOCATIONS_FILE)?.unwrap_or_default();
        let revocations = read_revocations(&signed_revocations, &id).map_err(failed)?;
        let directory = directory.to_owned();
        Ok(Self {
            directory,
            own,
            id,
            papers,
            member,
            roster,
            signed_roster,
            revocations,
            signed_revocations,
            saved,
            is_leaving: false,
        })
    }

    fn save(&self, file: &str, data: &[u8]) -> io::Result<()> {
        write(&self.directory.join(file), data)
    }

    fn save_own(&self) -> io::Result<()> {
        self.save(NETWORK_FILE, &serde_json::to_vec_pretty(&self.saved)?)
    }

    /// The certificate is the last, because its number tells whether there is something newer.
    fn save_papers(&self, papers: &Papers) -> io::Result<()> {
        self.save(PERMIT_FILE, &papers.permit)?;
        self.save(CERTIFICATE_FILE, &papers.certificate)
    }

    fn save_all(&self) -> io::Result<()> {
        create_private(&self.directory)?;
        self.save_papers(&self.papers)?;
        self.save(ROSTER_FILE, &self.signed_roster)?;
        if !self.signed_revocations.is_empty() {
            self.save(REVOCATIONS_FILE, &self.signed_revocations)?;
        }
        // The last, because without it there is no network.
        self.save_own()
    }

    /// Forgets the network.
    pub fn delete(self) -> io::Result<()> {
        // In this order, so that a failure does not leave half of a network.
        let signed = [CERTIFICATE_FILE, PERMIT_FILE, ROSTER_FILE, REVOCATIONS_FILE];
        for file in [NETWORK_FILE].into_iter().chain(signed) {
            match fs::remove_file(self.directory.join(file)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        fs::remove_dir(&self.directory)
    }

    /// With what the program that manages the network, `control`, has sent. `name` chooses one for
    /// this computer. `known` is what was there before if this is not the first time.
    pub fn join(
        parent: &Path,
        own: NodeId,
        control: NodeId,
        admitted: Admitted,
        known: Option<&Self>,
        name: impl FnOnce(&Roster) -> String,
        now: u64,
    ) -> io::Result<Self> {
        let Admitted {
            papers,
            roster: signed_roster,
            revocations: signed_revocations,
            addresses,
            deny_incoming,
        } = admitted;
        // It is the network of whoever has made the code, and that was checked.
        let id = claimed_issuer(&papers.certificate).map_err(failed)?;
        let revocations = read_revocations(&signed_revocations, &id).map_err(failed)?;
        let list = Some(&revocations);
        let member = Member::verify(&papers.certificate, &id, &own, list, now)
            .and_then(|m| Permit::verify(&papers.permit, &id, &own, list, now).map(|_| m));
        let member = member.map_err(|e| match e {
            Error::Certificate(Invalid::NotYetValid | Invalid::Expired) => {
                let text =
                    "the clocks of the two computers differ, set the wrong one and try again";
                wrong(Code::ClocksDiffer, &[], text)
            }
            e => failed(e),
        })?;
        let roster = Roster::verify(&signed_roster, &id).map_err(failed)?;
        if roster.control != control || roster.get(&own).is_none() {
            return Err(io::Error::other("the answer does not fit to the code"));
        }
        range::check(&roster, &id).map_err(failed)?;
        let mut saved = known.filter(|k| k.id == id).map(|k| k.saved.clone()).unwrap_or_default();
        (saved.name, saved.id) = (name(&roster), id.to_string());
        saved.addresses.insert(control.to_string(), addresses);
        saved.is_paused = false;
        saved.denies_incoming |= deny_incoming;
        let this = Self {
            directory: parent.join(id.to_string()),
            own,
            id,
            papers,
            member,
            roster,
            signed_roster,
            revocations,
            signed_revocations,
            saved,
            is_leaving: false,
        };
        this.save_all()?;
        Ok(this)
    }

    // What members know

    pub fn name(&self) -> &str {
        &self.saved.name
    }

    pub fn own(&self) -> NodeId {
        self.own
    }

    /// Whether this node has been removed.
    pub fn is_removed(&self) -> bool {
        self.revocations.covers(&self.own, self.member.serial)
    }

    pub fn is_paused(&self) -> bool {
        self.saved.is_paused
    }

    /// Whether this node takes part in the network.
    pub fn is_active(&self) -> bool {
        !self.is_removed() && !self.is_paused()
    }

    pub fn denies_incoming(&self) -> bool {
        self.saved.denies_incoming
    }

    pub fn pause(&mut self, is_paused: bool) -> io::Result<()> {
        self.saved.is_paused = is_paused;
        self.save_own()
    }

    pub fn deny_incoming(&mut self, is_denied: bool) -> io::Result<()> {
        self.saved.denies_incoming = is_denied;
        self.save_own()
    }

    /// Other members that this node may talk to.
    pub fn others(&self) -> impl Iterator<Item = &Entry> {
        let is_active = self.is_active();
        self.roster.members.iter().filter(move |e| e.node != self.own && is_active)
    }

    pub fn sequences(&self) -> [u64; 2] {
        [self.roster.sequence, self.revocations.sequence]
    }

    /// The signed roster and the signed list of those who were removed.
    pub fn signed(&self) -> [&[u8]; 2] {
        [&self.signed_roster, &self.signed_revocations]
    }

    /// Checks the certificate of another node.
    pub fn check(&self, node: &NodeId, certificate: &[u8], now: u64) -> Result<Member, Error> {
        Member::verify(certificate, &self.id, node, Some(&self.revocations), now)
    }

    /// Returns whether the roster is newer than the one that was known.
    pub fn on_roster(&mut self, signed: &[u8]) -> io::Result<bool> {
        let new = Roster::verify(signed, &self.id).map_err(failed)?;
        if new.sequence <= self.roster.sequence {
            return Ok(false);
        }
        range::check(&new, &self.id).map_err(failed)?;
        if new.range != self.roster.range {
            return Err(io::Error::other("the range of a network cannot change"));
        }
        self.save(ROSTER_FILE, signed)?;
        (self.roster, self.signed_roster) = (new, signed.to_vec());
        Ok(true)
    }

    pub fn on_revocations(&mut self, signed: &[u8]) -> io::Result<bool> {
        let new = RevocationList::verify(signed, &self.id).map_err(failed)?;
        if new.sequence <= self.revocations.sequence {
            return Ok(false);
        }
        self.save(REVOCATIONS_FILE, signed)?;
        (self.revocations, self.signed_revocations) = (new, signed.to_vec());
        Ok(true)
    }

    /// A new certificate for this node.
    pub fn on_renewed(&mut self, papers: Papers, now: u64) -> io::Result<bool> {
        let (list, id, own) = (Some(&self.revocations), &self.id, &self.own);
        let new = Member::verify(&papers.certificate, id, own, list, now).map_err(failed)?;
        Permit::verify(&papers.permit, id, own, list, now).map_err(failed)?;
        if new.serial <= self.member.serial {
            return Ok(false);
        }
        self.save_papers(&papers)?;
        (self.member, self.papers) = (new, papers);
        Ok(true)
    }

    /// Where a member, or the program that manages the network, was the last time.
    pub fn addresses(&self, node: &NodeId) -> &[SocketAddr] {
        self.saved.addresses.get(&node.to_string()).map_or(&[], Vec::as_slice)
    }

    /// Returns whether they were not known.
    pub fn set_addresses(&mut self, node: &NodeId, addresses: &[SocketAddr]) -> io::Result<bool> {
        let roster = &self.roster;
        let is_known = |n: &NodeId| *n == roster.control || roster.get(n).is_some();
        if self.addresses(node) == addresses || !is_known(node) {
            return Ok(false);
        }
        self.saved.addresses.insert(node.to_string(), addresses.to_vec());
        self.saved.addresses.retain(|n, _| n.parse().is_ok_and(|n| is_known(&n)));
        self.save_own()?;
        Ok(true)
    }

    /// Those that all members use.
    pub fn relays(&self) -> impl Iterator<Item = RelayAddr> {
        self.roster.relays.iter().map(address)
    }

    /// The same with the reason why this node may use them.
    pub fn accesses(&self) -> impl Iterator<Item = (RelayAddr, Access)> {
        self.roster.relays.iter().map(|r| {
            let access = match &r.token {
                Some(token) => Access::Token(token.clone()),
                None => Access::Permit(self.papers.permit.clone()),
            };
            (address(r), access)
        })
    }

    /// Who may not use relays any more that accept permits.
    pub fn revocation_list(&self) -> Option<&[u8]> {
        (!self.signed_revocations.is_empty()).then_some(&self.signed_revocations)
    }

    // Subnets

    /// What this computer wants to let others use.
    pub fn offered(&self) -> Vec<Subnet> {
        self.saved.offered.iter().filter_map(|s| s.parse().ok()).collect()
    }

    /// Those that a member lets others use, and somebody has agreed to.
    pub fn subnets_of(&self, node: &NodeId) -> &[Subnet] {
        self.roster.get(node).map_or(&[], |e| &e.subnets)
    }

    /// Those that this computer passes on.
    pub fn passed_on(&self) -> Vec<Subnet> {
        let agreed = self.subnets_of(&self.own);
        self.offered().into_iter().filter(|s| agreed.contains(s)).collect()
    }

    /// Those of others that this computer wants to use.
    pub fn used(&self) -> impl Iterator<Item = (Subnet, NodeId)> {
        let all = self.saved.used.iter();
        all.filter_map(|u| Some((u.subnet.parse().ok()?, u.node.parse().ok()?)))
    }

    /// Lets others use a network of this computer, or not any more.
    pub fn offer(&mut self, subnet: Subnet, is_offered: bool) -> io::Result<()> {
        let name = subnet.to_string();
        let is_there = self.saved.offered.contains(&name);
        if !is_offered && !is_there {
            let text = format!("this computer does not offer {subnet}");
            return Err(wrong(Code::NotOffered, &[("subnet", &name)], text));
        }
        if is_offered && !is_there {
            if self.roster.range.includes(&subnet) {
                let text = format!("{subnet} is a part of the network itself");
                return Err(wrong(Code::PartOfNetwork, &[("subnet", &name)], text));
            }
            if self.saved.offered.len() >= MAX_SUBNETS {
                let text = format!("a computer can offer up to {MAX_SUBNETS} subnets");
                let max = MAX_SUBNETS.to_string();
                return Err(wrong(Code::TooManySubnets, &[("max", &max)], text));
            }
        }
        self.saved.offered.retain(|s| *s != name);
        if is_offered {
            self.saved.offered.push(name);
        }
        self.save_own()
    }

    /// Uses a subnet of a member, or not any more. If several have the same, the user has to
    /// choose one.
    pub fn use_subnet(
        &mut self,
        subnet: Subnet,
        through: Option<NodeId>,
        is_used: bool,
    ) -> io::Result<()> {
        let text = subnet.to_string();
        if !is_used {
            let before = self.saved.used.len();
            self.saved.used.retain(|u| u.subnet != text);
            let is_gone = self.saved.used.len() < before;
            return if is_gone {
                self.save_own()
            } else {
                let message = format!("this computer does not use {subnet}");
                Err(wrong(Code::NotUsed, &[("subnet", &text)], message))
            };
        }
        // Also during a pause.
        let others = self.roster.members.iter().filter(|e| e.node != self.own);
        let others = others.filter(|_| !self.is_removed());
        let mut all: Vec<_> = others.filter(|e| e.subnets.contains(&subnet)).collect();
        if let Some(node) = through {
            all.retain(|e| e.node == node);
        }
        let node = match all[..] {
            [e] => e.node,
            [] if self.offered().contains(&subnet) => {
                let message = format!("this computer offers {subnet} itself");
                return Err(wrong(Code::OffersItself, &[("subnet", &text)], message));
            }
            [] => {
                let message = format!("nobody offers {subnet}, see \"network route list\"");
                return Err(wrong(Code::NobodyOffers, &[("subnet", &text)], message));
            }
            _ => {
                let names: Vec<_> = all.iter().map(|e| e.name.as_str()).collect();
                let names = names.join(", ");
                let message = format!("{names} offer {subnet}, choose one with --through");
                let args = [("subnet", &*text), ("members", &*names)];
                return Err(wrong(Code::SeveralOffer, &args, message));
            }
        };
        self.saved.used.retain(|u| u.subnet != text);
        self.saved.used.push(Used { subnet: text, node: node.to_string() });
        self.save_own()
    }

    /// Whether this node accepts another one with this certificate, which was checked before.
    pub fn accepts(&self, member: &Member, now: u64) -> bool {
        let is_in = self.is_active() && self.roster.get(&member.node).is_some();
        let is_removed = self.revocations.covers(&member.node, member.serial);
        is_in && !is_removed && member.check_time(now).is_ok()
    }
}

fn read_revocations(signed: &[u8], id: &NetworkId) -> Result<RevocationList, Error> {
    match signed {
        [] => Ok(RevocationList::default()),
        signed => RevocationList::verify(signed, id),
    }
}

#[cfg(test)]
mod tests {
    use plymesh::SecretKey;
    use plymesh_network::NetworkKey;

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 3600;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let name = plymesh_system::files::new_secret().unwrap();
            Self(std::env::temp_dir().join(format!("plymesh-networks-{}", &name[..12])))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn node() -> NodeId {
        SecretKey::generate().unwrap().node_id()
    }

    /// The program that manages a network, as far as a member can see.
    struct Control {
        key: NetworkKey,
        node: NodeId,
        roster: Roster,
        revocations: RevocationList,
    }

    impl Control {
        fn new() -> Self {
            let (key, node) = (NetworkKey::generate().unwrap(), node());
            let roster = Roster::new(NOW, "home", node, "10.1.2.0/24".parse().unwrap());
            Self { key, node, roster, revocations: RevocationList::default() }
        }

        fn papers(&self, node: &NodeId, serial: u64) -> Papers {
            let until = serial + 100 * DAY;
            let mut member = Member::new(*node, serial, serial, until);
            member.addresses = self.roster.get(node).unwrap().addresses.clone();
            let permit = self.key.permit(&Permit::new(*node, serial, serial, until)).unwrap();
            Papers { certificate: member.sign(&self.key).unwrap(), permit }
        }

        fn admit(&mut self, node: NodeId) -> Admitted {
            let mut entry = Entry::new(node, format!("c{}", self.roster.members.len()));
            let host = 2 + self.roster.members.len();
            entry.addresses = vec![format!("10.1.2.{host}").parse().unwrap()];
            entry.addresses.push(range::ipv6(&self.key.id(), &node).into());
            self.roster.insert(entry);
            Admitted {
                papers: self.papers(&node, NOW),
                roster: self.signed_roster(),
                revocations: self.revoke(None),
                addresses: vec!["192.0.2.1:5".parse().unwrap()],
                deny_incoming: false,
            }
        }

        fn signed_roster(&mut self) -> Vec<u8> {
            self.roster.sequence += 1;
            self.roster.sign(&self.key).unwrap()
        }

        fn revoke(&mut self, node: Option<NodeId>) -> Vec<u8> {
            self.revocations.sequence += 1;
            self.revocations.revoked.extend(node.map(|n| (n, NOW)));
            self.key.revoke(&self.revocations).unwrap()
        }

        fn join(&mut self, dir: &TempDir, node: NodeId) -> Network {
            let admitted = self.admit(node);
            join(dir, node, self.node, admitted, NOW).unwrap()
        }
    }

    fn join(
        dir: &TempDir,
        own: NodeId,
        control: NodeId,
        admitted: Admitted,
        now: u64,
    ) -> io::Result<Network> {
        let name = |r: &Roster| r.name.clone();
        Network::join(&dir.0, own, control, admitted, None, name, now)
    }

    #[test]
    fn everything_is_there_after_a_restart() {
        let (dir, other) = (TempDir::new(), TempDir::new());
        let mut control = Control::new();
        let (own, b) = (node(), node());
        let mut network = control.join(&dir, own);
        let theirs = control.join(&other, b);
        assert!(network.on_roster(&theirs.signed_roster).unwrap());
        assert!(!network.on_roster(&theirs.signed_roster).unwrap());
        assert!(network.set_addresses(&b, &["192.0.2.1:6".parse().unwrap()]).unwrap());
        assert!(!network.set_addresses(&node(), &["192.0.2.1:7".parse().unwrap()]).unwrap());

        let mut network = Network::load(&network.directory, own).unwrap();
        assert_eq!((network.name(), network.others().count()), ("home", 1));
        assert_eq!((network.addresses(&b).len(), network.addresses(&control.node).len()), (1, 1));
        assert!(network.accepts(&theirs.member, NOW));
        assert!(network.check(&b, &theirs.papers.certificate, NOW).is_ok());

        // Somebody else was removed, and then this one.
        let list = control.revoke(Some(b));
        assert!(network.on_revocations(&list).unwrap() && !network.on_revocations(&list).unwrap());
        assert!(!network.accepts(&theirs.member, NOW) && !network.is_removed());
        assert!(network.on_revocations(&control.revoke(Some(own))).unwrap());
        let mut network = Network::load(&network.directory, own).unwrap();
        assert!(network.is_removed() && network.others().next().is_none());
        assert!(network.on_renewed(control.papers(&own, NOW), NOW).is_err());
        // The files are for another node.
        assert!(Network::load(&network.directory, b).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = network.directory.join(PERMIT_FILE);
            assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let path = network.directory.clone();
        network.delete().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn what_the_user_wants_is_saved() {
        let dir = TempDir::new();
        let mut control = Control::new();
        let (own, other) = (node(), node());
        let theirs = control.join(&TempDir::new(), other);
        let mut network = control.join(&dir, own);
        assert!(network.is_active() && !network.denies_incoming());
        network.pause(true).unwrap();
        network.deny_incoming(true).unwrap();
        let network = Network::load(&network.directory, own).unwrap();
        assert!(network.is_paused() && !network.is_active() && network.denies_incoming());
        assert!(network.others().next().is_none() && !network.accepts(&theirs.member, NOW));
        // Whoever joins again wants to take part, but not to be open suddenly.
        let name = |r: &Roster| r.name.clone();
        let admitted = control.admit(own);
        let known = Some(&network);
        let again = Network::join(&dir.0, own, control.node, admitted, known, name, NOW).unwrap();
        assert!(again.is_active() && again.denies_incoming());
        // As it was before there were these settings.
        let old = r#"{"name": "home", "id": "x"}"#;
        let saved: Saved = serde_json::from_str(old).unwrap();
        assert!(!saved.is_paused && !saved.denies_incoming);
    }

    #[test]
    fn new_papers_replace_old_ones() {
        let dir = TempDir::new();
        let mut control = Control::new();
        let own = node();
        let mut network = control.join(&dir, own);
        let (soon, late) = (NOW + 60 * DAY, NOW + 200 * DAY);
        let member = network.member.clone();
        assert!(network.accepts(&member, soon) && !network.accepts(&member, late));
        let new = control.papers(&own, soon);
        // Relays look at the permit, which has to be as good.
        let bad = Papers { permit: control.papers(&own, late).permit, ..new.clone() };
        assert!(network.on_renewed(bad, soon).is_err());
        assert!(network.on_renewed(new.clone(), soon).unwrap());
        assert!(!network.on_renewed(new, soon).unwrap());
        assert!(!network.on_renewed(control.papers(&own, NOW), soon).unwrap());
        let network = Network::load(&network.directory, own).unwrap();
        assert_eq!(network.member.serial, soon);
    }

    #[test]
    fn answers_have_to_fit_the_code() {
        let dir = TempDir::new();
        let mut control = Control::new();
        let (own, node_id) = (node(), control.node);
        assert!(join(&dir, own, node(), control.admit(own), NOW).is_err());
        assert!(join(&dir, node(), node_id, control.admit(own), NOW).is_err());
        let error = join(&dir, own, node_id, control.admit(own), NOW - DAY).err().unwrap();
        assert!(error.to_string().contains("clocks"), "{error}");
        // The first address is this computer itself, and others are not in the network.
        for bad in ["10.1.2.1", "192.0.2.7"] {
            let mut admitted = control.admit(own);
            let mut roster = control.roster.clone();
            let mut entry = roster.get(&own).unwrap().clone();
            entry.addresses[0] = bad.parse().unwrap();
            roster.insert(entry);
            roster.sequence += 1;
            admitted.roster = roster.sign(&control.key).unwrap();
            assert!(join(&dir, own, node_id, admitted, NOW).is_err(), "{bad}");
        }
        assert!(join(&dir, own, node_id, control.admit(own), NOW).is_ok());
    }

    #[test]
    fn relays_come_from_the_roster() {
        let dir = TempDir::new();
        let mut control = Control::new();
        let relay = |n: u8, token: Option<&str>| NetworkRelay {
            node: node(),
            hosts: vec![format!("192.0.2.{n}:443")],
            token: token.map(Into::into),
        };
        control.roster.relays = vec![relay(1, None), relay(2, Some("secret"))];
        let mut network = control.join(&dir, node());
        let all: Vec<_> = network.accesses().map(|(_, access)| access).collect();
        let permit = network.papers.permit.clone();
        assert_eq!(all, [Access::Permit(permit), Access::Token("secret".into())]);
        control.roster.relays.remove(0);
        network.on_roster(&control.signed_roster()).unwrap();
        assert_eq!(network.relays().map(|r| r.hosts).collect::<Vec<_>>(), [["192.0.2.2:443"]]);
    }
}
