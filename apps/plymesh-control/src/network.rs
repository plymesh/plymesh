//! One network, with its files. Nothing here talks to others.
//!
//! The directory of a network contains what its key has signed for all members (`roster`,
//! `revocations`), and `network.json` with the key and what only this program knows.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use plymesh::proto::Error;
use plymesh::proto::code::{Proof, Secret};
use plymesh::proto::issuer::{CLOCK_SKEW, MAX_REVOKED, Permit, RevocationList};
use plymesh::{Access, NodeId};
use plymesh_network::messages::{Rejection, Wait};
use plymesh_network::range::{ipv6, to_name};
use plymesh_network::{
    Entry, MAX_NAME, MAX_RELAYS, Member, NetworkId, NetworkKey, NetworkRelay, Papers, Roster,
    Subnet, is_name,
};
use plymesh_system::files::{create_private, error, hash, write};
use serde::{Deserialize, Serialize};

use crate::auth::Grant;
use crate::message::{Code, wrong};

const DAY: u64 = 24 * 3600;
/// How long certificates are valid.
pub const VALIDITY: u64 = 180 * DAY;
/// Members get a new one after this time, so that this program can be off for the rest of it.
pub const RENEW_AFTER: u64 = VALIDITY / 3 * 2;
/// Clocks differ a little.
const EARLIER: u64 = 3600;
/// Those who come back in that time get their address and name again.
const KEEP: u64 = 90 * DAY;
const MAX_KEYS: usize = 256;
/// Computers that wait for an approval.
const MAX_WAITING: usize = 64;

pub const NETWORK_FILE: &str = "network.json";
const ROSTER_FILE: &str = "roster";
const REVOCATIONS_FILE: &str = "revocations";

#[derive(Clone, Serialize, Deserialize)]
struct Saved {
    key: String,
    /// The host part of the address for the next member.
    next: u32,
    /// The newest certificate of each node, also of those that were removed as long as it would
    /// be valid.
    #[serde(default)]
    issued: BTreeMap<String, Issued>,
    #[serde(default)]
    keys: Vec<JoinKey>,
    #[serde(default)]
    waiting: Vec<Waiting>,
    /// Members that a service has let in, by their ID.
    #[serde(default)]
    approvals: BTreeMap<String, Approval>,
    /// The number of the first roster that has a relay, by its ID.
    #[serde(default)]
    since: BTreeMap<String, u64>,
    /// The number of the newest roster that a member has, by its ID.
    #[serde(default)]
    known: BTreeMap<String, u64>,
    /// Those who are no members any more, the first to go first.
    #[serde(default)]
    left: Vec<Left>,
}

/// What somebody had as a member.
#[derive(Clone, Serialize, Deserialize)]
struct Left {
    node: String,
    name: String,
    address: IpAddr,
    since: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Issued {
    serial: u64,
    not_after: u64,
}

/// A service has let a member in, and is asked again from time to time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub service: String,
    /// Who it is there.
    pub user: Option<String>,
    /// When to ask again.
    ask_at: u64,
    /// Without an answer until then, the member stays, but gets no new certificate.
    valid_until: u64,
}

impl Approval {
    fn new(service: &str, grant: &Grant, now: u64) -> Self {
        let (service, user) = (service.to_owned(), grant.user.clone());
        let ask_at = now.saturating_add(grant.valid / 3 * 2);
        Self { service, user, ask_at, valid_until: now.saturating_add(grant.valid) }
    }
}

/// What somebody can join with.
#[derive(Clone, Serialize, Deserialize)]
pub struct JoinKey {
    /// For the user.
    pub id: String,
    /// Of what those with the key show.
    hash: String,
    pub not_after: Option<u64>,
    /// Only the first computer can use it.
    pub is_once: bool,
    /// Each computer has to be approved, too.
    pub needs_approval: bool,
    /// This one has to agree, too.
    pub service: Option<String>,
    /// How many computers have joined with it.
    #[serde(default)]
    pub uses: u32,
    /// For those with `is_once`. It may ask again if it did not get the answer.
    #[serde(default)]
    used_by: Option<String>,
}

/// What kind of key the user wants.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyKind {
    /// In seconds.
    pub lifetime: Option<u64>,
    pub is_once: bool,
    pub needs_approval: bool,
    /// The name of the service to ask about each computer.
    pub service: Option<String>,
}

/// A computer that somebody has to approve.
#[derive(Clone, Serialize, Deserialize)]
pub struct Waiting {
    pub node: String,
    /// What it wants to be called.
    pub name: String,
    pub since: u64,
    /// It has not asked again since then.
    pub is_approved: bool,
}

/// What a new member gets.
#[derive(Debug)]
pub struct Admitted {
    pub papers: Papers,
    pub roster: Vec<u8>,
    pub revocations: Vec<u8>,
}

/// Whether somebody can join.
#[derive(Debug)]
pub enum Decision {
    Allow(Admitted),
    /// Something has to happen first.
    Wait(Wait),
    /// This service has to be asked, and then the same again with its answer.
    Ask(String),
    Deny(Rejection),
}

/// What a certificate is worth.
#[derive(Debug)]
pub enum Standing {
    /// Of somebody in the network, even if it has to be renewed.
    Member(Member),
    /// It is valid, but this program has never heard of the member. It may have an old copy of
    /// its files.
    Unknown(Member),
    Removed,
}

pub struct Network {
    directory: PathBuf,
    own: NodeId,
    pub id: NetworkId,
    key: NetworkKey,
    pub roster: Roster,
    pub signed_roster: Vec<u8>,
    revocations: RevocationList,
    pub signed_revocations: Vec<u8>,
    saved: Saved,
    /// For relays that accept permits of the network.
    permit: (Vec<u8>, Permit),
    /// What members offer. They tell it again after every start.
    requests: BTreeMap<NodeId, Vec<Subnet>>,
    /// Not everything about `known` was written yet.
    is_dirty: bool,
}

fn failed(e: Error) -> io::Error {
    io::Error::other(e)
}

fn no_address() -> io::Error {
    io::Error::other("there is no address left in the network")
}

/// For this program itself, which has guests: those who want to join.
fn own_permit(key: &NetworkKey, own: NodeId, now: u64) -> io::Result<(Vec<u8>, Permit)> {
    let mut permit = Permit::new(own, now, now.saturating_sub(EARLIER), now + VALIDITY);
    permit.may_host = true;
    Ok((key.permit(&permit).map_err(failed)?, permit))
}

pub fn check_name(name: &str) -> io::Result<()> {
    match is_name(name) {
        true => Ok(()),
        false => {
            let text = "they have up to 63 lowercase letters, digits and \"-\"";
            let text = format!("{name:?} is not a name: {text}");
            Err(wrong(Code::BadName, &[("name", name)], text))
        }
    }
}

impl Network {
    // Files

    pub fn load(directory: &Path, own: NodeId, now: u64) -> io::Result<Self> {
        let read = |file: &str| {
            let path = directory.join(file);
            fs::read(&path).map_err(|e| error(&path, &e))
        };
        let saved: Saved = serde_json::from_slice(&read(NETWORK_FILE)?)?;
        let key = NetworkKey::from_secret_str(&saved.key).map_err(failed)?;
        let id = key.id();
        let signed_roster = read(ROSTER_FILE)?;
        let roster = Roster::verify(&signed_roster, &id).map_err(failed)?;
        let signed_revocations = match read(REVOCATIONS_FILE) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            other => other?,
        };
        let revocations = match &signed_revocations[..] {
            [] => RevocationList::default(),
            signed => RevocationList::verify(signed, &id).map_err(failed)?,
        };
        let mut this = Self {
            directory: directory.to_owned(),
            own,
            id,
            permit: own_permit(&key, own, now)?,
            key,
            roster,
            signed_roster,
            revocations,
            signed_revocations,
            saved,
            requests: BTreeMap::new(),
            is_dirty: false,
        };
        if this.roster.control != own {
            // Somebody has moved the network here from another program.
            this.roster.control = own;
            this.sign_roster(now)?;
        }
        Ok(this)
    }

    fn save_file(&self, file: &str, data: &[u8]) -> io::Result<()> {
        write(&self.directory.join(file), data)
    }

    fn save(&mut self) -> io::Result<()> {
        self.save_file(NETWORK_FILE, &serde_json::to_vec_pretty(&self.saved)?)?;
        self.is_dirty = false;
        Ok(())
    }

    /// Writes what is not urgent.
    pub fn save_rest(&mut self) -> io::Result<()> {
        if self.is_dirty { self.save() } else { Ok(()) }
    }

    /// Forgets the network.
    pub fn delete(self) -> io::Result<()> {
        // In this order, so that a failure does not leave half of a network.
        for file in [NETWORK_FILE, ROSTER_FILE, REVOCATIONS_FILE] {
            match fs::remove_file(self.directory.join(file)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        fs::remove_dir(&self.directory)
    }

    pub fn create(
        parent: &Path,
        own: NodeId,
        name: &str,
        range: Subnet,
        now: u64,
    ) -> io::Result<Self> {
        check_name(name)?;
        let key = NetworkKey::generate().map_err(failed)?;
        let saved = Saved {
            key: key.to_secret_string().to_string(),
            // The first two are the network itself, and for looking up names.
            next: 2,
            issued: BTreeMap::new(),
            keys: Vec::new(),
            waiting: Vec::new(),
            approvals: BTreeMap::new(),
            since: BTreeMap::new(),
            known: BTreeMap::new(),
            left: Vec::new(),
        };
        let mut this = Self {
            directory: parent.join(key.id().to_string()),
            own,
            id: key.id(),
            permit: own_permit(&key, own, now)?,
            key,
            signed_roster: Vec::new(),
            roster: Roster::new(now, name, own, range),
            revocations: RevocationList::default(),
            signed_revocations: Vec::new(),
            saved,
            requests: BTreeMap::new(),
            is_dirty: false,
        };
        create_private(&this.directory)?;
        this.sign_roster(now)?;
        // The last, because without it there is no network.
        this.save()?;
        Ok(this)
    }

    // What members know

    pub fn name(&self) -> &str {
        &self.roster.name
    }

    /// Whether the user means this one.
    pub fn is_called(&self, text: &str) -> bool {
        self.name() == text || self.id.to_string() == text
    }

    pub fn sequences(&self) -> [u64; 2] {
        [self.roster.sequence, self.revocations.sequence]
    }

    /// Whether somebody with this certificate can be told about the network. Fails if it is not
    /// from here.
    pub fn check(&self, node: &NodeId, certificate: &[u8]) -> Result<Standing, Error> {
        // If it has expired, the member was away for long, and gets a new one from here.
        let member = Member::open(certificate, &self.id, node)?;
        if self.revocations.covers(node, member.serial) {
            return Ok(Standing::Removed);
        }
        let is_known = self.roster.get(node).is_some();
        Ok(if is_known { Standing::Member(member) } else { Standing::Unknown(member) })
    }

    /// Whether this certificate, which was checked before, is still good.
    pub fn accepts(&self, member: &Member) -> bool {
        self.roster.get(&member.node).is_some() && !self.is_removed(member)
    }

    pub fn is_removed(&self, member: &Member) -> bool {
        self.revocations.covers(&member.node, member.serial)
    }

    /// A member has a roster that was signed after a copy of the files of this program was made,
    /// which it uses now. Returns whether it is newer.
    pub fn on_roster(&mut self, signed: &[u8], now: u64) -> io::Result<bool> {
        let new = Roster::verify(signed, &self.id).map_err(failed)?;
        if new.sequence <= self.roster.sequence || new.range != self.roster.range {
            return Ok(false);
        }
        self.save_file(ROSTER_FILE, signed)?;
        (self.roster, self.signed_roster) = (new, signed.to_vec());
        if self.roster.control != self.own {
            self.roster.control = self.own;
            self.sign_roster(now)?;
        }
        Ok(true)
    }

    /// The same for the list of removed members.
    pub fn on_revocations(&mut self, signed: &[u8], now: u64) -> io::Result<bool> {
        let new = RevocationList::verify(signed, &self.id).map_err(failed)?;
        if new.sequence <= self.revocations.sequence {
            return Ok(false);
        }
        self.save_file(REVOCATIONS_FILE, signed)?;
        for (node, serial) in &new.revoked {
            let new = Issued { serial: *serial, not_after: now + VALIDITY };
            self.saved.issued.entry(node.to_string()).or_insert(new);
        }
        (self.revocations, self.signed_revocations) = (new, signed.to_vec());
        self.save()?;
        Ok(true)
    }

    /// Which roster a member has.
    pub fn on_known(&mut self, node: &NodeId, sequence: u64) {
        let known = self.saved.known.entry(node.to_string()).or_default();
        self.is_dirty |= *known != sequence;
        *known = sequence;
    }

    // Relays

    /// Lets this program use a relay, see [`Self::permit`].
    pub fn access(&self, relay: &NetworkRelay) -> Access {
        match &relay.token {
            Some(token) => Access::Token(token.clone()),
            None => Access::Permit(self.permit.0.clone()),
        }
    }

    /// Who may not use the relays any more.
    pub fn revocation_list(&self) -> Option<&[u8]> {
        (!self.signed_revocations.is_empty()).then_some(&self.signed_revocations)
    }

    /// Makes a new permit for this program in time.
    pub fn renew_own(&mut self, now: u64) -> io::Result<()> {
        if now >= self.permit.1.not_before.saturating_add(RENEW_AFTER) {
            self.permit = own_permit(&self.key, self.own, now)?;
        }
        Ok(())
    }

    /// Adds a relay, or changes the one that is there.
    pub fn add_relay(&mut self, relay: NetworkRelay, now: u64) -> io::Result<()> {
        let id = relay.node.to_string();
        let mut roster = self.roster.clone();
        let old = roster.relays.iter().position(|r| r.node == relay.node);
        match old {
            Some(i) if roster.relays[i] == relay => return Ok(()),
            Some(i) => roster.relays[i] = relay,
            None if roster.relays.len() >= MAX_RELAYS => {
                let text = format!("a network can have up to {MAX_RELAYS} relays");
                let max = MAX_RELAYS.to_string();
                return Err(wrong(Code::TooManyRelays, &[("max", &max)], text));
            }
            None => roster.relays.push(relay),
        }
        self.replace_roster(roster, now)?;
        // Those who know nothing newer than before cannot come through it.
        self.saved.since.insert(id, self.roster.sequence);
        self.save()
    }

    /// The relay with this ID, address or host.
    pub fn find_relay(&self, text: &str) -> io::Result<&NetworkRelay> {
        let is_it = |r: &&NetworkRelay| {
            r.to_string() == text
                || r.node.to_string() == text
                || r.hosts
                    .iter()
                    .any(|h| h == text || h.rsplit_once(':').is_some_and(|(host, _)| host == text))
        };
        match self.roster.relays.iter().filter(is_it).collect::<Vec<_>>()[..] {
            [relay] => Ok(relay),
            [] => {
                let args = [("network", self.name()), ("relay", text)];
                let text = format!("{} has no relay {text:?}", self.name());
                Err(wrong(Code::UnknownRelay, &args, text))
            }
            _ => {
                let text = "several relays have this address, use the ID";
                Err(wrong(Code::SeveralRelays, &[], text))
            }
        }
    }

    /// Members that would know no relay any more without this one, by name.
    pub fn stranded_without(&self, relay: &NodeId) -> Vec<String> {
        let rest = self.roster.relays.iter().filter(|r| r.node != *relay);
        let since = |r: &NetworkRelay| self.saved.since.get(&r.node.to_string()).copied();
        // Those with this roster or a newer one know another relay.
        let first = rest.map(|r| since(r).unwrap_or(0)).min();
        let known = |e: &Entry| self.saved.known.get(&e.node.to_string()).copied().unwrap_or(0);
        let is_stranded = |e: &&Entry| first.is_none_or(|first| known(e) < first);
        let all = self.roster.members.iter().filter(is_stranded);
        let mut names: Vec<_> = all.map(|e| e.name.clone()).collect();
        names.sort();
        names
    }

    pub fn remove_relay(&mut self, relay: &NodeId, now: u64) -> io::Result<()> {
        let mut roster = self.roster.clone();
        roster.relays.retain(|r| r.node != *relay);
        self.replace_roster(roster, now)?;
        self.saved.since.remove(&relay.to_string());
        self.save()
    }

    // Subnets

    pub fn subnets_of(&self, node: &NodeId) -> &[Subnet] {
        self.roster.get(node).map_or(&[], |e| &e.subnets)
    }

    /// What members offer without an agreement.
    pub fn requests(&self) -> impl Iterator<Item = (Subnet, NodeId)> {
        let all = self.requests.iter().flat_map(|(n, all)| all.iter().map(|s| (*s, *n)));
        all.filter(|(s, n)| !self.subnets_of(n).contains(s))
    }

    /// A member has told what it offers. Returns whether something has changed.
    pub fn on_routes(&mut self, node: NodeId, all: Vec<Subnet>, now: u64) -> io::Result<bool> {
        if self.roster.get(&node).is_none() {
            return Ok(false);
        }
        // Without a request, there is nothing to agree to any more.
        let gone = self.subnets_of(&node).iter().filter(|s| !all.contains(s)).copied();
        let gone: Vec<_> = gone.collect();
        let is_new = self.requests.insert(node, all.clone()).unwrap_or_default() != all;
        if gone.is_empty() {
            return Ok(is_new);
        }
        self.set_subnets(&node, |s| !gone.contains(s), None, now)?;
        Ok(true)
    }

    /// Lets others use a subnet through a member, or not any more.
    pub fn agree(
        &mut self,
        node: &NodeId,
        subnet: Subnet,
        is_agreed: bool,
        now: u64,
    ) -> io::Result<()> {
        let is_agreed_already = self.subnets_of(node).contains(&subnet);
        let args = subnet.to_string();
        let args = [("subnet", &args[..])];
        if !is_agreed {
            if !is_agreed_already {
                let text = format!("{subnet} was not approved");
                return Err(wrong(Code::NotApproved, &args, text));
            }
            return self.set_subnets(node, |s| *s != subnet, None, now);
        }
        if is_agreed_already {
            return Ok(());
        }
        if !self.requests.get(node).is_some_and(|all| all.contains(&subnet)) {
            let text = format!(
                "that computer does not offer {subnet}, or has not been connected. Run \
                 \"plymesh-client network route advertise {subnet}\" there first"
            );
            return Err(wrong(Code::NotOffered, &args, text));
        }
        if self.roster.range.includes(&subnet) {
            let text = format!("{subnet} is a part of the network itself");
            return Err(wrong(Code::PartOfNetwork, &args, text));
        }
        self.set_subnets(node, |_| true, Some(subnet), now)
    }

    fn set_subnets(
        &mut self,
        node: &NodeId,
        stays: impl Fn(&Subnet) -> bool,
        new: Option<Subnet>,
        now: u64,
    ) -> io::Result<()> {
        let mut roster = self.roster.clone();
        let mut entry = roster.get(node).cloned().ok_or_else(|| self.no_member(node))?;
        entry.subnets.retain(stays);
        entry.subnets.extend(new);
        roster.insert(entry);
        self.replace_roster(roster, now)
    }

    // Members

    /// Puts a member into the roster, with a name that is like the wanted one, or with what it had
    /// before.
    fn add(&self, roster: &mut Roster, node: NodeId, name: &str, now: u64) -> io::Result<u32> {
        let next = self.saved.next;
        if roster.get(&node).is_some() {
            return Ok(next);
        }
        let range = roster.range;
        let IpAddr::V4(base) = range.addr() else { return Err(no_address()) };
        let size = 1u32 << (32 - u32::from(range.prefix()));
        let used: HashSet<_> = roster.members.iter().flat_map(|e| &e.addresses).copied().collect();
        let ip = |host| IpAddr::V4(Ipv4Addr::from(u32::from(base) + host));
        let kept: Vec<_> = self.saved.left.iter().filter(|l| l.is_kept(now)).collect();
        let id = node.to_string();
        let own = kept.iter().find(|l| l.node == id && !used.contains(&l.address));
        let (address, name, next) = match own {
            Some(own) => (own.address, &own.name[..], next),
            None => {
                let kept: HashSet<_> = kept.iter().map(|l| l.address).collect();
                // Not one that was free only recently, as long as there are others.
                let mut hosts = (next..size - 1).chain(2..next.min(size - 1));
                let is_free = |h: &u32| !used.contains(&ip(*h)) && !kept.contains(&ip(*h));
                match hosts.find(is_free) {
                    Some(host) => (ip(host), name, host + 1),
                    None => {
                        // Those who are here need it more than those who may come back.
                        let mut all = self.saved.left.iter().map(|l| l.address);
                        let oldest = all.find(|a| !used.contains(a));
                        (oldest.ok_or_else(no_address)?, name, next)
                    }
                }
            }
        };
        let mut entry = Entry::new(node, free_name(roster, name));
        entry.addresses = vec![address, ipv6(&self.id, &node).into()];
        roster.insert(entry);
        Ok(next)
    }

    /// Signs papers for somebody in the roster. The other result is what the certificate says.
    fn issue(&mut self, node: &NodeId, now: u64) -> io::Result<(Papers, Member)> {
        let entry = self.roster.get(node).ok_or_else(|| self.no_member(node))?.clone();
        let revoked = self.revocations.revoked.get(node).copied().unwrap_or(0);
        let last = self.saved.issued.get(&node.to_string()).map_or(0, |i| i.serial).max(revoked);
        let (from, until) = (now.saturating_sub(EARLIER), now + VALIDITY);
        let mut member = Member::new(*node, now.max(last + 1), from, until);
        (member.addresses, member.subnets) = (entry.addresses, entry.subnets);
        let permit = Permit::new(*node, member.serial, from, until);
        let certificate = member.sign(&self.key).map_err(failed)?;
        let papers = Papers { certificate, permit: self.key.permit(&permit).map_err(failed)? };
        let issued = Issued { serial: member.serial, not_after: until };
        self.saved.issued.insert(node.to_string(), issued);
        self.save()?;
        Ok((papers, member))
    }

    /// Makes changes of the roster known.
    fn sign_roster(&mut self, now: u64) -> io::Result<()> {
        self.replace_roster(self.roster.clone(), now)
    }

    /// Nothing changes if this fails.
    fn replace_roster(&mut self, mut roster: Roster, now: u64) -> io::Result<()> {
        // Even if this continues from an old copy, the number is higher than before.
        roster.sequence = now.max(self.roster.sequence + 1);
        let signed = roster.sign(&self.key).map_err(failed)?;
        self.save_file(ROSTER_FILE, &signed)?;
        (self.roster, self.signed_roster) = (roster, signed);
        Ok(())
    }

    /// New papers for a member, if it is time for that.
    pub fn renew(&mut self, member: &Member, now: u64) -> io::Result<Option<(Papers, Member)>> {
        let Some(entry) = self.roster.get(&member.node) else { return Ok(None) };
        if self.approval(&member.node).is_some_and(|a| a.valid_until <= now) {
            // The service has not answered for a while. This lasts as long as the certificate.
            return Ok(None);
        }
        let is_old = now >= member.not_before.saturating_add(RENEW_AFTER);
        // Or they say something else than the roster.
        let is_due = is_old || member.subnets != entry.subnets;
        if is_due { self.issue(&member.node, now).map(Some) } else { Ok(None) }
    }

    pub fn rename(&mut self, node: &NodeId, name: &str, now: u64) -> io::Result<()> {
        check_name(name)?;
        let mut roster = self.roster.clone();
        if roster.members.iter().any(|e| e.name == name && e.node != *node) {
            let text = format!("there is another member with the name {name}");
            return Err(wrong(Code::NameTaken, &[("name", name)], text));
        }
        let mut entry = roster.get(node).ok_or_else(|| self.no_member(node))?.clone();
        if entry.name == name {
            return Ok(());
        }
        entry.name = name.into();
        roster.insert(entry);
        self.replace_roster(roster, now)
    }

    /// Removes a member at once. Returns the keys with which it could come back.
    pub fn remove(&mut self, node: &NodeId, now: u64) -> io::Result<Vec<String>> {
        let id = node.to_string();
        let mut list = self.revocations.clone();
        // Those whose certificates have expired anyway need not be on the list.
        self.saved.issued.retain(|_, i| now < i.not_after + CLOCK_SKEW);
        list.revoked.retain(|n, _| self.saved.issued.contains_key(&n.to_string()));
        // It may have one that an old copy of these files knows nothing about.
        let last = self.saved.issued.get(&id).map_or(0, |i| i.serial).max(now);
        self.saved.issued.insert(id.clone(), Issued { serial: last, not_after: now + VALIDITY });
        list.revoked.insert(*node, last);
        if list.revoked.len() > MAX_REVOKED {
            let text = "too many members were removed in the last months";
            return Err(wrong(Code::TooManyRemoved, &[], text));
        }
        list.sequence = now.max(list.sequence + 1);
        let signed = self.key.revoke(&list).map_err(failed)?;
        self.saved.left.retain(|l| l.is_kept(now) && l.node != id);
        if let Some(entry) = self.roster.get(node)
            && let Some(address) = entry.addresses.iter().find(|a| a.is_ipv4())
        {
            let (name, address) = (entry.name.clone(), *address);
            self.saved.left.push(Left { node: id.clone(), name, address, since: now });
        }
        // It must not come back with the same one.
        self.saved.keys.retain(|k| k.used_by.as_ref() != Some(&id));
        self.saved.known.remove(&id);
        self.saved.approvals.remove(&id);
        self.requests.remove(node);
        self.save()?;
        self.save_file(REVOCATIONS_FILE, &signed)?;
        (self.revocations, self.signed_revocations) = (list, signed);
        let mut roster = self.roster.clone();
        roster.remove(node);
        self.replace_roster(roster, now)?;
        let is_good = |k: &&JoinKey| k.is_valid(now) && !k.is_once && !k.needs_approval;
        Ok(self.saved.keys.iter().filter(is_good).map(|k| k.id.clone()).collect())
    }

    /// A member by its ID or name, with or without that of the network.
    pub fn find(&self, text: &str) -> io::Result<NodeId> {
        let short = text.strip_suffix(self.name()).and_then(|t| t.strip_suffix('.'));
        let mut all = self.roster.members.iter();
        let is_it = |e: &&Entry| {
            e.name == text || Some(e.name.as_str()) == short || e.node.to_string() == text
        };
        let found = all.find(is_it).map(|e| e.node);
        found.ok_or_else(|| self.no_member(text))
    }

    /// Nothing if it is no member.
    pub fn name_of(&self, node: &NodeId) -> String {
        self.roster.get(node).map(|e| e.name.clone()).unwrap_or_default()
    }

    fn no_member(&self, member: impl ToString) -> io::Error {
        let member = member.to_string();
        let text = format!("{} has no member {member:?}", self.name());
        wrong(Code::UnknownMember, &[("network", self.name()), ("member", &member)], text)
    }

    // Services

    /// The service that has let a member in.
    pub fn approval(&self, node: &NodeId) -> Option<&Approval> {
        self.saved.approvals.get(&node.to_string())
    }

    /// All services that matter for the network.
    pub fn services(&self) -> impl Iterator<Item = &String> {
        let keys = self.saved.keys.iter().filter_map(|k| k.service.as_ref());
        keys.chain(self.saved.approvals.values().map(|a| &a.service))
    }

    /// Members about whom to ask this service again.
    pub fn due(&self, service: &str, now: u64) -> Vec<(NodeId, Approval)> {
        let all = self.roster.members.iter();
        let all = all.filter_map(|e| Some((e.node, self.approval(&e.node)?)));
        let is_due = |(_, a): &(NodeId, &Approval)| a.service == service && a.ask_at <= now;
        all.filter(is_due).map(|(node, a)| (node, a.clone())).collect()
    }

    /// Whether nothing has happened to a member since the service was asked.
    pub fn is_current(&self, node: &NodeId, approval: &Approval) -> bool {
        self.approval(node) == Some(approval)
    }

    /// The member can stay. This is not written at once, because asking twice does no harm.
    pub fn extend(&mut self, node: &NodeId, old: &Approval, grant: &Grant, now: u64) {
        if self.is_current(node, old) {
            let new = Approval::new(&old.service, grant, now);
            self.saved.approvals.insert(node.to_string(), new);
            self.is_dirty = true;
        }
    }

    // Joining

    pub fn keys(&self, now: u64) -> impl Iterator<Item = &JoinKey> {
        self.saved.keys.iter().filter(move |k| k.is_valid(now))
    }

    /// Returns its secret, too, which is not kept.
    pub fn create_key(&mut self, kind: KeyKind, now: u64) -> io::Result<(String, Secret)> {
        self.saved.keys.retain(|k| k.is_valid(now));
        if kind.needs_approval && kind.service.is_some() {
            let text = "a service decides on its own. It can tell a computer to wait until \
                        somebody has approved it there";
            return Err(wrong(Code::ServiceDecides, &[], text));
        }
        if self.saved.keys.len() >= MAX_KEYS {
            let text = "there are too many keys, remove some with \"key remove\"";
            return Err(wrong(Code::TooManyKeys, &[], text));
        }
        let secret = Secret::generate().map_err(failed)?;
        let hash = hash(&secret.proof().0);
        let id = hash[..8].to_owned();
        self.saved.keys.push(JoinKey {
            id: id.clone(),
            hash,
            not_after: kind.lifetime.map(|l| now.saturating_add(l)),
            is_once: kind.is_once,
            needs_approval: kind.needs_approval,
            service: kind.service,
            uses: 0,
            used_by: None,
        });
        self.save()?;
        Ok((id, secret))
    }

    pub fn remove_key(&mut self, id: &str) -> io::Result<()> {
        let before = self.saved.keys.len();
        self.saved.keys.retain(|k| k.id != id);
        if self.saved.keys.len() == before {
            let args = [("network", self.name()), ("key", id)];
            let text = format!("{} has no key {id:?}", self.name());
            return Err(wrong(Code::UnknownKey, &args, text));
        }
        self.save()
    }

    /// Whether somebody with this proof means this network.
    pub fn has_key(&self, proof: &Proof) -> bool {
        self.key_id(proof).is_some()
    }

    pub fn key_id(&self, proof: &Proof) -> Option<&str> {
        let hash = hash(&proof.0);
        self.saved.keys.iter().find(|k| k.hash == hash).map(|k| &k.id[..])
    }

    /// Somebody wants to join with a key. `grant` is what the service has said that the key asks
    /// for, see [`Decision::Ask`]. What only the first question may do is not repeated if
    /// `is_first` is not set.
    pub fn ask(
        &mut self,
        node: NodeId,
        proof: &Proof,
        name: &str,
        grant: Option<Grant>,
        is_first: bool,
        now: u64,
    ) -> Decision {
        let id = node.to_string();
        let position = self.saved.waiting.iter().position(|w| w.node == id);
        if let Some(i) = position
            && self.saved.waiting[i].is_approved
        {
            let name = self.saved.waiting.remove(i).name;
            return self.admit_now(node, &name, proof, None, now);
        }
        // Hashes, so that comparing them tells nothing.
        let hash = hash(&proof.0);
        let fits = |k: &&mut JoinKey| {
            k.hash == hash && k.is_valid(now) && k.used_by.as_ref().is_none_or(|by| *by == id)
        };
        let Some(key) = self.saved.keys.iter_mut().find(fits) else {
            return Decision::Deny(Rejection::Key);
        };
        let grant = match (&key.service, grant) {
            (Some(service), None) => return Decision::Ask(service.clone()),
            (Some(service), Some(grant)) => Some((service.clone(), grant)),
            (None, _) => None,
        };
        if grant.is_none() && position.is_none() && !is_first {
            return Decision::Deny(Rejection::Denied(String::new()));
        }
        if key.is_once {
            key.used_by = Some(id.clone());
        }
        let name = grant.as_ref().and_then(|(_, g)| g.name.as_deref()).unwrap_or(name);
        let name = if is_name(name) { name.to_owned() } else { to_name(name) };
        if !key.needs_approval || self.roster.get(&node).is_some() {
            let approval = grant.map(|(service, g)| Approval::new(&service, &g, now));
            return self.admit_now(node, &name, proof, approval, now);
        }
        if position.is_none() {
            if self.saved.waiting.len() >= MAX_WAITING {
                self.saved.waiting.remove(0);
            }
            self.saved.waiting.push(Waiting { node: id, name, since: now, is_approved: false });
            if self.save().is_err() {
                return Decision::Deny(Rejection::Failed);
            }
        }
        Decision::Wait(Wait::Approval)
    }

    /// The approval is that of a service, if one was asked.
    fn admit_now(
        &mut self,
        node: NodeId,
        name: &str,
        proof: &Proof,
        approval: Option<Approval>,
        now: u64,
    ) -> Decision {
        // Nobody else can use a key that is only for one, whatever happens next.
        if self.save().is_err() {
            return Decision::Deny(Rejection::Failed);
        }
        let mut roster = self.roster.clone();
        let is_new = roster.get(&node).is_none();
        let Ok(next) = self.add(&mut roster, node, name, now) else {
            return Decision::Deny(Rejection::Full);
        };
        let done = (|| {
            if is_new {
                self.saved.next = next;
                self.replace_roster(roster, now)?;
                let new = self.roster.get(&node).map_or(&[][..], |e| &e.addresses);
                self.saved.left.retain(|l| !new.contains(&l.address));
                let hash = hash(&proof.0);
                let key = self.saved.keys.iter_mut().find(|k| k.hash == hash);
                key.into_iter().for_each(|k| k.uses += 1);
            }
            // The newest key counts. Without a service, nobody is asked about the member any more.
            match approval {
                Some(approval) => self.saved.approvals.insert(node.to_string(), approval),
                None => self.saved.approvals.remove(&node.to_string()),
            };
            let (papers, _) = self.issue(&node, now)?;
            let (roster, revocations) = (&self.signed_roster, &self.signed_revocations);
            let (roster, revocations) = (roster.clone(), revocations.clone());
            Ok::<_, io::Error>(Admitted { papers, roster, revocations })
        })();
        done.map_or(Decision::Deny(Rejection::Failed), Decision::Allow)
    }

    /// Those that nobody has approved yet.
    pub fn waiting(&self) -> impl Iterator<Item = &Waiting> {
        self.saved.waiting.iter().filter(|w| !w.is_approved)
    }

    /// One of these by its name, or the start of its ID.
    pub fn find_waiting(&self, text: &str) -> io::Result<&Waiting> {
        let is_id = |w: &Waiting| text.len() >= 8 && w.node.starts_with(text);
        let is_it = |w: &&Waiting| w.name == text || is_id(w);
        match self.waiting().filter(is_it).collect::<Vec<_>>()[..] {
            [one] => Ok(one),
            [] => {
                let args = [("network", self.name()), ("computer", text)];
                let text = format!("no computer {text:?} waits for {}", self.name());
                Err(wrong(Code::NotWaiting, &args, text))
            }
            _ => {
                let text = "several computers have this name, use the ID";
                Err(wrong(Code::SeveralWaiting, &[], text))
            }
        }
    }

    /// Lets a computer in that waits, or refuses this.
    pub fn approve(&mut self, text: &str, is_approved: bool) -> io::Result<()> {
        let node = self.find_waiting(text)?.node.clone();
        if is_approved {
            let all = self.saved.waiting.iter_mut().filter(|w| w.node == node);
            all.for_each(|w| w.is_approved = true);
        } else {
            self.saved.waiting.retain(|w| w.node != node);
        }
        self.save()
    }
}

impl Left {
    fn is_kept(&self, now: u64) -> bool {
        now < self.since.saturating_add(KEEP)
    }
}

impl JoinKey {
    fn is_valid(&self, now: u64) -> bool {
        self.not_after.is_none_or(|end| now < end)
    }

    /// Whether a computer has used it and nobody else can.
    pub fn is_used_up(&self) -> bool {
        self.used_by.is_some()
    }
}

fn free_name(roster: &Roster, name: &str) -> String {
    let is_free = |name: &str| !roster.members.iter().any(|e| e.name == name);
    let others = (2..).map(|n| format!("{}-{n}", &name[..name.len().min(MAX_NAME - 5)]));
    let mut names = std::iter::once(name.to_owned()).chain(others);
    names.find(|n| is_free(n)).expect("there are many")
}

#[cfg(test)]
mod tests {
    use plymesh::SecretKey;
    use plymesh::proto::issuer::Invalid;
    use plymesh_network::range;

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const FIXED: KeyKind =
        KeyKind { lifetime: None, is_once: false, needs_approval: false, service: None };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let name = plymesh_system::files::new_secret().unwrap();
            Self(std::env::temp_dir().join(format!("plymesh-control-{}", &name[..12])))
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

    fn create(dir: &TempDir, range: &str) -> Network {
        Network::create(&dir.0, node(), "home", range::parse(range).unwrap(), NOW).unwrap()
    }

    fn load(network: &Network) -> Network {
        Network::load(&network.directory, network.own, NOW).unwrap()
    }

    fn key(network: &mut Network, kind: KeyKind) -> (String, Proof) {
        let (id, secret) = network.create_key(kind, NOW).unwrap();
        (id, secret.proof())
    }

    /// Returns the papers, or why there are none.
    fn ask(n: &mut Network, node: NodeId, proof: &Proof, now: u64) -> Result<Admitted, String> {
        match n.ask(node, proof, "laptop", None, true, now) {
            Decision::Allow(admitted) => Ok(admitted),
            Decision::Wait(_) => Err("wait".into()),
            Decision::Ask(service) => Err(format!("ask {service}")),
            Decision::Deny(reason) => Err(format!("{reason:?}")),
        }
    }

    fn admit(network: &mut Network, name: &str) -> Member {
        let (node, proof) = (node(), key(network, FIXED).1);
        let Decision::Allow(admitted) = network.ask(node, &proof, name, None, true, NOW) else {
            panic!("not let in")
        };
        Member::open(&admitted.papers.certificate, &network.id, &node).unwrap()
    }

    fn relay(n: u8, token: Option<&str>) -> NetworkRelay {
        let hosts = vec![format!("192.0.2.{n}:443")];
        NetworkRelay { node: node(), hosts, token: token.map(Into::into) }
    }

    #[test]
    fn everything_is_there_after_a_restart() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/24");
        let (a, b) = (admit(&mut network, "a"), admit(&mut network, "b"));
        network.add_relay(relay(1, Some("secret")), NOW).unwrap();
        network.on_known(&a.node, 5);
        network.save_rest().unwrap();
        network.remove(&b.node, NOW + 1).unwrap();

        let mut new = load(&network);
        assert_eq!((new.name(), new.sequences()), ("home", network.sequences()));
        assert!(new.accepts(&a) && !new.accepts(&b) && new.is_removed(&b));
        assert!(new.roster.relays == network.roster.relays && new.roster.members.len() == 1);
        assert_eq!(new.keys(NOW).count(), 2);
        assert!(!new.is_dirty && new.saved.known[&a.node.to_string()] == 5);
        new.on_known(&a.node, 5);
        assert!(!new.is_dirty);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = new.directory.join(NETWORK_FILE);
            assert_eq!(fs::metadata(file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Another program with another key continues.
        let own = node();
        let moved = Network::load(&network.directory, own, NOW).unwrap();
        assert_eq!(moved.roster.control, own);
        assert!(moved.sequences()[0] > new.sequences()[0] && moved.accepts(&a));
        let path = moved.directory.clone();
        moved.delete().unwrap();
        assert!(!path.exists());
    }

    /// Relays learn nothing about addresses, and only this program has guests.
    #[test]
    fn permits_tell_relays_only_what_they_need() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/24");
        let (node, proof) = (node(), key(&mut network, FIXED).1);
        let papers = ask(&mut network, node, &proof, NOW).unwrap().papers;
        let member = Member::open(&papers.certificate, &network.id, &node).unwrap();
        let permit = Permit::verify(&papers.permit, &network.id, &node, None, NOW).unwrap();
        assert!(permit.serial == member.serial && !permit.may_host);
        for ip in &member.addresses {
            let bytes = match ip {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            let is_in = |all: &[u8]| all.windows(bytes.len()).any(|w| w == bytes);
            assert!(is_in(&papers.certificate) && !is_in(&papers.permit));
        }
        let Access::Permit(own) = network.access(&relay(1, None)) else { panic!() };
        assert!(
            Permit::verify(&own, &network.id, &network.own, None, NOW).unwrap().may_host,
            "those who want to join are guests"
        );
        assert_eq!(network.access(&relay(1, Some("x"))), Access::Token("x".into()));
        network.remove(&node, NOW + 1).unwrap();
        let list = RevocationList::verify(network.revocation_list().unwrap(), &network.id).unwrap();
        let permit = Permit::verify(&papers.permit, &network.id, &node, Some(&list), NOW + 1);
        assert_eq!(permit, Err(Error::Certificate(Invalid::Revoked)));
        // The program renews its own in time.
        network.renew_own(NOW + RENEW_AFTER).unwrap();
        assert_ne!(network.access(&relay(1, None)), Access::Permit(own));
    }

    #[test]
    fn keys_work_as_long_as_they_should() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/24");
        let (a, b) = (node(), node());
        let wrong = Secret::generate().unwrap().proof();
        assert_eq!(ask(&mut network, a, &wrong, NOW).unwrap_err(), "Key");
        assert!(!network.has_key(&wrong));

        let (fixed_id, fixed) = key(&mut network, FIXED);
        let (_, short) = key(&mut network, KeyKind { lifetime: Some(60), ..FIXED });
        let (_, once) = key(&mut network, KeyKind { is_once: true, ..FIXED });
        assert!(
            network.has_key(&fixed)
                && !fs::read_to_string(network.directory.join(NETWORK_FILE))
                    .unwrap()
                    .contains(&plymesh_system::files::hex(&fixed.0))
        );
        assert_eq!(ask(&mut network, a, &short, NOW + 60).unwrap_err(), "Key");
        assert!(ask(&mut network, a, &short, NOW + 59).is_ok());
        assert_eq!(network.keys(NOW + 60).count(), 2);

        assert!(ask(&mut network, b, &once, NOW).is_ok());
        // The answer may have got lost, but nobody else can use it.
        let mut network = load(&network);
        assert!(ask(&mut network, b, &once, NOW).is_ok());
        assert_eq!(ask(&mut network, a, &once, NOW).unwrap_err(), "Key");
        assert_eq!(network.roster.members.len(), 2);
        // Not even the same one after it was removed.
        assert_eq!(network.remove(&b, NOW + 60).unwrap(), std::slice::from_ref(&fixed_id));
        assert_eq!(ask(&mut network, b, &once, NOW + 60).unwrap_err(), "Key");

        // Everybody can use this one, until it is gone.
        for _ in 0..3 {
            assert!(ask(&mut network, node(), &fixed, NOW + 1_000_000).is_ok());
        }
        assert_eq!(network.keys(NOW).find(|k| k.id == fixed_id).unwrap().uses, 3);
        network.remove_key(&fixed_id).unwrap();
        assert!(network.remove_key(&fixed_id).is_err());
        assert_eq!(ask(&mut network, node(), &fixed, NOW).unwrap_err(), "Key");
        assert_eq!(network.roster.members.len(), 4);
    }

    #[test]
    fn somebody_can_approve_computers() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/24");
        let (a, b) = (node(), node());
        let (id, proof) = key(&mut network, KeyKind { needs_approval: true, ..FIXED });
        for node in [a, b, a] {
            assert_eq!(ask(&mut network, node, &proof, NOW).unwrap_err(), "wait");
        }
        assert_eq!(network.waiting().count(), 2);
        assert!(network.roster.members.is_empty());
        assert!(network.approve("laptop", true).unwrap_err().to_string().contains("several"));
        assert!(network.approve("other", true).is_err());
        network.approve(&a.to_string()[..12], true).unwrap();
        network.approve("laptop", false).unwrap();
        assert_eq!(network.waiting().count(), 0);
        // The one that was refused hears about it, but may ask again.
        let mut network = load(&network);
        let answer = network.ask(b, &proof, "laptop", None, false, NOW);
        assert!(matches!(answer, Decision::Deny(Rejection::Denied(_))), "{answer:?}");
        assert_eq!(ask(&mut network, b, &proof, NOW).unwrap_err(), "wait");
        // It was approved, so it does not matter that the key has gone since then.
        network.remove_key(&id).unwrap();
        assert!(ask(&mut network, a, &proof, NOW).is_ok() && network.roster.get(&a).is_some());
        assert_eq!(ask(&mut network, a, &proof, NOW).unwrap_err(), "Key");
        // Strangers cannot fill the disk.
        let (_, proof) = key(&mut network, KeyKind { needs_approval: true, ..FIXED });
        for _ in 0..MAX_WAITING + 5 {
            assert_eq!(ask(&mut network, node(), &proof, NOW).unwrap_err(), "wait");
        }
        assert_eq!(network.waiting().count(), MAX_WAITING);
        // Members need no approval again.
        assert!(ask(&mut network, a, &proof, NOW).is_ok());
    }

    #[test]
    fn services_decide_about_members() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/24");
        let with = |is_once| KeyKind { is_once, service: Some("login".into()), ..FIXED };
        assert!(network.create_key(KeyKind { needs_approval: true, ..with(false) }, NOW).is_err());
        let (id, proof) = key(&mut network, with(false));
        let grant = |name: Option<&str>, valid| {
            Some(Grant { user: Some("ann".into()), name: name.map(Into::into), valid })
        };
        let join = |n: &mut Network, node, proof: &Proof, grant, is_first| {
            n.ask(node, proof, "laptop", grant, is_first, NOW)
        };
        let a = node();
        for is_first in [true, false, false] {
            let answer = join(&mut network, a, &proof, None, is_first);
            assert!(matches!(answer, Decision::Ask(s) if s == "login"));
        }
        assert!(network.roster.members.is_empty() && network.waiting().count() == 0);
        let answer = join(&mut network, a, &proof, grant(Some("Ann's box"), 900), false);
        let Decision::Allow(admitted) = answer else { panic!("{answer:?}") };
        let member = Member::open(&admitted.papers.certificate, &network.id, &a).unwrap();
        assert_eq!(network.find("ann-s-box").unwrap(), a);
        assert_eq!(network.approval(&a).unwrap().user.as_deref(), Some("ann"));

        // The service is asked again in time.
        let mut network = load(&network);
        assert!(network.due("login", NOW + 599).is_empty());
        assert!(network.due("other", NOW + 600).is_empty());
        let due = network.due("login", NOW + 600);
        let [(node, old)] = &due[..] else { panic!("{due:?}") };
        assert_eq!(*node, a);
        // Without an answer, the member stays for as long as its certificate.
        let late = NOW + RENEW_AFTER;
        assert!(network.renew(&member, late).unwrap().is_none() && network.accepts(&member));
        network.extend(&a, old, &grant(Some("other"), 900).unwrap(), late);
        assert!(network.due("login", late).is_empty() && network.is_dirty);
        assert_eq!(network.find("ann-s-box").unwrap(), a);
        assert!(network.renew(&member, late).unwrap().is_some());
        // A late answer to an old question counts for nothing.
        assert!(!network.is_current(&a, old));
        network.extend(&a, old, &grant(None, 5).unwrap(), late);
        assert!(network.due("login", late + 5).is_empty());

        // Somebody who logs in does not take a key away from others before that.
        let (_, once) = key(&mut network, with(true));
        let (b, c) = (super::tests::node(), super::tests::node());
        assert!(matches!(join(&mut network, b, &once, None, true), Decision::Ask(_)));
        assert!(matches!(join(&mut network, c, &once, None, true), Decision::Ask(_)));
        assert!(matches!(join(&mut network, c, &once, grant(None, 60), false), Decision::Allow(_)));
        let answer = join(&mut network, b, &once, grant(None, 60), false);
        assert!(matches!(answer, Decision::Deny(Rejection::Key)));

        // With another key, no service is asked about the member any more.
        let (_, fixed) = key(&mut network, FIXED);
        assert!(ask(&mut network, a, &fixed, NOW).is_ok() && network.approval(&a).is_none());
        network.remove(&c, NOW).unwrap();
        assert!(network.approval(&c).is_none());
        // The key was removed while somebody waits.
        network.remove_key(&id).unwrap();
        let answer = join(&mut network, b, &proof, grant(None, 60), false);
        assert!(matches!(answer, Decision::Deny(Rejection::Key)));
    }

    #[test]
    fn names_and_addresses_are_unique() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/28");
        for name in ["nas", "Tao's MacBook.local", "Tao's MacBook.local", "Tao's MacBook.local"] {
            admit(&mut network, name);
        }
        for name in ["nas", "tao-s-macbook", "tao-s-macbook-2", "tao-s-macbook-3"] {
            assert!(network.find(name).is_ok() && network.find(&format!("{name}.home")).is_ok());
        }
        let nas = network.find("nas").unwrap();
        assert!(network.rename(&nas, "tao-s-macbook", NOW).is_err());
        assert!(network.rename(&nas, "Not a name", NOW).is_err());
        network.rename(&nas, "server", NOW).unwrap();
        assert!(network.find("nas").is_err() && network.find("server").unwrap() == nas);
        // An address is not used again at once.
        let addresses = |n: &Network, node: &NodeId| n.roster.get(node).unwrap().addresses.clone();
        let old = network.find("tao-s-macbook-3").unwrap();
        let before = addresses(&network, &old);
        network.remove(&old, NOW).unwrap();
        let new = admit(&mut network, "new");
        assert_ne!(addresses(&network, &new.node), before);
        assert_eq!(addresses(&network, &new.node), new.addresses);
        let (_, proof) = key(&mut network, FIXED);
        let last = loop {
            if let Err(e) = ask(&mut network, node(), &proof, NOW) {
                break e;
            }
        };
        // Without the network itself, the one for names, and the last one.
        assert_eq!((last.as_str(), network.roster.members.len()), ("Full", 13));
        range::check(&network.roster, &network.id).unwrap();
    }

    #[test]
    fn who_comes_back_is_the_same_as_before() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/28");
        let (_, proof) = key(&mut network, FIXED);
        let address = |n: &Network, node: &NodeId| n.roster.get(node).unwrap().addresses[0];
        let name = |n: &Network, node: &NodeId| n.roster.get(node).unwrap().name.clone();
        let [a, b, c] = [(); 3].map(|()| node());
        for node in [a, b, c] {
            ask(&mut network, node, &proof, NOW).unwrap();
        }
        network.rename(&a, "nas", NOW).unwrap();
        let before = [a, b, c].map(|n| address(&network, &n));
        for (i, node) in [a, b, c].iter().enumerate() {
            network.remove(node, NOW + i as u64).unwrap();
        }
        let mut network = load(&network);
        ask(&mut network, a, &proof, NOW + KEEP - 1).unwrap();
        assert_eq!((address(&network, &a), &name(&network, &a)[..]), (before[0], "nas"));

        // Somebody else has the name now, but not the address.
        let other = admit(&mut network, "laptop-2");
        ask(&mut network, b, &proof, NOW + KEEP).unwrap();
        assert_eq!(address(&network, &b), before[1]);
        assert_eq!(name(&network, &b), "laptop-2-2");
        // It has been away for too long, but nobody else needs the address yet.
        ask(&mut network, c, &proof, NOW + KEEP + 2).unwrap();
        assert_ne!(address(&network, &c), before[2]);

        // The first to go makes room for others.
        let gone = [other.node, b].map(|n| (n, address(&network, &n)));
        network.remove(&other.node, NOW + KEEP + 3).unwrap();
        network.remove(&b, NOW + KEEP + 4).unwrap();
        let mut last = Vec::new();
        for _ in 0..13 - network.roster.members.len() {
            let node = node();
            ask(&mut network, node, &proof, NOW + KEEP + 5).unwrap();
            last.push(address(&network, &node));
        }
        assert_eq!(last[last.len() - 2..], gone.map(|(_, address)| address));
        assert_eq!(ask(&mut network, b, &proof, NOW + KEEP + 5).unwrap_err(), "Full");
        assert!(network.saved.left.is_empty());
        range::check(&network.roster, &network.id).unwrap();
    }

    #[test]
    fn certificates_are_renewed_in_time() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/24");
        let (node, proof) = (node(), key(&mut network, FIXED).1);
        let papers = ask(&mut network, node, &proof, NOW).unwrap().papers;
        let old = Member::open(&papers.certificate, &network.id, &node).unwrap();
        assert!(network.renew(&old, NOW + RENEW_AFTER - 2 * EARLIER).unwrap().is_none());
        // Even after its end.
        let late = NOW + 2 * VALIDITY;
        let standing = network.check(&node, &papers.certificate).unwrap();
        assert!(matches!(standing, Standing::Member(m) if m == old));
        let (_, new) = network.renew(&old, late).unwrap().unwrap();
        assert!(new.serial > old.serial && new.addresses == old.addresses);
        assert!(new.not_after > late && network.renew(&new, late).unwrap().is_none());
        // The certificate is only for this node.
        assert!(network.check(&network.own, &papers.certificate).is_err());
        // Those who were removed get none, even with an older one.
        network.remove(&node, late).unwrap();
        assert!(network.renew(&new, late + VALIDITY).unwrap().is_none());
        let standing = network.check(&node, &papers.certificate).unwrap();
        assert!(matches!(standing, Standing::Removed) && !network.accepts(&new));
        // They can come back with a key that anybody can use.
        assert!(ask(&mut network, node, &proof, late).is_ok());
    }

    #[test]
    fn subnets_need_an_agreement() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/24");
        let nas = admit(&mut network, "nas");
        let [lan, other, own] =
            ["192.168.1.0/24", "10.9.0.0/16", "10.1.2.0/25"].map(|s| s.parse().unwrap());
        assert!(network.agree(&nas.node, lan, true, NOW).is_err());
        assert!(network.on_routes(nas.node, vec![lan, other, own], NOW).unwrap());
        assert!(!network.on_routes(nas.node, vec![lan, other, own], NOW).unwrap());
        assert!(!network.on_routes(node(), vec![lan], NOW).unwrap(), "not a member");
        assert_eq!(network.requests().count(), 3);
        network.agree(&nas.node, lan, true, NOW).unwrap();
        assert!(network.agree(&nas.node, own, true, NOW).is_err(), "it is in the network itself");
        assert_eq!((network.subnets_of(&nas.node), network.requests().count()), (&[lan][..], 2));
        // The certificate has to say it, too.
        let (_, new) = network.renew(&nas, NOW).unwrap().unwrap();
        assert_eq!(new.subnets, [lan]);
        assert!(network.renew(&new, NOW).unwrap().is_none());
        // It does not offer it any more.
        assert!(network.on_routes(nas.node, vec![other], NOW).unwrap());
        assert!(network.subnets_of(&nas.node).is_empty());
        network.agree(&nas.node, other, true, NOW).unwrap();
        network.agree(&nas.node, other, false, NOW).unwrap();
        assert!(network.agree(&nas.node, other, false, NOW).is_err());
    }

    /// Somebody has restored a copy of the files. Members bring what it does not know.
    #[test]
    fn an_old_copy_of_the_files_is_enough() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/24");
        let mut old = load(&network);
        let (c, d) = (admit(&mut network, "c"), admit(&mut network, "d"));
        network.remove(&d.node, NOW + 1).unwrap();
        let certificate = c.clone().sign(&network.key).unwrap();

        let standing = old.check(&c.node, &certificate).unwrap();
        assert!(matches!(standing, Standing::Unknown(m) if m == c));
        assert!(old.on_roster(&network.signed_roster, NOW + 2).unwrap());
        assert!(!old.on_roster(&network.signed_roster, NOW + 2).unwrap());
        assert!(old.on_revocations(&network.signed_revocations, NOW + 2).unwrap());
        let mut old = load(&old);
        assert!(old.accepts(&c) && old.roster.get(&d.node).is_none() && old.is_removed(&d));
        // Even for a member that the copy knows no certificate of.
        old.remove(&c.node, NOW + 3).unwrap();
        assert!(old.is_removed(&c) && old.is_removed(&d));
        assert!(old.sequences()[0] > network.sequences()[0]);
        assert!(old.on_roster(b"nonsense", NOW).is_err());
    }

    #[test]
    fn members_have_to_know_another_relay_first() {
        let dir = TempDir::new();
        let mut network = create(&dir, "10.1.2.0/24");
        let (a, b) = (admit(&mut network, "a"), admit(&mut network, "b"));
        let (first, second) = (relay(1, None), relay(2, None));
        network.add_relay(first.clone(), NOW + 1).unwrap();
        for node in [&a.node, &b.node] {
            network.on_known(node, network.sequences()[0]);
        }
        assert_eq!(network.stranded_without(&first.node), ["a", "b"]);
        network.add_relay(second.clone(), NOW + 2).unwrap();
        network.on_known(&a.node, network.sequences()[0]);
        assert_eq!(network.stranded_without(&first.node), ["b"]);
        assert!(network.stranded_without(&second.node).is_empty());
        network.on_known(&b.node, network.sequences()[0]);
        assert!(network.stranded_without(&first.node).is_empty());
        // The same again changes nothing.
        let before = network.sequences();
        network.add_relay(second.clone(), NOW + 3).unwrap();
        assert_eq!(network.sequences(), before);
        for text in ["192.0.2.1", "192.0.2.1:443", &first.to_string(), &first.node.to_string()] {
            assert_eq!(network.find_relay(text).unwrap().node, first.node, "{text}");
        }
        network.remove_relay(&first.node, NOW + 3).unwrap();
        assert!(network.find_relay("192.0.2.1").is_err());
        for n in 3..3 + MAX_RELAYS as u8 - 1 {
            network.add_relay(relay(n, None), NOW + 4).unwrap();
        }
        assert!(network.add_relay(relay(99, None), NOW + 4).is_err());
    }
}
