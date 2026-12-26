//! One network that this node belongs to, with its files. Nothing here talks to others.
//!
//! The directory of a network contains what the network key has signed (`certificate`, `roster`,
//! `revocations`), what this node knows beyond that (`network.json`), and on the computer that
//! manages the network also the key and what it has issued (`admin.json`).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::fill;
use plymesh::proto::Error;
use plymesh::proto::invite::{Invitation, InviteSecret, Pass, Proof};
use plymesh::proto::membership::{
    Invalid, MAX_REVOKED, MAX_SUBNETS, Member, NetworkId, NetworkKey, RevocationList, Subnet,
};
use plymesh::proto::roster::{Entry, MAX_NAME, Roster, is_name};
use plymesh::{Access, NodeId, Notice, RelayAddr};
use serde::{Deserialize, Serialize};

use crate::routes::overlaps;
use crate::state::{create_private, hex, unhex, write, wrong};

const DAY: u64 = 24 * 3600;
/// How long certificates are valid.
pub const VALIDITY: u64 = 180 * DAY;
/// Members get a new one after this time, so that the administrator's computer can be off for
/// the rest of it.
pub const RENEW_AFTER: u64 = VALIDITY / 3 * 2;
/// Clocks differ a little.
const EARLIER: u64 = 3600;
const MAX_INVITES: usize = 64;
/// Bits of the usual range for addresses, which has room for 1021 members.
const RANGE_BITS: u8 = 22;

pub const NETWORK_FILE: &str = "network.json";
const ADMIN_FILE: &str = "admin.json";
const CERTIFICATE_FILE: &str = "certificate";
const ROSTER_FILE: &str = "roster";
const REVOCATIONS_FILE: &str = "revocations";

/// A relay that members use.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRelay {
    pub address: String,
    /// If there is none, the relay knows the network.
    pub token: Option<String>,
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct Saved {
    /// On this computer, where another network may have the name that the administrator chose.
    name: String,
    id: String,
    #[serde(default)]
    relays: Vec<NetworkRelay>,
    /// Where members could be reached without a relay.
    #[serde(default)]
    addresses: BTreeMap<String, Vec<SocketAddr>>,
    /// Subnets that others may use through this computer, if the administrator agrees.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    offered: Vec<String>,
    /// Those that this computer uses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    used: Vec<Used>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Used {
    subnet: String,
    /// Through this member.
    node: String,
}

/// Only on the computer that manages the network.
#[derive(Clone, Serialize, Deserialize)]
struct Admin {
    key: String,
    /// The host part of the address for the next member.
    next: u32,
    /// The newest certificate of each node, also of those that were removed as long as it would
    /// be valid.
    issued: BTreeMap<String, Issued>,
    invites: Vec<Invite>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Issued {
    serial: u64,
    not_after: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Invite {
    pass: String,
    proof: String,
    not_after: u64,
    /// The node that has used it. It may ask again if it did not get the answer.
    used_by: Option<String>,
    /// For relays. Signing it again would give something else, which they had to be told.
    #[serde(skip)]
    signed: Option<Vec<u8>>,
}

impl Invite {
    fn is_open(&self, now: u64) -> bool {
        self.used_by.is_none() && now < self.not_after
    }

    fn sign(&mut self, key: &NetworkKey, admin: NodeId) {
        let pass = unhex(&self.pass).and_then(|p| Some(Pass(p.try_into().ok()?)));
        let invitation = pass.map(|p| Invitation::new(&p, admin, self.not_after));
        self.signed = invitation.and_then(|i| key.invite(&i).ok());
    }
}

/// What a new member gets.
pub struct Admitted {
    pub certificate: Vec<u8>,
    pub roster: Vec<u8>,
    pub revocations: Vec<u8>,
}

/// What a new member knew before.
pub struct Known {
    /// Who has invited it.
    pub admin: NodeId,
    pub relays: Vec<NetworkRelay>,
    /// Those of the administrator's computer.
    pub addresses: Vec<SocketAddr>,
}

/// Why nobody is let in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// It is wrong, too old, or was used already.
    Invitation,
    /// There is no address left.
    Full,
    /// Something went wrong here.
    Failed,
}

pub struct Network {
    directory: PathBuf,
    own: NodeId,
    pub id: NetworkId,
    pub certificate: Vec<u8>,
    /// What it says.
    pub member: Member,
    pub roster: Roster,
    pub signed_roster: Vec<u8>,
    revocations: RevocationList,
    pub signed_revocations: Vec<u8>,
    saved: Saved,
    admin: Option<(NetworkKey, Admin)>,
    /// What members offer, if this computer manages the network. They tell it again after every
    /// start.
    requests: BTreeMap<NodeId, Vec<Subnet>>,
}

/// Everything that another computer needs for managing the network.
#[derive(Serialize, Deserialize)]
pub struct Backup {
    admin: Admin,
    roster: String,
    revocations: String,
    relays: Vec<NetworkRelay>,
}

impl Backup {
    pub fn id(&self) -> Option<NetworkId> {
        NetworkKey::from_secret_str(&self.admin.key).ok().map(|key| key.id())
    }
}

fn failed(e: Error) -> io::Error {
    io::Error::other(e)
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    digest(&SHA256, &parts.concat()).as_ref().try_into().expect("SHA-256 is 32 bytes")
}

/// A private range of a network and an address of a node in it, which need no list of who has
/// which.
fn ipv6(network: &NetworkId, node: &NodeId) -> Ipv6Addr {
    let (net, host) =
        (hash(&[b"plymesh-ipv6", network.as_bytes()]), hash(&[b"plymesh-ipv6", node.as_bytes()]));
    let mut all = [0; 16];
    all[0] = 0xfd;
    all[1..8].copy_from_slice(&net[..7]);
    all[8..].copy_from_slice(&host[..8]);
    all.into()
}

/// A random part of 10.0.0.0/8 that none of these networks overlaps with.
pub fn choose_range(used: &[(IpAddr, u8)]) -> io::Result<Subnet> {
    let mut random = [0; 4];
    for _ in 0..1000 {
        fill(&mut random).map_err(|_| io::Error::other("no random numbers available"))?;
        let bits = 10 << 24 | u32::from_be_bytes(random) >> 8;
        let addr = Ipv4Addr::from(bits & u32::MAX << (32 - u32::from(RANGE_BITS)));
        let range = Subnet::new(addr.into(), RANGE_BITS).map_err(failed)?;
        if !used.iter().any(|(ip, prefix)| overlaps(&range, *ip, *prefix)) {
            return Ok(range);
        }
    }
    Err(wrong("all of 10.0.0.0/8 is in use, choose a range with --range"))
}

/// Whether nothing on the Internet has these addresses.
fn is_private(range: &Subnet) -> bool {
    let private = [([10, 0, 0, 0], 8), ([172, 16, 0, 0], 12), ([192, 168, 0, 0], 16)];
    // The last one is for providers, and other networks of this kind use it, too.
    let mut all = private.into_iter().chain([([100, 64, 0, 0], 10)]);
    all.any(|(ip, prefix)| {
        range.prefix() >= prefix && overlaps(range, Ipv4Addr::from(ip).into(), prefix)
    })
}

fn is_range(range: &Subnet) -> bool {
    (8..=28).contains(&range.prefix()) && is_private(range)
}

pub fn parse_range(text: &str) -> io::Result<Subnet> {
    let parsed = text.split_once('/').and_then(|(ip, prefix)| {
        Subnet::new(IpAddr::V4(ip.parse().ok()?), prefix.parse().ok()?).ok()
    });
    parsed.filter(is_range).ok_or_else(|| {
        wrong("a range is a private network with 8 to 28 bits, for example 10.20.0.0/22")
    })
}

/// The system sends everything for the range and these addresses into the network. Whoever
/// manages it must not get what is for somebody else, for example a DNS server.
fn check_addresses(roster: &Roster, id: &NetworkId) -> io::Result<()> {
    let range = &roster.range;
    let is_good = |node: &NodeId, ip: &IpAddr| match ip {
        IpAddr::V4(v4) => {
            let host = u32::from(*v4) & !(u32::MAX << (32 - u32::from(range.prefix())));
            // The first one is this computer itself, see [`crate::tunnel`].
            range.contains(*ip) && host > 1
        }
        IpAddr::V6(v6) => *v6 == ipv6(id, node),
    };
    let mut all = roster.members.iter().flat_map(|e| e.addresses.iter().map(|ip| (&e.node, ip)));
    if is_range(range) && all.all(|(node, ip)| is_good(node, ip)) {
        return Ok(());
    }
    Err(io::Error::other("the network has addresses that do not belong to it"))
}

/// A network that others can use through a computer.
pub fn parse_subnet(text: &str) -> io::Result<Subnet> {
    let error = || wrong(format!("{text:?} is not a local network like 192.168.1.0/24"));
    let (ip, prefix) = text.split_once('/').ok_or_else(error)?;
    let ip: Ipv4Addr = ip.parse().map_err(|_| error())?;
    let prefix = prefix.parse().ok().filter(|n| (8..=32).contains(n)).ok_or_else(error)?;
    let is_special = ip.is_loopback() || ip.is_multicast() || ip.is_link_local();
    if is_special || ip.octets()[0] == 0 || ip.octets()[0] >= 240 {
        return Err(error());
    }
    let start = Ipv4Addr::from(u32::from(ip) & u32::MAX << (32 - u32::from(prefix)));
    // Better than guessing what was meant.
    let is_start = start == ip;
    let hint = || wrong(format!("{text} is an address, its network is {start}/{prefix}"));
    if is_start { Subnet::new(ip.into(), prefix).map_err(failed) } else { Err(hint()) }
}

/// Makes a name of whatever the computer is called.
pub fn to_name(text: &str) -> String {
    let first = text.split('.').next().unwrap_or_default().to_lowercase();
    let name: String =
        first.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let name = name.trim_matches('-');
    let name = name.get(..name.len().min(MAX_NAME)).unwrap_or_default().trim_end_matches('-');
    if name.is_empty() { "computer".into() } else { name.into() }
}

impl Network {
    // Files

    pub fn load(directory: &Path, own: NodeId) -> io::Result<Self> {
        let read = |file: &str| {
            let path = directory.join(file);
            fs::read(&path)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
        };
        let optional = |file: &str| match read(file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            other => other.map(Some),
        };
        let saved: Saved = serde_json::from_slice(&read(NETWORK_FILE)?)?;
        let id: NetworkId = saved.id.parse().map_err(failed)?;
        let certificate = read(CERTIFICATE_FILE)?;
        // Whether it is valid now is not important here, because it can be renewed.
        let member = Member::open(&certificate, &id, &own).map_err(failed)?;
        let signed_roster = read(ROSTER_FILE)?;
        let roster = Roster::verify(&signed_roster, &id).map_err(failed)?;
        let signed_revocations = optional(REVOCATIONS_FILE)?.unwrap_or_default();
        let revocations = read_revocations(&signed_revocations, &id).map_err(failed)?;
        let admin = match optional(ADMIN_FILE)? {
            Some(json) => {
                let mut admin: Admin = serde_json::from_slice(&json)?;
                let key = NetworkKey::from_secret_str(&admin.key).map_err(failed)?;
                admin.invites.iter_mut().for_each(|i| i.sign(&key, own));
                Some((key, admin))
            }
            None => None,
        };
        let directory = directory.to_owned();
        Ok(Self {
            directory,
            own,
            id,
            certificate,
            member,
            roster,
            signed_roster,
            revocations,
            signed_revocations,
            saved,
            admin,
            requests: BTreeMap::new(),
        })
    }

    fn save(&self, file: &str, data: &[u8]) -> io::Result<()> {
        write(&self.directory.join(file), data)
    }

    fn save_admin(&self) -> io::Result<()> {
        let Some((_, admin)) = &self.admin else { return Ok(()) };
        self.save(ADMIN_FILE, &serde_json::to_vec_pretty(admin)?)
    }

    fn save_all(&self) -> io::Result<()> {
        create_private(&self.directory)?;
        self.save_admin()?;
        self.save(CERTIFICATE_FILE, &self.certificate)?;
        self.save(ROSTER_FILE, &self.signed_roster)?;
        if !self.signed_revocations.is_empty() {
            self.save(REVOCATIONS_FILE, &self.signed_revocations)?;
        }
        // The last, because without it there is no network.
        self.save(NETWORK_FILE, &serde_json::to_vec_pretty(&self.saved)?)
    }

    /// Forgets the network.
    pub fn delete(self) -> io::Result<()> {
        // In this order, so that a failure does not leave half of a network.
        for file in [NETWORK_FILE, ADMIN_FILE, CERTIFICATE_FILE, ROSTER_FILE, REVOCATIONS_FILE] {
            match fs::remove_file(self.directory.join(file)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        fs::remove_dir(&self.directory)
    }

    // A new network, or a new member

    pub fn create(
        parent: &Path,
        own: NodeId,
        name: &str,
        machine: &str,
        range: Subnet,
        now: u64,
    ) -> io::Result<Self> {
        let is_good = |n: &str| match is_name(n) {
            true => Ok(()),
            false => Err(wrong(format!(
                "{n:?} is not a name: they have up to 63 lowercase letters, digits and \"-\""
            ))),
        };
        is_good(name).and_then(|()| is_good(machine))?;
        let key = NetworkKey::generate().map_err(failed)?;
        let admin = Admin {
            key: key.to_secret_string().to_string(),
            // The first two are the network itself, and for looking up names.
            next: 2,
            issued: BTreeMap::new(),
            invites: Vec::new(),
        };
        let roster = Roster::new(now, name, own, range);
        let mut this = Self {
            directory: parent.join(key.id().to_string()),
            own,
            id: key.id(),
            certificate: Vec::new(),
            member: Member::new(own, 0, 0, 0),
            signed_roster: Vec::new(),
            roster,
            revocations: RevocationList::default(),
            signed_revocations: Vec::new(),
            saved: Saved { name: name.into(), id: key.id().to_string(), ..Saved::default() },
            admin: Some((key, admin)),
            requests: BTreeMap::new(),
        };
        create_private(&this.directory)?;
        this.add(own, machine)?;
        this.certificate = this.issue(&own, now)?;
        this.member = Member::open(&this.certificate, &this.id, &own).map_err(failed)?;
        this.sign_roster(now)?;
        this.save_all()?;
        Ok(this)
    }

    /// With what the administrator's computer has sent. `name` chooses one for this computer.
    pub fn join(
        parent: &Path,
        own: NodeId,
        name: impl FnOnce(&Roster, &NetworkId) -> String,
        admitted: Admitted,
        Known { admin, relays, addresses }: Known,
        now: u64,
    ) -> io::Result<Self> {
        let Admitted { certificate, roster: signed_roster, revocations: signed_revocations } =
            admitted;
        // It is the network of whoever has made the code, and that was checked.
        let id = plymesh::proto::membership::claimed_network(&certificate).map_err(failed)?;
        let revocations = read_revocations(&signed_revocations, &id).map_err(failed)?;
        let member = Member::verify(&certificate, &id, &own, Some(&revocations), now);
        let member = member.map_err(|e| match e {
            Error::Certificate(Invalid::NotYetValid | Invalid::Expired) => {
                wrong("the clocks of the two computers differ, set the wrong one and try again")
            }
            e => failed(e),
        })?;
        let roster = Roster::verify(&signed_roster, &id).map_err(failed)?;
        if roster.admin != admin || roster.get(&own).is_none() {
            return Err(io::Error::other("the answer does not fit to the invitation"));
        }
        check_addresses(&roster, &id)?;
        let addresses = [(admin.to_string(), addresses)].into();
        let (name, id_text) = (name(&roster, &id), id.to_string());
        let saved = Saved { name, id: id_text, relays, addresses, ..Saved::default() };
        let this = Self {
            directory: parent.join(id.to_string()),
            own,
            id,
            certificate,
            member,
            roster,
            signed_roster,
            revocations,
            signed_revocations,
            saved,
            admin: None,
            requests: BTreeMap::new(),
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

    /// Whether this computer manages the network.
    pub fn is_admin(&self) -> bool {
        self.admin.is_some() && self.roster.admin == self.own
    }

    /// Whether the administrator has removed this node.
    pub fn is_removed(&self) -> bool {
        self.revocations.covers(&self.own, self.member.serial)
    }

    /// Other members that this node may talk to.
    pub fn others(&self) -> impl Iterator<Item = &Entry> {
        let is_removed = self.is_removed();
        self.roster.members.iter().filter(move |e| e.node != self.own && !is_removed)
    }

    pub fn sequences(&self) -> [u64; 2] {
        [self.roster.sequence, self.revocations.sequence]
    }

    /// Checks the certificate of another node.
    pub fn check(&self, node: &NodeId, certificate: &[u8], now: u64) -> Result<Member, Error> {
        let list = Some(&self.revocations);
        let result = Member::verify(certificate, &self.id, node, list, now);
        let is_expired = result == Err(Error::Certificate(Invalid::Expired));
        if is_expired && self.is_admin() && self.roster.get(node).is_some() {
            // It was away for long, and gets a new one from here.
            return Member::open(certificate, &self.id, node);
        }
        result
    }

    /// Returns whether the roster is newer than the one that was known.
    pub fn on_roster(&mut self, signed: &[u8]) -> io::Result<bool> {
        let new = Roster::verify(signed, &self.id).map_err(failed)?;
        if new.sequence <= self.roster.sequence {
            return Ok(false);
        }
        check_addresses(&new, &self.id)?;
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
    pub fn on_renewed(&mut self, certificate: &[u8], now: u64) -> io::Result<bool> {
        let list = Some(&self.revocations);
        let new = Member::verify(certificate, &self.id, &self.own, list, now).map_err(failed)?;
        if new.serial <= self.member.serial {
            return Ok(false);
        }
        self.save(CERTIFICATE_FILE, certificate)?;
        (self.member, self.certificate) = (new, certificate.to_vec());
        Ok(true)
    }

    /// Where a member was the last time.
    pub fn addresses(&self, node: &NodeId) -> &[SocketAddr] {
        self.saved.addresses.get(&node.to_string()).map_or(&[], Vec::as_slice)
    }

    /// Returns whether they were not known.
    pub fn set_addresses(&mut self, node: &NodeId, addresses: &[SocketAddr]) -> io::Result<bool> {
        if self.addresses(node) == addresses || self.roster.get(node).is_none() {
            return Ok(false);
        }
        self.saved.addresses.insert(node.to_string(), addresses.to_vec());
        let roster = &self.roster;
        let is_member = |n: &String| n.parse().is_ok_and(|n| roster.get(&n).is_some());
        self.saved.addresses.retain(|n, _| is_member(n));
        self.save(NETWORK_FILE, &serde_json::to_vec_pretty(&self.saved)?)?;
        Ok(true)
    }

    pub fn relays(&self) -> &[NetworkRelay] {
        &self.saved.relays
    }

    /// The administrator's computer has them from its configuration.
    pub fn set_relays(&mut self, relays: Vec<NetworkRelay>) -> io::Result<bool> {
        if self.saved.relays == relays {
            return Ok(false);
        }
        self.saved.relays = relays;
        self.save(NETWORK_FILE, &serde_json::to_vec_pretty(&self.saved)?)?;
        Ok(true)
    }

    /// The relays and why this node may use them.
    pub fn accesses(&self) -> Vec<(RelayAddr, Access)> {
        let all = self.saved.relays.iter().filter(|_| !self.is_removed());
        let access = |r: &NetworkRelay| {
            let access = match &r.token {
                Some(token) => Access::Token(token.clone()),
                None => Access::Certificate(self.certificate.clone()),
            };
            Some((r.address.parse().ok()?, access))
        };
        all.filter_map(access).collect()
    }

    /// What relays that know the network should know, too.
    pub fn notices(&self, now: u64) -> Vec<Notice> {
        let list = (!self.signed_revocations.is_empty())
            .then(|| Notice::RevocationList(self.signed_revocations.clone()));
        let mut all: Vec<_> = list.into_iter().collect();
        if let Some((_, admin)) = &self.admin {
            let open = admin.invites.iter().filter(|i| i.is_open(now));
            all.extend(open.filter_map(|i| i.signed.clone().map(Notice::Invitation)));
        }
        all
    }

    // Subnets

    fn save_own(&self) -> io::Result<()> {
        self.save(NETWORK_FILE, &serde_json::to_vec_pretty(&self.saved)?)
    }

    /// What this computer wants to let others use.
    pub fn offered(&self) -> Vec<Subnet> {
        self.saved.offered.iter().filter_map(|s| s.parse().ok()).collect()
    }

    /// Those that a member lets others use, and the administrator has agreed to.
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

    /// What members offer without an agreement. Only the administrator's computer knows it.
    pub fn requests(&self) -> impl Iterator<Item = (Subnet, NodeId)> {
        let all = self.requests.iter().flat_map(|(n, all)| all.iter().map(|s| (*s, *n)));
        all.filter(|(s, n)| !self.subnets_of(n).contains(s))
    }

    /// Lets others use a network of this computer, or not any more.
    pub fn offer(&mut self, subnet: Subnet, is_offered: bool, now: u64) -> io::Result<()> {
        let text = subnet.to_string();
        let is_there = self.saved.offered.contains(&text);
        if !is_offered && !is_there {
            return Err(wrong(format!("this computer does not offer {subnet}")));
        }
        if is_offered && !is_there {
            if self.is_inside(&subnet) {
                return Err(wrong(format!("{subnet} is a part of the network itself")));
            }
            if self.saved.offered.len() >= MAX_SUBNETS {
                return Err(wrong(format!("a computer can offer up to {MAX_SUBNETS} subnets")));
            }
        }
        self.saved.offered.retain(|s| *s != text);
        if is_offered {
            self.saved.offered.push(text);
        }
        self.save_own()?;
        if self.is_admin() {
            // It is the same person who would have to agree.
            let own = self.own;
            self.on_routes(own, self.offered(), now)?;
            if is_offered {
                self.agree(&own, subnet, true, now)?;
            }
        }
        Ok(())
    }

    fn is_inside(&self, subnet: &Subnet) -> bool {
        let range = &self.roster.range;
        range.contains(subnet.addr()) && range.prefix() <= subnet.prefix()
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
                Err(wrong(format!("this computer does not use {subnet}")))
            };
        }
        let mut all: Vec<_> = self.others().filter(|e| e.subnets.contains(&subnet)).collect();
        if let Some(node) = through {
            all.retain(|e| e.node == node);
        }
        let node = match all[..] {
            [e] => e.node,
            [] if self.offered().contains(&subnet) => {
                return Err(wrong(format!("this computer offers {subnet} itself")));
            }
            [] => {
                let text = format!("nobody offers {subnet}, see \"network route list\"");
                return Err(wrong(text));
            }
            _ => {
                let names: Vec<_> = all.iter().map(|e| e.name.as_str()).collect();
                let text =
                    format!("{} offer {subnet}, choose one with --through", names.join(", "));
                return Err(wrong(text));
            }
        };
        self.saved.used.retain(|u| u.subnet != text);
        self.saved.used.push(Used { subnet: text, node: node.to_string() });
        self.save_own()
    }

    /// A member has told what it offers. Returns whether something has changed.
    pub fn on_routes(&mut self, node: NodeId, all: Vec<Subnet>, now: u64) -> io::Result<bool> {
        if !self.is_admin() || self.roster.get(&node).is_none() {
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
        self.admin()?;
        let is_agreed_already = self.subnets_of(node).contains(&subnet);
        if !is_agreed {
            if !is_agreed_already {
                return Err(wrong(format!("{subnet} was not approved")));
            }
            return self.set_subnets(node, |s| *s != subnet, None, now);
        }
        if is_agreed_already {
            return Ok(());
        }
        if !self.requests.get(node).is_some_and(|all| all.contains(&subnet)) {
            let text = format!(
                "that computer does not offer {subnet}, or has not been connected. Run \"network \
                 route advertise {subnet}\" there first"
            );
            return Err(wrong(text));
        }
        if self.is_inside(&subnet) {
            return Err(wrong(format!("{subnet} is a part of the network itself")));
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
        let Some(mut entry) = self.roster.get(node).cloned() else {
            return Err(wrong("not a member"));
        };
        entry.subnets.retain(stays);
        entry.subnets.extend(new);
        self.roster.insert(entry);
        self.sign_roster(now)?;
        self.renew_own(now).map(|_| ())
    }

    // Managing

    fn admin(&mut self) -> io::Result<&mut (NetworkKey, Admin)> {
        let is_admin = self.is_admin();
        let name = self.saved.name.clone();
        let error = || wrong(format!("another computer manages the network {name}"));
        self.admin.as_mut().filter(|_| is_admin).ok_or_else(error)
    }

    /// Adds a member to the roster, with a name that is like the wanted one.
    fn add(&mut self, node: NodeId, name: &str) -> io::Result<()> {
        if self.roster.get(&node).is_some() {
            return Ok(());
        }
        let is_free = |name: &str| !self.roster.members.iter().any(|e| e.name == name);
        let names = (2..).map(|n| format!("{}-{n}", &name[..name.len().min(MAX_NAME - 5)]));
        let mut names = std::iter::once(name.to_owned()).chain(names);
        let mut entry = Entry::new(node, names.find(|n| is_free(n)).expect("there are many"));
        let range = self.roster.range;
        let IpAddr::V4(base) = range.addr() else { return Err(wrong("not an IPv4 range")) };
        let size = 1u32 << (32 - u32::from(range.prefix()));
        let addresses = self.roster.members.iter().flat_map(|e| &e.addresses);
        let used: std::collections::HashSet<_> = addresses.copied().collect();
        let (id, own) = (self.id, self.admin()?);
        // Not one that was free only recently, as long as there are others.
        let hosts = (own.1.next..size - 1).chain(2..own.1.next.min(size - 1));
        let ip = |host| IpAddr::V4(Ipv4Addr::from(u32::from(base) + host));
        let host = hosts.into_iter().find(|h| !used.contains(&ip(*h)));
        let host = host.ok_or_else(|| wrong("there is no address left in the network"))?;
        own.1.next = host + 1;
        entry.addresses = vec![ip(host), ipv6(&id, &node).into()];
        self.roster.insert(entry);
        Ok(())
    }

    /// Signs a certificate for somebody in the roster.
    fn issue(&mut self, node: &NodeId, now: u64) -> io::Result<Vec<u8>> {
        let entry = self.roster.get(node).ok_or_else(|| wrong("not a member"))?.clone();
        let revoked = self.revocations.revoked.get(node).copied().unwrap_or(0);
        let (key, admin) = self.admin()?;
        let last = admin.issued.get(&node.to_string()).map_or(0, |i| i.serial).max(revoked);
        let mut member =
            Member::new(*node, now.max(last + 1), now.saturating_sub(EARLIER), now + VALIDITY);
        (member.addresses, member.subnets) = (entry.addresses, entry.subnets);
        let signed = key.admit(&member).map_err(failed)?;
        let issued = Issued { serial: member.serial, not_after: member.not_after };
        admin.issued.insert(node.to_string(), issued);
        self.save_admin()?;
        Ok(signed)
    }

    /// Makes changes of the roster known.
    fn sign_roster(&mut self, now: u64) -> io::Result<()> {
        // Even if this continues from an old backup, the number is higher than before.
        self.roster.sequence = now.max(self.roster.sequence + 1);
        let roster = self.roster.clone();
        self.signed_roster = self.admin()?.0.sign_roster(&roster).map_err(failed)?;
        self.save(ROSTER_FILE, &self.signed_roster)
    }

    /// Returns the secret for the new member.
    pub fn invite(&mut self, lifetime: u64, now: u64) -> io::Result<InviteSecret> {
        let own = self.own;
        let (key, admin) = self.admin()?;
        admin.invites.retain(|i| now < i.not_after);
        if admin.invites.len() >= MAX_INVITES {
            return Err(wrong("there are too many invitations, wait until some have ended"));
        }
        let secret = InviteSecret::generate().map_err(failed)?;
        let (pass, proof) = (hex(&secret.pass().0), hex(&secret.proof().0));
        let (not_after, used_by, signed) = (now + lifetime, None, None);
        let mut invite = Invite { pass, proof, not_after, used_by, signed };
        invite.sign(key, own);
        admin.invites.push(invite);
        self.save_admin()?;
        Ok(secret)
    }

    /// Lets a node in that has an invitation.
    pub fn admit(
        &mut self,
        node: NodeId,
        proof: &Proof,
        name: &str,
        now: u64,
    ) -> Result<Admitted, Rejection> {
        let id = node.to_string();
        let Ok((_, admin)) = self.admin() else { return Err(Rejection::Invitation) };
        let fits = |i: &&mut Invite| {
            let known = unhex(&i.proof).and_then(|p| Some(Proof(p.try_into().ok()?)));
            known.is_some_and(|k| k.is(proof))
                && now < i.not_after
                && i.used_by.as_ref().is_none_or(|by| *by == id)
        };
        let invite = admin.invites.iter_mut().find(fits).ok_or(Rejection::Invitation)?;
        invite.used_by = Some(id);
        // Nobody else can use it, whatever happens next.
        self.save_admin().map_err(|_| Rejection::Failed)?;
        let is_new = self.roster.get(&node).is_none();
        let name = if is_name(name) { name.to_owned() } else { to_name(name) };
        self.add(node, &name).map_err(|_| Rejection::Full)?;
        let done = (|| {
            let certificate = self.issue(&node, now)?;
            if is_new {
                self.sign_roster(now)?;
            }
            Ok::<_, io::Error>(certificate)
        })();
        let certificate = done.map_err(|_| Rejection::Failed)?;
        let (roster, revocations) = (self.signed_roster.clone(), self.signed_revocations.clone());
        Ok(Admitted { certificate, roster, revocations })
    }

    /// A new certificate for a member, if it is time for that.
    pub fn renew(&mut self, member: &Member, now: u64) -> io::Result<Option<Vec<u8>>> {
        let Some(entry) = self.roster.get(&member.node) else { return Ok(None) };
        let is_old = now >= member.not_before.saturating_add(RENEW_AFTER);
        // Or it says something else than the roster.
        let is_due = is_old || member.subnets != entry.subnets;
        if !self.is_admin() || !is_due {
            return Ok(None);
        }
        self.issue(&member.node, now).map(Some)
    }

    /// The same for this node, if it manages the network.
    pub fn renew_own(&mut self, now: u64) -> io::Result<bool> {
        let own = self.member.clone();
        match self.renew(&own, now)? {
            Some(new) => self.on_renewed(&new, now),
            None => Ok(false),
        }
    }

    /// Removes a member at once.
    pub fn remove(&mut self, node: &NodeId, now: u64) -> io::Result<()> {
        if *node == self.own {
            return Err(wrong("this computer manages the network, see \"network leave\""));
        }
        let mut list = self.revocations.clone();
        let (key, admin) = self.admin()?;
        // Those whose certificates have expired anyway need not be on the list.
        let skew = plymesh::proto::membership::CLOCK_SKEW;
        admin.issued.retain(|_, i| now < i.not_after + skew);
        list.revoked.retain(|n, _| admin.issued.contains_key(&n.to_string()));
        // It may have one that a restored backup knows nothing about.
        let last = admin.issued.get(&node.to_string()).map_or(0, |i| i.serial).max(now);
        admin.issued.insert(node.to_string(), Issued { serial: last, not_after: now + VALIDITY });
        list.revoked.insert(*node, last);
        if list.revoked.len() > MAX_REVOKED {
            return Err(wrong("too many members were removed in the last months"));
        }
        list.sequence = now.max(list.sequence + 1);
        let signed = key.revoke(&list).map_err(failed)?;
        self.save_admin()?;
        self.save(REVOCATIONS_FILE, &signed)?;
        (self.revocations, self.signed_revocations) = (list, signed);
        self.roster.remove(node);
        self.sign_roster(now)
    }

    /// Whether this node accepts another one with this certificate, which was checked before.
    pub fn accepts(&self, member: &Member, now: u64) -> bool {
        let is_current = member.check_time(now).is_ok() || self.is_admin();
        let is_in = !self.is_removed() && self.roster.get(&member.node).is_some();
        is_in && is_current && !self.revocations.covers(&member.node, member.serial)
    }

    /// Takes an invitation back, for which nobody will get the code.
    pub fn withdraw(&mut self, secret: &InviteSecret) -> io::Result<()> {
        let pass = hex(&secret.pass().0);
        self.admin()?.1.invites.retain(|i| i.pass != pass);
        self.save_admin()
    }

    /// How many invitations can still be used.
    pub fn invitations(&self, now: u64) -> usize {
        let count = |a: &Admin| a.invites.iter().filter(|i| i.is_open(now)).count();
        self.admin.as_ref().map_or(0, |(_, a)| count(a))
    }

    /// Everything for managing the network from another computer.
    pub fn backup(&mut self) -> io::Result<Vec<u8>> {
        let admin = self.admin()?.1.clone();
        let backup = Backup {
            admin,
            roster: hex(&self.signed_roster),
            revocations: hex(&self.signed_revocations),
            relays: self.saved.relays.clone(),
        };
        Ok(serde_json::to_vec_pretty(&backup)?)
    }

    /// Which network a backup is for.
    pub fn read_backup(backup: &[u8]) -> io::Result<Backup> {
        serde_json::from_slice(backup).map_err(|_| wrong("this is not a backup of a network"))
    }

    /// Manages the network from this computer. `known` is what it knows as a member.
    pub fn restore(
        parent: &Path,
        own: NodeId,
        backup: Backup,
        known: Option<&Self>,
        name: impl FnOnce(&Roster, &NetworkId) -> String,
        machine: &str,
        now: u64,
    ) -> io::Result<Self> {
        let Backup { mut admin, roster, revocations, relays } = backup;
        // They lead to the other computer.
        admin.invites.clear();
        let key = NetworkKey::from_secret_str(&admin.key).map_err(failed)?;
        let id = key.id();
        let bytes = |text: &str| unhex(text).ok_or_else(|| wrong("the backup is damaged"));
        let (mut signed_roster, mut signed_revocations) = (bytes(&roster)?, bytes(&revocations)?);
        let mut roster = Roster::verify(&signed_roster, &id).map_err(failed)?;
        check_addresses(&roster, &id)?;
        let mut revocations = read_revocations(&signed_revocations, &id).map_err(failed)?;
        // This node may know more than there was at the time of the backup.
        if let Some(known) = known.filter(|k| k.id == id) {
            if known.roster.sequence > roster.sequence {
                (roster, signed_roster) = (known.roster.clone(), known.signed_roster.clone());
            }
            if known.revocations.sequence > revocations.sequence {
                revocations = known.revocations.clone();
                signed_revocations = known.signed_revocations.clone();
            }
        }
        for (node, serial) in &revocations.revoked {
            let issued = admin.issued.entry(node.to_string());
            issued.or_insert(Issued { serial: *serial, not_after: now + VALIDITY });
        }
        let known = known.map(|k| k.saved.clone()).unwrap_or_default();
        let saved = Saved { name: name(&roster, &id), id: id.to_string(), relays, ..known };
        let mut this = Self {
            directory: parent.join(id.to_string()),
            own,
            id,
            certificate: Vec::new(),
            member: Member::new(own, 0, 0, 0),
            roster,
            signed_roster,
            revocations,
            signed_revocations,
            saved,
            admin: Some((key, admin)),
            requests: BTreeMap::new(),
        };
        create_private(&this.directory)?;
        this.roster.admin = own;
        this.add(own, machine)?;
        this.certificate = this.issue(&own, now)?;
        this.member = Member::open(&this.certificate, &id, &own).map_err(failed)?;
        this.sign_roster(now)?;
        this.save_all()?;
        Ok(this)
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

    use super::*;

    const NOW: u64 = 1_800_000_000;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let name = format!("plymesh-networks-{}", &crate::state::new_secret().unwrap()[..12]);
            Self(std::env::temp_dir().join(name))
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

    fn create(dir: &TempDir, own: NodeId, range: &str) -> Network {
        Network::create(&dir.0, own, "home", "nas", parse_range(range).unwrap(), NOW).unwrap()
    }

    fn admit(admin: &mut Network, node: NodeId, name: &str) -> Admitted {
        let proof = admin.invite(60, NOW).unwrap().proof();
        admin.admit(node, &proof, name, NOW).ok().unwrap()
    }

    fn known(admin: NodeId) -> Known {
        Known { admin, relays: Vec::new(), addresses: Vec::new() }
    }

    fn join(dir: &TempDir, admin: &mut Network, node: NodeId) -> Network {
        let (admitted, inviter) = (admit(admin, node, "laptop"), admin.roster.admin);
        let name = |r: &Roster, _: &NetworkId| r.name.clone();
        Network::join(&dir.0, node, name, admitted, known(inviter), NOW).unwrap()
    }

    #[test]
    fn everything_is_there_after_a_restart() {
        let (dir, other) = (TempDir::new(), TempDir::new());
        let (own, b) = (node(), node());
        let mut admin = create(&dir, own, "10.1.2.0/24");
        let mut member = join(&other, &mut admin, b);
        assert!(admin.is_admin() && !member.is_admin());
        assert!(member.invite(60, NOW).is_err() && member.remove(&own, NOW).is_err());
        member.set_addresses(&own, &["192.0.2.1:5".parse().unwrap()]).unwrap();
        admin.remove(&b, NOW + 1).unwrap();

        let admin = Network::load(&admin.directory, own).unwrap();
        assert!(admin.is_admin() && admin.roster.members.len() == 1);
        assert_eq!(admin.name(), "home");
        assert!(!admin.accepts(&member.member, NOW + 1));
        let mut member = Network::load(&member.directory, b).unwrap();
        assert_eq!(member.addresses(&own).len(), 1);
        assert!(member.accepts(&admin.member, NOW));
        assert!(member.on_revocations(&admin.signed_revocations).unwrap() && member.is_removed());
        assert!(!member.on_revocations(&admin.signed_revocations).unwrap());
        assert!(member.others().next().is_none() && !member.accepts(&admin.member, NOW));
        // The files are for another node.
        assert!(Network::load(&member.directory, own).is_err());
        let path = member.directory.clone();
        member.delete().unwrap();
        assert!(!path.exists());
        #[cfg(unix)]
        for file in [ADMIN_FILE, NETWORK_FILE] {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(admin.directory.join(file)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{file}");
        }
    }

    #[test]
    fn invitations_end() {
        let dir = TempDir::new();
        let mut admin = create(&dir, node(), "10.1.2.0/24");
        let (a, b) = (node(), node());
        let [first, second, third] = [(); 3].map(|()| admin.invite(60, NOW).unwrap());
        assert_eq!((admin.invitations(NOW), admin.notices(NOW).len()), (3, 3));
        // Relays are not told again without a reason.
        assert!(admin.notices(NOW) == admin.notices(NOW + 1));
        let wrong = InviteSecret::generate().unwrap().proof();
        assert_eq!(admin.admit(a, &wrong, "a", NOW).err(), Some(Rejection::Invitation));
        assert_eq!(
            admin.admit(a, &first.proof(), "a", NOW + 60).err(),
            Some(Rejection::Invitation)
        );
        assert!(admin.admit(a, &first.proof(), "a", NOW + 59).is_ok());
        // The answer may have got lost, but nobody else can use it.
        assert!(admin.admit(a, &first.proof(), "a", NOW + 59).is_ok());
        assert_eq!(
            admin.admit(b, &first.proof(), "b", NOW + 59).err(),
            Some(Rejection::Invitation)
        );
        admin.withdraw(&second).unwrap();
        assert_eq!(admin.admit(b, &second.proof(), "b", NOW).err(), Some(Rejection::Invitation));
        let mut admin = Network::load(&admin.directory, admin.own).unwrap();
        assert_eq!(admin.invitations(NOW), 1);
        assert!(admin.admit(b, &third.proof(), "b", NOW).is_ok());
        assert!(admin.notices(NOW).is_empty());
        assert_eq!(admin.roster.members.len(), 3);
    }

    #[test]
    fn names_and_addresses_are_unique() {
        let dir = TempDir::new();
        // With room for the administrator and four others.
        let mut admin = create(&dir, node(), "10.1.2.0/28");
        for _ in 0..3 {
            let _ = admit(&mut admin, node(), "Tao's MacBook.local");
        }
        let names: Vec<_> = admin.roster.members.iter().map(|e| e.name.as_str()).collect();
        for name in ["nas", "tao-s-macbook", "tao-s-macbook-2", "tao-s-macbook-3"] {
            assert!(names.contains(&name), "{names:?}");
        }
        // An address is not used again at once.
        let find = |n: &Network, name: &str| {
            n.roster.members.iter().find(|e| e.name == name).unwrap().clone()
        };
        let old = find(&admin, "tao-s-macbook-3");
        admin.remove(&old.node, NOW).unwrap();
        let _ = admit(&mut admin, node(), "new");
        assert_ne!(find(&admin, "new").addresses, old.addresses);
        let mut count = admin.roster.members.len();
        let last = loop {
            let proof = admin.invite(60, NOW).unwrap().proof();
            match admin.admit(node(), &proof, "x", NOW) {
                Ok(_) => count += 1,
                Err(e) => break e,
            }
        };
        // Without the network itself, the one for names, and the last one.
        assert_eq!((last, count), (Rejection::Full, 13));
        let inside = |e: &Entry| admin.roster.range.contains(e.addresses[0]);
        assert!(admin.roster.members.iter().all(inside));
        // The full one did not add anybody.
        assert_eq!(admin.roster.members.len(), count);
    }

    #[test]
    fn certificates_are_renewed_in_time() {
        let (dir, other) = (TempDir::new(), TempDir::new());
        let mut admin = create(&dir, node(), "10.1.2.0/24");
        let mut member = join(&other, &mut admin, node());
        let old = member.member.clone();
        assert_eq!(admin.renew(&old, NOW + RENEW_AFTER - 2 * EARLIER).unwrap(), None);
        // Even after its end, but others do not accept it any more.
        let late = NOW + 2 * VALIDITY;
        let e = member.check(&admin.own, &admin.certificate, late).unwrap_err();
        assert_eq!(e, Error::Certificate(Invalid::Expired));
        assert_eq!(admin.check(&old.node, &member.certificate, late).unwrap(), old);
        assert!(admin.accepts(&old, late) && !member.accepts(&admin.member, late));
        let new = admin.renew(&old, late).unwrap().unwrap();
        assert!(member.on_renewed(&new, late).unwrap() && !member.on_renewed(&new, late).unwrap());
        assert!(admin.renew_own(late).unwrap() && !admin.renew_own(late).unwrap());
        assert!(member.accepts(&admin.member, late) && member.member.serial > old.serial);
        assert_eq!(member.member.addresses, old.addresses);
        // Those who were removed get none.
        admin.remove(&old.node, late).unwrap();
        assert_eq!(admin.renew(&member.member, late + VALIDITY).unwrap(), None);
        assert!(!admin.accepts(&member.member, late));
    }

    #[test]
    fn an_old_backup_is_enough() {
        let (dir, other) = (TempDir::new(), TempDir::new());
        let mut admin = create(&dir, node(), "10.1.2.0/24");
        let mut b = join(&other, &mut admin, node());
        let backup = admin.backup().unwrap();
        let (c, d) = (node(), node());
        let certificate = admit(&mut admin, c, "c").certificate;
        let _ = admit(&mut admin, d, "d");
        admin.remove(&d, NOW + 1).unwrap();
        b.on_roster(&admin.signed_roster).unwrap();
        b.on_revocations(&admin.signed_revocations).unwrap();

        let backup = Network::read_backup(&backup).unwrap();
        assert_eq!(backup.id(), Some(admin.id));
        let name = |r: &Roster, _: &NetworkId| r.name.clone();
        let own = b.own;
        let mut new =
            Network::restore(&other.0, own, backup, Some(&b), name, "x", NOW + 2).unwrap();
        assert!(new.is_admin() && new.roster.get(&c).is_some() && new.roster.get(&d).is_none());
        // The first one hears about it.
        assert!(admin.on_roster(&new.signed_roster).unwrap() && !admin.is_admin());
        assert!(admin.invite(60, NOW).is_err());
        // Even for a member that the backup does not contain.
        new.remove(&c, NOW + 3).unwrap();
        let e = new.check(&c, &certificate, NOW + 3).unwrap_err();
        assert_eq!(e, Error::Certificate(Invalid::Revoked));
        assert!(new.revocations.revoked.contains_key(&d));
        assert!(Network::read_backup(b"{}").is_err());
    }

    #[test]
    fn answers_have_to_fit_the_invitation() {
        let (dir, other) = (TempDir::new(), TempDir::new());
        let mut admin = create(&dir, node(), "10.1.2.0/24");
        let join = |admitted, own, inviter, now| {
            let name = |r: &Roster, _: &NetworkId| r.name.clone();
            Network::join(&other.0, own, name, admitted, known(inviter), now).err()
        };
        let b = node();
        let inviter = admin.own;
        assert!(join(admit(&mut admin, b, "b"), b, node(), NOW).is_some());
        assert!(join(admit(&mut admin, b, "b"), node(), inviter, NOW).is_some());
        let error = join(admit(&mut admin, b, "b"), b, inviter, NOW - 86_400).unwrap();
        assert!(error.to_string().contains("clocks"), "{error}");
        assert!(join(admit(&mut admin, b, "b"), b, inviter, NOW).is_none());
    }

    /// Whoever manages a network cannot get packets that are for somebody else.
    #[test]
    fn addresses_have_to_belong_to_the_network() {
        let (dir, other) = (TempDir::new(), TempDir::new());
        let mut admin = create(&dir, node(), "10.1.2.0/24");
        let mut b = join(&other, &mut admin, node());
        let own = b.own;
        let mut try_with = |range: &str, addresses: &[&str]| {
            let mut roster = admin.roster.clone();
            roster.sequence += 1;
            roster.range = range.parse().unwrap();
            let mut entry = roster.get(&own).unwrap().clone();
            entry.addresses = addresses.iter().map(|ip| ip.parse().unwrap()).collect();
            roster.insert(entry);
            let signed = admin.admin.as_ref().unwrap().0.sign_roster(&roster).unwrap();
            b.on_roster(&signed).is_ok_and(|is_new| is_new)
        };
        let right = ipv6(&admin.id, &own).to_string();
        for (range, addresses) in [
            ("8.8.8.0/24", &["8.8.8.7"][..]),
            ("10.1.0.0/22", &["10.1.2.9"]),
            ("10.1.2.0/24", &["192.168.1.2"]),
            ("10.1.2.0/24", &["10.1.2.1"]),
            ("10.1.2.0/24", &["10.1.2.0"]),
            ("10.1.2.0/24", &["10.1.2.9", "2001:db8::1"]),
        ] {
            assert!(!try_with(range, addresses), "{range} {addresses:?}");
        }
        assert!(try_with("10.1.2.0/24", &["10.1.2.9", &right]));
    }

    #[test]
    fn ranges_do_not_overlap() {
        let used = [("10.0.0.0".parse().unwrap(), 9), ("10.128.0.0".parse().unwrap(), 10)];
        for _ in 0..50 {
            let IpAddr::V4(ip) = choose_range(&used).unwrap().addr() else { panic!() };
            assert!(ip.octets()[0] == 10 && ip.octets()[1] >= 192);
        }
        assert!(choose_range(&[("10.0.0.0".parse().unwrap(), 8)]).is_err());
        for bad in [
            "10.0.0.1/22",
            "8.8.8.0/24",
            "10.0.0.0/30",
            "10.0.0.0",
            "fd00::/64",
            "100.0.0.0/10",
            "100.128.0.0/24",
            "192.168.0.0/13",
            "172.32.0.0/16",
        ] {
            assert!(parse_range(bad).is_err(), "{bad}");
        }
        for good in ["10.0.0.0/8", "172.31.0.0/16", "192.168.7.0/28", "100.127.0.0/24"] {
            assert!(parse_range(good).is_ok(), "{good}");
        }
        for (text, name) in [("DESKTOP-1", "desktop-1"), ("-ä-", "computer"), ("", "computer")] {
            assert_eq!(to_name(text), name);
        }
    }
}
