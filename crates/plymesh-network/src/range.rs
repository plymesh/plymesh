//! Which addresses a network can have. Whoever manages one chooses them by these rules, and every
//! member checks them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use plymesh_proto::Error;
use plymesh_proto::identity::NodeId;
use plymesh_proto::wire::sha256;

use crate::{MAX_NAME, NetworkId, Roster, Subnet};

/// Bits of the usual range for addresses, which has room for 1021 members.
const RANGE_BITS: u8 = 22;

/// A private address of a node in a network, which needs no list of who has which.
pub fn ipv6(network: &NetworkId, node: &NodeId) -> Ipv6Addr {
    let hash = |id: &[u8]| sha256(&[b"plymesh-ipv6", id].concat());
    let (net, host) = (hash(network.as_bytes()), hash(node.as_bytes()));
    let mut all = [0; 16];
    all[0] = 0xfd;
    all[1..8].copy_from_slice(&net[..7]);
    all[8..].copy_from_slice(&host[..8]);
    all.into()
}

/// A part of 10.0.0.0/8 that has nothing in common with those that are `used`. Nothing if the one
/// for these `random` numbers does.
pub fn choose(random: [u8; 4], used: &[(IpAddr, u8)]) -> Option<Subnet> {
    let bits = 10 << 24 | u32::from_be_bytes(random) >> 8;
    let addr = Ipv4Addr::from(bits & u32::MAX << (32 - u32::from(RANGE_BITS)));
    let range = Subnet::new(addr.into(), RANGE_BITS).ok()?;
    let is_free = !used.iter().any(|(ip, prefix)| range.overlaps(*ip, *prefix));
    is_free.then_some(range)
}

/// Whether nothing on the Internet has these addresses.
fn is_private(range: &Subnet) -> bool {
    let private = [([10, 0, 0, 0], 8), ([172, 16, 0, 0], 12), ([192, 168, 0, 0], 16)];
    // The last one is for providers, and other networks of this kind use it, too.
    let mut all = private.into_iter().chain([([100, 64, 0, 0], 10)]);
    all.any(|(ip, prefix)| {
        range.prefix() >= prefix && range.overlaps(Ipv4Addr::from(ip).into(), prefix)
    })
}

fn is_range(range: &Subnet) -> bool {
    (8..=28).contains(&range.prefix()) && is_private(range)
}

/// The error is for the user.
pub fn parse(text: &str) -> Result<Subnet, String> {
    let parsed = text.split_once('/').and_then(|(ip, prefix)| {
        Subnet::new(IpAddr::V4(ip.parse().ok()?), prefix.parse().ok()?).ok()
    });
    parsed.filter(is_range).ok_or_else(|| {
        "a range is a private network with 8 to 28 bits, for example 10.20.0.0/22".into()
    })
}

/// The system of a member sends everything for the range and these addresses into the network.
/// Whoever manages it must not get what is for somebody else, for example a DNS server.
pub fn check(roster: &Roster, id: &NetworkId) -> Result<(), Error> {
    let range = &roster.range;
    let is_good = |node: &NodeId, ip: &IpAddr| match ip {
        IpAddr::V4(v4) => {
            let host = u32::from(*v4) & !(u32::MAX << (32 - u32::from(range.prefix())));
            // The first one is for each computer itself, for example for looking up names.
            range.contains(*ip) && host > 1
        }
        IpAddr::V6(v6) => *v6 == ipv6(id, node),
    };
    let mut all = roster.members.iter().flat_map(|e| e.addresses.iter().map(|ip| (&e.node, ip)));
    if is_range(range) && all.all(|(node, ip)| is_good(node, ip)) {
        return Ok(());
    }
    Err(Error::Decode("the network has addresses that do not belong to it"))
}

/// A network that others can use through a computer. The error is for the user.
pub fn parse_subnet(text: &str) -> Result<Subnet, String> {
    let error = || format!("{text:?} is not a local network like 192.168.1.0/24");
    let (ip, prefix) = text.split_once('/').ok_or_else(error)?;
    let ip: Ipv4Addr = ip.parse().map_err(|_| error())?;
    let prefix = prefix.parse().ok().filter(|n| (8..=32).contains(n)).ok_or_else(error)?;
    let is_special = ip.is_loopback() || ip.is_multicast() || ip.is_link_local();
    if is_special || ip.octets()[0] == 0 || ip.octets()[0] >= 240 {
        return Err(error());
    }
    let start = Ipv4Addr::from(u32::from(ip) & u32::MAX << (32 - u32::from(prefix)));
    if start != ip {
        // Better than guessing what was meant.
        return Err(format!("{text} is an address, its network is {start}/{prefix}"));
    }
    Subnet::new(ip.into(), prefix).map_err(|_| error())
}

/// Makes a name of whatever a computer is called.
pub fn to_name(text: &str) -> String {
    let first = text.split('.').next().unwrap_or_default().to_lowercase();
    let name: String =
        first.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let name = name.trim_matches('-');
    let name = name.get(..name.len().min(MAX_NAME)).unwrap_or_default().trim_end_matches('-');
    if name.is_empty() { "computer".into() } else { name.into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Entry, NetworkKey};

    #[test]
    fn ranges_do_not_overlap() {
        let used = [("10.0.0.0".parse().unwrap(), 9), ("10.128.0.0".parse().unwrap(), 10)];
        let mut count = 0;
        for a in 0..=255 {
            let Some(range) = choose([a, 7, 9, 200], &used) else { continue };
            let IpAddr::V4(ip) = range.addr() else { panic!() };
            assert!(ip.octets()[0] == 10 && ip.octets()[1] >= 192);
            assert_eq!(range.prefix(), 22);
            count += 1;
        }
        assert_eq!(count, 64);
        assert!(choose([1; 4], &[("10.0.0.0".parse().unwrap(), 8)]).is_none());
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
            assert!(parse(bad).is_err(), "{bad}");
        }
        for good in ["10.0.0.0/8", "172.31.0.0/16", "192.168.7.0/28", "100.127.0.0/24"] {
            assert!(parse(good).is_ok(), "{good}");
        }
        for (text, name) in [("DESKTOP-1", "desktop-1"), ("-ä-", "computer"), ("", "computer")] {
            assert_eq!(to_name(text), name);
        }
    }

    /// Whoever manages a network cannot get packets that are for somebody else.
    #[test]
    fn addresses_have_to_belong_to_the_network() {
        let id = NetworkKey::generate().unwrap().id();
        let node = NodeId::from_bytes([1; 32]);
        let try_with = |range: &str, addresses: &[&str]| {
            let mut roster = Roster::new(1, "home", node, range.parse().unwrap());
            let mut entry = Entry::new(node, "a");
            entry.addresses = addresses.iter().map(|ip| ip.parse().unwrap()).collect();
            roster.insert(entry);
            check(&roster, &id).is_ok()
        };
        let right = ipv6(&id, &node).to_string();
        for (range, addresses) in [
            ("8.8.8.0/24", &["8.8.8.7"][..]),
            ("10.1.0.0/22", &["10.1.4.9"]),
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
    fn subnets_are_local() {
        for (wrong, why) in [
            ("192.168.77.5/24", "its network is 192.168.77.0/24"),
            ("127.0.0.0/8", "not a local network"),
            ("0.0.0.0/0", "not a local network"),
            ("nas", "not a local network"),
        ] {
            assert!(parse_subnet(wrong).unwrap_err().contains(why), "{wrong}");
        }
        assert_eq!(parse_subnet("192.168.77.0/24").unwrap().to_string(), "192.168.77.0/24");
    }
}
