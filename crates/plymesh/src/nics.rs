//! Which network interfaces packets can leave through.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use plymesh_proto::carrier::Remote;

/// A network interface with a UDP socket of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nic {
    /// Number of the socket. Never used again for another one.
    pub socket: u32,
    pub name: String,
    /// The address of the socket.
    pub addr: SocketAddr,
    /// Addresses of the interface with the length of the network prefix.
    pub networks: Vec<(IpAddr, u8)>,
    /// The system uses this interface unless told otherwise.
    pub is_default: bool,
}

impl Nic {
    pub fn has_ip(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|(own, _)| *own == ip)
    }

    fn is_neighbour(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|(own, len)| in_network(ip, *own, *len))
    }
}

/// Which local address the system would use for sending to another one.
pub type SourceOf = Arc<dyn Fn(IpAddr) -> Option<IpAddr> + Send + Sync>;

/// All of them, or none if there is no choice.
#[derive(Clone)]
pub struct Nics {
    pub list: Vec<Nic>,
    pub source_of: SourceOf,
    /// Addresses of all interfaces, also of those without a socket.
    pub names: Vec<(IpAddr, String)>,
    /// Networks that are carried by connections of this node, which cannot use them therefore.
    pub excluded: Vec<(IpAddr, u8)>,
}

impl Default for Nics {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            source_of: Arc::new(|_| None),
            names: Vec::new(),
            excluded: Vec::new(),
        }
    }
}

impl fmt::Debug for Nics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.list.fmt(f)
    }
}

impl Nics {
    pub fn get(&self, socket: u32) -> Option<&Nic> {
        self.list.iter().find(|n| n.socket == socket)
    }

    pub fn is_excluded(&self, addr: SocketAddr) -> bool {
        let ip = addr.ip().to_canonical();
        self.excluded.iter().any(|(network, len)| in_network(ip, *network, *len))
    }

    /// The interface through which packets leave, as far as is known.
    pub fn interface_of(&self, remote: &Remote) -> Option<String> {
        if let Some(socket) = remote.socket() {
            return self.get(socket).map(|n| n.name.clone());
        }
        let source = (self.source_of)(remote.addr()?.ip().to_canonical())?;
        self.names.iter().find(|(ip, _)| *ip == source).map(|(_, name)| name.clone())
    }

    /// Whether the socket still exists. Those that follow the system always do.
    pub fn has_socket_of(&self, remote: &Remote) -> bool {
        remote.socket().is_none_or(|s| self.get(s).is_some())
    }

    /// Ways to reach an address over UDP, starting with the one the system would choose.
    ///
    /// Where the system uses something other than the known interfaces, it has the last
    /// word: the address may be this computer itself, or only a VPN may lead there.
    pub fn ways(&self, addr: SocketAddr) -> Vec<Remote> {
        if self.is_excluded(addr) {
            return Vec::new();
        }
        let same = |n: &&Nic| n.addr.is_ipv4() == addr.is_ipv4();
        let mut nics: Vec<_> = self.list.iter().filter(same).collect();
        let source = match nics.is_empty() {
            true => None,
            false => (self.source_of)(addr.ip()),
        };
        let chosen = |n: &&Nic| source.is_some_and(|ip| n.has_ip(ip));
        if source == Some(addr.ip()) || !nics.iter().any(chosen) {
            return vec![Remote::Udp(addr)];
        }
        // Nobody else can deliver to a local network.
        if nics.iter().any(|n| n.is_neighbour(addr.ip())) {
            nics.retain(|n| n.is_neighbour(addr.ip()));
        }
        nics.sort_by_key(|n| !chosen(n));
        nics.into_iter().map(|n| Remote::UdpFrom { socket: n.socket, addr }).collect()
    }

    /// Ways to reach several addresses, where second choices come last.
    pub fn all_ways(&self, addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<Remote> {
        let each = addrs.into_iter().map(|a| self.ways(a));
        let mut all: Vec<_> = each.flat_map(|ways| ways.into_iter().enumerate()).collect();
        all.sort_by_key(|(i, _)| *i);
        all.into_iter().map(|(_, r)| r).collect()
    }
}

pub fn in_network(ip: IpAddr, network: IpAddr, len: u8) -> bool {
    fn same_start(a: &[u8], b: &[u8], len: u8) -> bool {
        let bit = |bytes: &[u8], i: usize| bytes[i / 8] >> (7 - i % 8) & 1;
        (0..usize::from(len).min(8 * a.len())).all(|i| bit(a, i) == bit(b, i))
    }
    // Without a prefix, nothing is known about the network.
    len > 0
        && match (ip, network) {
            (IpAddr::V4(a), IpAddr::V4(b)) => same_start(&a.octets(), &b.octets(), len),
            (IpAddr::V6(a), IpAddr::V6(b)) => same_start(&a.octets(), &b.octets(), len),
            _ => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn nic(socket: u32, own: &str, len: u8) -> Nic {
        Nic {
            socket,
            name: format!("eth{socket}"),
            addr: SocketAddr::new(ip(own), 1),
            networks: vec![(ip(own), len)],
            is_default: socket == 1,
        }
    }

    /// Two interfaces, where the second is the usual one, and a VPN.
    fn nics() -> Nics {
        let source_of = |to: IpAddr| match to.to_string().as_str() {
            t if t.starts_with("10.0.0.") => Some(ip("10.0.0.2")),
            t if t.starts_with("100.") => Some(ip("100.64.0.1")),
            t if t.contains(':') => None,
            "10.1.0.2" => Some(to),
            _ => Some(ip("10.1.0.2")),
        };
        let list = vec![nic(0, "10.0.0.2", 24), nic(1, "10.1.0.2", 24)];
        Nics { list, source_of: Arc::new(source_of), names: Vec::new(), excluded: Vec::new() }
    }

    fn sockets(ways: Vec<Remote>) -> Vec<Option<u32>> {
        ways.iter().map(Remote::socket).collect()
    }

    #[test]
    fn addresses_are_reached_over_suitable_interfaces() {
        let ways = |to: &str| sockets(nics().ways(SocketAddr::new(ip(to), 9)));
        assert_eq!(ways("8.8.8.8"), [Some(1), Some(0)]);
        // On the networks of these interfaces.
        assert_eq!(ways("10.0.0.9"), [Some(0)]);
        assert_eq!(ways("10.1.0.9"), [Some(1)]);
        // Over the VPN, on this computer, and with another version of IP.
        for other in ["100.64.0.9", "10.1.0.2", "2001:db8::1"] {
            assert_eq!(ways(other), [None], "{other}");
        }
        assert_eq!(sockets(Nics::default().ways(SocketAddr::new(ip("8.8.8.8"), 9))), [None]);
    }

    #[test]
    fn every_address_is_tried_before_second_choices() {
        let to = ["8.8.8.8", "10.0.0.9", "9.9.9.9"].map(|t| SocketAddr::new(ip(t), 9));
        let ways = nics().all_ways(to);
        assert_eq!(ways.iter().filter_map(Remote::addr).take(3).collect::<Vec<_>>(), to);
        assert_eq!(sockets(ways), [1, 0, 1, 0, 0].map(Some));
    }

    #[test]
    fn networks_are_compared_by_bits() {
        assert!(in_network(ip("10.0.1.255"), ip("10.0.0.1"), 23));
        assert!(!in_network(ip("10.0.2.0"), ip("10.0.0.1"), 23));
        assert!(in_network(ip("fd00::ffff"), ip("fd00::1"), 64));
        assert!(!in_network(ip("fd00:0:0:1::1"), ip("fd00::1"), 64));
        assert!(!in_network(ip("10.0.0.1"), ip("fd00::1"), 1));
        assert!(!in_network(ip("10.0.0.1"), ip("10.0.0.1"), 0));
    }
}
