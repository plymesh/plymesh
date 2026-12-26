//! Lets the system send packets for networks of other members into a virtual interface. All of
//! this is gone together with the interface.

use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};

use plymesh::proto::membership::Subnet;

use crate::service::call;

/// Networks that this computer is connected to, with the addresses that it has there.
pub fn local() -> Vec<(IpAddr, u8)> {
    let all = if_addrs::get_if_addrs().unwrap_or_default().into_iter();
    let ipv4 = all.filter_map(|i| match i.addr {
        if_addrs::IfAddr::V4(a) => Some((a.ip.into(), a.prefixlen)),
        if_addrs::IfAddr::V6(_) => None,
    });
    ipv4.collect()
}

/// Whether the subnet has some addresses in common with one that starts like this address.
pub fn overlaps(subnet: &Subnet, ip: IpAddr, prefix: u8) -> bool {
    let (IpAddr::V4(a), IpAddr::V4(b)) = (subnet.addr(), ip) else { return false };
    let shift = 32 - u32::from(subnet.prefix().min(prefix));
    shift >= 32 || u32::from(a) >> shift == u32::from(b) >> shift
}

/// Whether an interface for the range would take packets away from a network that this computer
/// is connected to. For example, the first address there often belongs to a router.
pub fn takes_from(range: &Subnet, (ip, prefix): (IpAddr, u8)) -> bool {
    let IpAddr::V4(v4) = ip else { return false };
    let hosts = u32::MAX.checked_shr(prefix.into()).unwrap_or(0);
    let (first, last) = (u32::from(v4) & !hosts | 1, (u32::from(v4) | hosts).wrapping_sub(1));
    let ends = [first, last].map(|a| IpAddr::V4(a.into()));
    // Some networks have millions of addresses and use few of them. Avoiding them all would
    // leave nothing.
    let is_large = prefix < 16;
    overlaps(range, ip, prefix)
        && (!is_large || range.contains(ip) || ends.iter().any(|e| range.contains(*e)))
}

/// Which address of this computer packets to there would have.
fn source(subnet: &Subnet) -> Option<IpAddr> {
    let IpAddr::V4(start) = subnet.addr() else { return None };
    let to = if subnet.prefix() < 31 { u32::from(start) + 1 } else { u32::from(start) };
    // Nothing is sent.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::from(to), 9)).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// Whether something else, for example a VPN, has a special way there already.
pub fn is_taken(subnet: &Subnet) -> bool {
    // An address for documentation, which nobody has special routes for.
    let usual = Subnet::new(Ipv4Addr::new(203, 0, 113, 1).into(), 32).ok();
    source(subnet).is_some_and(|ip| usual.as_ref().and_then(source) != Some(ip))
}

/// Sends packets for the subnet into an interface, where this computer has the address `own`.
/// This can take a moment.
pub fn add(subnet: &Subnet, interface: &str, own: Ipv4Addr) -> io::Result<()> {
    system::add(subnet, interface, own)?;
    // The tools do not always tell that something has failed.
    if source(subnet) == Some(own.into()) {
        return Ok(());
    }
    let _ = system::remove(subnet, interface);
    let text = format!("the system still sends packets for {subnet} somewhere else");
    Err(io::Error::new(io::ErrorKind::AddrInUse, text))
}

pub fn remove(subnet: &Subnet, interface: &str) -> io::Result<()> {
    system::remove(subnet, interface)
}

#[cfg(target_os = "linux")]
mod system {
    use super::*;

    pub fn add(subnet: &Subnet, interface: &str, own: Ipv4Addr) -> io::Result<()> {
        let (subnet, own) = (subnet.to_string(), own.to_string());
        // Everything else has priority if it is for the same addresses.
        let args = ["route", "add", &subnet, "dev", interface, "src", &own, "metric", "4000"];
        call("ip", &args).map(|_| ())
    }

    pub fn remove(subnet: &Subnet, interface: &str) -> io::Result<()> {
        let subnet = subnet.to_string();
        call("ip", &["route", "del", &subnet, "dev", interface, "metric", "4000"]).map(|_| ())
    }
}

#[cfg(target_os = "macos")]
mod system {
    use super::*;

    fn route(command: &str, subnet: &Subnet, interface: &str) -> io::Result<()> {
        let subnet = subnet.to_string();
        let args = ["-n", command, "-net", &subnet, "-interface", interface];
        call("/sbin/route", &args).map(|_| ())
    }

    pub fn add(subnet: &Subnet, interface: &str, _: Ipv4Addr) -> io::Result<()> {
        route("add", subnet, interface)
    }

    pub fn remove(subnet: &Subnet, interface: &str) -> io::Result<()> {
        route("delete", subnet, interface)
    }
}

#[cfg(windows)]
mod system {
    use super::*;
    use crate::firewall::tool;

    fn netsh(command: &str, subnet: &Subnet, interface: &str) -> io::Result<()> {
        let (prefix, interface) = (format!("prefix={subnet}"), format!("interface={interface}"));
        let args = ["interface", "ipv4", command, "route", &prefix, &interface, "store=active"];
        call(&tool("netsh.exe"), &args).map(|_| ())
    }

    pub fn add(subnet: &Subnet, interface: &str, _: Ipv4Addr) -> io::Result<()> {
        netsh("add", subnet, interface)
    }

    pub fn remove(subnet: &Subnet, interface: &str) -> io::Result<()> {
        netsh("delete", subnet, interface)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlaps_are_found() {
        let subnet: Subnet = "192.168.1.0/24".parse().unwrap();
        for (ip, prefix, expected) in [
            ("192.168.1.77", 24, true),
            ("192.168.1.77", 32, true),
            ("192.168.5.1", 16, true),
            ("0.0.0.0", 0, true),
            ("192.168.2.1", 24, false),
            ("192.168.0.1", 24, false),
            ("::", 0, false),
        ] {
            assert_eq!(overlaps(&subnet, ip.parse().unwrap(), prefix), expected, "{ip}/{prefix}");
        }
    }

    #[test]
    fn ranges_do_not_take_from_real_networks() {
        let range: Subnet = "10.9.4.0/22".parse().unwrap();
        for (ip, prefix, expected) in [
            ("10.9.4.7", 24, true),
            ("10.9.200.1", 16, true),
            ("10.9.5.1", 32, true),
            ("10.9.8.1", 24, false),
            ("10.77.0.5", 8, false),
            ("10.9.5.5", 8, true),
            ("192.168.1.5", 24, false),
        ] {
            assert_eq!(
                takes_from(&range, (ip.parse().unwrap(), prefix)),
                expected,
                "{ip}/{prefix}"
            );
        }
        let range: Subnet = "10.0.0.0/22".parse().unwrap();
        assert!(takes_from(&range, ("10.77.0.5".parse().unwrap(), 8)));
    }

    #[test]
    fn this_computer_is_somewhere() {
        assert!(local().contains(&(Ipv4Addr::LOCALHOST.into(), 8)));
        let own = source(&"127.0.0.0/8".parse().unwrap());
        assert_eq!(own, Some(Ipv4Addr::LOCALHOST.into()));
    }
}
