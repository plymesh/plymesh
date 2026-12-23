//! The network interfaces of this computer, as the system reports them.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::OnceLock;

use if_addrs::IfOperStatus;
use socket2::Socket;
use tokio::sync::watch;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    /// Addresses that others might reach, with the length of the network prefix.
    pub networks: Vec<(IpAddr, u8)>,
    /// Leads to a network by itself, unlike a VPN or a network of virtual machines.
    pub is_physical: bool,
}

impl Interface {
    pub fn has_ip(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|(own, _)| *own == ip)
    }

    /// The best address for connections with others.
    fn address(&self, ipv4: bool) -> Option<IpAddr> {
        let same = self.networks.iter().map(|(ip, _)| *ip).filter(|ip| ip.is_ipv4() == ipv4);
        same.min_by_key(|ip| matches!(ip, IpAddr::V6(ip) if ip.is_unique_local()))
    }
}

/// Interfaces that work and have addresses.
pub fn interfaces() -> io::Result<Vec<Interface>> {
    // The order must not look like a change.
    let mut found = BTreeMap::new();
    for i in if_addrs::get_if_addrs()? {
        let prefix = match &i.addr {
            if_addrs::IfAddr::V4(a) => a.prefixlen,
            if_addrs::IfAddr::V6(a) => a.prefixlen,
        };
        if !is_useful(&i.ip()) || !is_running(&i.oper_status) {
            continue;
        }
        // Linux calls additional addresses "eth0:1".
        let name = match cfg!(target_os = "linux") {
            true => i.name.split(':').next().unwrap_or_default().to_owned(),
            false => i.name,
        };
        let index = i.index.unwrap_or_default();
        let e = found.entry((index, name)).or_insert_with(|| (i.is_p2p, Vec::new()));
        e.1.push((i.addr.ip(), prefix));
    }
    let all = found.into_iter().map(|((index, name), (is_p2p, mut networks))| {
        networks.sort();
        networks.dedup();
        let is_physical = !is_p2p && system::is_physical(&name, index);
        Interface { name, index, networks, is_physical }
    });
    Ok(all.collect())
}

/// Interfaces that should have a socket for one version of IP, and which address it uses.
///
/// `default` is the address the system uses for the Internet, and `current` are the
/// addresses of existing sockets. Nothing is returned if there is no choice.
pub fn choose<'a>(
    all: &'a [Interface],
    ipv4: bool,
    default: Option<IpAddr>,
    current: &[IpAddr],
) -> Vec<(&'a Interface, IpAddr)> {
    let physical = all.iter().filter(|i| i.is_physical && i.address(ipv4).is_some());
    let physical: Vec<_> = physical.collect();
    if default.is_some_and(|ip| !physical.iter().any(|i| i.has_ip(ip))) {
        // Everything goes through a VPN, and nothing may bypass it.
        return Vec::new();
    }
    let chosen = |i: &'a Interface| {
        let known = current.iter().copied().chain(default).find(|ip| i.has_ip(*ip));
        Some((i, known.or_else(|| i.address(ipv4))?))
    };
    let chosen: Vec<_> = physical.into_iter().filter_map(chosen).collect();
    // The last one that is left may be in use.
    let is_used = chosen.iter().any(|(_, ip)| current.contains(ip));
    if chosen.len() > 1 || is_used { chosen } else { Vec::new() }
}

fn is_running(status: &IfOperStatus) -> bool {
    match cfg!(windows) {
        true => !matches!(
            status,
            IfOperStatus::Down | IfOperStatus::NotPresent | IfOperStatus::LowerLayerDown
        ),
        // Known from a flag, which is not set if the cable is unplugged.
        false => *status == IfOperStatus::Up,
    }
}

fn is_useful(ip: &IpAddr) -> bool {
    let local_only = match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        // These need the number of the interface, too.
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    !local_only && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
}

/// Which local address the system would use for sending there. Nothing is sent.
pub fn source_of(to: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = match to {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect((to, 9)).ok()?;
    Some(socket.local_addr().ok()?.ip()).filter(|ip| !ip.is_unspecified())
}

/// The same for the Internet as a whole.
pub fn default_source(ipv4: bool) -> Option<IpAddr> {
    // Addresses for documentation, which nobody has special routes for.
    source_of(match ipv4 {
        true => Ipv4Addr::new(203, 0, 113, 1).into(),
        false => Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
    })
}

/// Makes a socket use only this interface, no matter where routes lead. Without that, the
/// system may send packets with the address of this interface over another one.
pub fn restrict(socket: &Socket, interface: &Interface, ipv4: bool) -> io::Result<()> {
    system::restrict(socket, interface, ipv4)
}

/// Changes whenever interfaces or addresses do, and maybe at other times. `None` if the
/// system cannot tell. All endpoints of a process share this.
pub fn changes() -> Option<watch::Receiver<()>> {
    static CHANGES: OnceLock<Option<watch::Sender<()>>> = OnceLock::new();
    let sender = CHANGES.get_or_init(|| {
        let sender = watch::Sender::new(());
        system::watch(sender.clone()).ok()?;
        Some(sender)
    });
    sender.as_ref().map(watch::Sender::subscribe)
}

/// Waits for messages about changes as long as the process runs.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_messages(
    socket: Socket,
    sender: watch::Sender<()>,
    is_change: fn(&[u8]) -> bool,
) -> io::Result<()> {
    use std::io::Read;
    let read = move || {
        let mut buf = vec![0; 64 * 1024];
        loop {
            match (&socket).read(&mut buf) {
                Ok(len) => {
                    if is_change(&buf[..len]) {
                        sender.send_replace(());
                    }
                }
                // Too many messages, so some were lost.
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    sender.send_replace(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    };
    std::thread::Builder::new().name("network-changes".into()).spawn(read)?;
    Ok(())
}

#[cfg(target_os = "macos")]
mod system {
    use std::num::NonZeroU32;

    use socket2::{Domain, Type};

    use super::*;

    pub fn is_physical(name: &str, _index: u32) -> bool {
        // Others are bridges, tunnels, and networks of virtual machines.
        name.strip_prefix("en").is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
    }

    pub fn restrict(socket: &Socket, interface: &Interface, ipv4: bool) -> io::Result<()> {
        let index = NonZeroU32::new(interface.index);
        match ipv4 {
            true => socket.bind_device_by_index_v4(index),
            false => socket.bind_device_by_index_v6(index),
        }
    }

    pub fn watch(sender: watch::Sender<()>) -> io::Result<()> {
        let socket = Socket::new(Domain::from(libc::AF_ROUTE), Type::RAW, None)?;
        read_messages(socket, sender, |message| {
            // The kind follows the length and version.
            let kind = message.get(3).map(|k| i32::from(*k));
            let known = [
                libc::RTM_ADD,
                libc::RTM_DELETE,
                libc::RTM_CHANGE,
                libc::RTM_NEWADDR,
                libc::RTM_DELADDR,
                libc::RTM_IFINFO,
            ];
            kind.is_some_and(|k| known.contains(&k))
        })
    }
}

#[cfg(target_os = "linux")]
mod system {
    use std::fs;
    use std::mem;
    use std::path::Path;

    use socket2::{Domain, Protocol, SockAddr, Type};

    use super::*;

    pub fn is_physical(name: &str, _index: u32) -> bool {
        is_physical_in(Path::new("/sys/class/net"), name)
    }

    pub fn is_physical_in(all: &Path, name: &str) -> bool {
        // The name comes from the system and contains no slashes.
        let dir = all.join(name);
        if dir.join("tun_flags").exists() {
            return false;
        }
        // A bridge between virtual machines or containers does not lead anywhere.
        !dir.join("bridge").exists() || has_device(all, name, 4)
    }

    /// Whether there is hardware below.
    fn has_device(all: &Path, name: &str, depth: u32) -> bool {
        let dir = all.join(name);
        if dir.join("device").exists() {
            return true;
        }
        let entries = fs::read_dir(&dir).into_iter().flatten().flatten();
        let mut below = entries
            .filter_map(|e| Some(e.file_name().to_str()?.strip_prefix("lower_")?.to_owned()));
        depth > 0 && below.any(|n| has_device(all, &n, depth - 1))
    }

    /// Needs Linux 5.7, or a privilege with earlier versions.
    pub fn restrict(socket: &Socket, interface: &Interface, _ipv4: bool) -> io::Result<()> {
        socket.bind_device(Some(interface.name.as_bytes()))
    }

    pub fn watch(sender: watch::Sender<()>) -> io::Result<()> {
        let protocol = Protocol::from(libc::NETLINK_ROUTE);
        let socket = Socket::new(Domain::from(libc::AF_NETLINK), Type::RAW, Some(protocol))?;
        let groups = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR;
        // SAFETY: the storage is large enough and aligned for every kind of address, and
        // `sockaddr_nl` consists of integers.
        let ((), addr) = unsafe {
            SockAddr::try_init(|storage, len| {
                let addr = storage.cast::<libc::sockaddr_nl>();
                (*addr).nl_family = libc::AF_NETLINK as libc::sa_family_t;
                (*addr).nl_groups = groups as u32;
                *len = mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
                Ok(())
            })
        }?;
        socket.bind(&addr)?;
        read_messages(socket, sender, |_| true)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn virtual_interfaces_are_recognized() {
            let all = std::env::temp_dir().join(format!("plymesh-net-{}", std::process::id()));
            for dir in [
                "eth0/device",
                "tun0/tun_flags",
                "docker0/bridge",
                "docker0/lower_veth1",
                "veth1",
                "br0/bridge",
                "br0/lower_bond0",
                "bond0/lower_eth0",
            ] {
                fs::create_dir_all(all.join(dir)).unwrap();
            }
            let physical = |name| is_physical_in(&all, name);
            // Containers only have one end of a pair like `veth1`.
            let real = ["eth0", "br0", "bond0", "veth1"].map(physical);
            let others = ["tun0", "docker0"].map(physical);
            fs::remove_dir_all(&all).unwrap();
            assert_eq!((real, others), ([true; 4], [false; 2]));
        }
    }
}

#[cfg(windows)]
mod system {
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIfEntry2, MIB_IF_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    use super::*;

    pub fn is_physical(_name: &str, index: u32) -> bool {
        let mut row = MIB_IF_ROW2 { InterfaceIndex: index, ..Default::default() };
        // SAFETY: `row` is valid, and the index tells which interface to look up.
        let result = unsafe { GetIfEntry2(&mut row) };
        // The first flag tells that there is hardware.
        result == 0 && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0
    }

    /// Windows chooses the interface by the address of the socket.
    pub fn restrict(_socket: &Socket, _interface: &Interface, _ipv4: bool) -> io::Result<()> {
        Ok(())
    }

    unsafe extern "system" fn on_interface(
        context: *const c_void,
        _: *const MIB_IPINTERFACE_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: `watch` passes a sender that lives forever.
        unsafe { &*context.cast::<watch::Sender<()>>() }.send_replace(());
    }

    unsafe extern "system" fn on_address(
        context: *const c_void,
        _: *const MIB_UNICASTIPADDRESS_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: `watch` passes a sender that lives forever.
        unsafe { &*context.cast::<watch::Sender<()>>() }.send_replace(());
    }

    pub fn watch(sender: watch::Sender<()>) -> io::Result<()> {
        let context = ptr::from_ref(Box::leak(Box::new(sender))).cast();
        let (mut first, mut second) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: the callbacks and their context stay valid as long as the process runs.
        let results = unsafe {
            [
                NotifyIpInterfaceChange(AF_UNSPEC, Some(on_interface), context, false, &mut first),
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(on_address),
                    context,
                    false,
                    &mut second,
                ),
            ]
        };
        match results.into_iter().find(|r| *r != 0) {
            Some(error) => Err(io::Error::from_raw_os_error(error as i32)),
            None => Ok(()),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod system {
    use super::*;

    /// Only one socket is used, which follows the system.
    pub fn is_physical(_name: &str, _index: u32) -> bool {
        false
    }

    pub fn restrict(_socket: &Socket, _interface: &Interface, _ipv4: bool) -> io::Result<()> {
        Ok(())
    }

    pub fn watch(_sender: watch::Sender<()>) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn useless_addresses_are_left_out() {
        for bad in ["127.0.0.1", "169.254.3.4", "0.0.0.0", "::1", "fe80::1", "::", "ff02::1"] {
            assert!(!is_useful(&bad.parse().unwrap()), "{bad}");
        }
        for good in ["192.168.1.2", "100.64.0.1", "8.8.8.8", "fd00::1", "2001:db8::1"] {
            assert!(is_useful(&good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn the_system_tells_its_interfaces() {
        let all = interfaces().unwrap();
        for i in &all {
            assert!(!i.networks.is_empty() && i.index > 0, "{i:?}");
            assert!(i.networks.iter().all(|(ip, _)| is_useful(ip)), "{i:?}");
        }
        // Without a network there is none.
        if let Some(ip) = default_source(true) {
            assert!(all.iter().any(|i| i.has_ip(ip)), "{all:?}");
        }
        assert_eq!(source_of(Ipv4Addr::LOCALHOST.into()), Some(Ipv4Addr::LOCALHOST.into()));
        assert_eq!(all, interfaces().unwrap());
    }

    #[test]
    fn sockets_are_only_made_if_there_is_a_choice() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let interface = |name: &str, is_physical, ips: &[&str]| Interface {
            name: name.into(),
            index: 1,
            networks: ips.iter().map(|a| (ip(a), 24)).collect(),
            is_physical,
        };
        let one = interface("en0", true, &["10.0.0.2", "10.0.0.3", "fd00::2", "2001:db8::2"]);
        let two = interface("en1", true, &["10.1.0.2"]);
        let vpn = interface("utun0", false, &["100.64.0.1"]);
        let names = |all: &[Interface], ipv4, default: Option<&str>, current: &[&str]| {
            let current: Vec<_> = current.iter().map(|a| ip(a)).collect();
            let all = choose(all, ipv4, default.map(ip), &current);
            all.iter().map(|(i, ip)| format!("{} {ip}", i.name)).collect::<Vec<_>>()
        };
        let all = [one.clone(), two.clone(), vpn.clone()];
        assert_eq!(names(&all, true, None, &[]), ["en0 10.0.0.2", "en1 10.1.0.2"]);
        // The usual address, unless there is a socket already.
        let usual = Some("10.0.0.3");
        assert_eq!(names(&all, true, usual, &[]), ["en0 10.0.0.3", "en1 10.1.0.2"]);
        assert_eq!(names(&all, true, usual, &["10.0.0.2"]), ["en0 10.0.0.2", "en1 10.1.0.2"]);
        // Only one has IPv6.
        assert!(names(&all, false, None, &[]).is_empty());
        assert_eq!(names(&all, false, None, &["2001:db8::2"]), ["en0 2001:db8::2"]);
        // The other one was unplugged.
        let left = [two, vpn];
        assert!(names(&left, true, None, &[]).is_empty());
        assert_eq!(names(&left, true, Some("10.1.0.2"), &["10.1.0.2"]), ["en1 10.1.0.2"]);
        // A VPN is never bypassed.
        assert!(names(&all, true, Some("100.64.0.1"), &["10.0.0.2"]).is_empty());
        assert_eq!(one.address(false), Some(ip("2001:db8::2")));
    }

    #[test]
    fn the_system_reports_changes() {
        assert!(changes().is_some() && changes().is_some());
    }
}
