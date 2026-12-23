//! The network addresses of this computer.

use std::net::IpAddr;

/// Addresses that others might reach. Empty if the system does not tell.
pub fn local_ips() -> Vec<IpAddr> {
    let all = if_addrs::get_if_addrs().unwrap_or_default();
    let mut ips: Vec<_> = all.iter().map(|i| i.ip()).filter(is_useful).collect();
    // The order must not look like a change.
    ips.sort();
    ips.dedup();
    ips
}

fn is_useful(ip: &IpAddr) -> bool {
    let local_only = match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        // These need the number of the interface, too.
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    !local_only && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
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
        assert!(local_ips().iter().all(is_useful));
    }
}
