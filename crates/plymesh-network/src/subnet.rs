use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use plymesh_proto::Error;

/// A range of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Subnet {
    addr: IpAddr,
    prefix: u8,
}

impl Subnet {
    /// `addr` must not have bits set beyond the first `prefix`.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, Error> {
        let (bits, width) = to_bits(addr);
        let host_bits = width.checked_sub(prefix.into()).ok_or(Error::Decode("bad prefix"))?;
        if host_bits > 0 && bits << (128 - host_bits) != 0 {
            return Err(Error::Decode("subnet has host bits"));
        }
        Ok(Self { addr, prefix })
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        let ((a, width), (b, other)) = (to_bits(self.addr), to_bits(addr));
        let host_bits = width.saturating_sub(self.prefix.into());
        width == other && (host_bits == 128 || a >> host_bits == b >> host_bits)
    }

    /// Whether it has some addresses in common with the range of this address and prefix.
    pub fn overlaps(&self, addr: IpAddr, prefix: u8) -> bool {
        let ((a, width), (b, other)) = (to_bits(self.addr), to_bits(addr));
        let host_bits = width.saturating_sub(self.prefix.min(prefix).into());
        width == other && (host_bits == 128 || a >> host_bits == b >> host_bits)
    }

    /// Whether all addresses of the other one are here, too.
    pub fn includes(&self, other: &Self) -> bool {
        self.contains(other.addr) && self.prefix <= other.prefix
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Subnet {
    type Err = Error;

    /// For example `192.168.1.0/24`.
    fn from_str(s: &str) -> Result<Self, Error> {
        let parts = s.split_once('/').and_then(|(ip, n)| Some((ip.parse().ok()?, n.parse().ok()?)));
        let (addr, prefix) = parts.ok_or(Error::Decode("not a subnet"))?;
        Self::new(addr, prefix)
    }
}

fn to_bits(addr: IpAddr) -> (u128, u32) {
    match addr {
        IpAddr::V4(a) => (u32::from(a).into(), 32),
        IpAddr::V6(a) => (a.into(), 128),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnets() {
        let net = |a: &str, p| Subnet::new(a.parse().unwrap(), p);
        assert!(net("10.0.0.1", 24).is_err());
        assert!(net("10.0.0.0", 33).is_err() && net("::", 129).is_err());
        assert!(net("::1", 0).is_err() && net("0.0.0.1", 0).is_err());
        let contains = |n: Subnet, a: &str| n.contains(a.parse().unwrap());
        let lan = net("10.0.1.0", 24).unwrap();
        assert!(contains(lan, "10.0.1.255") && !contains(lan, "10.0.2.0"));
        assert!(!contains(lan, "::a00:101"));
        assert!(contains(net("0.0.0.0", 0).unwrap(), "255.1.1.1"));
        assert!(contains(net("::", 0).unwrap(), "ffff::1"));
        assert!(!contains(net("::", 0).unwrap(), "1.1.1.1"));
        let host = net("10.0.0.1", 32).unwrap();
        assert!(contains(host, "10.0.0.1") && !contains(host, "10.0.0.2"));
        for (addr, prefix, overlaps, includes) in [
            ("10.0.1.0", 24, true, true),
            ("10.0.1.128", 25, true, true),
            ("10.0.0.0", 16, true, false),
            ("0.0.0.0", 0, true, false),
            ("10.0.2.0", 24, false, false),
            ("::", 0, false, false),
        ] {
            assert_eq!(lan.overlaps(addr.parse().unwrap(), prefix), overlaps, "{addr}/{prefix}");
            assert_eq!(lan.includes(&net(addr, prefix).unwrap()), includes, "{addr}/{prefix}");
        }
        for text in ["10.0.1.0/24", "10.0.0.1/32", "::/0", "fd00::/64"] {
            assert_eq!(text.parse::<Subnet>().unwrap().to_string(), text);
        }
        for bad in ["", "10.0.1.0", "10.0.1.0/", "10.0.1.1/24", "10.0.1.0/33", "x/24"] {
            assert!(bad.parse::<Subnet>().is_err(), "{bad}");
        }
    }
}
