//! What members of a network tell each other, see `docs/protocol.md`.

use std::io;
use std::net::{IpAddr, SocketAddr};

use plymesh::NodeId;
use plymesh::proto::membership::{MAX_SUBNETS, Subnet};
use plymesh::proto::roster::MAX_ROSTER;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::network::NetworkRelay;

/// Longest message of somebody who has not shown a certificate yet.
pub const SMALL: usize = 16 << 10;
/// Most addresses of one member.
pub const MAX_ADDRESSES: usize = 8;
const MAX_RELAYS: usize = 16;

pub const CERTIFICATE: u8 = 1;
/// The numbers of the newest roster and revocation list.
pub const HAVE: u8 = 2;
pub const ROSTER: u8 = 3;
pub const REVOCATIONS: u8 = 4;
/// A new certificate for the receiver.
pub const RENEWAL: u8 = 5;
/// Where a member can be reached without a relay.
pub const ADDRESSES: u8 = 6;
pub const RELAYS: u8 = 7;
/// The sender does not want to be a member any more.
pub const LEAVE: u8 = 8;
/// The sender has an invitation.
pub const JOIN: u8 = 9;
/// Nothing else follows.
pub const DONE: u8 = 10;
pub const REJECTED: u8 = 11;
/// Subnets that the sender offers. For the computer that manages the network.
pub const ROUTES: u8 = 12;

fn invalid(text: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text)
}

pub async fn write(w: &mut (impl AsyncWrite + Unpin), kind: u8, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| invalid("too long"))?;
    w.write_all(&[&[kind], &len.to_be_bytes()[..], body].concat()).await
}

/// Returns nothing at the end.
pub async fn read(
    r: &mut (impl AsyncRead + Unpin),
    is_trusted: bool,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let kind = match r.read_u8().await {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    };
    let len = r.read_u32().await? as usize;
    if len > if is_trusted { MAX_ROSTER } else { SMALL } {
        return Err(invalid("too long"));
    }
    // Memory is only used for what has arrived.
    let mut body = Vec::new();
    if r.take(len as u64).read_to_end(&mut body).await? < len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Some((kind, body)))
}

pub fn put_sequences([roster, revocations]: [u64; 2]) -> Vec<u8> {
    [roster.to_be_bytes(), revocations.to_be_bytes()].concat()
}

/// Something may follow in later versions, as below.
pub fn get_sequences(body: &[u8]) -> io::Result<[u64; 2]> {
    let mut r = Reader(body);
    Ok([r.u64()?, r.u64()?])
}

pub fn put_addresses(node: &NodeId, addresses: &[SocketAddr]) -> Vec<u8> {
    let mut out = node.as_bytes().to_vec();
    let addresses = &addresses[..addresses.len().min(MAX_ADDRESSES)];
    out.push(addresses.len() as u8);
    for a in addresses {
        put_ip(&mut out, a.ip());
        out.extend(a.port().to_be_bytes());
    }
    out
}

pub fn get_addresses(body: &[u8]) -> io::Result<(NodeId, Vec<SocketAddr>)> {
    let mut r = Reader(body);
    let node = NodeId::from_bytes(r.array()?);
    let count = usize::from(r.u8()?);
    if count > MAX_ADDRESSES {
        return Err(invalid("too many addresses"));
    }
    let mut addresses = Vec::new();
    for _ in 0..count {
        addresses.push((r.ip()?, u16::from_be_bytes(r.array()?)).into());
    }
    Ok((node, addresses))
}

pub fn put_routes(routes: &[Subnet]) -> Vec<u8> {
    let routes = &routes[..routes.len().min(MAX_SUBNETS)];
    let mut out = vec![routes.len() as u8];
    for s in routes {
        put_ip(&mut out, s.addr());
        out.push(s.prefix());
    }
    out
}

pub fn get_routes(body: &[u8]) -> io::Result<Vec<Subnet>> {
    let mut r = Reader(body);
    let count = usize::from(r.u8()?);
    if count > MAX_SUBNETS {
        return Err(invalid("too many subnets"));
    }
    let subnet = |_| {
        let (ip, prefix) = (r.ip()?, r.u8()?);
        Subnet::new(ip, prefix).map_err(|_| invalid("not a subnet"))
    };
    (0..count).map(subnet).collect()
}

fn put_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => out.extend([&[4], &ip.octets()[..]].concat()),
        IpAddr::V6(ip) => out.extend([&[16], &ip.octets()[..]].concat()),
    }
}

pub fn put_relays(relays: &[NetworkRelay]) -> Vec<u8> {
    let relays = &relays[..relays.len().min(MAX_RELAYS)];
    let mut out = vec![relays.len() as u8];
    let mut put = |text: &str| {
        out.extend((text.len() as u16).to_be_bytes());
        out.extend(text.as_bytes());
    };
    for r in relays {
        put(&r.address);
        put(r.token.as_deref().unwrap_or_default());
    }
    out
}

pub fn get_relays(body: &[u8]) -> io::Result<Vec<NetworkRelay>> {
    let mut r = Reader(body);
    let count = usize::from(r.u8()?);
    if count > MAX_RELAYS {
        return Err(invalid("too many relays"));
    }
    let mut relays = Vec::new();
    for _ in 0..count {
        let (address, token) = (r.text()?, r.text()?);
        if address.parse::<plymesh::RelayAddr>().is_ok() {
            relays.push(NetworkRelay { address, token: (!token.is_empty()).then_some(token) });
        }
    }
    Ok(relays)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(n).ok_or(invalid("something is missing"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("it has this length"))
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u64(&mut self) -> io::Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn ip(&mut self) -> io::Result<IpAddr> {
        match self.u8()? {
            4 => Ok(self.array::<4>()?.into()),
            16 => Ok(self.array::<16>()?.into()),
            _ => Err(invalid("not an address")),
        }
    }

    fn text(&mut self) -> io::Result<String> {
        let len = u16::from_be_bytes(self.array()?);
        let text = self.take(len.into())?.to_vec();
        String::from_utf8(text).map_err(|_| invalid("not a text"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn messages_survive() {
        let mut out = Vec::new();
        write(&mut out, ROSTER, &[7; SMALL]).await.unwrap();
        write(&mut out, DONE, b"").await.unwrap();
        let mut r = &out[..];
        assert_eq!(read(&mut r, false).await.unwrap(), Some((ROSTER, vec![7; SMALL])));
        assert_eq!(read(&mut r, false).await.unwrap(), Some((DONE, Vec::new())));
        assert_eq!(read(&mut r, false).await.unwrap(), None);
        assert!(read(&mut &out[..100], false).await.is_err());

        let mut out = Vec::new();
        write(&mut out, ROSTER, &[7; SMALL + 1]).await.unwrap();
        assert!(read(&mut &out[..], false).await.is_err());
        assert!(read(&mut &out[..], true).await.unwrap().is_some());
        // Nothing is reserved for what does not come.
        let endless = [&[ROSTER], &u32::MAX.to_be_bytes()[..]].concat();
        assert!(read(&mut &endless[..], true).await.is_err());
    }

    #[test]
    fn contents_survive() {
        let node = NodeId::from_bytes([3; 32]);
        let addresses = vec!["192.0.2.1:5".parse().unwrap(), "[2001:db8::1]:6".parse().unwrap()];
        let relay = |token: Option<&str>| NetworkRelay {
            address: format!("{node}@relay.example.com:443"),
            token: token.map(str::to_owned),
        };
        let relays = vec![relay(None), relay(Some("secret"))];
        let (a, r) = (put_addresses(&node, &addresses), put_relays(&relays));
        assert_eq!(get_addresses(&a).unwrap(), (node, addresses));
        assert!(get_relays(&r).unwrap() == relays);
        assert_eq!(get_sequences(&put_sequences([4, 5])).unwrap(), [4, 5]);
        let subnets: Vec<Subnet> =
            ["192.168.1.0/24", "fd00::/64"].map(|s| s.parse().unwrap()).to_vec();
        let s = put_routes(&subnets);
        assert_eq!(get_routes(&s).unwrap(), subnets);
        assert_eq!(get_routes(&put_routes(&[])).unwrap(), []);
        for len in 0..s.len() {
            assert!(get_routes(&s[..len]).is_err());
        }
        // Bits beyond the prefix.
        assert!(get_routes(&[1, 4, 10, 0, 0, 1, 24]).is_err());
        for len in 0..a.len() {
            assert!(get_addresses(&a[..len]).is_err());
        }
        for len in 0..r.len() {
            assert!(get_relays(&r[..len]).is_err());
        }
        // More can follow.
        assert!(get_addresses(&[&a[..], b"more"].concat()).is_ok());
    }
}
