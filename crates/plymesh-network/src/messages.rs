//! What members of a network tell each other, and what they and the program that manages the
//! network tell each other. See `docs/protocol.md`.

use std::io;
use std::net::SocketAddr;

use plymesh_proto::code::Proof;
use plymesh_proto::control::MAX_CREDENTIAL;
use plymesh_proto::identity::NodeId;
use plymesh_proto::wire::{Reader, Writer};
use plymesh_proto::{Error, params};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{MAX_ROSTER, MAX_SUBNETS, NetworkId, Papers, Subnet};

/// What connections to the program that manages networks are for.
pub const CONTROL: &[u8] = b"plymesh-control/1";

/// Longest message of somebody who has not shown a certificate yet.
pub const SMALL: usize = 16 << 10;
/// Most addresses of one node.
pub const MAX_ADDRESSES: usize = 8;
/// Longest name of a computer that wants to join. It becomes a shorter one.
const MAX_COMPUTER: usize = 255;
const MAX_TEXT: usize = 1000;
/// The key of a value that can follow in [`Join`].
const CREDENTIAL: u16 = 1;

pub const CERTIFICATE: u8 = 1;
/// The numbers of the newest roster and revocation list.
pub const HAVE: u8 = 2;
pub const ROSTER: u8 = 3;
pub const REVOCATIONS: u8 = 4;
/// New [`Papers`] for the receiver.
pub const PAPERS: u8 = 5;
/// Where a node can be reached without a relay.
pub const ADDRESSES: u8 = 6;
/// Somebody has to agree first. See [`Wait`].
pub const WAIT: u8 = 7;
/// The sender does not want to be a member any more.
pub const LEAVE: u8 = 8;
/// The sender wants to join. See [`Join`].
pub const JOIN: u8 = 9;
/// Nothing else follows.
pub const DONE: u8 = 10;
/// See [`Rejection`].
pub const REJECTED: u8 = 11;
/// Subnets that the sender offers.
pub const ROUTES: u8 = 12;
/// The sender is a member of this network. The ID and the certificate.
pub const HELLO: u8 = 13;

fn invalid(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

pub async fn write(w: &mut (impl AsyncWrite + Unpin), kind: u8, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(invalid)?;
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

/// The user will see it in a terminal, so it must not contain commands for that.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace(char::is_control, " ")
}

/// Not in the middle of a character.
fn cut(text: &str, max: usize) -> &[u8] {
    &text.as_bytes()[..text.floor_char_boundary(max)]
}

/// What somebody shows who wants to join.
#[derive(Clone)]
pub struct Join {
    /// Of the secret in the code.
    pub proof: Proof,
    /// What the computer is called.
    pub computer: String,
    /// For a service that decides who can join. Only it knows what this means.
    pub credential: Option<String>,
}

impl Join {
    pub fn encode(&self) -> Vec<u8> {
        let computer = cut(&self.computer, MAX_COMPUTER);
        let mut out = Writer::new().fixed(&self.proof.0).var(computer).finish();
        if let Some(credential) = &self.credential {
            params::put(&mut out, CREDENTIAL, credential.as_bytes());
        }
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let (proof, computer) = (Proof(r.array()?), text(r.var(MAX_COMPUTER)?));
        let params = r.rest();
        params::check(params)?;
        let credential = params::get(params, CREDENTIAL).map(|c| match str::from_utf8(c) {
            Ok(c) if c.len() <= MAX_CREDENTIAL => Ok(c.to_owned()),
            _ => Err(Error::Decode("not a credential")),
        });
        Ok(Self { proof, computer, credential: credential.transpose()? })
    }
}

/// Tells a user what has to happen before this computer can join.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Wait {
    /// Somebody has to approve it.
    Approval,
    /// The service that decides about it does not answer at the moment.
    Silence,
    /// That service has said this. The text can be empty.
    Service {
        text: String,
        /// Where the user can do something about it.
        url: Option<String>,
    },
}

impl Wait {
    pub fn encode(&self) -> Vec<u8> {
        let (kind, text, url) = match self {
            Self::Approval => (0, "", ""),
            Self::Silence => (1, "", ""),
            Self::Service { text, url } => (2, &**text, url.as_deref().unwrap_or_default()),
        };
        Writer::new().u8(kind).var(cut(text, MAX_TEXT)).var(cut(url, MAX_TEXT)).finish()
    }

    /// One of a later version only has its text.
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let (kind, words, url) = (r.u8()?, text(r.var(MAX_TEXT)?), text(r.var(MAX_TEXT)?));
        params::check(r.rest())?;
        Ok(match kind {
            0 => Self::Approval,
            1 => Self::Silence,
            _ => Self::Service { text: words, url: Some(url).filter(|u| !u.is_empty()) },
        })
    }
}

/// Why somebody is not let in, or not any more.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rejection {
    /// The key is wrong, has ended, or was used already.
    Key,
    /// There is no address left.
    Full,
    /// Something went wrong there.
    Failed,
    /// Somebody has decided this. The explanation can be empty.
    Denied(String),
    /// It is not a member of the network, or there is no such network.
    NotMember,
}

impl Rejection {
    pub fn encode(&self) -> Vec<u8> {
        let (reason, text) = match self {
            Self::Key => (0, ""),
            Self::Full => (1, ""),
            Self::Failed => (2, ""),
            Self::Denied(text) => (3, text.as_str()),
            Self::NotMember => (4, ""),
        };
        Writer::new().u8(reason).var(cut(text, MAX_TEXT)).finish()
    }

    /// One of a later version is a failure, too.
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        let (reason, text) = (r.u8()?, text(r.var(MAX_TEXT)?));
        params::check(r.rest())?;
        Ok(match reason {
            0 => Self::Key,
            1 => Self::Full,
            3 => Self::Denied(text),
            4 => Self::NotMember,
            _ => Self::Failed,
        })
    }
}

pub fn put_hello(network: &NetworkId, certificate: &[u8]) -> Vec<u8> {
    [network.as_bytes(), certificate].concat()
}

/// Returns the network and the certificate.
pub fn get_hello(body: &[u8]) -> Result<(NetworkId, &[u8]), Error> {
    let mut r = Reader::new(body);
    Ok((NetworkId::from_bytes(r.array()?), r.rest()))
}

pub fn put_papers(papers: &Papers) -> Vec<u8> {
    let Papers { certificate, permit } = papers;
    [&(certificate.len() as u32).to_be_bytes(), &certificate[..], permit].concat()
}

pub fn get_papers(body: &[u8]) -> Result<Papers, Error> {
    let mut r = Reader::new(body);
    let len = r.u32()?;
    Ok(Papers { certificate: r.fixed(len as usize)?.to_vec(), permit: r.rest().to_vec() })
}

pub fn put_sequences([roster, revocations]: [u64; 2]) -> Vec<u8> {
    Writer::new().u64(roster).u64(revocations).finish()
}

/// Something may follow in later versions, as below.
pub fn get_sequences(body: &[u8]) -> Result<[u64; 2], Error> {
    let mut r = Reader::new(body);
    Ok([r.u64()?, r.u64()?])
}

/// Tells the other side of a connection what is new for it.
#[derive(Default)]
pub struct Updates {
    have: Option<[u64; 2]>,
    sent: [u64; 2],
}

impl Updates {
    /// `have` are the numbers of the signed roster and the signed list, `has` those of the other
    /// side if it has told them. Returns messages.
    pub fn next(
        &mut self,
        have: [u64; 2],
        has: Option<[u64; 2]>,
        [roster, revocations]: [&[u8]; 2],
    ) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        if self.have != Some(have) {
            self.have = Some(have);
            out.push((HAVE, put_sequences(have)));
        }
        let Some(has) = has else { return out };
        let is_new = |i: usize| has[i].max(self.sent[i]) < have[i];
        // Who is not there any more is urgent.
        if is_new(1) {
            out.push((REVOCATIONS, revocations.to_vec()));
        }
        if is_new(0) {
            out.push((ROSTER, roster.to_vec()));
        }
        self.sent = have;
        out
    }
}

pub fn put_addresses(node: &NodeId, addresses: &[SocketAddr]) -> Vec<u8> {
    let addresses = &addresses[..addresses.len().min(MAX_ADDRESSES)];
    let w = Writer::new().fixed(node.as_bytes()).u8(addresses.len() as u8);
    addresses.iter().fold(w, |w, a| w.ip(a.ip()).u16(a.port())).finish()
}

pub fn get_addresses(body: &[u8]) -> Result<(NodeId, Vec<SocketAddr>), Error> {
    let mut r = Reader::new(body);
    let (node, count) = (NodeId::from_bytes(r.array()?), r.count(MAX_ADDRESSES)?);
    let addresses = (0..count).map(|_| Ok((r.ip()?, r.u16()?).into()));
    Ok((node, addresses.collect::<Result<_, Error>>()?))
}

pub fn put_routes(routes: &[Subnet]) -> Vec<u8> {
    let routes = &routes[..routes.len().min(MAX_SUBNETS)];
    let w = Writer::new().u8(routes.len() as u8);
    routes.iter().fold(w, |w, s| w.ip(s.addr()).u8(s.prefix())).finish()
}

pub fn get_routes(body: &[u8]) -> Result<Vec<Subnet>, Error> {
    let mut r = Reader::new(body);
    let count = r.count(MAX_SUBNETS)?;
    (0..count).map(|_| Subnet::new(r.ip()?, r.u8()?)).collect()
}

#[cfg(fuzzing)]
pub(crate) fn fuzz(data: &[u8]) {
    if let Ok(papers) = get_papers(data) {
        assert_eq!(put_papers(&papers), data);
    }
    if let Ok((node, addresses)) = get_addresses(data) {
        assert!(data.starts_with(&put_addresses(&node, &addresses)));
    }
    if let Ok(routes) = get_routes(data) {
        assert!(data.starts_with(&put_routes(&routes)));
    }
    if let Ok((network, certificate)) = get_hello(data) {
        assert_eq!(put_hello(&network, certificate), data);
    }
    let _ = get_sequences(data);
    // Texts may contain bytes that are none, so these need not stay the same.
    let _ = Join::decode(data).map(|x| Join::decode(&x.encode()).unwrap());
    let _ = Wait::decode(data).map(|x| Wait::decode(&x.encode()).unwrap());
    let _ = Rejection::decode(data).map(|x| Rejection::decode(&x.encode()).unwrap());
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

    /// Everything but what is complete is an error.
    fn check<T>(all: &[u8], get: impl Fn(&[u8]) -> Result<T, Error>) -> T {
        for len in 0..all.len() {
            assert!(get(&all[..len]).is_err(), "{len}");
        }
        get(all).unwrap()
    }

    #[test]
    fn contents_survive() {
        let node = NodeId::from_bytes([3; 32]);
        let addresses = vec!["192.0.2.1:5".parse().unwrap(), "[2001:db8::1]:6".parse().unwrap()];
        let a = put_addresses(&node, &addresses);
        assert_eq!(check(&a, get_addresses), (node, addresses));
        // More can follow.
        assert!(get_addresses(&[&a[..], b"more"].concat()).is_ok());
        assert_eq!(check(&put_sequences([4, 5]), get_sequences), [4, 5]);
        let papers = Papers { certificate: vec![1; 300], permit: vec![2; 100] };
        assert_eq!(get_papers(&put_papers(&papers)).unwrap(), papers);
        assert!(get_papers(&[0, 0, 0, 2, 1]).is_err());
        let subnets: Vec<Subnet> =
            ["192.168.1.0/24", "fd00::/64"].map(|s| s.parse().unwrap()).to_vec();
        assert_eq!(check(&put_routes(&subnets), get_routes), subnets);
        assert_eq!(get_routes(&put_routes(&[])).unwrap(), []);
        // Bits beyond the prefix.
        assert!(get_routes(&[1, 4, 10, 0, 0, 1, 24]).is_err());

        let network = NetworkId::from_bytes([4; 32]);
        let hello = put_hello(&network, b"certificate");
        assert_eq!(get_hello(&hello).unwrap(), (network, &b"certificate"[..]));
        // Two bytes for each letter.
        let join = Join { proof: Proof([5; 32]), computer: "ä".repeat(200), credential: None };
        let mut encoded = join.encode();
        let join = check(&encoded, Join::decode);
        assert!(join.proof.0 == [5; 32] && join.computer == "ä".repeat(127));
        assert!(join.credential.is_none());
        params::put(&mut encoded, CREDENTIAL, "ö\n".as_bytes());
        assert_eq!(Join::decode(&encoded).unwrap().credential.as_deref(), Some("ö\n"));
        for (bytes, is_good) in [(vec![b'x'; MAX_CREDENTIAL], true), (vec![b'x'; 9000], false)] {
            let mut encoded = join.encode();
            params::put(&mut encoded, CREDENTIAL, &bytes);
            assert_eq!(Join::decode(&encoded).is_ok(), is_good);
        }
        let mut encoded = join.encode();
        params::put(&mut encoded, CREDENTIAL, &[0xff]);
        assert!(Join::decode(&encoded).is_err());
        let service = |url| Wait::Service { text: "please wait".into(), url };
        let page = service(Some("https://example.com/".to_owned()));
        for wait in [Wait::Approval, Wait::Silence, service(None), page] {
            assert_eq!(check(&wait.encode(), Wait::decode), wait);
        }
        use Rejection::*;
        for reason in [Key, Full, Failed, Denied("no".into()), NotMember] {
            assert_eq!(check(&reason.encode(), Rejection::decode), reason);
        }
        assert_eq!(Rejection::decode(&[99, 0, 0]), Ok(Failed));
        let denied = Rejection::decode(&Denied("a\x1b[2J\nb".into()).encode());
        assert_eq!(denied, Ok(Denied("a [2J b".into())));
    }

    #[test]
    fn updates_are_sent_once() {
        let mut updates = Updates::default();
        let mut next = |have, has| -> Vec<u8> {
            updates.next(have, has, [b"roster", b"list"]).into_iter().map(|(k, _)| k).collect()
        };
        assert_eq!(next([5, 1], None), [HAVE]);
        assert_eq!(next([5, 1], None), []);
        assert_eq!(next([5, 1], Some([4, 0])), [REVOCATIONS, ROSTER]);
        // Before the other side has answered.
        assert_eq!(next([5, 1], Some([4, 0])), []);
        assert_eq!(next([6, 1], Some([4, 0])), [HAVE, ROSTER]);
        assert_eq!(next([6, 2], Some([7, 1])), [HAVE, REVOCATIONS]);
    }
}
