//! Finds out why something does not work, and what the user can do about it.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::Duration;

use serde::Serialize;
use tokio::time::timeout;

use crate::status::{NetworkStatus, RelayStatus, RouteStatus};
use crate::{Code, Message, Reply};

/// For the system to find the address of a name.
const PATIENCE: Duration = Duration::from_secs(5);
/// Before the end of a certificate, in days. It should have been renewed long ago.
const SOON: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    #[serde(flatten)]
    pub about: Message,
    /// If something is wrong, what the user can do.
    pub help: Option<String>,
    /// The reason, which is a part of the text already.
    pub cause: Option<Message>,
}

type Args<'a> = &'a [(&'a str, &'a str)];

fn good(code: Code, args: Args<'_>, text: impl Into<String>) -> Finding {
    Finding { about: Message::new(code, args, text), help: None, cause: None }
}

fn bad(code: Code, args: Args<'_>, text: impl Into<String>, help: impl Into<String>) -> Finding {
    Finding { about: Message::new(code, args, text), help: Some(help.into()), cause: None }
}

impl Finding {
    fn because(self, cause: &Message) -> Self {
        Self { cause: Some(cause.clone()), ..self }
    }
}

/// Looks at what the running client says, and at what other programs on this computer would see.
pub async fn check(reply: &Reply) -> Vec<Finding> {
    let mut all = vec![good(Code::ClientRuns, &[], "the client runs")];
    all.extend(reply.relays.iter().map(relay));
    if reply.relays.is_empty() {
        let text = "no relay, so only computers in the same local network can be reached";
        all.push(good(Code::NoRelay, &[], text));
    }
    for name in &reply.unknown {
        let text = format!("the configuration has settings for {name:?}, which is no network here");
        let help = "correct the name in config.toml, or join the network";
        all.push(bad(Code::UnknownSettings, &[("network", name)], text, help));
    }
    for n in &reply.networks {
        all.extend(network(n, !reply.relays.is_empty()));
        if n.interface.is_some() && !n.is_removed && !n.is_paused {
            all.extend(route(n));
            all.extend(subnets(n));
            all.extend(names(n).await);
        }
    }
    if reply.networks.is_empty() {
        all.push(good(Code::InNoNetwork, &[], "this computer is in no network"));
    }
    all
}

fn relay(r: &RelayStatus) -> Finding {
    let args = [("relay", &*r.address)];
    let Some(error) = &r.error else {
        return good(Code::RelayWorks, &args, format!("connected to relay {}", r.address));
    };
    let help = "check the address of the relay, its token or certificate, and whether a firewall \
                blocks its port for UDP and TCP. Some networks only allow port 443";
    let text = format!("cannot use relay {}: {error}", r.address);
    bad(Code::RelayFails, &args, text, help).because(error)
}

/// What the client knows about a network.
fn network(n: &NetworkStatus, has_relays: bool) -> Vec<Finding> {
    let name = &n.name;
    let network = ("network", &**name);
    if n.is_removed {
        let help = "join again with a new code, or use \"network leave\"";
        let text = format!("{name}: this computer has been removed");
        return vec![bad(Code::Removed, &[network], text, help)];
    }
    if n.is_paused {
        let text = format!("{name}: paused, see \"network resume\"");
        return vec![good(Code::Paused, &[network], text)];
    }
    let mut all = Vec::new();
    match &n.control_error {
        None => {
            let text = format!("{name}: in contact with the program that manages it");
            all.push(good(Code::ControlWorks, &[network], text));
        }
        Some(error) => {
            let text = format!("{name}: cannot reach the program that manages it: {error}");
            let help = "everything continues without it, but nothing new arrives, and nobody can \
                        join. Check whether plymesh-control runs there";
            all.push(bad(Code::ControlFails, &[network], text, help).because(error));
        }
    }
    if n.days_left < SOON {
        let days = n.days_left.to_string();
        let text = format!("{name}: the certificate of this computer ends in {days} days");
        let help = "make sure that the program that manages the network can be reached. Then it is \
                    renewed. If the date of this computer is wrong, correct it";
        all.push(bad(Code::CertificateEnds, &[network, ("days", &days)], text, help));
    }
    all.push(match (&n.interface, &n.interface_error) {
        (Some(interface), _) => {
            let args = [network, ("interface", interface)];
            good(Code::InterfaceWorks, &args, format!("{name}: has the interface {interface}"))
        }
        (None, Some(error)) => {
            let help = "if another program uses the same addresses, stop it, or create the network \
                        again with another --range. Otherwise try \"service install\" again";
            let text = format!("{name}: there is no interface: {error}");
            bad(Code::InterfaceFails, &[network], text, help).because(error)
        }
        (None, None) => {
            let text = "without an interface, because the client does not run as a service";
            good(Code::WithoutInterface, &[network], format!("{name}: {text}"))
        }
    });
    let others = n.members.iter().filter(|m| !m.is_own);
    let (mut online, mut offline) = (0, Vec::new());
    for m in others {
        match m.route {
            Some(_) => online += 1,
            None if m.is_on_demand => {}
            None => offline.push(m.name.as_str()),
        }
    }
    let count = online.to_string();
    let text = format!("{name}: connected to {count} others");
    all.push(good(Code::MembersOnline, &[network, ("count", &count)], text));
    if !offline.is_empty() {
        let mut members = offline[..offline.len().min(10)].join(", ");
        if offline.len() > 10 {
            members += ", …";
        }
        let (code, help) = match has_relays {
            true => (Code::MembersOffline, "they may be off. If not, run \"doctor\" there"),
            false => (
                Code::MembersOfflineNoRelay,
                "they may be off, or not in the same local network. Then the network needs a \
                 relay, see \"plymesh-control relay add\"",
            ),
        };
        let text = format!("{name}: cannot reach {members}");
        all.push(bad(code, &[network, ("members", &members)], text, help));
    }
    all
}

/// Subnets of others that this computer wants to use.
fn subnets(n: &NetworkStatus) -> Vec<Finding> {
    let look = |r: &RouteStatus| {
        let start = format!("{}: the subnet {} behind {}", n.name, r.subnet, r.member);
        let args = [("network", &*n.name), ("subnet", &*r.subnet), ("member", &*r.member)];
        let member = n.members.iter().find(|m| m.name == r.member);
        let is_away = member.is_none_or(|m| m.route.is_none() && !m.is_on_demand);
        match &r.error {
            _ if !r.is_approved => {
                let help = "somebody has ended this. Ask the one who manages the network, or use \
                            \"network route use\" with --stop";
                bad(Code::SubnetEnded, &args, format!("{start} is not offered any more"), help)
            }
            Some(error) => {
                let help = "another program, for example a VPN, may use the same addresses. Stop \
                            it, or do without the subnet";
                let text = format!("{start} cannot be used: {error}");
                bad(Code::SubnetFails, &args, text, help).because(error)
            }
            None if r.is_here => {
                let text = format!("{start} is where this computer is itself");
                good(Code::SubnetHere, &args, text)
            }
            None if is_away => {
                let text = format!("{start} cannot be reached");
                bad(Code::SubnetOffline, &args, text, format!("{} is offline", r.member))
            }
            None => good(Code::SubnetWorks, &args, format!("{start} can be used")),
        }
    };
    n.routes.iter().filter(|r| r.is_used).map(look).collect()
}

/// Whether the system sends packets for the network into its interface.
fn route(n: &NetworkStatus) -> Option<Finding> {
    let own = n.members.iter().find(|m| m.is_own)?;
    let own: Vec<IpAddr> = own.addresses.iter().filter_map(|a| a.parse().ok()).collect();
    // The first address belongs to nobody, but the way there is the same.
    let to: Ipv4Addr = n.range.split('/').next()?.parse().ok()?;
    let to = Ipv4Addr::from(u32::from(to) + 1);
    // Nothing is sent.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    let from = socket.connect((to, 9)).and_then(|()| socket.local_addr()).map(|a| a.ip());
    let args = [("network", &*n.name), ("range", &*n.range)];
    if from.as_ref().is_ok_and(|ip| own.contains(ip)) {
        let text = format!("{}: the system sends packets for {} there", n.name, n.range);
        return Some(good(Code::PacketsWork, &args, text));
    }
    let text = format!("{}: the system sends packets for {} somewhere else", n.name, n.range);
    let help = "another program, for example a VPN, takes these addresses. Change its settings, or \
                create the network again with another --range";
    Some(bad(Code::PacketsElsewhere, &args, text, help))
}

/// Whether other programs can use the name of this computer.
async fn names(n: &NetworkStatus) -> Option<Finding> {
    let network = ("network", &*n.name);
    if let Some(error) = &n.names_error {
        let text = format!("{}: names do not work outside of this program: {error}", n.name);
        let help = "use the addresses that \"network list\" shows";
        return Some(bad(Code::NamesFail, &[network], text, help).because(error));
    }
    let zone = n.zone.as_ref()?;
    let own = n.members.iter().find(|m| m.is_own)?;
    let name = format!("{}.{zone}", own.name);
    let args = [network, ("name", &*name)];
    let found = timeout(PATIENCE, tokio::net::lookup_host((name.as_str(), 0))).await;
    let error = match found {
        Err(_) => "no answer".to_owned(),
        Ok(Err(e)) => e.to_string(),
        Ok(Ok(mut all)) => {
            let is_right = |ip: IpAddr| own.addresses.contains(&ip.to_string());
            if all.any(|a| is_right(a.ip())) {
                let text = format!("{}: the system knows names such as {name}", n.name);
                return Some(good(Code::NamesWork, &args, text));
            }
            "it has other addresses".to_owned()
        }
    };
    let help = "another program decides about names, for example a VPN or /etc/resolv.conf. Until \
                that is changed, use the addresses that \"network list\" shows";
    let text = format!("{}: the system does not know {name}: {error}", n.name);
    Some(bad(Code::NamesUnknown, &args, text, help))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{MemberStatus, Way, WayKind};

    fn direct() -> Way {
        Way { kind: WayKind::Direct, through: "127.0.0.1:1".into(), ms: 1 }
    }

    fn error(text: &str) -> Message {
        Message::new(Code::Other, &[], text)
    }

    fn member(name: &str, route: Option<Way>) -> MemberStatus {
        MemberStatus {
            name: name.into(),
            node: String::new(),
            addresses: vec!["127.0.0.1".into()],
            is_own: name == "own",
            route,
            is_on_demand: false,
        }
    }

    fn network(members: Vec<MemberStatus>) -> NetworkStatus {
        NetworkStatus {
            name: "home".into(),
            id: String::new(),
            range: "127.0.0.0/8".into(),
            control: Some(direct()),
            control_error: None,
            is_removed: false,
            is_paused: false,
            days_left: 100,
            interface: Some("x".into()),
            interface_error: None,
            zone: None,
            names_error: None,
            denies_incoming: false,
            open: None,
            members,
            routes: Vec::new(),
        }
    }

    #[test]
    fn subnets_are_checked() {
        let route = |member: &str| RouteStatus {
            subnet: "192.168.1.0/24".into(),
            member: member.into(),
            is_own: false,
            is_approved: true,
            is_used: true,
            is_here: false,
            error: None,
        };
        let mut n = network(vec![member("nas", Some(direct())), member("laptop", None)]);
        n.routes = vec![
            route("nas"),
            RouteStatus { is_here: true, ..route("laptop") },
            RouteStatus { is_used: false, is_approved: false, ..route("nas") },
            route("laptop"),
            RouteStatus { error: Some(error("no reason")), ..route("nas") },
            RouteStatus { is_approved: false, ..route("nas") },
        ];
        let is_bad: Vec<_> = subnets(&n).iter().map(|f| f.help.is_some()).collect();
        assert_eq!(is_bad, [false, false, true, true, true]);
    }

    async fn problems(reply: &Reply) -> Vec<String> {
        let all = check(reply).await;
        all.into_iter().filter(|f| f.help.is_some()).map(|f| f.about.text).collect()
    }

    #[tokio::test]
    async fn problems_are_found() {
        let mut reply = Reply::new();
        assert!(problems(&reply).await.is_empty());
        reply.networks = vec![network(vec![member("own", None), member("nas", Some(direct()))])];
        assert!(problems(&reply).await.is_empty());

        let relay = |address: &str, problem: Option<&str>| RelayStatus {
            address: address.into(),
            error: problem.map(error),
        };
        reply.relays = vec![relay("one:443", None), relay("two:443", Some("it is full"))];
        reply.unknown = vec!["hoem".into()];
        let n = &mut reply.networks[0];
        n.members.push(member("laptop", None));
        n.members.push(MemberStatus { is_on_demand: true, ..member("phone", None) });
        (n.days_left, n.control_error) = (3, Some(error("it does not answer")));
        // Nobody has an interface for these.
        n.range = "192.0.2.0/24".into();
        n.names_error = Some(error("no reason"));
        let all = problems(&reply).await;
        let expected = [
            "relay two:443: it is full",
            "hoem",
            "manages it: it does not answer",
            "ends in 3 days",
            "reach laptop",
            "somewhere else",
            "no reason",
        ];
        assert_eq!(all.len(), expected.len(), "{all:#?}");
        for (text, part) in all.iter().zip(expected) {
            assert!(text.contains(part), "{text} without {part}");
        }

        let n = &mut reply.networks[0];
        n.is_removed = true;
        assert!(problems(&reply).await.last().unwrap().contains("removed"));
        let n = &mut reply.networks[0];
        (n.is_removed, n.interface, n.interface_error) = (false, None, Some(error("taken")));
        assert!(problems(&reply).await.iter().any(|t| t.contains("no interface: taken")));
    }

    #[tokio::test]
    async fn a_pause_is_no_problem() {
        let mut n = network(vec![member("own", None), member("nas", None)]);
        (n.is_paused, n.control_error) = (true, Some(error("it was not tried yet")));
        let reply = Reply { networks: vec![n], ..Reply::new() };
        assert!(problems(&reply).await.is_empty());
        let codes: Vec<_> = check(&reply).await.iter().map(|f| f.about.code).collect();
        assert!(codes.contains(&Code::Paused) && !codes.contains(&Code::MembersOnline));
    }

    #[tokio::test]
    async fn names_are_looked_up() {
        let mut n = network(vec![member("own", None)]);
        // Reserved, so that it never exists.
        n.zone = Some("home.invalid".into());
        assert!(names(&n).await.unwrap().help.is_some());
    }
}
