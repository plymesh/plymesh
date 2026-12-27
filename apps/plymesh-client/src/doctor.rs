//! Finds out why something does not work, and what the user can do about it.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::Duration;

use tokio::time::timeout;

use crate::admin::{NetworkStatus, RelayStatus, Reply, RouteStatus};

/// For the system to find the address of a name.
const PATIENCE: Duration = Duration::from_secs(5);
/// Before the end of a certificate, in days. It should have been renewed long ago.
const SOON: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub text: String,
    /// If something is wrong, what the user can do.
    pub help: Option<String>,
}

fn good(text: impl Into<String>) -> Finding {
    Finding { text: text.into(), help: None }
}

fn bad(text: impl Into<String>, help: impl Into<String>) -> Finding {
    Finding { text: text.into(), help: Some(help.into()) }
}

/// Looks at what the running client says, and at what other programs on this computer would see.
pub async fn check(reply: &Reply) -> Vec<Finding> {
    let mut all = vec![good("the client runs")];
    all.extend(reply.relays.iter().map(relay));
    if reply.relays.is_empty() {
        all.push(good("no relay, so only computers in the same local network can be reached"));
    }
    for name in &reply.unknown {
        let text = format!("the configuration has settings for {name:?}, which is no network here");
        all.push(bad(text, "correct the name in config.toml, or join the network"));
    }
    for n in &reply.networks {
        all.extend(network(n, !reply.relays.is_empty()));
        if n.interface.is_some() && !n.is_removed {
            all.extend(route(n));
            all.extend(subnets(n));
            all.extend(names(n).await);
        }
    }
    if reply.networks.is_empty() {
        all.push(good("this computer is in no network"));
    }
    all
}

fn relay(r: &RelayStatus) -> Finding {
    let Some(error) = &r.error else {
        return good(format!("connected to relay {}", r.address));
    };
    let help = "check the address of the relay, its token or certificate, and whether a firewall \
                blocks its port for UDP and TCP. Some networks only allow port 443";
    bad(format!("cannot use relay {}: {error}", r.address), help)
}

/// What the client knows about a network.
fn network(n: &NetworkStatus, has_relays: bool) -> Vec<Finding> {
    let name = &n.name;
    if n.is_removed {
        let help = "join again with a new code, or use \"network leave\"";
        return vec![bad(format!("{name}: this computer has been removed"), help)];
    }
    let mut all = Vec::new();
    match &n.control_error {
        None => all.push(good(format!("{name}: in contact with the program that manages it"))),
        Some(error) => {
            let text = format!("{name}: cannot reach the program that manages it: {error}");
            let help = "everything continues without it, but nothing new arrives, and nobody can \
                        join. Check whether plymesh-control runs there";
            all.push(bad(text, help));
        }
    }
    if n.days_left < SOON {
        let text = format!("{name}: the certificate of this computer ends in {} days", n.days_left);
        let help = "make sure that the program that manages the network can be reached. Then it is \
                    renewed. If the date of this computer is wrong, correct it";
        all.push(bad(text, help));
    }
    match (&n.interface, &n.interface_error) {
        (Some(interface), _) => all.push(good(format!("{name}: has the interface {interface}"))),
        (None, Some(error)) => {
            let help = "if another program uses the same addresses, stop it, or create the network \
                        again with another --range. Otherwise try \"service install\" again";
            all.push(bad(format!("{name}: there is no interface: {error}"), help));
        }
        (None, None) => {
            let text = "without an interface, because the client does not run as a service";
            all.push(good(format!("{name}: {text}")));
        }
    }
    let others = n.members.iter().filter(|m| !m.is_own);
    let (mut online, mut offline) = (0, Vec::new());
    for m in others {
        match m.route {
            Some(_) => online += 1,
            None if m.is_on_demand => {}
            None => offline.push(m.name.as_str()),
        }
    }
    all.push(good(format!("{name}: connected to {online} others")));
    if !offline.is_empty() {
        let shown = offline[..offline.len().min(10)].join(", ");
        let more = if offline.len() > 10 { ", …" } else { "" };
        let help = match has_relays {
            true => "they may be off. If not, run \"doctor\" there",
            false => {
                "they may be off, or not in the same local network. Then the network needs a \
                 relay, see \"plymesh-control relay add\""
            }
        };
        all.push(bad(format!("{name}: cannot reach {shown}{more}"), help));
    }
    all
}

/// Subnets of others that this computer wants to use.
fn subnets(n: &NetworkStatus) -> Vec<Finding> {
    let look = |r: &RouteStatus| {
        let start = format!("{}: the subnet {} behind {}", n.name, r.subnet, r.member);
        let member = n.members.iter().find(|m| m.name == r.member);
        let is_away = member.is_none_or(|m| m.route.is_none() && !m.is_on_demand);
        match &r.error {
            _ if !r.is_approved => {
                let help = "somebody has ended this. Ask the one who manages the network, or use \
                            \"network route use\" with --stop";
                bad(format!("{start} is not offered any more"), help)
            }
            Some(error) => {
                let help = "another program, for example a VPN, may use the same addresses. Stop \
                            it, or do without the subnet";
                bad(format!("{start} cannot be used: {error}"), help)
            }
            None if r.is_here => good(format!("{start} is where this computer is itself")),
            None if is_away => {
                bad(format!("{start} cannot be reached"), format!("{} is offline", r.member))
            }
            None => good(format!("{start} can be used")),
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
    if from.as_ref().is_ok_and(|ip| own.contains(ip)) {
        return Some(good(format!("{}: the system sends packets for {} there", n.name, n.range)));
    }
    let text = format!("{}: the system sends packets for {} somewhere else", n.name, n.range);
    let help = "another program, for example a VPN, takes these addresses. Change its settings, or \
                create the network again with another --range";
    Some(bad(text, help))
}

/// Whether other programs can use the name of this computer.
async fn names(n: &NetworkStatus) -> Option<Finding> {
    if let Some(error) = &n.names_error {
        let text = format!("{}: names do not work outside of this program: {error}", n.name);
        return Some(bad(text, "use the addresses that \"network list\" shows"));
    }
    let zone = n.zone.as_ref()?;
    let own = n.members.iter().find(|m| m.is_own)?;
    let name = format!("{}.{zone}", own.name);
    let found = timeout(PATIENCE, tokio::net::lookup_host((name.as_str(), 0))).await;
    let error = match found {
        Err(_) => "no answer".to_owned(),
        Ok(Err(e)) => e.to_string(),
        Ok(Ok(mut all)) => {
            let is_right = |ip: IpAddr| own.addresses.contains(&ip.to_string());
            if all.any(|a| is_right(a.ip())) {
                return Some(good(format!("{}: the system knows names such as {name}", n.name)));
            }
            "it has other addresses".to_owned()
        }
    };
    let help = "another program decides about names, for example a VPN or /etc/resolv.conf. Until \
                that is changed, use the addresses that \"network list\" shows";
    Some(bad(format!("{}: the system does not know {name}: {error}", n.name), help))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::MemberStatus;

    fn member(name: &str, route: Option<&str>) -> MemberStatus {
        MemberStatus {
            name: name.into(),
            node: String::new(),
            addresses: vec!["127.0.0.1".into()],
            is_own: name == "own",
            route: route.map(str::to_owned),
            is_on_demand: false,
        }
    }

    fn network(members: Vec<MemberStatus>) -> NetworkStatus {
        NetworkStatus {
            name: "home".into(),
            id: String::new(),
            range: "127.0.0.0/8".into(),
            control: Some("direct".into()),
            control_error: None,
            is_removed: false,
            days_left: 100,
            interface: Some("x".into()),
            interface_error: None,
            zone: None,
            names_error: None,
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
        let mut n = network(vec![member("nas", Some("direct")), member("laptop", None)]);
        n.routes = vec![
            route("nas"),
            RouteStatus { is_here: true, ..route("laptop") },
            RouteStatus { is_used: false, is_approved: false, ..route("nas") },
            route("laptop"),
            RouteStatus { error: Some("no reason".into()), ..route("nas") },
            RouteStatus { is_approved: false, ..route("nas") },
        ];
        let is_bad: Vec<_> = subnets(&n).iter().map(|f| f.help.is_some()).collect();
        assert_eq!(is_bad, [false, false, true, true, true]);
    }

    async fn problems(reply: &Reply) -> Vec<String> {
        let all = check(reply).await;
        all.into_iter().filter(|f| f.help.is_some()).map(|f| f.text).collect()
    }

    #[tokio::test]
    async fn problems_are_found() {
        let mut reply = Reply::default();
        assert!(problems(&reply).await.is_empty());
        reply.networks = vec![network(vec![member("own", None), member("nas", Some("direct"))])];
        assert!(problems(&reply).await.is_empty());

        let relay = |address: &str, error: Option<&str>| RelayStatus {
            address: address.into(),
            error: error.map(str::to_owned),
        };
        reply.relays = vec![relay("one:443", None), relay("two:443", Some("it is full"))];
        reply.unknown = vec!["hoem".into()];
        let n = &mut reply.networks[0];
        n.members.push(member("laptop", None));
        n.members.push(MemberStatus { is_on_demand: true, ..member("phone", None) });
        (n.days_left, n.control_error) = (3, Some("it does not answer".into()));
        // Nobody has an interface for these.
        n.range = "192.0.2.0/24".into();
        n.names_error = Some("no reason".into());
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
        (n.is_removed, n.interface, n.interface_error) = (false, None, Some("taken".into()));
        assert!(problems(&reply).await.iter().any(|t| t.contains("no interface: taken")));
    }

    #[tokio::test]
    async fn names_are_looked_up() {
        let mut n = network(vec![member("own", None)]);
        // Reserved, so that it never exists.
        n.zone = Some("home.invalid".into());
        assert!(names(&n).await.unwrap().help.is_some());
    }
}
