use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::{env, io};

use plymesh_control::commands::{Command, KeyStatus, NetworkStatus, Reply, Request};
use plymesh_control::config::Config;
use plymesh_control::control::{PROGRAM, Running};
use plymesh_control::events::{Action, Event, Source};
use plymesh_control::network::KeyKind;
use plymesh_control::service::{self, SERVICE};
use plymesh_control::web::{MIN_LENGTH, WebStatus};
use plymesh_system::commands::{Local, Running as Commands};
use plymesh_system::files::{create_private, random, wrong};
use plymesh_system::{logging, stopped, terminal};

const USAGE: &str = "\
Usage: plymesh-control [--dir <directory>] <command>

  run                                Run the program. The other commands need it
  service install [--user <name>]... Run it as a service of the system from now on. The users can
                                     control it, or you if none are given. To be used again for a
                                     new version
  service uninstall

  status                             Show the networks and their relays
  network create <network> [--range <ip>/<bits>]
  network remove <network> [--force]

  relay add <network> <ID>@<host>:<port> [--token <token>]
                                     Let all members use a relay. Without a token, its
                                     configuration has to name the network
  relay remove <network> <host> [--force]

  key create <network> [--once] [--hours <n>] [--approve | --auth <service>]
                                     Print a code that computers can join with. It works until it
                                     is removed, only for the first computer, or for some hours.
                                     With --approve, each computer waits until it is approved.
                                     With --auth, a service in config.toml decides about each
  key list [<network>]
  key remove <network> <key>

  member list [<network>]            Show the members, and who waits
  member approve <network> <computer>
  member refuse <network> <computer>
  member rename <network> <member> <name>
  member remove <network> <member>

  route list [<network>]             Show the local networks behind members
  route approve <network> <member> <ip>/<bits> [--stop]
                                     Let others use a local network that a member offers, or not
                                     any more

  events [<count>]                   Show what was done, and by whom

  web                                Show where the web page is
  web password                       Set its password. Without one, there is no page
  web off                            Remove the password, and the page with it

  --version";

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let mut directory = None;
    if args.first().is_some_and(|a| a == "--dir") && args.len() > 1 {
        directory = Some(PathBuf::from(args.remove(1)));
        args.remove(0);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["--version"] => {
            println!("{PROGRAM} {}", env!("CARGO_PKG_VERSION"));
            Ok(true)
        }
        ["--help" | "help"] => {
            println!("{USAGE}");
            Ok(true)
        }
        ["service", ref args @ ..] => system_service(args),
        _ => execute(directory, &args),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Returns `false` if there is no such command.
fn system_service(args: &[&str]) -> io::Result<bool> {
    let [command, args @ ..] = args else { return Ok(false) };
    let mut args = args.to_vec();
    let mut users = Vec::new();
    while let Some(user) = take_option("--user", &mut args)? {
        users.push(user);
    }
    match *command {
        _ if !args.is_empty() => return Ok(false),
        "install" => {
            let directory = SERVICE.install(&users.into())?;
            println!("the service runs, its files are in {}", directory.display());
        }
        "uninstall" if users.is_empty() => {
            let directory = SERVICE.uninstall()?;
            println!("removed. The keys of its networks are still in {}", directory.display());
        }
        // Only the system does this.
        "run" => SERVICE.run(&users)?,
        _ => return Ok(false),
    }
    Ok(true)
}

/// Takes `--name <value>` from anywhere.
fn take_option(name: &str, args: &mut Vec<&str>) -> io::Result<Option<String>> {
    let Some(i) = args.iter().position(|a| *a == name) else { return Ok(None) };
    if i + 1 == args.len() {
        return Err(wrong(format!("{name} needs a value")));
    }
    args.remove(i);
    Ok(Some(args.remove(i).to_owned()))
}

/// Takes a flag from anywhere.
fn take_flag(name: &str, args: &mut Vec<&str>) -> bool {
    let Some(i) = args.iter().position(|a| *a == name) else { return false };
    args.remove(i);
    true
}

/// What to print of the answer to [`Command::Status`].
enum Show<'a> {
    Status,
    Keys(Option<&'a str>),
    Members(Option<&'a str>),
    Routes(Option<&'a str>),
    Events,
    Web,
    /// Or of another command.
    Text(&'a str),
}

/// Returns `false` if there is no such command.
#[tokio::main]
async fn execute(directory: Option<PathBuf>, args: &[&str]) -> io::Result<bool> {
    if let ["run"] = args {
        let directory = directory.map_or_else(service::user_directory, Ok)?;
        return run(&directory).await.map(|()| true);
    }
    let mut args = args.to_vec();
    let (range, token) = (take_option("--range", &mut args)?, take_option("--token", &mut args)?);
    let (hours, auth) = (take_option("--hours", &mut args)?, take_option("--auth", &mut args)?);
    let [force, once, approve, stop] =
        ["--force", "--once", "--approve", "--stop"].map(|name| take_flag(name, &mut args));
    let allowed: &[&str] = match args[..] {
        ["network", "create", ..] => &["--range"],
        ["network" | "relay", "remove", ..] => &["--force"],
        ["relay", "add", ..] => &["--token"],
        ["key", "create", ..] => &["--hours", "--once", "--approve", "--auth"],
        ["route", "approve", ..] => &["--stop"],
        _ => &[],
    };
    let given = [
        ("--range", range.is_some()),
        ("--token", token.is_some()),
        ("--hours", hours.is_some()),
        ("--auth", auth.is_some()),
        ("--force", force),
        ("--once", once),
        ("--approve", approve),
        ("--stop", stop),
    ];
    let is_wrong = |(name, is_given): (&str, bool)| is_given && !allowed.contains(&name);
    // The user should not believe that it had an effect.
    if given.into_iter().any(is_wrong) || args.iter().any(|a| a.starts_with("--")) {
        return Ok(false);
    }
    let text = |s: &str| s.to_owned();
    let (command, show) = match args[..] {
        ["status" | "network"] | ["network", "list"] => (Command::Status, Show::Status),
        ["network", "create", name] => {
            let show = Show::Text("created, the ID is");
            (Command::CreateNetwork { name: text(name), range }, show)
        }
        ["network", "remove", name] => {
            (Command::DeleteNetwork { network: text(name), force }, Show::Text(""))
        }
        ["relay", "add", network, address] => {
            let (network, address) = (text(network), text(address));
            (Command::AddRelay { network, address, token }, Show::Text(""))
        }
        ["relay", "remove", network, relay] => {
            let (network, relay) = (text(network), text(relay));
            (Command::RemoveRelay { network, relay, force }, Show::Text(""))
        }
        ["relay", "list"] => (Command::Status, Show::Status),
        ["key", "create", network] => {
            let lifetime = hours.map(|h| match h.parse::<u32>() {
                Ok(h) if h > 0 => Ok(u64::from(h) * 3600),
                _ => Err(wrong("--hours needs a number that is at least 1")),
            });
            let lifetime = lifetime.transpose()?;
            let kind = KeyKind { lifetime, is_once: once, needs_approval: approve, service: auth };
            (Command::CreateKey { network: text(network), kind }, Show::Text(""))
        }
        ["key", "list", ref rest @ ..] if rest.len() < 2 => {
            (Command::Status, Show::Keys(rest.first().copied()))
        }
        ["key", "remove", network, id] => {
            (Command::RemoveKey { network: text(network), id: text(id) }, Show::Text(""))
        }
        ["member", "list", ref rest @ ..] if rest.len() < 2 => {
            (Command::Status, Show::Members(rest.first().copied()))
        }
        ["member", action @ ("approve" | "refuse"), network, computer] => {
            let (network, computer) = (text(network), text(computer));
            let is_approved = action == "approve";
            (Command::Approve { network, computer, is_approved }, Show::Text(""))
        }
        ["member", "rename", network, member, name] => {
            let (network, member, name) = (text(network), text(member), text(name));
            (Command::RenameMember { network, member, name }, Show::Text(""))
        }
        ["member", "remove", network, member] => {
            let (network, member) = (text(network), text(member));
            (Command::RemoveMember { network, member }, Show::Text(""))
        }
        ["route", "list", ref rest @ ..] if rest.len() < 2 => {
            (Command::Status, Show::Routes(rest.first().copied()))
        }
        ["route", "approve", network, member, subnet] => {
            let (network, member, subnet) = (text(network), text(member), text(subnet));
            (Command::ApproveSubnet { network, member, subnet, stop }, Show::Text(""))
        }
        ["events"] => (Command::Events { count: 50 }, Show::Events),
        ["events", count] => match count.parse() {
            Ok(count) => (Command::Events { count }, Show::Events),
            Err(_) => return Ok(false),
        },
        ["web"] => (Command::WebStatus, Show::Web),
        // The user should not have to choose one if nothing runs, so it is asked for later.
        ["web", "password"] => {
            (Command::SetPassword { password: String::new(), current: None }, Show::Web)
        }
        ["web", "off"] => (Command::WebOff, Show::Text("")),
        _ => return Ok(false),
    };
    let directory = match directory {
        Some(directory) => directory,
        None => service::directory().await?,
    };
    let running = Commands::load(&directory, PROGRAM)?;
    let mut command = command;
    if let Command::SetPassword { password, .. } = &mut command {
        running.is_there().await?;
        *password = choose_password()?;
    }
    let request = Request { own: running.secret.clone(), command };
    let reply: Reply = running.ask(&request, |_| true).await?;
    if let Some(error) = reply.error {
        return Err(io::Error::other(error.text));
    }
    for note in &reply.notes {
        eprintln!("note: {note}");
    }
    let chosen = |name: Option<&str>| {
        let is_it = |n: &&NetworkStatus| name.is_none_or(|x| x == n.name || x == n.id);
        let all: Vec<_> = reply.networks.iter().filter(is_it).collect();
        match (name, all.is_empty()) {
            (Some(name), true) => Err(wrong(format!("there is no network {name:?}"))),
            _ => Ok(all),
        }
    };
    match show {
        Show::Status => print_status(&reply),
        Show::Keys(name) => print_keys(&chosen(name)?),
        Show::Members(name) => print_members(&chosen(name)?),
        Show::Routes(name) => print_routes(&chosen(name)?),
        Show::Events => reply.events.iter().rev().for_each(print_event),
        Show::Web => print_web(&reply.web.unwrap_or_default()),
        Show::Text(before) => {
            let words = [before, reply.text.as_deref().unwrap_or_default()];
            let line = words.into_iter().filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
            if !line.is_empty() {
                println!("{line}");
            }
        }
    }
    Ok(true)
}

fn print_status(reply: &Reply) {
    println!("this node  {}", reply.node);
    for n in &reply.networks {
        let online = n.members.iter().filter(|m| m.route.is_some()).count();
        println!("\n{}  {}", n.name, n.range);
        println!("  ID {}", n.id);
        println!("  {} members, {online} connected", n.members.len());
        if !n.waiting.is_empty() {
            println!("  {} wait, see \"member list\"", n.waiting.len());
        }
        let requests = n.routes.iter().filter(|r| !r.is_approved).count();
        if requests > 0 {
            println!("  {requests} subnets are not approved, see \"route list\"");
        }
        for r in &n.relays {
            let state = r.error.as_ref().map_or("connected", |e| &e.text);
            println!("  relay {}  {}", r.address, state);
        }
        if n.relays.is_empty() {
            println!("  no relay, see \"relay add\"");
        }
    }
    if !reply.services.is_empty() {
        println!();
    }
    for s in &reply.services {
        let state = s.error.as_ref().map(|e| format!("  does not work: {e}"));
        println!("service {}{}", s.name, state.unwrap_or_default());
    }
    if reply.networks.is_empty() {
        println!("no networks, see \"network create\"");
    }
}

/// Such as `2 days`.
fn span(seconds: u64) -> String {
    let (n, unit) = match seconds {
        0..3600 => (seconds.div_ceil(60), "minute"),
        // A key for five hours should not end in four hours a second later.
        3600..172_800 => ((seconds + 1800) / 3600, "hour"),
        _ => ((seconds + 43_200) / 86_400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

fn describe(k: &KeyStatus) -> String {
    let mut words = vec![match (k.is_once, k.uses) {
        (true, _) if k.is_used_up => "for one computer, used".to_owned(),
        (true, _) => "for one computer".to_owned(),
        (false, 1) => "1 computer has joined".to_owned(),
        (false, n) => format!("{n} computers have joined"),
    }];
    words.extend(k.time_left.map(|t| format!("ends in {}", span(t))));
    words.extend(k.needs_approval.then(|| "with an approval".to_owned()));
    words.extend(k.service.as_ref().map(|s| format!("if the service {s} agrees")));
    words.join(", ")
}

fn print_keys(networks: &[&NetworkStatus]) {
    for n in networks {
        n.keys.iter().for_each(|k| println!("{}: {}  {}", n.name, k.id, describe(k)));
    }
    if networks.iter().all(|n| n.keys.is_empty()) {
        println!("there are none, see \"key create\"");
    }
}

fn print_members(networks: &[&NetworkStatus]) {
    for (i, n) in networks.iter().enumerate() {
        if i > 0 {
            println!();
        }
        println!("{}  {}", n.name, n.range);
        for m in &n.members {
            let address = m.addresses.first().map_or("", String::as_str);
            let route = m.route.as_ref().map_or("offline".to_owned(), ToString::to_string);
            let user = m.user.as_ref().map(|u| format!(", user {u}")).unwrap_or_default();
            println!("  {:<20} {address:<15} {route}{user}", m.name);
        }
        for w in &n.waiting {
            println!("  {:<20} waits for {}, {}", w.name, span(w.age), w.node);
        }
        if n.members.is_empty() && n.waiting.is_empty() {
            println!("  nobody, see \"key create\"");
        }
    }
}

fn print_routes(networks: &[&NetworkStatus]) {
    for n in networks {
        for r in &n.routes {
            let state = match r.is_approved {
                true => "others can use it".into(),
                false => format!("see \"route approve {} {} {}\"", n.name, r.member, r.subnet),
            };
            println!("{}: {} behind {}, {state}", n.name, r.subnet, r.member);
        }
    }
    if networks.iter().all(|n| n.routes.is_empty()) {
        println!("there are none, see \"plymesh-client network route advertise\"");
    }
}

/// Asks the user for a new password, or makes one.
fn choose_password() -> io::Result<String> {
    if !terminal::is_there() {
        // From another program, which knows what it wants.
        return terminal::read_password("");
    }
    let text = format!("New password, at least {MIN_LENGTH} characters, or Enter to get one: ");
    let first = terminal::read_password(&text)?;
    if first.is_empty() {
        let password = new_password()?;
        println!("The password is {password}");
        return Ok(password);
    }
    match terminal::read_password("The same again: ")? == first {
        true => Ok(first),
        false => Err(wrong("these are two different passwords, nothing has changed")),
    }
}

/// Such as `x7k2m-9qpwz-4hd8r-tn3vc`, with 100 random bits.
fn new_password() -> io::Result<String> {
    // Without those that look the same.
    const LETTERS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let letters = random::<20>()?.map(|b| char::from(LETTERS[usize::from(b) % LETTERS.len()]));
    let groups: Vec<_> = letters.chunks(5).map(|c| c.iter().collect::<String>()).collect();
    Ok(groups.join("-"))
}

fn print_web(web: &WebStatus) {
    if !web.has_password {
        println!("there is no web page, set a password with \"web password\"");
        return;
    }
    let is_everywhere = |p: &SocketAddr| p.ip().is_unspecified();
    for p in &web.places {
        let port = p.address.port();
        match &p.error {
            Some(error) => println!("cannot listen on {}: {error}", p.address),
            None if is_everywhere(&p.address) => {
                let kind = if p.address.is_ipv4() { "IPv4" } else { "IPv6" };
                println!("http://<any {kind} address of this computer>:{port}/");
            }
            None => println!("http://{}/", p.address),
        }
    }
    if web.places.is_empty() {
        println!("the configuration has no address where to listen");
    }
    match web.logins {
        0 => println!("nobody is logged in"),
        1 => println!("1 browser is logged in"),
        n => println!("{n} browsers are logged in"),
    }
    if web.places.iter().any(|p| !p.address.ip().is_loopback()) {
        println!(
            "\nnote: without HTTPS, others in the same local network may be able to see the \
             password. It is safe through a Plymesh network, or with a proxy that has HTTPS"
        );
    }
}

/// Such as `2026-12-28 09:15`.
fn date(time: u64) -> String {
    let (mut day, minute) = (time / 86_400, time % 86_400 / 60);
    let is_leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let mut year = 1970;
    while day >= 365 + u64::from(is_leap(year)) {
        day -= 365 + u64::from(is_leap(year));
        year += 1;
    }
    let february = 28 + u64::from(is_leap(year));
    let mut month = 1;
    for days in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        if day < days {
            break;
        }
        day -= days;
        month += 1;
    }
    let (hour, minute) = (minute / 60, minute % 60);
    format!("{year}-{month:02}-{:02} {hour:02}:{minute:02}", day + 1)
}

fn print_event(event: &Event) {
    let object = event.deed.object.as_deref().unwrap_or_default();
    let detail = event.deed.detail.as_deref();
    let with = |before: &str| detail.map(|d| format!("{before}{d}")).unwrap_or_default();
    let what = match event.deed.action {
        Action::NetworkCreated => "created the network".into(),
        Action::NetworkRemoved => "removed the network".into(),
        Action::RelayAdded => format!("added the relay {object}"),
        Action::RelayRemoved => format!("removed the relay {object}"),
        Action::KeyCreated => format!("created the key {object}"),
        Action::KeyRemoved => format!("removed the key {object}"),
        Action::ComputerApproved => format!("approved {object}"),
        Action::ComputerRefused => format!("refused {object}"),
        Action::MemberJoined => format!("{object} has joined{}", with(", user ")),
        Action::MemberLeft => format!("{object} has left"),
        Action::MemberRemoved => format!("removed {object}{}", with(", user ")),
        Action::MemberRenamed => format!("renamed {object}{}", with(" to ")),
        Action::SubnetApproved => format!("approved {object}{}", with(" behind ")),
        Action::SubnetStopped => format!("stopped {object}{}", with(" behind ")),
        Action::LoggedIn => "logged in".into(),
        Action::LoginFailed => format!("used a wrong password{}", with(", times: ")),
        Action::LoggedOut => "logged out".into(),
        Action::LoginsEnded => "ended all logins".into(),
        Action::PasswordSet => "set the password of the web page".into(),
        Action::PasswordRemoved => "turned the web page off".into(),
        Action::Other => "did something that this version does not know".into(),
    };
    let source = match event.by.source {
        Source::Command => "command",
        Source::Web => "web page",
        Source::Key => "key",
        Source::Service => "service",
        Source::Member => "member",
        Source::Other => "other",
    };
    let who = event.by.who.as_ref().map(|w| format!(" {w}")).unwrap_or_default();
    let network = event.network.as_ref().map(|n| format!("{n}: ")).unwrap_or_default();
    println!("{} UTC  {:<24} {network}{what}", date(event.time), format!("{source}{who}"));
}

async fn run(directory: &Path) -> io::Result<()> {
    create_private(directory)?;
    Config::prepare(directory);
    let config = Config::load(directory)?;
    logging::to_stderr(&config.log)?;
    let stopped = stopped()?;
    let running = Running::start(directory, &config, Local::Usual).await?;
    if !running.has_networks() {
        tracing::info!("there is no network yet, see \"{PROGRAM} network create\"");
    }
    stopped.await;
    running.stop().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_right() {
        for (time, expected) in [
            (0, "1970-01-01 00:00"),
            (951_782_400, "2000-02-29 00:00"),
            (1_798_761_599, "2026-12-31 23:59"),
            (1_798_761_600, "2027-01-01 00:00"),
            (4_107_542_400, "2100-03-01 00:00"),
        ] {
            assert_eq!(date(time), expected);
        }
    }

    #[test]
    fn passwords_are_different() {
        let password = new_password().unwrap();
        assert!(password.len() == 23 && password.len() >= MIN_LENGTH);
        assert_ne!(password, new_password().unwrap());
    }
}
