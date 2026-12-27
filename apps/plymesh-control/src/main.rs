use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::{env, io};

use plymesh_control::commands::{Command, KeyStatus, NetworkStatus, Reply, Request};
use plymesh_control::config::Config;
use plymesh_control::control::{PROGRAM, Running};
use plymesh_control::network::KeyKind;
use plymesh_control::service::{self, SERVICE};
use plymesh_system::commands::{Local, Running as Commands};
use plymesh_system::files::{create_private, wrong};
use plymesh_system::{logging, stopped};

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
        _ => return Ok(false),
    };
    let directory = match directory {
        Some(directory) => directory,
        None => service::directory().await?,
    };
    let running = Commands::load(&directory, PROGRAM)?;
    let request = Request { own: running.secret.clone(), command };
    let reply: Reply = running.ask(&request, |_| true).await?;
    if let Some(error) = reply.error {
        return Err(io::Error::other(error));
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
            println!("  relay {}  {}", r.address, r.error.as_deref().unwrap_or("connected"));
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
            let route = m.route.as_deref().unwrap_or("offline");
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
