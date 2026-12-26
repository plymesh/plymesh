use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::{env, io};

use plymesh_client::admin::{Command, Reply, RouteStatus};
use plymesh_client::client::{Client, Local};
use plymesh_client::config::{CONFIG_FILE, Config};
use plymesh_client::doctor;
use plymesh_client::files::{self, format_size};
use plymesh_client::forward::{self, Service};
use plymesh_client::interface::Interfaces;
use plymesh_client::own::Own;
use plymesh_client::state::create_private;
use plymesh_client::{logging, service, stopped};
use tokio::net::TcpListener;
use tracing::warn;

const USAGE: &str = "\
Usage: plymesh-client [--dir <directory>] <command>

  run [--interfaces]                 Run the client. The others need it. With virtual network
                                     interfaces, which need administrator rights, all programs
                                     can use the addresses in the networks
  service install [--user <name>]... Run the client with interfaces as a service of the system from
                                     now on. The users can control it, or you if none are given.
                                     To be used again for a new version
  service uninstall

  status                             Show this node, the others and the applications
  doctor                             Find out why something does not work
  address                            Print what others need to add this node

  peer add <name> <address>          Add a node. Both sides have to add each other
  peer remove <name>

  network create <name> [--range <ip>/<bits>] [--computer <name>]
                                     Create a network, which this computer manages
  network invite [<network>] [--minutes <n>]
                                     Print a code that another computer can join with, once
                                     and within an hour
  network join <code> [--computer <name>] [--name <network>]
  network list                       Show the networks and their members
  network remove <member> [<network>]
                                     Remove a member. It has to be done where the network was
                                     created
  network route list                 Show the local networks behind members
  network route advertise <ip>/<bits> [<network>] [--stop]
                                     Let others use a local network of this computer, for
                                     example 192.168.1.0/24, or not any more
  network route approve <member> <ip>/<bits> [<network>] [--stop]
                                     Agree to that. It has to be done where the network was
                                     created
  network route use <ip>/<bits> [<network>] [--through <member>] [--stop]
                                     Reach the computers there from this one
  network leave [<network>] [--destroy]
  network backup <file> [<network>]  Save what is needed to manage the network from another
                                     computer. Whoever has the file can add members
  network restore <file> [--computer <name>] [--name <network>]

  app approve <app>                  Let an application use this node
  app remove <app>
  app allow <app> <peer>             Let a node reach an application
  app deny <app> <peer>

  share [--with <peer>]... <name>=<host:port>...
                                     Let nodes use TCP services, all nodes if none is given
  forward [<ip>:]<port> <peer> <name>
                                     Use such a service through a local port
  receive [--from <peer>]... [<directory>]
                                     Receive files, from all nodes if none is given
  send <peer> <file>...              Send files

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
            println!("plymesh-client {}", env!("CARGO_PKG_VERSION"));
            Ok(true)
        }
        ["--help" | "help"] => {
            println!("{USAGE}");
            Ok(true)
        }
        ["service", ref args @ ..] => system_service(args),
        ["run", ..] => directory
            .map_or_else(plymesh_local::user_directory, Ok)
            .and_then(|d| execute(&d, &args)),
        _ => directory.map_or_else(plymesh_local::directory, Ok).and_then(|d| execute(&d, &args)),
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
    let (users, []) = take_options("--user", args) else { return Ok(false) };
    match *command {
        "install" => {
            let directory = service::install(&users)?;
            println!("the service runs, its files are in {}", directory.display());
        }
        "uninstall" if users.is_empty() => {
            let directory = service::uninstall()?;
            println!("removed. Its key and its networks are still in {}", directory.display());
        }
        // Only the system does this.
        "run" => service::run(&users)?,
        _ => return Ok(false),
    }
    Ok(true)
}

/// Returns `false` if there is no such command.
#[tokio::main]
async fn execute(directory: &Path, args: &[&str]) -> io::Result<bool> {
    match *args {
        ["run"] => return run(directory, Interfaces::None).await.map(|()| true),
        ["run", "--interfaces"] => {
            return run(directory, Interfaces::System).await.map(|()| true);
        }
        _ => {}
    }
    let text = |s: &str| s.to_owned();
    let command = match *args {
        ["status"] => Command::Status,
        ["doctor"] => return examine(directory).await.map(|()| true),
        ["address"] => Command::Address,
        ["peer", "add", name, address] => {
            Command::AddPeer { name: text(name), address: text(address) }
        }
        ["peer", "remove", name] => Command::RemovePeer { name: text(name) },
        ["app", "approve", app] => Command::Approve { app: text(app) },
        ["app", "remove", app] => Command::RemoveApp { app: text(app) },
        ["app", action @ ("allow" | "deny"), app, peer] => {
            Command::Allow { app: text(app), peer: text(peer), is_allowed: action == "allow" }
        }
        ["network", ref args @ ..] => return network(directory, args).await,
        _ => return work(directory, args).await,
    };
    let is_address = matches!(command, Command::Address);
    let is_status = matches!(command, Command::Status);
    let reply = Own::load(directory)?.ask(command).await?;
    if is_address {
        println!("{}", reply.address.as_deref().unwrap_or_default());
    }
    if is_status {
        show(&reply);
    }
    Ok(true)
}

/// Fails if there is a problem.
async fn examine(directory: &Path) -> io::Result<()> {
    let own = Own::load(directory).map_err(|e| {
        let help = "start it with \"run\" or \"service install\"";
        if e.kind() == io::ErrorKind::NotFound {
            io::Error::new(e.kind(), format!("{e}: {help}"))
        } else {
            e
        }
    })?;
    let findings = doctor::check(&own.ask(Command::Doctor).await?).await;
    for f in &findings {
        println!("{}  {}", if f.help.is_none() { "ok     " } else { "problem" }, f.text);
        if let Some(help) = &f.help {
            println!("         {help}");
        }
    }
    match findings.iter().filter(|f| f.help.is_some()).count() {
        0 => Ok(()),
        1 => Err(io::Error::other("found a problem")),
        n => Err(io::Error::other(format!("found {n} problems"))),
    }
}

fn show(reply: &Reply) {
    println!("this node  {}", reply.address.as_deref().unwrap_or_default());
    println!("\nnodes");
    for p in &reply.peers {
        println!("  {:<20} {}", p.name, p.route.as_deref().unwrap_or("offline"));
    }
    if reply.peers.is_empty() {
        println!("  none, see \"peer add\" and \"network join\"");
    }
    println!("\napplications");
    for a in &reply.apps {
        let state = match (a.is_waiting, a.is_running) {
            (true, _) => format!("waits for \"app approve {}\"", a.app),
            (_, true) => "running".into(),
            _ => "not running".into(),
        };
        let nodes = if a.nodes.is_empty() { "nobody".into() } else { a.nodes.join(", ") };
        println!("  {:<30} {state}, reachable by {nodes}", a.app);
    }
    if reply.apps.is_empty() {
        println!("  none");
    }
}

/// Takes `--name <value>` from anywhere.
fn take_option(name: &str, args: &mut Vec<&str>) -> io::Result<Option<String>> {
    let Some(i) = args.iter().position(|a| *a == name) else { return Ok(None) };
    if i + 1 == args.len() {
        return Err(io::Error::other(format!("{name} needs a value")));
    }
    args.remove(i);
    Ok(Some(args.remove(i).to_owned()))
}

/// Returns `false` if there is no such command.
async fn network(directory: &Path, args: &[&str]) -> io::Result<bool> {
    let mut args = args.to_vec();
    let computer = take_option("--computer", &mut args)?;
    let name = take_option("--name", &mut args)?;
    let range = take_option("--range", &mut args)?;
    let minutes = take_option("--minutes", &mut args)?;
    let through = take_option("--through", &mut args)?;
    let stop = args.iter().position(|a| *a == "--stop").map(|i| args.remove(i)).is_some();
    let destroy = args.iter().position(|a| *a == "--destroy").map(|i| args.remove(i)).is_some();
    if args.iter().any(|a| a.starts_with("--")) {
        return Ok(false);
    }
    let text = |s: &&str| (*s).to_owned();
    // Everybody could read what the file contains otherwise, and an old one is not replaced.
    let mut backup = None;
    let command = match (args.first(), &args[1.min(args.len())..]) {
        (Some(&"create"), [name]) => Command::CreateNetwork { name: text(name), computer, range },
        (Some(&"invite"), rest @ ([] | [_])) => {
            let minutes = minutes.map_or(Ok(60), |m| m.parse()).map_err(io::Error::other)?;
            Command::Invite { network: rest.first().map(text), minutes }
        }
        // A long code may have been copied with line breaks.
        (Some(&"join"), code @ [_, ..]) => Command::Join { code: code.concat(), computer, name },
        (Some(&"list"), []) => Command::Networks,
        (Some(&"remove"), [member, rest @ ..]) if rest.len() < 2 => {
            Command::RemoveMember { member: text(member), network: rest.first().map(text) }
        }
        (Some(&"route"), ["list"]) => Command::Networks,
        (Some(&"route"), ["advertise", subnet, rest @ ..]) if rest.len() < 2 => {
            Command::OfferSubnet { subnet: text(subnet), network: rest.first().map(text), stop }
        }
        (Some(&"route"), ["approve", member, subnet, rest @ ..]) if rest.len() < 2 => {
            let (member, subnet) = (text(member), text(subnet));
            Command::ApproveSubnet { member, subnet, network: rest.first().map(text), stop }
        }
        (Some(&"route"), ["use", subnet, rest @ ..]) if rest.len() < 2 => {
            let (subnet, network) = (text(subnet), rest.first().map(text));
            Command::UseSubnet { subnet, network, through, stop }
        }
        (Some(&"leave"), rest @ ([] | [_])) => {
            Command::LeaveNetwork { network: rest.first().map(text), destroy }
        }
        (Some(&"backup"), [file, rest @ ..]) if rest.len() < 2 => {
            backup = Some(*file);
            Command::BackupNetwork { network: rest.first().map(text) }
        }
        (Some(&"restore"), [file]) => {
            let named = |e: io::Error| io::Error::new(e.kind(), format!("{file}: {e}"));
            let backup = std::fs::read_to_string(file).map_err(named)?;
            Command::RestoreNetwork { backup, computer, name }
        }
        _ => return Ok(false),
    };
    let own = Own::load(directory)?;
    let reply = own.ask(command).await?;
    for note in &reply.notes {
        eprintln!("note: {note}");
    }
    let answer = reply.text.as_deref().unwrap_or_default();
    match args[0] {
        "create" => println!("created, the ID is {answer}"),
        "invite" => println!("{answer}"),
        "join" => println!("joined, this computer is {answer}"),
        "leave" => println!("left {answer}"),
        "restore" => println!("this computer manages {answer} now"),
        "backup" => save(Path::new(backup.unwrap_or_default()), answer)?,
        "list" => show_networks(&reply),
        "route" if args[1] == "list" && !show_routes(&reply) => {
            println!("there are none, see \"network route advertise\"");
        }
        _ => {}
    }
    Ok(true)
}

/// Only the user can read the file. On Windows, the directory decides about that.
fn save(path: &Path, text: &str) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = options.open(path).and_then(|mut file| {
        io::Write::write_all(&mut file, text.as_bytes())?;
        file.sync_all()
    });
    result.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

fn describe(r: &RouteStatus) -> String {
    let RouteStatus { subnet, member, .. } = r;
    let state = match (r.is_own, r.is_approved) {
        (true, true) => "others can use it",
        (_, false) if r.is_used => "not offered any more",
        (true, false) => "waits for \"network route approve\"",
        (false, false) => {
            return format!(
                "subnet {subnet} behind {member}, waits for \"network route approve {member} {subnet}\""
            );
        }
        _ if r.error.is_some() => &format!("cannot be used: {}", r.error.as_deref().unwrap_or("")),
        _ if r.is_here => "this computer is there itself at the moment",
        _ if r.is_used => "in use",
        _ => &format!("see \"network route use {subnet}\""),
    };
    let member = if r.is_own { "this computer" } else { member };
    format!("subnet {subnet} behind {member}, {state}")
}

/// Returns whether there are some.
fn show_routes(reply: &Reply) -> bool {
    for n in &reply.networks {
        n.routes.iter().for_each(|r| println!("{}: {}", n.name, describe(r)));
    }
    reply.networks.iter().any(|n| !n.routes.is_empty())
}

fn show_networks(reply: &Reply) {
    for (i, n) in reply.networks.iter().enumerate() {
        if i > 0 {
            println!();
        }
        let role = match (n.is_removed, n.is_admin) {
            (true, _) => ", this computer has been removed",
            (_, true) => ", managed by this computer",
            _ => "",
        };
        println!("{}  {}{role}", n.name, n.range);
        println!("  ID {}", n.id);
        if let Some(name) = &n.interface {
            println!("  interface {name}");
        }
        if let Some(zone) = &n.zone {
            println!("  names <computer>.{zone}");
        }
        if let Some(error) = &n.names_error {
            println!("  names do not work outside of this program: {error}");
        }
        if let Some(error) = &n.interface_error {
            println!("  no interface: {error}");
        }
        match n.open.as_deref() {
            None => {}
            Some([]) => println!("  others cannot connect to this computer"),
            Some(open) => println!("  others can only connect to {}", open.join(", ")),
        }
        if n.days_left < 60 && !n.is_removed && !n.is_admin {
            println!("  this computer has to reach the managing one within {} days", n.days_left);
        }
        if n.invitations > 0 {
            println!("  {} open invitations", n.invitations);
        }
        n.routes.iter().for_each(|r| println!("  {}", describe(r)));
        for m in &n.members {
            let route = match &m.route {
                _ if m.is_own => "this computer",
                Some(route) => route,
                None if m.is_on_demand => "connects when needed",
                None => "offline",
            };
            let address = m.addresses.first().map_or("", String::as_str);
            let role = if m.is_admin { ", manages the network" } else { "" };
            println!("  {:<20} {address:<15} {route}{role}", m.name);
        }
    }
    if reply.networks.is_empty() {
        println!("this computer is in no network, see \"network create\" and \"network join\"");
    }
}

/// Takes all `--name <value>` from the start.
fn take_options<'a>(name: &str, mut args: &'a [&'a str]) -> (Vec<String>, &'a [&'a str]) {
    let mut values = Vec::new();
    while let [first, value, rest @ ..] = args
        && *first == name
    {
        values.push((*value).to_owned());
        args = rest;
    }
    (values, args)
}

/// Commands that run for a while.
async fn work(directory: &Path, args: &[&str]) -> io::Result<bool> {
    let stopped = stopped()?;
    let work = async {
        match args {
            ["share", args @ ..] => {
                let (nodes, services) = take_options("--with", args);
                if services.is_empty() || services.iter().any(|s| s.starts_with('-')) {
                    return Ok(false);
                }
                let services =
                    services.iter().map(|s| s.parse()).collect::<Result<Vec<Service>, _>>();
                let services = services.map_err(io::Error::other)?;
                logging::to_stderr("warn")?;
                let own = Own::load(directory)?;
                let nodes = own.or_all(nodes).await?;
                let text = nodes.join(", ");
                let end = forward::share(&own, services, nodes).await?;
                eprintln!("ready, for {}", if text.is_empty() { "nobody" } else { &text });
                Err(end.await)
            }
            ["forward", local, node, name] => {
                let listener = match local.parse::<u16>() {
                    Ok(port) => TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await,
                    Err(_) => TcpListener::bind(local).await,
                };
                let named = |e: io::Error| io::Error::new(e.kind(), format!("{local}: {e}"));
                let listener = listener.map_err(named)?;
                logging::to_stderr("warn")?;
                eprintln!("listening on {}", listener.local_addr()?);
                let own = Own::load(directory)?;
                let (node, name) = ((*node).to_owned(), (*name).to_owned());
                Err(forward::forward(&own, listener, node, name).await?.await)
            }
            ["receive", args @ ..] => {
                let (nodes, args) = take_options("--from", args);
                let target = match args {
                    [] => ".",
                    [target] if !target.starts_with('-') => target,
                    _ => return Ok(false),
                };
                let own = Own::load(directory)?;
                let nodes = own.or_all(nodes).await?;
                let text = nodes.join(", ");
                let show = |file: io::Result<files::Received>| match file {
                    Ok(f) => println!("{}: {} ({})", f.from, f.path.display(), format_size(f.size)),
                    Err(e) => eprintln!("{e}"),
                };
                let end = files::receive(&own, nodes, Path::new(target), show).await?;
                eprintln!("ready, for {}", if text.is_empty() { "nobody" } else { &text });
                Err(end.await)
            }
            ["send", node, paths @ ..] if !paths.is_empty() => {
                let own = Own::load(directory)?;
                for path in paths {
                    let name = files::send(&own, node, Path::new(path)).await?;
                    println!("{path}: received as {name}");
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    };
    tokio::select! {
        result = work => result,
        // Then it is not there completely.
        () = stopped => match args.first() {
            Some(&"send") => Err(io::ErrorKind::Interrupted.into()),
            _ => Ok(true),
        },
    }
}

async fn run(directory: &Path, interfaces: Interfaces) -> io::Result<()> {
    create_private(directory)?;
    Config::prepare(directory);
    let config = Config::load(directory)?;
    logging::to_stderr(&config.log)?;
    let stopped = stopped()?;
    let client = Client::start_with(directory, &config, Local::Usual, interfaces).await?;
    if !config.has_relays() && !client.has_relays() {
        let path = directory.join(CONFIG_FILE);
        warn!(
            "without a relay in {}, only nodes in the same network are reachable",
            path.display()
        );
    }
    stopped.await;
    client.stop().await;
    Ok(())
}
