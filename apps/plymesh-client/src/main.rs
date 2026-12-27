use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::{env, io};

use plymesh_client::client::{Client, Local};
use plymesh_client::config::{CONFIG_FILE, Config};
use plymesh_client::files::{self, format_size};
use plymesh_client::forward::{self, Service};
use plymesh_client::interface::Interfaces;
use plymesh_client::service::{self, SERVICE};
use plymesh_client::temporary::Temporary;
use plymesh_client_commands::own::{Audience, Own};
use plymesh_client_commands::status::RouteStatus;
use plymesh_client_commands::{Command, Progress, Reply, doctor, is_code};
use plymesh_local::{Offer, Welcome};
use plymesh_system::files::create_private;
use plymesh_system::service::Users;
use plymesh_system::{logging, stopped};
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
  service install --add <name>       The same, and this user can control it, too
  service uninstall

  status                             Show this node, the others and the applications
  doctor                             Find out why something does not work
  address                            Print what others need to add this node

  peer add <name> <address>          Add a node. Both sides have to add each other
  peer remove <name>

  network join <code> [--computer <name>] [--name <network>] [--credential <text>]
                      [--deny-incoming]
                                     Join a network with a code from `plymesh-control key create`.
                                     It can have another name on this computer. Some networks ask
                                     for a credential. If it is `-`, it is read from the input
  network list                       Show the networks and their members
  network route list                 Show the local networks behind members
  network route advertise <ip>/<bits> [<network>] [--stop]
                                     Let others use a local network of this computer, for
                                     example 192.168.1.0/24, or not any more
  network route use <ip>/<bits> [<network>] [--through <member>] [--stop]
                                     Reach the computers there from this one
  network pause [<network>]          Take no part for now, but stay a member
  network resume [<network>]
  network incoming <allow|deny> [<network>]
                                     Whether other members can connect to this computer
  network leave [<network>]

  app approve <app>                  Let an application use this node
  app remove <app>
  app allow <app> <peer>             Let a node reach an application
  app deny <app> <peer>

  share [--with <peer>]... <name>=<host:port>...
                                     Let nodes use TCP services, all nodes if none is given
  share --code [--once] <name>=<host:port>...
                                     The same for whoever has the code that this prints, until
                                     it ends. With --once, only for the first computer. The
                                     client need not run for commands with codes
  forward [<ip>:]<port> <peer or code> <name>
                                     Use such a service through a local port
  receive [--from <peer>]... [<directory>]
                                     Receive files, from all nodes if none is given
  receive --code [--once] [<directory>]
                                     The same from whoever has the code
  send <peer or code> <file>...      Send files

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
    let (users, args) = take_options("--user", args);
    let added = match args {
        [] => None,
        ["--add", user] if users.is_empty() && *command == "install" => Some((*user).to_owned()),
        _ => return Ok(false),
    };
    match *command {
        "install" => {
            let directory = SERVICE.install(&added.map_or_else(|| users.into(), Users::With))?;
            println!("the service runs, its files are in {}", directory.display());
        }
        "uninstall" if users.is_empty() => {
            let directory = service::uninstall()?;
            println!("removed. Its key and its networks are still in {}", directory.display());
        }
        // Only the system does this.
        "run" => SERVICE.run(&users)?,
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
        println!("{}  {}", if f.help.is_none() { "ok     " } else { "problem" }, f.about);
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
        let route = p.route.as_ref().map_or("offline".into(), ToString::to_string);
        println!("  {:<20} {route}", p.name);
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
    let credential = match take_option("--credential", &mut args)? {
        // Other users of this computer can see the arguments of programs.
        Some(text) if text == "-" => {
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            Some(line.trim_end_matches(['\r', '\n']).to_owned())
        }
        other => other,
    };
    let through = take_option("--through", &mut args)?;
    let stop = take_flag("--stop", &mut args);
    let deny_incoming = take_flag("--deny-incoming", &mut args);
    if args.iter().any(|a| a.starts_with("--")) {
        return Ok(false);
    }
    let text = |s: &&str| (*s).to_owned();
    let command = match (args.first(), &args[1.min(args.len())..]) {
        // A long code may have been copied with line breaks.
        (Some(&"join"), code @ [_, ..]) => {
            Command::Join { code: code.concat(), computer, name, credential, deny_incoming }
        }
        (Some(&"list"), []) => Command::Networks,
        (Some(&"route"), ["list"]) => Command::Networks,
        (Some(&"route"), ["advertise", subnet, rest @ ..]) if rest.len() < 2 => {
            Command::OfferSubnet { subnet: text(subnet), network: rest.first().map(text), stop }
        }
        (Some(&"route"), ["use", subnet, rest @ ..]) if rest.len() < 2 => {
            let (subnet, network) = (text(subnet), rest.first().map(text));
            Command::UseSubnet { subnet, network, through, stop }
        }
        (Some(action @ (&"pause" | &"resume")), rest @ ([] | [_])) => {
            Command::Pause { network: rest.first().map(text), stop: *action == "resume" }
        }
        (Some(&"incoming"), [action @ ("allow" | "deny"), rest @ ..]) if rest.len() < 2 => {
            let (network, is_allowed) = (rest.first().map(text), *action == "allow");
            Command::AllowIncoming { network, is_allowed }
        }
        (Some(&"leave"), rest @ ([] | [_])) => {
            Command::LeaveNetwork { network: rest.first().map(text) }
        }
        _ => return Ok(false),
    };
    let show = |progress: &Progress| eprintln!("waiting: {progress}");
    let reply = Own::load(directory)?.ask_with(command, show).await?;
    for note in &reply.notes {
        eprintln!("note: {note}");
    }
    let answer = reply.text.as_deref().unwrap_or_default();
    match args[0] {
        "join" => println!("joined, this computer is {answer}"),
        "leave" => println!("left {answer}"),
        "list" => show_networks(&reply),
        "route" if args[1] == "list" && !show_routes(&reply) => {
            println!("there are none, see \"network route advertise\"");
        }
        _ => {}
    }
    Ok(true)
}

fn describe(r: &RouteStatus) -> String {
    let RouteStatus { subnet, member, .. } = r;
    let error = r.error.as_ref().map_or("", |e| &e.text);
    let state = match (r.is_own, r.is_approved) {
        (true, true) => "others can use it",
        (_, false) if r.is_used => "not offered any more",
        (_, false) => "waits for \"plymesh-control route approve\"",
        _ if r.error.is_some() => &format!("cannot be used: {error}"),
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
        let role = match (n.is_removed, n.is_paused) {
            (true, _) => ", this computer has been removed",
            (_, true) => ", paused",
            _ => "",
        };
        println!("{}  {}{role}", n.name, n.range);
        println!("  ID {}", n.id);
        match (&n.control, &n.control_error) {
            _ if n.is_removed || n.is_paused => {}
            (Some(route), _) => println!("  control {route}"),
            (_, Some(error)) => println!("  control offline: {error}"),
            _ => {}
        }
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
            _ if n.denies_incoming => println!("  others cannot connect to this computer"),
            None => {}
            Some([]) => println!("  others cannot connect to this computer"),
            Some(open) => println!("  others can only connect to {}", open.join(", ")),
        }
        if n.days_left < 60 && !n.is_removed {
            println!("  this computer has to reach plymesh-control within {} days", n.days_left);
        }
        n.routes.iter().for_each(|r| println!("  {}", describe(r)));
        for m in &n.members {
            let route = match &m.route {
                _ if m.is_own => "this computer",
                Some(route) => &route.to_string(),
                _ if n.is_paused => "",
                None if m.is_on_demand => "connects when needed",
                None => "offline",
            };
            let address = m.addresses.first().map_or("", String::as_str);
            println!("  {:<20} {address:<15} {route}", m.name);
        }
    }
    if reply.networks.is_empty() {
        println!("this computer is in no network, see \"network join\"");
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

/// Takes a flag from anywhere.
fn take_flag(name: &str, args: &mut Vec<&str>) -> bool {
    let Some(i) = args.iter().position(|a| *a == name) else { return false };
    args.remove(i);
    true
}

/// Who can use what a command offers.
struct For {
    audience: Audience,
    text: String,
}

/// Takes `--with <peer>` or something similar, `--code` and `--once`. Returns nothing if they do
/// not fit together.
fn take_audience(name: &str, args: &mut Vec<&str>) -> io::Result<Option<Audience>> {
    let (has_code, once) = (take_flag("--code", args), take_flag("--once", args));
    let mut nodes = Vec::new();
    while let Some(node) = take_option(name, args)? {
        nodes.push(node);
    }
    let offer = has_code.then_some(Offer { once });
    Ok((has_code || !once).then_some(Audience { nodes, offer }))
}

impl For {
    async fn new(own: &Own, mut audience: Audience) -> io::Result<Self> {
        if audience.offer.is_none() {
            audience.nodes = own.or_all(audience.nodes).await?;
        }
        let mut all = audience.nodes.clone();
        match audience.offer {
            Some(Offer { once: true }) => all.push("the first computer with the code".into()),
            Some(_) => all.push("whoever has the code, until this ends".into()),
            None => {}
        }
        let text = if all.is_empty() { "nobody".into() } else { all.join(", ") };
        Ok(Self { audience, text })
    }

    fn show(&self, welcome: &Welcome) {
        for note in &welcome.notes {
            eprintln!("note: {note}");
        }
        if let Some(code) = &welcome.code {
            println!("{code}");
        }
        eprintln!("ready, for {}", self.text);
    }
}

/// The client that runs. Those who use a code can do without.
async fn running(
    directory: &Path,
    has_code: bool,
    temporary: &mut Option<Temporary>,
) -> io::Result<Own> {
    let own = match Own::load(directory) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && has_code => None,
        other => Some(other?),
    };
    if let Some(own) = own
        && (!has_code || own.is_running().await?)
    {
        return Ok(own);
    }
    temporary.insert(Temporary::start(directory).await?).own()
}

/// Commands that run for a while.
async fn work(directory: &Path, args: &[&str]) -> io::Result<bool> {
    let stopped = stopped()?;
    let mut temporary = None;
    let result = tokio::select! {
        result = carry_out(directory, args, &mut temporary) => result,
        // Then it is not there completely.
        () = stopped => match args.first() {
            Some(&"send") => Err(io::ErrorKind::Interrupted.into()),
            _ => Ok(true),
        },
    };
    if let Some(temporary) = temporary {
        temporary.stop().await;
    }
    result
}

async fn carry_out(
    directory: &Path,
    args: &[&str],
    temporary: &mut Option<Temporary>,
) -> io::Result<bool> {
    match args {
        ["share", args @ ..] => {
            let mut services = args.to_vec();
            let Some(audience) = take_audience("--with", &mut services)? else { return Ok(false) };
            if services.is_empty() || services.iter().any(|s| s.starts_with('-')) {
                return Ok(false);
            }
            let services = services.iter().map(|s| s.parse()).collect::<Result<Vec<Service>, _>>();
            let services = services.map_err(io::Error::other)?;
            logging::to_stderr("warn")?;
            let own = running(directory, audience.offer.is_some(), temporary).await?;
            let to = For::new(&own, audience).await?;
            let (welcome, end) = forward::share(&own, services, to.audience.clone()).await?;
            to.show(&welcome);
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
            let addr = listener.local_addr()?;
            let own = running(directory, is_code(node), temporary).await?;
            let (node, name) = ((*node).to_owned(), (*name).to_owned());
            let end = forward::forward(&own, listener, node, name).await?;
            eprintln!("listening on {addr}");
            Err(end.await)
        }
        ["receive", args @ ..] => {
            let mut args = args.to_vec();
            let Some(audience) = take_audience("--from", &mut args)? else { return Ok(false) };
            let target = match args[..] {
                [] => ".",
                [target] if !target.starts_with('-') => target,
                _ => return Ok(false),
            };
            let own = running(directory, audience.offer.is_some(), temporary).await?;
            let from = For::new(&own, audience).await?;
            let show = |file: io::Result<files::Received>| match file {
                Ok(f) => println!("{}: {} ({})", f.from, f.path.display(), format_size(f.size)),
                Err(e) => eprintln!("{e}"),
            };
            let received = files::receive(&own, from.audience.clone(), Path::new(target), show);
            let (welcome, end) = received.await?;
            from.show(&welcome);
            Err(end.await)
        }
        ["send", node, paths @ ..] if !paths.is_empty() => {
            let own = running(directory, is_code(node), temporary).await?;
            for path in paths {
                let name = files::send(&own, node, Path::new(path)).await?;
                println!("{path}: received as {name}");
            }
            Ok(true)
        }
        _ => Ok(false),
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
