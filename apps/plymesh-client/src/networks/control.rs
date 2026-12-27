//! The way to the programs that manage networks. One of them decides who is in a network, and
//! tells the members what is new. If it cannot be reached, everything else continues.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use plymesh::proto::control::MAX_CREDENTIAL;
use plymesh::proto::issuer::claimed_issuer;
use plymesh::{Connection, NodeAddr, Route};
use plymesh_network::messages::{self as msg, Join, Rejection, Wait};
use plymesh_network::{NetworkId, Subnet};
use plymesh_system::files::wrong;
use plymesh_system::hostname;
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::{sleep, timeout};
use tracing::{debug, info};

use super::network::{Admitted, Network};
use super::{Networks, find, now, refused};
use crate::{codes, lock};

/// Between attempts to reach such a program.
const RETRY: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(60)];
const REACH: Duration = Duration::from_secs(30);
const ANSWER: Duration = Duration::from_secs(15);

/// The connection for a network, or why there is none.
pub type Contact = Result<Connection, String>;

/// Ends when it is dropped.
struct Task(AbortHandle);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What the program was told.
#[derive(Default)]
struct Told {
    lists: msg::Updates,
    addresses: Vec<SocketAddr>,
    routes: Vec<Subnet>,
}

/// Why this computer is not in the network.
fn explain(reason: Rejection) -> io::Error {
    refused(&match reason {
        Rejection::Key => "the code has ended or was used already, ask for a new one".into(),
        Rejection::Full => "the network has no address left".into(),
        Rejection::Denied(text) => format!("this computer was not let in: {text}"),
        Rejection::NotMember => "this computer is not in the network there, join again".into(),
        _ => "something went wrong on the other computer, see its log".to_owned(),
    })
}

/// Where the program is, and what a member shows there.
fn way(network: &Network) -> (NodeAddr, Vec<u8>) {
    let mut addr = NodeAddr::new(network.roster.control);
    addr.relays.extend(network.relays());
    addr.direct.extend(network.addresses(&addr.node));
    (addr, msg::put_hello(&network.id, &network.papers.certificate))
}

fn late() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "it does not answer")
}

impl Networks {
    /// How this node reaches the program that manages the network, or why it does not.
    pub(super) fn contact(&self, id: &NetworkId) -> Result<(Route, Duration), String> {
        match lock(&self.contacts).get(id) {
            Some(Ok(c)) => Ok((c.route(), c.stats().round_trip_time)),
            Some(Err(text)) => Err(text.clone()),
            None => Err("it was not tried yet".into()),
        }
    }

    /// Has a connection for each network, as far as that is possible.
    pub async fn keep_contact(self: Arc<Self>) {
        let mut changes = self.changed.subscribe();
        let mut tasks = HashMap::new();
        loop {
            changes.borrow_and_update();
            let current: Vec<_> = {
                let all = lock(&self.all);
                all.iter().filter(|n| !n.is_removed()).map(|n| n.id).collect()
            };
            tasks.retain(|id, _| current.contains(id));
            lock(&self.contacts).retain(|id, _| current.contains(id));
            for id in current {
                let new = || Task(tokio::spawn(self.clone().stay(id)).abort_handle());
                tasks.entry(id).or_insert_with(new);
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    }

    async fn stay(self: Arc<Self>, id: NetworkId) {
        let mut delay = RETRY[0];
        loop {
            let error = match self.talk(id).await {
                Ok(()) => "the connection has ended".into(),
                Err(e) => e.to_string(),
            };
            debug!(network = %id, error, "no contact with the program that manages the network");
            let last = lock(&self.contacts).insert(id, Err(error));
            if matches!(last, Some(Ok(_))) {
                delay = RETRY[0];
            }
            sleep(delay).await;
            delay = (2 * delay).min(RETRY[1]);
        }
    }

    /// Until the connection ends.
    async fn talk(&self, id: NetworkId) -> io::Result<()> {
        let (addr, hello) = way(find(&mut lock(&self.all), id)?);
        let connection = timeout(REACH, self.endpoint.connect(addr, msg::CONTROL)).await;
        let connection = connection.map_err(|_| late())?.map_err(io::Error::other)?;
        let (mut send, mut recv) = connection.open_bi().await.map_err(io::Error::other)?;
        msg::write(&mut send, msg::HELLO, &hello).await?;
        let has = watch::Sender::new(None);
        let tell = async {
            let (mut changes, mut has, mut told) =
                (self.changed.subscribe(), has.subscribe(), Told::default());
            loop {
                changes.borrow_and_update();
                let theirs = *has.borrow_and_update();
                for (kind, body) in self.news_for_control(id, theirs, &mut told)? {
                    msg::write(&mut send, kind, &body).await?;
                }
                tokio::select! {
                    _ = changes.changed() => {}
                    _ = has.changed() => {}
                }
            }
        };
        let hear = async {
            while let Some((kind, body)) = msg::read(&mut recv, true).await? {
                if kind == msg::REJECTED {
                    return Err(explain(Rejection::decode(&body).map_err(io::Error::other)?));
                }
                let old = lock(&self.contacts).insert(id, Ok(connection.clone()));
                if !matches!(old, Some(Ok(_))) {
                    info!(network = %id, "in contact with the program that manages the network");
                }
                self.on_control(id, kind, &body, &has)?;
            }
            Ok(())
        };
        tokio::select! {
            result = tell => result,
            result = hear => result,
        }
    }

    fn news_for_control(
        &self,
        id: NetworkId,
        has: Option<[u64; 2]>,
        told: &mut Told,
    ) -> io::Result<Vec<(u8, Vec<u8>)>> {
        let own = self.addresses();
        let mut all = lock(&self.all);
        let network = find(&mut all, id)?;
        // It may have an old copy of its files.
        let mut out = told.lists.next(network.sequences(), has, network.signed());
        if told.addresses != own {
            out.push((msg::ADDRESSES, msg::put_addresses(&self.own, &own)));
            told.addresses = own;
        }
        let offered = network.offered();
        // Also if nothing is left of what the other side knows.
        let is_first = told.routes.is_empty() && !network.subnets_of(&self.own).is_empty();
        if told.routes != offered || is_first && offered.is_empty() {
            out.push((msg::ROUTES, msg::put_routes(&offered)));
            told.routes = offered;
        }
        Ok(out)
    }

    fn on_control(
        &self,
        id: NetworkId,
        kind: u8,
        body: &[u8],
        has: &watch::Sender<Option<[u64; 2]>>,
    ) -> io::Result<()> {
        let mut all = lock(&self.all);
        let network = find(&mut all, id)?;
        let is_new = match kind {
            msg::HAVE => {
                has.send_replace(Some(msg::get_sequences(body).map_err(io::Error::other)?));
                false
            }
            msg::ROSTER => network.on_roster(body)?,
            msg::REVOCATIONS => network.on_revocations(body)?,
            msg::PAPERS => {
                network.on_renewed(msg::get_papers(body).map_err(io::Error::other)?, now())?
            }
            msg::ADDRESSES => {
                let (node, addresses) = msg::get_addresses(body).map_err(io::Error::other)?;
                node != self.own && network.set_addresses(&node, &addresses)?
            }
            // Of a later version.
            _ => false,
        };
        drop(all);
        if is_new {
            self.refresh();
        }
        Ok(())
    }

    /// Returns the names of the network and of this node in it. If somebody has to agree first,
    /// `show` hears about it, and this takes as long as that does.
    pub async fn join(
        &self,
        code: &str,
        computer: Option<String>,
        name: Option<String>,
        credential: Option<String>,
        show: &mpsc::UnboundedSender<String>,
    ) -> io::Result<(String, String)> {
        self.check_name(name.as_deref())?;
        let code = codes::read(code)?;
        if code.node == self.own {
            return Err(wrong("this code is from this computer, use it on another one"));
        }
        let addr = codes::address(&code)?;
        if credential.as_ref().is_some_and(|c| c.is_empty() || c.len() > MAX_CREDENTIAL) {
            return Err(wrong(format!("a credential has 1 to {MAX_CREDENTIAL} bytes")));
        }
        let computer = computer.unwrap_or_else(hostname);
        let join = Join { proof: code.secret.proof(), computer, credential };
        let mut waits = None;
        let (_connection, admitted) = loop {
            let ask = async {
                let connection = codes::dial(&self.endpoint, &addr, msg::CONTROL).await?;
                let admitted = ask_to_join(&connection, &join, &mut waits, show).await?;
                Ok::<_, io::Error>((connection, admitted))
            };
            match ask.await {
                // The other side knows that this computer waits, and will let it in later.
                Err(error)
                    if waits.is_some() && error.kind() != io::ErrorKind::PermissionDenied =>
                {
                    debug!(%error, "asking again");
                    sleep(RETRY[0]).await;
                }
                other => break other?,
            }
        };
        let names = {
            let mut all = lock(&self.all);
            let id = claimed_issuer(&admitted.papers.certificate).ok();
            let known = all.iter().find(|n| Some(n.id) == id);
            let old = known.map(|n| n.name().to_owned());
            let choose =
                |roster: &_| name.or(old).unwrap_or_else(|| Self::local_name(&all, roster));
            let (parent, own) = (&self.directory, self.own);
            let new = Network::join(parent, own, code.node, admitted, known, choose, now())?;
            let computer = new.roster.get(&own).map(|e| e.name.clone()).unwrap_or_default();
            let names = (new.name().to_owned(), computer);
            Self::insert(&mut all, new);
            names
        };
        // This may continue with the same connection.
        self.refresh();
        Ok(names)
    }

    /// Returns the name of the network, and whether the program that manages it knows.
    pub async fn leave(&self, name: Option<&str>) -> io::Result<(String, bool)> {
        let (id, way, is_removed) = {
            let mut all = lock(&self.all);
            let network = Self::choose(&mut all, name)?;
            (network.id, way(network), network.is_removed())
        };
        let goodbye = timeout(ANSWER, self.say_goodbye(way));
        let is_told = is_removed || goodbye.await.is_ok_and(|r| r.is_ok());
        let mut all = lock(&self.all);
        let i = all.iter().position(|n| n.id == id);
        let network = all.remove(i.ok_or_else(|| wrong("this node has left the network"))?);
        let name = network.name().to_owned();
        let result = network.delete();
        drop(all);
        self.refresh();
        result.map(|()| (name, is_told))
    }

    async fn say_goodbye(&self, (addr, hello): (NodeAddr, Vec<u8>)) -> io::Result<()> {
        let connection = self.endpoint.connect(addr, msg::CONTROL).await;
        let connection = connection.map_err(io::Error::other)?;
        let (mut send, mut recv) = connection.open_bi().await.map_err(io::Error::other)?;
        msg::write(&mut send, msg::LEAVE, &hello).await?;
        while let Some((kind, _)) = msg::read(&mut recv, false).await? {
            if kind == msg::DONE {
                return Ok(());
            }
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// `waits` is what the user was told to wait for.
async fn ask_to_join(
    connection: &Connection,
    join: &Join,
    waits: &mut Option<Wait>,
    show: &mpsc::UnboundedSender<String>,
) -> io::Result<Admitted> {
    let (mut send, mut recv) = connection.open_bi().await.map_err(io::Error::other)?;
    msg::write(&mut send, msg::JOIN, &join.encode()).await?;
    let mut admitted = Admitted::default();
    loop {
        let read = msg::read(&mut recv, true);
        let message = match waits {
            Some(_) => read.await,
            None => timeout(ANSWER, read).await.unwrap_or_else(|_| Err(late())),
        };
        let Some((kind, body)) = message? else { return Err(io::ErrorKind::UnexpectedEof.into()) };
        match kind {
            msg::WAIT => {
                let new = Wait::decode(&body).map_err(io::Error::other)?;
                if waits.as_ref() != Some(&new) {
                    let url = new.url.iter().map(|u| format!(": {u}")).collect::<String>();
                    let _ = show.send(format!("{}{url}", new.text));
                    *waits = Some(new);
                }
            }
            msg::PAPERS => admitted.papers = msg::get_papers(&body).map_err(io::Error::other)?,
            msg::ROSTER => admitted.roster = body,
            msg::REVOCATIONS => admitted.revocations = body,
            msg::ADDRESSES => {
                admitted.addresses = msg::get_addresses(&body).map_err(io::Error::other)?.1;
            }
            msg::DONE => return Ok(admitted),
            msg::REJECTED => {
                return Err(explain(Rejection::decode(&body).map_err(io::Error::other)?));
            }
            // Of a later version.
            _ => {}
        }
    }
}
