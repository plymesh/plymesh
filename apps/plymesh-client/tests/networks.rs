//! Computers in networks that another program manages, in one process but with the sockets of the
//! system.

use std::fs;
use std::time::{Duration, Instant};

use plymesh::proto::code::Code;
use plymesh::{Endpoint, NodeAddr};
use plymesh_client::interface::Interfaces;
use plymesh_client_commands::status::RouteStatus;
use plymesh_client_commands::{Command, Progress};
use plymesh_control::commands as control;
use plymesh_control::events::{Action, By, Source};
use plymesh_control::network::KeyKind;
use plymesh_network::messages::CONTROL;
use plymesh_network::{Member, NetworkKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::unbounded_channel;
use tokio::time::{sleep, timeout};

mod common;

use common::*;

const TOKEN: &str = "secret-of-the-relay-0123456789abcdef";
const ONCE: KeyKind =
    KeyKind { lifetime: None, is_once: true, needs_approval: false, service: None };
const APPROVAL: KeyKind =
    KeyKind { lifetime: None, is_once: false, needs_approval: true, service: None };

#[tokio::test(flavor = "multi_thread")]
async fn computers_find_each_other_without_a_relay() {
    let ([_a, mut b, c], mut control) = three("").await;
    transfer(&b, &c, "c").await;
    transfer(&c, &b, "b.home").await;
    let network = b.network().await;
    assert!(network.control.is_some() && !network.is_removed && network.days_left >= 179);
    let is_known = |m: &plymesh_client_commands::status::MemberStatus| {
        m.addresses.len() == 2 && m.addresses[0].starts_with("10.")
    };
    assert!(network.members.len() == 3 && network.members.iter().all(is_known));
    control.sees("connected", |n| n.members.iter().all(|m| m.route.is_some())).await;
    assert!(c.ask(Command::Status).await.unwrap().peers.len() == 2, "it is not one of them");

    // Members do not need the program that manages the network, also when they start again.
    control.stop().await;
    b.stop().await;
    b.start().await;
    tokio::join!(b.sees(&["a.home", "c.home"]), c.sees(&["a.home", "b.home"]));
    transfer(&b, &c, "c.home").await;
    assert!(b.network().await.control_error.is_some());
    // They come back by themselves.
    control.start().await;
    control.sees("connected again", |n| n.members.iter().all(|m| m.route.is_some())).await;
    let rename = control::Command::RenameMember {
        network: "home".into(),
        member: "c".into(),
        name: "nas".into(),
    };
    control.ask(rename).await.unwrap();
    b.sees(&["a.home", "nas.home"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_let_computers_in() {
    let (control, a, b) = tokio::join!(Control::new(""), Computer::new(""), Computer::new(""));
    let (code, once) = (control.code().await, control.try_code(ONCE).await.unwrap());
    // Copied with an error, or not completely.
    let last = if code.ends_with('a') { "b" } else { "a" };
    for wrong in [format!("{}{last}", &code[..code.len() - 1]), code[..50].into()] {
        assert!(a.join(&wrong, "a").await.unwrap_err().contains("not a complete"));
    }
    assert_eq!(a.join(&once, "Tao's PC").await.unwrap(), "tao-s-pc.home");
    let error = b.join(&once, "b").await.unwrap_err();
    assert!(error.contains("used already"), "{error}");
    assert!(b.ask(Command::Networks).await.unwrap().networks.is_empty());
    // The name is taken.
    assert_eq!(b.join(&code, "tao-s-pc").await.unwrap(), "tao-s-pc-2.home");
    // Joining again changes nothing.
    assert_eq!(b.join(&code, "other").await.unwrap(), "tao-s-pc-2.home");
    assert_eq!(control.status().await.members.len(), 2);

    let id = control.status().await.keys.into_iter().find(|k| !k.is_once).unwrap().id;
    let remove = control::Command::RemoveKey { network: "home".into(), id };
    control.ask(remove).await.unwrap();
    let c = Computer::new("").await;
    assert!(c.join(&code, "c").await.unwrap_err().contains("has ended"));
    // Those who have joined with it stay.
    a.sees(&["tao-s-pc-2.home"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn computers_wait_for_an_approval() {
    let (mut control, a, b, c) =
        tokio::join!(Control::new(""), Computer::new(""), Computer::new(""), Computer::new(""));
    let code = control.try_code(APPROVAL).await.unwrap();
    let join = |x: &Computer, name: &str| {
        let (own, code, computer) = (x.own(), code.clone(), Some(name.to_owned()));
        let (told, mut notes) = unbounded_channel();
        let task = tokio::spawn(async move {
            let show = |p: &Progress| drop(told.send(p.to_string()));
            own.ask_with(
                Command::Join {
                    code,
                    computer,
                    name: None,
                    credential: None,
                    deny_incoming: false,
                },
                show,
            )
            .await
        });
        async move {
            let note = timeout(PATIENCE, notes.recv()).await.unwrap().unwrap();
            assert!(note.contains("approve"), "{note}");
            [task]
        }
    };
    let ([a_joins], [b_joins], [c_joins]) =
        tokio::join!(join(&a, "a"), join(&b, "b"), join(&c, "c"));
    control.sees("three wait", |n| n.waiting.len() == 3).await;
    assert!(a.ask(Command::Networks).await.unwrap().networks.is_empty());
    control.approve("a", true).await;
    let answer = timeout(PATIENCE, a_joins).await.unwrap().unwrap().unwrap();
    assert_eq!(answer.text.unwrap(), "a.home");
    control.approve("b", false).await;
    let error = timeout(PATIENCE, b_joins).await.unwrap().unwrap().unwrap_err().to_string();
    assert!(error.contains("not let in"), "{error}");
    // The other one still waits after a restart. Then its user has no more patience, and tries
    // again later.
    control.stop().await;
    control.start().await;
    sleep(Duration::from_millis(500)).await;
    assert!(!c_joins.is_finished());
    c_joins.abort();
    let _ = c_joins.await;
    control.approve("c", true).await;
    assert_eq!(c.join(&code, "c").await.unwrap(), "c.home");
    tokio::join!(a.sees(&["c.home"]), c.sees(&["a.home"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_members_are_cut_off() {
    let ([a, mut b, mut c], control) = three("").await;
    b.stop().await;
    let before = own_addresses(&c).await;
    let notes = control.remove("c").await.unwrap().notes;
    // The key that everybody has used is still there.
    assert!(notes.len() == 1 && notes[0].text.contains("key remove"), "{notes:?}");
    let soon = Duration::from_secs(5);
    tokio::join!(a.sees_within(&[], soon), c.sees_within(&[], soon));
    assert!(c.network().await.is_removed);
    // One that was not there hears about it later, and does not accept it any more.
    c.stop().await;
    c.start().await;
    b.start().await;
    tokio::join!(a.sees(&["b.home"]), b.sees(&["a.home"]));
    assert!(c.online().await.is_empty() && b.online().await == ["a.home"]);
    assert!(control.remove("c").await.is_err());

    // With a key, it can come back, and is the same as before.
    assert_eq!(c.join(&control.code().await, "other").await.unwrap(), "c.home");
    assert_eq!(own_addresses(&c).await, before);
    tokio::join!(b.sees(&["a.home", "c.home"]), c.sees(&["a.home", "b.home"]));
    transfer(&b, &c, "c.home").await;
    let events = control.events().await;
    let last: Vec<_> = events.iter().rev().take(3).map(|e| (e.by.source, e.deed.action)).collect();
    let expected = [
        (Source::Key, Action::MemberJoined),
        (Source::Command, Action::KeyCreated),
        (Source::Command, Action::MemberRemoved),
    ];
    assert_eq!(last, expected, "{events:?}");
    assert_eq!(events.last().unwrap().deed.object.as_deref(), Some("c"));
}

async fn own_addresses(computer: &Computer) -> Vec<String> {
    let members = computer.network().await.members;
    members.into_iter().find(|m| m.is_own).unwrap().addresses
}

/// Members tell each other, so that it does not matter if the program stops at once.
#[tokio::test(flavor = "multi_thread")]
async fn members_pass_on_what_they_know() {
    let ([a, mut b, mut c], mut control) = three("").await;
    b.stop().await;
    c.stop().await;
    control.remove("c").await.unwrap();
    a.sees_network("without c", |n| n.members.len() == 2).await;
    control.stop().await;
    b.start().await;
    c.start().await;
    b.sees_network("without c", |n| n.members.len() == 2).await;
    c.sees_network("removed", |n| n.is_removed).await;
    tokio::join!(a.sees(&["b.home"]), b.sees(&["a.home"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn members_can_leave() {
    let ([a, b, c], mut control) = three("").await;
    let reply = b.leave().await.unwrap();
    assert!(reply.notes.is_empty(), "{:?}", reply.notes);
    tokio::join!(a.sees(&["c.home"]), c.sees(&["a.home"]));
    assert!(b.ask(Command::Networks).await.unwrap().networks.is_empty());
    assert_eq!(control.status().await.members.len(), 2);
    let last = control.events().await.pop().unwrap();
    assert_eq!((last.by, last.deed.action), (By::MEMBER, Action::MemberLeft));
    control.stop().await;
    assert!(!a.leave().await.unwrap().notes.is_empty());
    c.sees(&[]).await;
    // Nobody else needs to be asked for deleting it.
    control.start().await;
    let delete = |force| control::Command::DeleteNetwork { network: "home".into(), force };
    assert!(control.ask(delete(false)).await.unwrap_err().contains("--force"));
    control.ask(delete(true)).await.unwrap();
    c.sees_network("alone", |n| {
        n.control_error.as_ref().is_some_and(|e| e.text.contains("not in"))
    })
    .await;
}

/// Somebody has put back a copy of its files. Members know what has happened since then.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_copy_of_the_files_is_enough() {
    let ([a, b, c], mut control) = three("").await;
    control.stop().await;
    let (files, copy) = (&control.dir.0.join("networks"), TempDir::new());
    let id = b.network().await.id;
    let all = || fs::read_dir(files.join(&id)).unwrap().map(Result::unwrap);
    for file in all() {
        fs::copy(file.path(), copy.0.join(file.file_name())).unwrap();
    }
    control.start().await;
    let d = Computer::new("").await;
    d.join(&control.code().await, "d").await.unwrap();
    control.remove("c").await.unwrap();
    d.sees(&["a.home", "b.home"]).await;
    control.stop().await;
    all().for_each(|f| fs::remove_file(f.path()).unwrap());
    for file in fs::read_dir(&copy.0).unwrap().map(Result::unwrap) {
        fs::copy(file.path(), files.join(&id).join(file.file_name())).unwrap();
    }

    control.start().await;
    let names = |n: &control::NetworkStatus| n.members.iter().map(|m| m.name.clone()).collect();
    let is_right = |n: &control::NetworkStatus| {
        let names: Vec<String> = names(n);
        names == ["a", "b", "d"] && n.members.iter().all(|m| m.route.is_some())
    };
    control.sees("up to date", is_right).await;
    assert!(c.network().await.is_removed);
    // It continues from there.
    control.remove("d").await.unwrap();
    tokio::join!(a.sees(&["b.home"]), b.sees(&["a.home"]), d.sees(&[]));
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_that_the_user_has_added_stay() {
    let ([a, b, _c], control) = three("").await;
    let address = |x: &Computer| x.address().to_string();
    let (to_a, to_b) = (address(&a), address(&b));
    a.ask(Command::AddPeer { name: "bob".into(), address: to_b }).await.unwrap();
    b.ask(Command::AddPeer { name: "alice".into(), address: to_a }).await.unwrap();
    tokio::join!(a.sees(&["bob", "c.home"]), b.sees(&["alice", "c.home"]));
    // The name in the network can still be used.
    transfer(&a, &b, "b.home").await;
    control.remove("b").await.unwrap();
    tokio::join!(a.sees(&["bob", "c.home"]), b.sees(&["alice"]));
    a.ask(Command::RemovePeer { name: "bob".into() }).await.unwrap();
    a.sees(&["c.home"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_program_can_manage_several_networks() {
    let (control, a, b) = tokio::join!(Control::new(""), Computer::new(""), Computer::new(""));
    control.create("work").await;
    let home = control.code().await;
    let kind = KeyKind::default();
    let work = control::Command::CreateKey { network: "work".into(), kind };
    let work = control.ask(work).await.unwrap().text.unwrap();
    for (computer, name) in [(&a, "a"), (&b, "b")] {
        assert_eq!(computer.join(&home, name).await.unwrap(), format!("{name}.home"));
        assert_eq!(computer.join(&work, name).await.unwrap(), format!("{name}.work"));
    }
    a.sees(&["b.home"]).await;
    control.remove("b").await.unwrap();
    // It is still in the other one.
    a.sees(&["b.work"]).await;
    let networks = b.ask(Command::Networks).await.unwrap().networks;
    assert!(networks[0].is_removed && !networks[1].is_removed);
    assert!(networks[1].control.is_some(), "{networks:?}");
}

/// Whoever does not show that it is a member gets nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn strangers_are_sent_away() {
    const PROTOCOL: &[u8] = b"plymesh-client/1";
    let (a, alone, control) = tokio::join!(Computer::new(""), Computer::new(""), Control::new(""));
    a.join(&control.code().await, "a").await.unwrap();
    let stranger = || Endpoint::builder().protocol(PROTOCOL).start().unwrap();
    let address = |x: &Computer| x.address();
    // Without a network, there is not even an answer.
    let end = stranger();
    let attempt = end.connect(address(&alone), PROTOCOL);
    assert!(timeout(Duration::from_secs(3), attempt).await.is_err());

    // A certificate of another network, for this one.
    let key = NetworkKey::generate().unwrap();
    let certificate = Member::new(end.node_id(), 1, 0, u64::MAX / 2).sign(&key).unwrap();
    let network = a.network().await.id;
    let param = |key: u16, value: &str| {
        [&key.to_be_bytes(), &(value.len() as u16).to_be_bytes(), value.as_bytes()].concat()
    };
    let header = |app: &str, name: &str| {
        let all = [param(1, app), param(2, name)].concat();
        [&(all.len() as u16).to_be_bytes(), &all[..]].concat()
    };
    let started = Instant::now();
    let link = timeout(PATIENCE, end.connect(address(&a), PROTOCOL)).await.unwrap().unwrap();
    let (mut forged, _r) = link.open_bi().await.unwrap();
    forged.write_all(&header("plymesh/members", &network)).await.unwrap();
    let message = [&[1], &(certificate.len() as u32).to_be_bytes()[..], &certificate].concat();
    forged.write_all(&message).await.unwrap();
    let (mut app, mut answer) = link.open_bi().await.unwrap();
    app.write_all(&header("plymesh/files", "send")).await.unwrap();
    let mut answers = Vec::new();
    let _ = timeout(PATIENCE, answer.read_to_end(&mut answers)).await.unwrap();
    assert!(answers.is_empty(), "{answers:?}");
    timeout(PATIENCE, link.closed()).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    assert!(a.online().await.is_empty());
}

/// Those who only hold connections open do not keep out somebody with a key, or a member.
#[tokio::test(flavor = "multi_thread")]
async fn strangers_make_room() {
    let (control, mut a, b) = tokio::join!(Control::new(""), Computer::new(""), Computer::new(""));
    let code = control.code().await;
    a.join(&code, "a").await.unwrap();
    control.sees("connected", |n| n.members[0].route.is_some()).await;
    let to = NodeAddr::try_from(&Code::decode(&code).unwrap()).unwrap();
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..70 {
        let to = to.clone();
        all.spawn(async move {
            let end = Endpoint::builder().start().unwrap();
            let link = timeout(PATIENCE, end.connect(to, CONTROL)).await;
            (end, link.map(Result::ok))
        });
    }
    let kept = all.join_all().await;
    assert!(kept.iter().filter(|(_, link)| matches!(link, Ok(Some(_)))).count() > 64);
    // Earlier than they are sent away.
    timeout(Duration::from_secs(4), b.join(&code, "b")).await.unwrap().unwrap();
    assert!(control.status().await.members[0].route.is_some());
    for (_, link) in &kept {
        if let Ok(Some(link)) = link {
            timeout(PATIENCE, link.closed()).await.unwrap();
        }
    }
    a.stop().await;
    a.start().await;
    control.sees("connected", |n| n.members.iter().all(|m| m.route.is_some())).await;
}

/// Names of members end with that of the network, which is not always welcome.
#[tokio::test(flavor = "multi_thread")]
async fn networks_can_have_another_name_here() {
    let (control, a, b) = tokio::join!(Control::new(""), Computer::new(""), Computer::new(""));
    let code = control.code().await;
    a.join(&code, "a").await.unwrap();
    let join = |name: &str| {
        let (code, computer) = (code.clone(), Some("b".into()));
        b.ask(Command::Join {
            code,
            computer,
            name: Some(name.into()),
            credential: None,
            deny_incoming: false,
        })
    };
    assert!(join("not a name").await.unwrap_err().contains("not a name"));
    assert_eq!(join("office").await.unwrap().text.unwrap(), "b.office");
    tokio::join!(a.sees(&["b.home"]), b.sees(&["a.office"]));
    assert!(join("office").await.unwrap_err().contains("already"));
    // It keeps the name.
    assert_eq!(b.join(&code, "b").await.unwrap(), "b.office");
}

#[tokio::test(flavor = "multi_thread")]
async fn networks_can_be_paused() {
    let relay = Relay::new(&format!("[access]\ntokens = ['{TOKEN}']"));
    let control = Control::new(ONLY).await;
    control.add_relay(&relay.address(), Some(TOKEN)).await;
    let [a, mut b, c] = add_three(&control, ONLY).await;
    let pause = |stop: bool| Command::Pause { network: None, stop };
    // An application on this computer that another member can use.
    let app = || "example.com/test".to_owned();
    let (own, entry) = (b.own(), plymesh_local::Entry::load(&b.dir.0).unwrap());
    let (sender, asked) = tokio::sync::oneshot::channel();
    let approve = async {
        asked.await.unwrap();
        own.ask(Command::Approve { app: app() }).await.unwrap();
    };
    let hello = plymesh_local::Hello { app: app(), ..Default::default() };
    let start = plymesh_local::App::start(&entry, hello, || sender.send(()).unwrap());
    let (started, ()) = tokio::join!(start, approve);
    started.unwrap();
    b.ask(Command::Allow { app: app(), peer: "a".into(), is_allowed: true }).await.unwrap();

    b.ask(pause(false)).await.unwrap();
    tokio::join!(a.sees(&["c.home"]), b.sees(&[]), c.sees(&["a.home"]));
    let check = async |b: &Computer| {
        let n = b.network().await;
        assert!(n.is_paused && n.control.is_none() && n.control_error.is_none(), "{n:?}");
        assert_eq!(n.members.len(), 3);
        assert!(b.ask(Command::Doctor).await.unwrap().relays.is_empty());
    };
    check(&b).await;
    b.stop().await;
    b.start().await;
    check(&b).await;
    assert_eq!(b.online().await, [""; 0]);

    b.ask(pause(true)).await.unwrap();
    tokio::join!(a.sees(&["b.home", "c.home"]), b.sees(&["a.home", "c.home"]));
    b.sees_network("in contact", |n| !n.is_paused && n.control.is_some()).await;
    assert_eq!(b.ask(Command::Status).await.unwrap().apps[0].nodes, ["a.home"]);
    transfer(&a, &b, "b").await;

    // The program that manages the network still learns that it is over.
    b.ask(pause(false)).await.unwrap();
    b.sees(&[]).await;
    assert!(b.leave().await.unwrap().notes.is_empty());
    assert!(control.status().await.members.iter().all(|m| m.name != "b"));
    assert!(b.ask(pause(false)).await.unwrap_err().contains("no network"));
}

#[tokio::test(flavor = "multi_thread")]
async fn members_get_the_token_of_the_relay() {
    let relay = Relay::new(&format!("[access]\ntokens = ['{TOKEN}']"));
    let control = Control::new(ONLY).await;
    // Without a relay, nobody can come here.
    assert!(control.try_code(KeyKind::default()).await.is_err());
    assert_eq!(control.add_relay(&relay.address(), Some(TOKEN)).await, [""; 0]);
    let [_a, mut b, c] = add_three(&control, ONLY).await;
    transfer(&b, &c, "c").await;
    // It was saved.
    b.stop().await;
    b.start().await;
    b.sees(&["a.home", "c.home"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn relays_are_blamed_if_they_are_the_problem() {
    let relay = Relay::new(&format!("[access]\ntokens = ['{TOKEN}']"));
    let control = Control::new(ONLY).await;
    let notes = control.add_relay(&relay.address(), Some("another-token-0123456789abcdef")).await;
    assert!(notes.len() == 1 && notes[0].contains("does not accept the token"), "{notes:?}");
    // The same relay with another token.
    assert_eq!(control.add_relay(&relay.address(), Some(TOKEN)).await, [""; 0]);
    assert_eq!(control.status().await.relays.len(), 1);
    let code = control.code().await;
    let (a, b) = tokio::join!(Computer::new(ONLY), Computer::new(ONLY));
    a.join(&code, "a").await.unwrap();
    drop(relay);
    let error = b.join(&code, "b").await.unwrap_err();
    assert!(error.contains("no relay can be used") && error.contains("not answer"), "{error}");
    // It is not needed any more.
    assert!(b.ask(Command::Doctor).await.unwrap().relays.is_empty());
    let relays = a.ask(Command::Doctor).await.unwrap().relays;
    assert!(relays.len() == 1 && relays[0].error.is_some(), "{relays:?}");
    assert!(control.status().await.relays[0].error.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn relays_can_serve_a_network() {
    let mut relay = Relay::new(&format!("[access]\ntokens = ['{TOKEN}']"));
    let control = Control::new(ONLY).await;
    // The relay need not know the network yet, but then nobody can join.
    let notes = control.add_relay(&relay.address(), None).await;
    let id = control.status().await.id;
    assert!(notes.len() == 1 && notes[0].contains(&format!("issuer = \"{id}\"")), "{notes:?}");
    assert!(control.try_code(KeyKind::default()).await.unwrap_err().contains("127.0.0.1"));

    relay.stop();
    relay.start(&format!("[[group]]\nissuer = '{id}'"));
    let end = Instant::now() + 2 * PATIENCE;
    while let Err(e) = control.try_code(KeyKind::default()).await {
        assert!(Instant::now() < end, "{e}");
    }
    let [a, b, c] = add_three(&control, ONLY).await;
    transfer(&c, &b, "b").await;

    control.remove("c").await.unwrap();
    let soon = Duration::from_secs(5);
    tokio::join!(
        a.sees_within(&["b.home"], soon),
        b.sees_within(&["a.home"], soon),
        c.sees_within(&[], soon)
    );
    assert!(c.network().await.is_removed);
    // Members have no guests.
    let own = a.own();
    let e = own.start(
        "plymesh/x",
        plymesh_client_commands::own::Audience {
            nodes: Vec::new(),
            offer: Some(plymesh_local::Offer { once: false }),
        },
    );
    let error = e.await.err().unwrap().to_string();
    assert!(error.contains("does not let others come"), "{error}");
}

/// Members have to hear about a new relay before the old one is gone.
#[tokio::test(flavor = "multi_thread")]
async fn relays_can_be_replaced() {
    let relay = || Relay::new(&format!("[access]\ntokens = ['{TOKEN}']"));
    let (old, new) = (relay(), relay());
    let control = Control::new(ONLY).await;
    control.add_relay(&old.address(), Some(TOKEN)).await;
    let [a, mut b, c] = add_three(&control, ONLY).await;
    assert!(control.remove_relay(&old.address(), false).await.unwrap_err().contains("only relay"));
    b.stop().await;
    control.add_relay(&new.address(), Some(TOKEN)).await;
    for x in [&a, &c] {
        let end = Instant::now() + PATIENCE;
        while x.ask(Command::Doctor).await.unwrap().relays.len() < 2 {
            assert!(Instant::now() < end);
            sleep(Duration::from_millis(20)).await;
        }
    }
    let error = control.remove_relay(&old.address(), false).await.unwrap_err();
    assert!(error.contains("added: b."), "{error}");
    b.start().await;
    control.sees("b", |n| n.members.iter().all(|m| m.route.is_some())).await;
    let end = Instant::now() + PATIENCE;
    while let Err(e) = control.remove_relay(&old.address(), false).await {
        assert!(Instant::now() < end, "{e}");
        sleep(Duration::from_millis(100)).await;
    }
    for x in [&a, &b, &c] {
        let end = Instant::now() + PATIENCE;
        while x.ask(Command::Doctor).await.unwrap().relays.len() > 1 {
            assert!(Instant::now() < end);
            sleep(Duration::from_millis(20)).await;
        }
    }
    drop(old);
    transfer(&a, &c, "c").await;
    transfer(&a, &b, "b").await;
    // Whoever joins now only knows the new one.
    let d = Computer::new(ONLY).await;
    d.join(&control.code().await, "d").await.unwrap();
    d.sees(&["a.home", "b.home", "c.home"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn subnets_need_an_agreement() {
    // Only this one uses something.
    let (interfaces, _others) = unbounded_channel();
    let (mut control, mut a, mut b, mut c) = tokio::join!(
        Control::new(""),
        Computer::new(""),
        Computer::new(""),
        Computer::with("", Interfaces::Memory(interfaces))
    );
    let code = control.code().await;
    for (computer, name) in [(&a, "a"), (&b, "b"), (&c, "c")] {
        computer.join(&code, name).await.unwrap();
    }
    let lan = "192.168.77.0/24";
    let error = b.offer("192.168.77.5/24", false).await.unwrap_err();
    assert!(error.contains("its network is 192.168.77.0/24"), "{error}");
    let own = b.network().await.members[0].addresses[0].clone();
    assert!(b.offer(&format!("{own}/32"), false).await.unwrap_err().contains("itself"));
    // Nobody can agree to something that was not offered.
    assert!(control.approve_subnet("b", lan, false).await.is_err());
    let notes = b.offer(lan, false).await.unwrap().notes;
    assert!(notes[0].text.contains(&format!("route approve home b {lan}")), "{notes:?}");
    control.sees_request("b").await;
    // Others do not even hear of it.
    assert!(c.network().await.routes.is_empty());
    assert!(c.use_subnet(lan, false).await.unwrap_err().contains("nobody offers"));
    control.approve_subnet("b", lan, false).await.unwrap();
    c.sees_route("approved", |r| r.len() == 1 && r[0].is_approved && !r[0].is_used).await;
    c.use_subnet(lan, false).await.unwrap();
    a.sees_route("approved", |r| r.len() == 1).await;
    assert!(a.use_subnet(lan, false).await.unwrap_err().contains("needs a virtual interface"));

    // If there is another one, there is a choice.
    a.offer(lan, false).await.unwrap();
    control.sees_request("a").await;
    control.approve_subnet("a", lan, false).await.unwrap();
    c.sees_route("offered twice", |r| r.iter().filter(|r| r.is_approved).count() == 2).await;
    assert!(c.use_subnet(lan, false).await.unwrap_err().contains("--through"));
    let used = |r: &[RouteStatus], member: &str| {
        let mut all = r.iter().filter(|r| r.is_used);
        all.next().is_some_and(|r| r.member == member && r.is_approved) && all.next().is_none()
    };
    c.sees_route("used", |r| used(r, "b")).await;

    // Everybody remembers this.
    tokio::join!(a.stop(), b.stop(), c.stop(), control.stop());
    tokio::join!(a.start(), b.start(), c.start(), control.start());
    c.sees(&["a.home", "b.home"]).await;
    c.sees_route("still used", |r| r.len() == 2 && used(r, "b")).await;
    b.sees_route("still offered", |r| r.iter().any(|r| r.is_own && r.is_approved)).await;

    // While nobody can hear of it, one of them changes its mind.
    control.stop().await;
    b.offer(lan, true).await.unwrap();
    control.start().await;
    c.sees_route("withdrawn", |r| r.iter().any(|r| r.is_used && !r.is_approved)).await;
    c.use_subnet(lan, true).await.unwrap();
    assert!(c.use_subnet(lan, true).await.is_err());
    c.sees_route("one left", |r| r.len() == 1 && r[0].member == "a" && !r[0].is_used).await;
    // It may offer it again, but that needs a new agreement.
    b.offer(lan, false).await.unwrap();
    control.sees_request("b").await;
}
