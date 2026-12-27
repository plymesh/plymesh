//! Computers that use something of each other with nothing but a code.

use std::time::{Duration, Instant};

use plymesh::Endpoint;
use plymesh::proto::code::{Code, Secret};
use plymesh_client::{files, forward};
use plymesh_client_commands::Command;
use plymesh_client_commands::own::Audience;
use plymesh_local::Offer;
use tokio::sync::mpsc::unbounded_channel;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

mod common;

use common::*;

const TOKEN: &str = "secret-of-the-relay-0123456789abcdef";

fn with_code(once: bool) -> Audience {
    Audience { nodes: Vec::new(), offer: Some(Offer { once }) }
}

/// Shares `echo` until the task ends.
async fn share(c: &Computer, once: bool) -> std::io::Result<(String, Vec<String>, JoinHandle<()>)> {
    let own = c.own();
    let (welcome, end) = forward::share(&own, vec![echo().await], with_code(once)).await?;
    let task = tokio::spawn(async move { drop(end.await) });
    Ok((welcome.code.unwrap(), welcome.notes, task))
}

async fn end_of(task: JoinHandle<()>) {
    task.abort();
    let _ = task.await;
    // Until the client has noticed.
    sleep(Duration::from_millis(100)).await;
}

async fn error(c: &Computer, code: &str) -> String {
    timeout(2 * PATIENCE, use_echo(c, code)).await.unwrap().unwrap_err().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn whoever_has_the_code_gets_in_until_it_ends() {
    let (a, b) = tokio::join!(Computer::new(""), Computer::new(""));
    let (code, notes, shared) = share(&a, false).await.unwrap();
    assert!(notes.len() == 1 && notes[0].contains("same local network"), "{notes:?}");
    use_echo(&b, &code).await.unwrap();
    // Another secret, which cannot be found out in this way.
    let mut wrong = Code::decode(&code).unwrap();
    wrong.secret = Secret::generate().unwrap();
    let e = error(&b, &wrong.encode().unwrap()).await;
    assert!(e.contains("has ended"), "{e}");
    assert!(error(&b, &code[..80]).await.contains("not a complete"));
    assert!(error(&a, &code).await.contains("from this computer"));

    // It is only for this command, and nobody is added.
    let file = b.dir.0.join("config.toml");
    let e = files::send(&b.own(), &code, &file).await.unwrap_err().to_string();
    assert!(e.contains("the other computer does not receive files"), "{e}");
    for c in [&a, &b] {
        assert!(c.ask(Command::Status).await.unwrap().peers.is_empty());
    }

    // Two commands can use the same connection.
    let inbox = a.dir.0.join("inbox");
    let (sender, mut received) = unbounded_channel();
    let show = move |f: std::io::Result<files::Received>| drop(sender.send(f.unwrap().path));
    let own = a.own();
    let (welcome, end) = files::receive(&own, with_code(false), &inbox, show).await.unwrap();
    let receiving = tokio::spawn(async move { drop(end.await) });
    let other = welcome.code.unwrap();
    let own = b.own();
    let (sent, used) = tokio::join!(files::send(&own, &other, &file), use_echo(&b, &code));
    assert_eq!(sent.unwrap(), "config.toml");
    used.unwrap();
    assert_eq!(received.recv().await.unwrap(), inbox.join("config.toml"));

    end_of(shared).await;
    assert!(error(&b, &code).await.contains("has ended"));
    files::send(&own, &other, &file).await.unwrap();
    end_of(receiving).await;
    // Now it does not even answer.
    sleep(Duration::from_secs(2)).await;
    let end = Endpoint::builder().start().unwrap();
    let attempt = end.connect(a.address(), b"plymesh-client/1");
    assert!(timeout(Duration::from_secs(3), attempt).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn codes_can_be_for_one_computer() {
    let (a, b, c) = tokio::join!(Computer::new(""), Computer::new(""), Computer::new(""));
    let (code, _, _shared) = share(&a, true).await.unwrap();
    use_echo(&b, &code).await.unwrap();
    let e = error(&c, &code).await;
    assert!(e.contains("another computer has used it"), "{e}");
    use_echo(&b, &code).await.unwrap();
}

/// The one with the code needs nothing for the relay, and gets nothing else there.
#[tokio::test(flavor = "multi_thread")]
async fn codes_lead_through_a_relay() {
    let relay = Relay::new(&format!("[access]\ntokens = ['{TOKEN}']"));
    let config = format!("{ONLY}[[relay]]\naddress = '{}'\ntoken = '{TOKEN}'", relay.address());
    let (a, b) = tokio::join!(Computer::new(&config), Computer::new(ONLY));
    let c = Computer::new(&config).await;
    let (code, notes, shared) = share(&a, false).await.unwrap();
    assert!(notes.is_empty() && !code.contains(TOKEN), "{notes:?}");
    assert!(Code::decode(&code).unwrap().direct.is_empty());
    use_echo(&b, &code).await.unwrap();
    // `c` is at the same relay, but has no guests.
    let mut to_c = Code::decode(&code).unwrap();
    to_c.node = c.address().node;
    let e = error(&b, &to_c.encode().unwrap()).await;
    assert!(e.contains("cannot reach"), "{e}");
    use_echo(&b, &code).await.unwrap();

    end_of(shared).await;
    sleep(Duration::from_secs(2)).await;
    let start = Instant::now();
    let e = error(&b, &code).await;
    assert!(e.contains("may have ended") && start.elapsed() < PATIENCE / 2, "{e}");
}

/// Whoever runs the relay decides whether its users may bring others.
#[tokio::test(flavor = "multi_thread")]
async fn relays_can_forbid_guests() {
    let relay = Relay::new(&format!("[access]\ntokens = ['{TOKEN}']\nguests = false"));
    let config = format!("[[relay]]\naddress = '{}'\ntoken = '{TOKEN}'", relay.address());
    let a = Computer::new(&config).await;
    let e = share(&a, false).await.unwrap_err().to_string();
    assert!(e.contains("does not let others come"), "{e}");
}

/// Members of a network stay connected after a code has ended.
#[tokio::test(flavor = "multi_thread")]
async fn members_can_use_codes_too() {
    let ([a, b, _c], _control) = three("").await;
    let (code, _, shared) = share(&a, false).await.unwrap();
    use_echo(&b, &code).await.unwrap();
    end_of(shared).await;
    sleep(Duration::from_secs(1)).await;
    assert_eq!(a.online().await, ["b.home", "c.home"]);
    transfer(&b, &a, "a").await;
}
