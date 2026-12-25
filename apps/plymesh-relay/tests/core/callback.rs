//! A service decides who may use the relay.

use plymesh_relay::core::{AccessEvent, Answer, CallbackSettings, Question, Stay, Unavailable};

use super::*;

const HOUR: u64 = 3600;
const VALID: u64 = 600;

fn with_callback() -> Settings {
    let callback = CallbackSettings { grace: 24 * HOUR, max_groups: 3, limits: UNLIMITED };
    Settings { callback: Some(callback), ..settings() }
}

fn allow(group: &str) -> Result<Answer, Unavailable> {
    Ok(Answer::Allow { group: group.into(), rate: None, valid: VALID })
}

fn refuse(expired: bool) -> Result<Answer, Unavailable> {
    Ok(Answer::Refuse { expired })
}

impl Net {
    fn show(&mut self, i: usize, credential: &str) -> u32 {
        let now = self.now;
        let request = self.node(i).upload(Document::Credential, credential.as_bytes(), now);
        self.settle();
        request
    }

    /// Waits while the nodes stay connected.
    fn stay(&mut self, time: Duration) {
        let end = self.now + time;
        while self.now < end {
            let now = self.now;
            for (_, n) in self.nodes.iter_mut().filter(|(_, n)| n.closed.is_none()) {
                n.send(&ToRelay::Ping { nonce: 0, padding: 0 }, now);
            }
            self.wait((end - now).min(10 * SECOND));
        }
    }

    fn questions(&mut self) -> Vec<Question> {
        std::iter::from_fn(|| self.relay.next_question()).collect()
    }

    /// The only question.
    fn question(&mut self) -> Question {
        let mut all = self.questions();
        assert_eq!(all.len(), 1, "{all:?}");
        all.remove(0)
    }

    fn reply(&mut self, q: &Question, answer: Result<Answer, Unavailable>) {
        let unix = self.unix();
        self.relay.on_answer(q.id, answer, self.now, unix);
        self.settle();
    }

    fn enter(
        &mut self,
        i: usize,
        answer: Result<Answer, Unavailable>,
    ) -> Result<RelayAddress, Refusal> {
        let request = self.show(i, "secret");
        let q = self.question();
        self.reply(&q, answer);
        self.result(i, request)
    }

    /// Starts again with what was saved.
    fn restart(&mut self) {
        let saved = self.relay.take_approvals().unwrap();
        let settings = self.relay.settings().clone();
        let key = self.relay_key.clone();
        self.relay = Core::new(key, settings, Limits::default(), self.now).unwrap();
        assert_eq!(self.relay.restore_approvals(&saved), 0);
        self.nodes.clear();
    }
}

#[test]
fn groups_are_separate() {
    let mut net = Net::new(with_callback());
    let nodes: Vec<_> = (1..=5).map(|n| net.connect(udp(n))).collect();
    let request = net.show(nodes[0], "secret");
    let q = net.question();
    let node = net.node(nodes[0]).node();
    let join = AccessEvent::Join { credential: "secret".into(), address: udp(1).addr() };
    assert_eq!((q.node, &q.event), (node, &join));
    assert!(!format!("{q:?}").contains("secret"));
    assert_eq!(net.node(nodes[0]).answer(request), None);
    net.reply(&q, allow("red"));
    let a = net.result(nodes[0], request).unwrap();
    let b = net.enter(nodes[1], allow("red")).unwrap();
    let c = net.enter(nodes[2], allow("blue")).unwrap();
    let d = net.enter(nodes[3], allow("green")).unwrap();
    let e = net.token(nodes[4]);

    let all: Vec<_> = nodes.into_iter().zip([a, b, c, d, e]).collect();
    for (i, from) in all.iter().enumerate() {
        for (j, to) in all.iter().enumerate().filter(|(j, _)| *j != i) {
            let together = i < 2 && j < 2;
            assert_eq!(net.passes(*from, *to), together, "{i} to {j}");
        }
    }
    let node = net.node(2).node();
    let found = net.lookup(0, a, node);
    assert!(matches!(found, FromRelay::Found { address: None, .. }));
}

#[test]
fn refusals_say_whether_a_new_credential_helps() {
    let mut net = Net::new(with_callback());
    let a = net.connect(udp(1));
    assert_eq!(net.enter(a, refuse(true)), Err(Refusal::CredentialExpired));
    // The same is not asked again at once, but another one is.
    let request = net.show(a, "secret");
    assert_eq!(net.result(a, request), Err(Refusal::CredentialExpired));
    assert_eq!(net.questions(), []);
    let request = net.show(a, "new");
    let q = net.question();
    net.reply(&q, refuse(false));
    assert_eq!(net.result(a, request), Err(Refusal::NotAllowed));
    let key = net.node(a).key.clone();
    net.wait(11 * SECOND);
    let a = net.connect_as(key, udp(1));
    assert!(net.enter(a, allow("red")).is_ok());
    assert_eq!(net.relay.take_approvals().unwrap().lines().count(), 1);
}

#[test]
fn only_a_relay_with_a_service_takes_credentials() {
    let mut net = Net::new(settings());
    let a = net.connect(udp(1));
    let request = net.show(a, "secret");
    assert_eq!(net.result(a, request), Err(Refusal::NotAllowed));
    let mut net = Net::new(with_callback());
    let a = net.connect(udp(1));
    let now = net.now;
    let request = net.node(a).upload(Document::Credential, b"\xff", now);
    assert_eq!(net.result(a, request), Err(Refusal::NotAllowed));
    assert_eq!(net.questions(), []);
}

#[test]
fn approvals_are_renewed_without_a_credential() {
    let mut net = Net::new(with_callback());
    let (a, b) = (net.connect(udp(1)), net.connect(udp(2)));
    let at_a = net.enter(a, allow("red")).unwrap();
    let since = net.unix();
    let at_b = net.token(b);
    net.stay(Duration::from_secs(VALID * 2 / 3 - 5));
    // Another credential does not change when it came. The group is new to the other one.
    assert!(!net.passes((a, at_a), (b, at_b)));
    assert_eq!(net.questions(), []);
    net.stay(10 * SECOND);
    let q = net.question();
    let stay = |sent| Stay { group: "red".into(), since, sent };
    assert_eq!(q.event, AccessEvent::Renew(stay(0)));
    // Only one at the same time.
    net.stay(10 * SECOND);
    assert_eq!(net.questions(), []);
    net.reply(&q, allow("red"));
    assert_eq!(net.enter(a, allow("red")), Ok(at_a));
    let c = net.connect(udp(3));
    let at_c = net.enter(c, allow("red")).unwrap();
    assert!(net.passes((a, at_a), (c, at_c)));
    let sent = MAX_PACKET as u64;
    net.nodes.pop();
    net.stay(Duration::from_secs(VALID * 2 / 3 + 5));
    let all = net.questions();
    let q = all.iter().find(|q| matches!(q.event, AccessEvent::Renew(_))).unwrap().clone();
    let AccessEvent::Renew(told) = &q.event else { panic!("{q:?}") };
    assert!(told.sent > sent && *told == stay(told.sent), "{told:?}");
    let told = told.clone();
    assert_eq!(net.node(a).closed, None);

    // Now the permission is taken away.
    net.node(a).messages.clear();
    net.reply(&q, refuse(false));
    let gone = FromRelay::Removed { address: at_a, reason: Refusal::NotAllowed };
    assert!(net.node(a).messages.contains(&gone));
    let q = net.question();
    assert_eq!(q.event, AccessEvent::Leave(told));
    assert_eq!(net.relay.take_approvals().unwrap().lines().count(), 1);
}

#[test]
fn a_renewal_can_change_the_group_and_the_rate() {
    let mut net = Net::new(with_callback());
    let (a, b) = (net.connect(udp(1)), net.connect(udp(2)));
    let (at_a, at_b) = (net.enter(a, allow("red")).unwrap(), net.enter(b, allow("red")).unwrap());
    net.stay(Duration::from_secs(VALID * 2 / 3 + 5));
    let questions = net.questions();
    assert_eq!(questions.len(), 2);
    let slow = Answer::Allow { group: "red".into(), rate: Some(1), valid: VALID };
    net.reply(&questions[0], Ok(slow));
    net.reply(&questions[1], allow("red"));
    let (slow, fast) = match questions[0].node == net.node(a).node() {
        true => ((a, at_a), (b, at_b)),
        false => ((b, at_b), (a, at_a)),
    };
    let passed = (0..100).filter(|_| net.passes(slow, fast)).count();
    assert!(passed < 60, "{passed}");
    assert!((0..100).all(|_| net.passes(fast, slow)));

    net.stay(Duration::from_secs(VALID * 2 / 3 + 5));
    for q in net.questions() {
        let is_slow = q.node == net.node(slow.0).node();
        net.reply(&q, allow(if is_slow { "blue" } else { "red" }));
    }
    let gone = FromRelay::Removed { address: slow.1, reason: Refusal::NotRegistered };
    assert!(net.node(slow.0).messages.contains(&gone));
    assert!(!net.passes(fast, slow));
    let questions = net.questions();
    let [q] = &questions[..] else { panic!("{questions:?}") };
    let AccessEvent::Leave(stay) = &q.event else { panic!("{q:?}") };
    assert!(stay.group == "red" && stay.sent > MAX_PACKET as u64 * passed as u64, "{stay:?}");
}

#[test]
fn approved_nodes_stay_while_the_service_is_away() {
    let mut net = Net::new(with_callback());
    let (a, b) = (net.connect(udp(1)), net.connect(udp(2)));
    let (at_a, at_b) = (net.enter(a, allow("red")).unwrap(), net.enter(b, allow("red")).unwrap());
    let mut asked = 0;
    let down = |net: &mut Net, time: u64| {
        let mut asked = 0;
        for _ in 0..time / 10 {
            net.stay(10 * SECOND);
            for q in net.questions() {
                asked += usize::from(!matches!(q.event, AccessEvent::Leave(_)));
                net.reply(&q, Err(Unavailable));
            }
        }
        asked
    };
    asked += down(&mut net, HOUR);
    // Once a minute for each node.
    assert!((90..=120).contains(&asked), "{asked}");
    assert!(net.passes((a, at_a), (b, at_b)));

    // Even if the relay starts again. Others are told to wait.
    let keys = [a, b].map(|i| net.node(i).key.clone());
    net.restart();
    let [a, b] = [0, 1].map(|i| net.connect_as(keys[i].clone(), udp(1 + i as u8)));
    let [at_a, at_b] = [a, b].map(|i| net.enter(i, Err(Unavailable)).unwrap());
    assert!(net.passes((a, at_a), (b, at_b)));
    let c = net.connect(udp(3));
    assert_eq!(net.enter(c, Err(Unavailable)), Err(Refusal::Busy));
    // Which is not remembered.
    let at_c = net.enter(c, allow("red")).unwrap();
    assert!(net.passes((a, at_a), (c, at_c)));

    down(&mut net, 22 * HOUR);
    assert!(net.passes((a, at_a), (b, at_b)));
    net.node(a).messages.clear();
    down(&mut net, HOUR + 2 * VALID);
    let gone = FromRelay::Removed { address: at_a, reason: Refusal::Busy };
    assert!(net.node(a).messages.contains(&gone));
    let a = net.connect_as(keys[0].clone(), udp(1));
    assert_eq!(net.enter(a, Err(Unavailable)), Err(Refusal::Busy));
}

#[test]
fn without_grace_an_approval_ends_in_time() {
    let mut settings = with_callback();
    settings.callback.as_mut().unwrap().grace = 0;
    let mut net = Net::new(settings);
    let a = net.connect(udp(1));
    let at_a = net.enter(a, allow("red")).unwrap();
    net.stay(Duration::from_secs(VALID - 10));
    let q = net.question();
    net.reply(&q, Err(Unavailable));
    net.stay(15 * SECOND);
    let gone = FromRelay::Removed { address: at_a, reason: Refusal::Busy };
    assert!(net.node(a).messages.contains(&gone));
}

#[test]
fn a_node_that_waits_is_asked_about_once() {
    let mut net = Net::new(with_callback());
    let a = net.connect(udp(1));
    let first = net.show(a, "secret");
    let second = net.show(a, "secret");
    let other = net.show(a, "other");
    assert_eq!(net.result(a, other), Err(Refusal::Busy));
    let q = net.question();
    // It connects again before the answer comes.
    let key = net.node(a).key.clone();
    let b = net.connect_as(key, udp(2));
    let third = net.show(b, "secret");
    assert_eq!(net.questions(), []);
    net.reply(&q, allow("red"));
    assert!(net.result(b, third).is_ok());
    assert!([first, second].iter().all(|r| net.node(a).answer(*r).is_none()));
    // An answer nobody waits for.
    net.reply(&q, refuse(false));
    assert_eq!(net.relay.take_approvals().unwrap().lines().count(), 1);
}

#[test]
fn a_node_can_leave_before_the_answer() {
    let mut net = Net::new(with_callback());
    let a = net.connect(udp(1));
    net.show(a, "secret");
    let q = net.question();
    net.nodes.clear();
    net.wait(120 * SECOND);
    assert_eq!(net.relay.sessions(), 0);
    net.reply(&q, allow("red"));
    assert_eq!(net.relay.usage().len(), 1);
    assert_eq!(net.questions(), []);
}

#[test]
fn many_strangers_do_not_flood_the_service() {
    let mut net = Net::new(with_callback());
    let mut asked = Vec::new();
    // 20 nodes in each of 8 networks.
    for n in 0..160 {
        let addr = SocketAddr::from(([10, n / 20, 0, 1], 4000 + u16::from(n)));
        let i = net.connect(Remote::Udp(addr));
        let request = net.show(i, &format!("credential {n}"));
        asked.extend(net.questions());
        let is_asked = asked.iter().any(|q| q.node == net.node(i).node());
        assert_eq!(net.node(i).refused(request), (!is_asked).then_some(Refusal::Busy));
        net.now += Duration::from_millis(1);
    }
    assert_eq!(asked.len(), 64);
    for q in asked {
        net.reply(&q, refuse(false));
    }
    assert_eq!(net.relay.take_approvals(), None);
}

#[test]
fn groups_are_limited_and_disappear() {
    let mut net = Net::new(with_callback());
    let nodes: Vec<_> = (1..=4).map(|n| net.connect(udp(n))).collect();
    for (i, group) in nodes.iter().zip(["a", "b", "c"]) {
        net.enter(*i, allow(group)).unwrap();
    }
    assert_eq!(net.enter(nodes[3], allow("d")), Err(Refusal::Busy));
    let names: Vec<_> = net.relay.usage().iter().map(|(g, ..)| *g).collect();
    let mut names: Vec<_> = names.iter().filter_map(|g| net.relay.name_of(g)).collect();
    names.sort();
    assert_eq!(names, ["a", "b", "c"]);

    net.nodes.remove(0);
    net.stay(120 * SECOND);
    net.questions();
    assert_eq!(net.relay.usage().len(), 3);
    let d = net.connect(udp(5));
    assert!(net.enter(d, allow("d")).is_ok());
}

#[test]
fn damaged_approvals_are_ignored() {
    let mut net = Net::new(with_callback());
    let node = key().node_id();
    let saved = format!(
        "{node}\t{NOW}\t5\tred\n{node}\n{node}\tx\t-\tred\nx\t1\t-\tred\n{node}\t{NOW}\t-\t\n\u{fffd}\n"
    );
    assert_eq!(net.relay.restore_approvals(&saved), 5);
    assert_eq!(net.relay.take_approvals(), None);
}
