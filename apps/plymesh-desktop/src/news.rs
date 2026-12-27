//! What the user should hear about without looking. Only if there is something to do.

use plymesh_client_commands::status::NetworkStatus;

use crate::client::Status;
use crate::texts::Texts;

/// Before the end of a certificate, in days. It should have been renewed long ago.
const SOON: u64 = 7;

fn is_ending(n: &NetworkStatus) -> bool {
    n.days_left < SOON && !n.is_removed && !n.is_paused
}

/// Compares with what was known before.
pub fn between(old: &Status, new: &Status, texts: &Texts) -> Vec<String> {
    let mut all = Vec::new();
    for n in &new.networks {
        // Whoever has just joined knows how it is.
        let Some(before) = old.networks.iter().find(|o| o.id == n.id) else { continue };
        let network = ("network", &*n.name);
        if n.is_removed && !before.is_removed {
            all.push(texts.fill("news.removed", &[network]));
        }
        if let (Some(error), None) = (&n.interface_error, &before.interface_error) {
            let reason = texts.message(error);
            all.push(texts.fill("news.no_interface", &[network, ("reason", &reason)]));
        }
        if is_ending(n) && !is_ending(before) {
            let days = n.days_left.to_string();
            all.push(texts.fill("news.ends_soon", &[network, ("days", &days)]));
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use plymesh_client_commands::{Code, Message};

    use super::*;
    use crate::tests::network;
    use crate::texts::Language;

    #[test]
    fn only_changes_are_news() {
        let texts = Texts::new(Language::English);
        let status = |change: fn(&mut NetworkStatus)| {
            let mut n = network("home", 0);
            change(&mut n);
            Status { networks: vec![n], ..Status::default() }
        };
        let good = status(|_| {});
        let removed = status(|n| n.is_removed = true);
        let ends = status(|n| n.days_left = 3);
        let taken = status(|n| n.interface_error = Some(Message::new(Code::Other, &[], "why")));
        assert!(between(&good, &good, &texts).is_empty());
        for (bad, part) in [(&removed, "removed"), (&ends, "3 days"), (&taken, "why")] {
            let news = between(&good, bad, &texts);
            assert!(news.len() == 1 && news[0].contains(part) && news[0].contains("home"));
            assert!(between(bad, bad, &texts).is_empty() && between(bad, &good, &texts).is_empty());
            // It is not known since when.
            assert!(between(&Status::default(), bad, &texts).is_empty());
        }
    }
}
