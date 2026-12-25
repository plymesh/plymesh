//! Policies in configuration files.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::identity::NodeId;
use serde::Deserialize;
use toml::Spanned;

use super::{InvalidPolicy, Line, Mode, Policy, Rules, Tier, Via};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    #[serde(default)]
    deny: Vec<String>,
    step_down: Option<StepDown>,
    #[serde(default)]
    line: BTreeMap<String, LineText>,
    /// The order of classes matters.
    #[serde(default)]
    traffic: BTreeMap<Spanned<String>, Vec<TierText>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepDown {
    below: f64,
    after_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LineText {
    via: Option<ViaText>,
    interface: Option<String>,
    relay: Option<String>,
    exit_relay: Option<String>,
    peer_network: Option<String>,
    max_mbit: Option<f64>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum ViaText {
    Direct,
    Udp,
    Tcp,
    Relay,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TierText {
    #[serde(default)]
    from_mbit: f64,
    #[serde(rename = "use")]
    lines: Vec<String>,
    mode: ModeText,
    #[serde(default)]
    fallback: Fallback,
    max_extra_mbit: Option<f64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ModeText {
    Fastest,
    Overflow,
    Aggregate,
    Duplicate,
    Protect,
}

#[derive(Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Fallback {
    #[default]
    Any,
    Wait,
}

impl Policy {
    /// Reads a policy from [TOML](https://toml.io). Requires the feature `toml`.
    ///
    /// `relays` are names for relays that the text may use instead of their IDs.
    ///
    /// ```
    /// # use plymesh::{Policy, SecretKey};
    /// # let hk = SecretKey::generate().unwrap().node_id();
    /// let policy = Policy::from_toml(
    ///     r#"
    ///     deny = ["mobile"]
    ///
    ///     [line.wired]
    ///     via = "direct"           # or "udp", "tcp", "relay"
    ///     interface = "en0"
    ///
    ///     [line.mobile]
    ///     interface = "en5"
    ///     max_mbit = 20
    ///
    ///     [line.far]
    ///     via = "relay"
    ///     exit_relay = "hk"        # where the other node is
    ///
    ///     [line.office]
    ///     peer_network = "10.1.0.0/16"
    ///
    ///     [[traffic.bulk]]
    ///     use = ["wired"]
    ///     mode = "fastest"         # or "overflow", "aggregate", "duplicate", "protect"
    ///
    ///     [[traffic.bulk]]
    ///     from_mbit = 50
    ///     use = ["wired", "office"]
    ///     mode = "aggregate"
    ///
    ///     [[traffic.interactive]]
    ///     use = ["wired", "relay"]
    ///     mode = "duplicate"
    ///     max_extra_mbit = 1
    ///     fallback = "wait"        # instead of "any"
    ///
    ///     [step_down]
    ///     below = 0.7
    ///     after_ms = 2500
    ///     "#,
    ///     &[("hk", hk)],
    /// )?;
    /// # Ok::<_, plymesh::InvalidPolicy>(())
    /// ```
    pub fn from_toml(text: &str, relays: &[(&str, NodeId)]) -> Result<Self, InvalidPolicy> {
        let text: Text = toml::from_str(text).map_err(|e| InvalidPolicy(e.to_string()))?;
        let mut policy = Self::new().deny(text.deny);
        if let Some(s) = text.step_down {
            policy = policy.step_down(s.below, Duration::from_millis(s.after_ms));
        }
        for (name, line) in text.line {
            let line =
                line.read(relays).map_err(|e| InvalidPolicy(format!("line {name:?}: {e}")))?;
            policy = policy.line(name, line);
        }
        let mut traffic: Vec<_> = text.traffic.into_iter().collect();
        traffic.sort_by_key(|(class, _)| class.span().start);
        for (class, tiers) in traffic {
            let class = class.into_inner();
            for (i, t) in tiers.iter().enumerate() {
                if t.max_extra_mbit.is_some()
                    && !matches!(t.mode, ModeText::Duplicate | ModeText::Protect)
                {
                    let place = format!("tier {} of {class:?}", i + 1);
                    let text = "sends nothing twice, so it needs no \"max_extra_mbit\"";
                    return Err(InvalidPolicy(format!("{place} {text}")));
                }
            }
            policy = policy.traffic(class, tiers.into_iter().map(TierText::read));
        }
        Rules::new(&policy, Arc::default())?;
        Ok(policy)
    }
}

impl LineText {
    fn read(self, relays: &[(&str, NodeId)]) -> Result<Line, String> {
        let mut line = Line::new(match self.via {
            None => Via::Any,
            Some(ViaText::Direct) => Via::Direct,
            Some(ViaText::Udp) => Via::Udp,
            Some(ViaText::Tcp) => Via::Tcp,
            Some(ViaText::Relay) => Via::Relay,
        });
        let is_direct = !matches!(self.via, None | Some(ViaText::Relay));
        if is_direct && (self.relay.is_some() || self.exit_relay.is_some()) {
            return Err("a direct path has no relay".into());
        }
        let find = |name: String| {
            let known = relays.iter().find(|(n, _)| *n == name).map(|(_, id)| *id);
            let id = known.or_else(|| name.parse().ok());
            id.ok_or_else(|| format!("there is no relay {name:?}"))
        };
        if let Some(name) = self.relay {
            line = Line::through(find(name)?);
        }
        line.exit_relay = self.exit_relay.map(find).transpose()?;
        if let Some(network) = self.peer_network {
            let error = || format!("{network:?} is no network like \"10.1.0.0/16\"");
            let (ip, len) = network.split_once('/').ok_or_else(error)?;
            let ip: IpAddr = ip.parse().map_err(|_| error())?;
            line = line.peer_network(ip, len.parse().map_err(|_| error())?);
        }
        (line.interface, line.max_mbit) = (self.interface, self.max_mbit);
        Ok(line)
    }
}

impl TierText {
    fn read(self) -> Tier {
        let mode = match self.mode {
            ModeText::Fastest => Mode::Fastest,
            ModeText::Overflow => Mode::Overflow,
            ModeText::Aggregate => Mode::Aggregate,
            ModeText::Duplicate => Mode::Duplicate,
            ModeText::Protect => Mode::Protect,
        };
        let mut tier = Tier::new(mode, self.lines).from_mbit(self.from_mbit);
        tier.waits = self.fallback == Fallback::Wait;
        if let Some(max) = self.max_extra_mbit {
            tier = tier.max_extra_mbit(max);
        }
        tier
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    #[test]
    fn text_means_the_same_as_code() {
        let text = format!(
            r#"
            deny = ["mobile"]
            [line.wired]
            via = "direct"
            interface = "en0"
            [line.mobile]
            interface = "en5"
            max_mbit = 20
            [line.hk]
            relay = "hk"
            [line.far]
            via = "relay"
            exit_relay = "hk"
            [line.other]
            via = "relay"
            relay = "{}"
            [line.vpn]
            via = "udp"
            peer_network = "100.64.0.0/10"
            [[traffic.zip]]
            use = ["wired", "hk"]
            mode = "overflow"
            fallback = "wait"
            [[traffic.backup]]
            use = ["vpn", "other"]
            mode = "aggregate"
            [[traffic.all]]
            use = ["all"]
            mode = "fastest"
            [[traffic.all]]
            from_mbit = 2.5
            use = ["relay", "direct"]
            mode = "duplicate"
            max_extra_mbit = 5
            [step_down]
            below = 0.5
            after_ms = 1000
            "#,
            id(2)
        );
        let policy = Policy::from_toml(&text, &[("hk", id(1))]).unwrap();
        let expected = Policy::new()
            .deny(["mobile"])
            .step_down(0.5, Duration::from_secs(1))
            .line("far", Line::relay().exit_relay(id(1)))
            .line("hk", Line::through(id(1)))
            .line("mobile", Line::any().interface("en5").max_mbit(20.0))
            .line("other", Line::through(id(2)))
            .line("vpn", Line::direct_udp().peer_network([100, 64, 0, 0].into(), 10))
            .line("wired", Line::direct().interface("en0"))
            .traffic("zip", [Tier::overflow(["wired", "hk"]).or_wait()])
            .traffic("backup", [Tier::aggregate(["vpn", "other"])])
            .tiers([
                Tier::fastest(["all"]),
                Tier::duplicate(["relay", "direct"]).from_mbit(2.5).max_extra_mbit(5.0),
            ]);
        assert_eq!(policy, expected);
        assert_eq!(Policy::from_toml("", &[]), Ok(Policy::new()));
    }

    #[test]
    fn mistakes_are_explained() {
        let problem = |text: &str| Policy::from_toml(text, &[]).unwrap_err().to_string();
        let contains = |text: &str, parts: &[&str]| {
            let p = problem(text);
            assert!(parts.iter().all(|part| p.contains(part)), "{p}");
        };
        contains("deny = []\nx = 1", &["line 2", "unknown field `x`"]);
        contains("[line.a]\nvia = \"udp\"\nvai = 1", &["line 3", "unknown field `vai`"]);
        contains("[line.a]\nvia = \"quic\"", &["line 2", "`direct`, `udp`, `tcp`, `relay`"]);
        contains("[line.a]\nrelay = \"x\"", &["line \"a\": there is no relay \"x\""]);
        contains("[line.a]\nvia = \"tcp\"\nrelay = \"x\"", &["a direct path has no relay"]);
        contains("[line.a]\nvia = \"udp\"\nexit_relay = \"x\"", &["a direct path has no"]);
        contains("[line.a]\nexit_relay = \"x\"", &["line \"a\": there is no relay \"x\""]);
        contains("[line.a]\npeer_network = \"10.0.0.0\"", &["line \"a\": \"10.0.0.0\" is no"]);
        contains("[[traffic.all]]\nuse = [\"all\"]", &["missing field `mode`"]);
        let tier = "[[traffic.all]]\nmode = \"fastest\"\n";
        contains(&format!("{tier}use = [\"x\"]"), &["tier 1 of \"all\": there is no line \"x\""]);
        let extra = format!("{tier}use = [\"all\"]\nmax_extra_mbit = 1");
        contains(&extra, &["tier 1 of \"all\" sends nothing twice"]);
    }
}
