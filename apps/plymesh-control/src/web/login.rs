//! Who may use the web page: whoever knows the password.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;

use aws_lc_rs::pbkdf2;
use plymesh_system::files::{hash, hex, new_secret, random, unhex};
use serde::{Deserialize, Serialize};

const ALGORITHM: pbkdf2::Algorithm = pbkdf2::PBKDF2_HMAC_SHA256;
const ROUNDS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
pub const MIN_LENGTH: usize = 12;
/// In bytes.
pub const MAX_LENGTH: usize = 1024;

const HOUR: u64 = 3600;
/// Without a use, a login ends after this time.
const IDLE: u64 = HOUR;
/// And in any case after this.
const LONGEST: u64 = 12 * HOUR;
/// If the user wants the browser to remember it.
const REMEMBERED: u64 = 30 * 24 * HOUR;
/// The oldest make room for others.
const MAX_LOGINS: usize = 256;

/// So many mistakes cost nothing.
const FREE: u32 = 5;
/// The first time that somebody has to wait. Each time doubles it.
const WAIT: u64 = 60;
const MAX_WAIT: u64 = 15 * 60;
/// After that time, mistakes are forgotten.
const FORGIVEN: u64 = HOUR;
/// Passwords that are checked per minute, from everywhere.
const PER_MINUTE: usize = 30;

/// What is left of a password. It is slow to compute, because the user may have the same one
/// elsewhere.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Password {
    salt: String,
    rounds: NonZeroU32,
    hash: String,
}

impl Password {
    /// Takes a moment.
    pub fn new(password: &str) -> io::Result<Self> {
        let salt = random::<16>()?;
        let mut hash = [0; 32];
        pbkdf2::derive(ALGORITHM, ROUNDS, &salt, password.as_bytes(), &mut hash);
        Ok(Self { salt: hex(&salt), rounds: ROUNDS, hash: hex(&hash) })
    }

    /// Takes a moment.
    pub fn is(&self, password: &str) -> bool {
        let (Some(salt), Some(hash)) = (unhex(&self.salt), unhex(&self.hash)) else { return false };
        // Everything would fit to an empty one.
        hash.len() == 32
            && pbkdf2::verify(ALGORITHM, self.rounds, &salt, password.as_bytes(), &hash).is_ok()
    }
}

/// Browsers that somebody has logged in with, by the hash of what they show.
#[derive(Default)]
pub struct Logins {
    all: HashMap<String, Login>,
}

struct Login {
    since: u64,
    used: u64,
    is_remembered: bool,
}

impl Login {
    fn is_valid(&self, now: u64) -> bool {
        match self.is_remembered {
            true => now < self.since.saturating_add(REMEMBERED),
            false => {
                now < self.since.saturating_add(LONGEST) && now < self.used.saturating_add(IDLE)
            }
        }
    }
}

/// Those that a restart does not end, and since when they are there.
pub type Remembered = BTreeMap<String, u64>;

impl Logins {
    pub fn load(remembered: &Remembered) -> Self {
        let new = |(hash, since): (&String, &u64)| {
            (hash.clone(), Login { since: *since, used: *since, is_remembered: true })
        };
        Self { all: remembered.iter().map(new).collect() }
    }

    pub fn remembered(&self) -> Remembered {
        let all = self.all.iter().filter(|(_, l)| l.is_remembered);
        all.map(|(hash, l)| (hash.clone(), l.since)).collect()
    }

    /// Returns what the browser has to show from now on.
    pub fn add(&mut self, is_remembered: bool, now: u64) -> io::Result<String> {
        let token = new_secret()?;
        self.all.retain(|_, l| l.is_valid(now));
        if self.all.len() >= MAX_LOGINS
            && let Some(oldest) = self.all.iter().min_by_key(|(_, l)| l.used)
        {
            let oldest = oldest.0.clone();
            self.all.remove(&oldest);
        }
        self.all.insert(hash(token.as_bytes()), Login { since: now, used: now, is_remembered });
        Ok(token)
    }

    /// Whether somebody has logged in with this, and that is still valid.
    pub fn check(&mut self, token: &str, now: u64) -> bool {
        // Hashes, so that looking for them tells nothing.
        let Some(login) = self.all.get_mut(&hash(token.as_bytes())) else { return false };
        let is_valid = login.is_valid(now);
        if is_valid {
            login.used = login.used.max(now);
        }
        is_valid
    }

    /// Whether the files have to change.
    pub fn remove(&mut self, token: &str) -> bool {
        self.all.remove(&hash(token.as_bytes())).is_some_and(|l| l.is_remembered)
    }

    pub fn count(&self, now: u64) -> usize {
        self.all.values().filter(|l| l.is_valid(now)).count()
    }
}

/// Slows down whoever tries passwords. Those who are logged in do not notice it.
#[derive(Default)]
pub struct Attempts {
    by: HashMap<IpAddr, Mistakes>,
    /// When the passwords of the last minute were checked.
    recent: VecDeque<u64>,
}

struct Mistakes {
    count: u32,
    last: u64,
    /// Until then, no password is checked.
    until: u64,
}

/// Everybody with IPv6 has at least so many addresses.
fn place(from: IpAddr) -> IpAddr {
    match from.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64)),
        ip => ip,
    }
}

impl Attempts {
    /// Before a password is checked. It counts as a mistake until [`Self::right`], so that trying
    /// several at the same time is no use. The error is how many seconds to wait.
    pub fn start(&mut self, from: IpAddr, now: u64) -> Result<(), u64> {
        self.by.retain(|_, m| now < m.last.saturating_add(FORGIVEN));
        self.recent.retain(|t| now < t.saturating_add(60));
        let from = place(from);
        if let Some(m) = self.by.get(&from).filter(|m| now < m.until) {
            return Err(m.until - now);
        }
        if self.recent.len() >= PER_MINUTE {
            return Err(self.recent.front().map_or(60, |t| t + 60 - now));
        }
        self.recent.push_back(now);
        let mistakes = self.by.entry(from).or_insert(Mistakes { count: 0, last: 0, until: 0 });
        mistakes.count = mistakes.count.saturating_add(1);
        mistakes.last = now;
        if let Some(more) = mistakes.count.checked_sub(FREE) {
            mistakes.until = now + (WAIT << more.min(10)).min(MAX_WAIT);
        }
        Ok(())
    }

    /// The password was right.
    pub fn right(&mut self, from: IpAddr) {
        self.by.remove(&place(from));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_are_not_kept() {
        let password = Password::new("correct horse").unwrap();
        let text = serde_json::to_string(&password).unwrap();
        assert!(!text.contains("horse"));
        assert!(password.is("correct horse"));
        assert!(!password.is("correct horsE") && !password.is(""));
        assert!(Password::new("correct horse").unwrap() != password, "the salt is the same");
        // Somebody has changed the file.
        for (salt, hash) in [("", ""), ("00", ""), ("xx", "00"), (&password.salt, "00")] {
            let (salt, hash) = (salt.to_owned(), hash.to_owned());
            assert!(!Password { salt, hash, rounds: NonZeroU32::MIN }.is(""));
        }
    }

    #[test]
    fn logins_end() {
        let mut logins = Logins::default();
        let (a, b) = (logins.add(false, 0).unwrap(), logins.add(true, 0).unwrap());
        assert!(a != b && !logins.check("", 0) && !logins.check(&hash(a.as_bytes()), 0));
        assert!(logins.check(&a, IDLE - 1) && logins.check(&a, 2 * IDLE - 2));
        assert!(!logins.check(&a, 3 * IDLE));
        let c = logins.add(false, 0).unwrap();
        for half in 0..24 {
            assert!(logins.check(&c, half * HOUR / 2), "{half}");
        }
        assert!(!logins.check(&c, 12 * HOUR));
        assert_eq!(logins.count(12 * HOUR), 1);
        // Only the one that the user wants to keep.
        let mut logins = Logins::load(&logins.remembered());
        assert!(!logins.check(&c, 0) && logins.check(&b, REMEMBERED - 1));
        assert!(!logins.check(&b, REMEMBERED));
        assert!(logins.remove(&b) && !logins.remove(&b) && !logins.check(&b, 1));
        // The one without a use goes first.
        let all: Vec<_> = (0..MAX_LOGINS).map(|_| logins.add(false, 0).unwrap()).collect();
        assert!(logins.check(&all[0], 1));
        logins.add(false, 1).unwrap();
        assert!(logins.check(&all[0], 1) && logins.count(1) == MAX_LOGINS);
    }

    #[test]
    fn whoever_guesses_has_to_wait() {
        let mut attempts = Attempts::default();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..5 {
            attempts.start(a, 100).unwrap();
        }
        assert_eq!(attempts.start(a, 100), Err(60));
        assert_eq!(attempts.start("::ffff:192.0.2.1".parse().unwrap(), 159), Err(1));
        // Others are not affected.
        attempts.start("192.0.2.2".parse().unwrap(), 159).unwrap();
        let mut now = 160;
        for wait in [120, 240, 480, 900, 900] {
            attempts.start(a, now).unwrap();
            assert_eq!(attempts.start(a, now), Err(wait));
            now += wait;
        }
        attempts.start(a, now).unwrap();
        attempts.right(a);
        attempts.start(a, now).unwrap();
        // A network can have any number of addresses.
        let ipv6 = |n: u128| IpAddr::from(Ipv6Addr::from(0x2001_0db8 << 96 | n));
        for n in 0..5 {
            attempts.start(ipv6(n), now + 100).unwrap();
        }
        assert_eq!(attempts.start(ipv6(77), now + 100), Err(60));
        attempts.start(ipv6(1 << 64), now + 100).unwrap();

        // From everywhere at the same time.
        let mut attempts = Attempts::default();
        for n in 0..PER_MINUTE as u8 {
            attempts.start([10, 0, 0, n].into(), 10 + u64::from(n)).unwrap();
        }
        assert_eq!(attempts.start([10, 0, 0, 200].into(), 50), Err(20));
        attempts.start([10, 0, 0, 200].into(), 70).unwrap();
        assert!(attempts.start([10, 0, 0, 201].into(), 70).is_err());
        // Nothing is kept for longer than necessary.
        attempts.start(a, 10_000).unwrap();
        assert_eq!((attempts.by.len(), attempts.recent.len()), (1, 1));
    }
}
