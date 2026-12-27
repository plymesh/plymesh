//! Something for the user, which the interface can show in other languages.

use std::collections::BTreeMap;
use std::{fmt, io};

use serde::{Deserialize, Serialize};

macro_rules! codes {
    ($(#[$about:meta])* pub enum Code { $($(#[$each:meta])* $name:ident,)* }) => {
        $(#[$about])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum Code { $($(#[$each])* $name,)* }

        impl Code {
            /// For checking that there is a translation for each.
            pub const ALL: &[Self] = &[$(Self::$name,)*];
        }
    };
}

codes! {
/// What a [`Message`] is about. The names in brackets are its arguments.
pub enum Code {
    // Reaching the running client
    NotRunning,
    NotPermitted,
    /// Another program has the place of the client.
    Impostor,
    /// The running client has another one (`version`).
    OtherVersion,

    // Joining
    BadCode,
    /// It was made for this computer itself.
    OwnCode,
    /// It is not valid any more.
    CodeEnded,
    /// The network has no address left.
    NetworkFull,
    /// Somebody has decided this (`reason`).
    Denied,
    /// The same without a reason.
    Refused,
    /// Something is wrong with the program that manages the network.
    ControlFailed,
    NotMember,
    /// The other computer cannot be reached (`reason`).
    Unreachable,
    /// The relays (`relays`) cannot be reached, so the other computer neither.
    RelaysSilent,
    BadCredential,
    ClocksDiffer,
    /// It can only have some characters (`name`).
    BadName,
    /// Another network has it (`name`).
    NameTaken,

    // Until this computer can join
    /// Somebody has to approve it.
    NeedsPerson,
    /// The user has to do something there.
    OpenPage,
    /// That service decides about it.
    ServiceSilent,

    // Networks
    InNoNetwork,
    /// (`network`)
    UnknownNetwork,
    SeveralNetworks,
    /// It has just left it.
    HasLeft,
    /// The program that manages the network still lists this computer.
    StillListed,
    /// (`network`, `member`)
    UnknownMember,

    // Subnets
    BadSubnet,
    NeedsInterface,
    /// Not by this computer (`subnet`).
    NotOffered,
    /// By nobody (`subnet`).
    NobodyOffers,
    /// This computer does it itself (`subnet`).
    OffersItself,
    /// (`subnet`, `members`)
    SeveralOffer,
    /// (`subnet`)
    NotUsed,
    /// (`subnet`)
    PartOfNetwork,
    /// (`max`)
    TooManySubnets,
    /// Somebody has to agree first (`network`, `member`, `subnet`).
    NeedsApproval,

    // Why something does not work at the moment
    NoAnswer,
    NotTriedYet,
    ConnectionEnded,
    /// This computer is in a network with the same addresses (`address`).
    SameAddresses,
    /// Something else on this computer uses them (`range`).
    AddressesTaken,
    /// The same for a subnet.
    SubnetTaken,

    // From the doctor. Most have the name of the network (`network`)
    ClientRuns,
    /// (`relay`)
    RelayWorks,
    /// (`relay`)
    RelayFails,
    NoRelay,
    UnknownSettings,
    Removed,
    Paused,
    ControlWorks,
    ControlFails,
    /// (`days`)
    CertificateEnds,
    /// (`interface`)
    InterfaceWorks,
    InterfaceFails,
    WithoutInterface,
    /// (`count`)
    MembersOnline,
    /// (`members`)
    MembersOffline,
    /// The same without a relay, which may be the reason.
    MembersOfflineNoRelay,
    /// These have the `subnet` and the `member`, too.
    SubnetEnded,
    SubnetFails,
    SubnetHere,
    SubnetOffline,
    SubnetWorks,
    /// (`range`)
    PacketsWork,
    /// (`range`)
    PacketsElsewhere,
    NamesFail,
    /// (`name`)
    NamesWork,
    /// (`name`)
    NamesUnknown,

    /// There is only the text, for example of the system.
    #[serde(other)]
    Other,
}
}

/// The arguments and the text may come from others, so they can be anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub code: Code,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
    /// Everything in English.
    pub text: String,
}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Message {}

impl Message {
    pub fn new(code: Code, args: &[(&str, &str)], text: impl Into<String>) -> Self {
        let args = args.iter().map(|(name, value)| ((*name).into(), (*value).into())).collect();
        Self { code, args, text: text.into() }
    }

    /// What was made an error with [`Message::error`], or only the text of another one.
    pub fn of(error: &io::Error) -> Self {
        let inner = error.get_ref().and_then(|e| e.downcast_ref::<Self>());
        inner.cloned().unwrap_or_else(|| Self::new(Code::Other, &[], error.to_string()))
    }

    pub fn error(self, kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, self)
    }
}

/// The user has made a mistake.
pub fn wrong(code: Code, args: &[(&str, &str)], text: impl Into<String>) -> io::Error {
    Message::new(code, args, text).error(io::ErrorKind::InvalidInput)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_keep_their_code() {
        let error = wrong(Code::UnknownNetwork, &[("network", "home")], "there is no \"home\"");
        assert_eq!(error.to_string(), "there is no \"home\"");
        let message = Message::of(&error);
        assert_eq!((message.code, &*message.args["network"]), (Code::UnknownNetwork, "home"));
        let other = Message::of(&io::Error::other("no reason"));
        assert_eq!((other.code, &*other.text), (Code::Other, "no reason"));
    }

    #[test]
    fn later_codes_still_have_a_text() {
        let json = r#"{"code":"of_another_version","text":"something"}"#;
        let message: Message = serde_json::from_str(json).unwrap();
        assert_eq!((message.code, &*message.text), (Code::Other, "something"));
        let json = serde_json::to_string(&Message::new(Code::BadCode, &[], "x")).unwrap();
        assert_eq!(json, r#"{"code":"bad_code","text":"x"}"#);
    }
}
