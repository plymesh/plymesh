//! What goes wrong, and what the user should know. The web page shows it in other languages.

use plymesh_system::codes;
pub use plymesh_system::message::wrong;

codes! {
/// What a [`Message`] is about. The names in brackets are its arguments.
pub enum Code {
    // Networks
    /// (`network`)
    UnknownNetwork,
    /// (`network`)
    NetworkExists,
    /// They have only some characters (`name`).
    BadName,
    BadRange,
    /// All of them are in use.
    NoRangeLeft,
    /// (`network`, `count`)
    HasMembers,

    // Relays
    /// (`network`, `relay`)
    UnknownRelay,
    SeveralRelays,
    BadRelay,
    /// (`max`)
    TooManyRelays,
    /// Members have no other one (`members`).
    OnlyRelay,
    /// These members know no other one yet (`members`).
    StrandedMembers,
    NeedsRelay,
    NoRelay,
    /// (`relay`)
    RelaySilent,
    /// The relay does not know the network (`relay`, `network`).
    RelayNeedsGroup,
    /// (`relay`)
    RelayRefusesToken,
    /// (`relay`, `reason`)
    RelayFails,
    /// The same without its name.
    NoAnswer,
    NotAccepted,

    // Keys
    /// (`network`, `key`)
    UnknownKey,
    TooManyKeys,
    ServiceDecides,
    /// (`service`)
    UnknownService,
    /// (`service`, `reason`)
    ServiceFails,
    /// With these, somebody could come back (`keys`).
    KeysLeft,

    // Members
    /// (`network`, `member`)
    UnknownMember,
    /// (`name`)
    NameTaken,
    TooManyRemoved,
    /// (`network`, `computer`)
    NotWaiting,
    SeveralWaiting,

    // Subnets
    /// (`subnet`)
    BadSubnet,
    /// (`subnet`)
    NotApproved,
    /// (`subnet`)
    NotOffered,
    /// (`subnet`)
    PartOfNetwork,

    // The web page
    NoPassword,
    /// (`min`)
    ShortPassword,
    LongPassword,
    WrongPassword,
    /// (`seconds`)
    TooManyAttempts,
    /// Nobody is logged in with this token.
    NotLoggedIn,
    /// This is only possible with a command.
    NotHere,
    BadRequest,
}
}

pub type Message = plymesh_system::message::Message<Code>;
