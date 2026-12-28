//! Something for the user, which the interface can show in other languages.

use plymesh_system::codes;
pub use plymesh_system::message::wrong;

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
}
}

pub type Message = plymesh_system::message::Message<Code>;
