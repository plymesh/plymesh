//! Something for the user, which an interface can show in other languages.

use std::collections::BTreeMap;
use std::{fmt, io};

use serde::{Deserialize, Serialize};

/// What messages of a program are about.
pub trait Topic: Copy + fmt::Debug + Send + Sync + 'static {
    /// There is only the text, for example of the system.
    const OTHER: Self;
}

/// Defines all codes of a program, with a list of them. The last one has to be `Other`.
#[macro_export]
macro_rules! codes {
    ($(#[$about:meta])* pub enum $Code:ident { $($(#[$each:meta])* $name:ident,)* }) => {
        $(#[$about])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $Code {
            $($(#[$each])* $name,)*
            /// There is only the text, for example of the system.
            #[serde(other)]
            Other,
        }

        impl $Code {
            /// For checking that there is a translation for each.
            pub const ALL: &[Self] = &[$(Self::$name,)* Self::Other];
        }

        impl $crate::message::Topic for $Code {
            const OTHER: Self = Self::Other;
        }
    };
}

/// The arguments and the text may come from others, so they can be anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message<C> {
    pub code: C,
    #[serde(default = "BTreeMap::new", skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
    /// Everything in English.
    pub text: String,
}

impl<C> fmt::Display for Message<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl<C: Topic> std::error::Error for Message<C> {}

impl<C: Topic> Message<C> {
    pub fn new(code: C, args: &[(&str, &str)], text: impl Into<String>) -> Self {
        let args = args.iter().map(|(name, value)| ((*name).into(), (*value).into())).collect();
        Self { code, args, text: text.into() }
    }

    /// Without a code.
    pub fn other(text: impl Into<String>) -> Self {
        Self::new(C::OTHER, &[], text)
    }

    /// What was made an error with [`Message::error`], or only the text of another one.
    pub fn of(error: &io::Error) -> Self {
        let inner = error.get_ref().and_then(|e| e.downcast_ref::<Self>());
        inner.cloned().unwrap_or_else(|| Self::other(error.to_string()))
    }

    pub fn error(self, kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, self)
    }
}

/// The user has made a mistake.
pub fn wrong<C: Topic>(code: C, args: &[(&str, &str)], text: impl Into<String>) -> io::Error {
    Message::new(code, args, text).error(io::ErrorKind::InvalidInput)
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::codes! {
        /// Some.
        #[expect(clippy::enum_variant_names)]
        pub enum Code {
            BadCode,
            UnknownNetwork,
        }
    }

    #[test]
    fn errors_keep_their_code() {
        let error = wrong(Code::UnknownNetwork, &[("network", "home")], "there is no \"home\"");
        assert_eq!(error.to_string(), "there is no \"home\"");
        let message: Message<Code> = Message::of(&error);
        assert_eq!((message.code, &*message.args["network"]), (Code::UnknownNetwork, "home"));
        let other: Message<Code> = Message::of(&io::Error::other("no reason"));
        assert_eq!((other.code, &*other.text), (Code::Other, "no reason"));
        assert_eq!(Code::ALL.len(), 3);
    }

    #[test]
    fn later_codes_still_have_a_text() {
        let json = r#"{"code":"of_another_version","text":"something"}"#;
        let message: Message<Code> = serde_json::from_str(json).unwrap();
        assert_eq!((message.code, &*message.text), (Code::Other, "something"));
        let json = serde_json::to_string(&Message::new(Code::BadCode, &[], "x")).unwrap();
        assert_eq!(json, r#"{"code":"bad_code","text":"x"}"#);
    }
}
