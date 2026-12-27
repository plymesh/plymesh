//! What the user reads. The page has the same texts.

use std::collections::{BTreeMap, HashMap};

use plymesh_client_commands::{Code, Message};
use serde::{Deserialize, Serialize};

const CHINESE: &str = include_str!("../ui/texts/zh.json");
const ENGLISH: &str = include_str!("../ui/texts/en.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[serde(rename = "zh")]
    Chinese,
    #[serde(rename = "en")]
    English,
}

impl Language {
    pub fn of_system() -> Self {
        match sys_locale::get_locale() {
            Some(name) if name.to_lowercase().starts_with("zh") => Self::Chinese,
            _ => Self::English,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Texts {
    pub language: Language,
    pub texts: HashMap<String, String>,
}

impl Texts {
    pub fn new(language: Language) -> Self {
        let all = match language {
            Language::Chinese => CHINESE,
            Language::English => ENGLISH,
        };
        Self { language, texts: serde_json::from_str(all).expect("the file is a map of texts") }
    }

    /// The text itself if somebody has forgotten it.
    pub fn get<'a>(&'a self, key: &'a str) -> &'a str {
        self.texts.get(key).map_or(key, String::as_str)
    }

    /// The same with values for the names in brackets.
    pub fn fill(&self, key: &str, args: &[(&str, &str)]) -> String {
        let args = args.iter().map(|(name, value)| ((*name).into(), (*value).into())).collect();
        fill(self.get(key), &args)
    }

    /// Without a translation, the text in English is better than nothing.
    pub fn message(&self, message: &Message) -> String {
        let key = format!("message.{}", name(message.code));
        self.texts.get(&key).map_or_else(|| message.text.clone(), |t| fill(t, &message.args))
    }
}

/// How the code is written in the files.
pub fn name(code: Code) -> String {
    let name = serde_json::to_value(code).ok();
    name.and_then(|n| n.as_str().map(str::to_owned)).unwrap_or_default()
}

/// Values can contain brackets, too, so this must not look at them again.
fn fill(text: &str, args: &BTreeMap<String, String>) -> String {
    let (mut out, mut rest) = (String::new(), text);
    while let Some((before, after)) = rest.split_once('{') {
        out += before;
        let Some((name, after)) = after.split_once('}') else {
            return out + "{" + after;
        };
        out += args.get(name).map_or("?", String::as_str);
        rest = after;
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments(text: &str) -> Vec<&str> {
        let parts = text.split('{').skip(1);
        let mut all: Vec<_> = parts.filter_map(|p| p.split_once('}')).map(|(n, _)| n).collect();
        all.sort_unstable();
        all
    }

    #[test]
    fn both_languages_have_the_same_texts() {
        let [zh, en] = [Language::Chinese, Language::English].map(|l| Texts::new(l).texts);
        for (key, text) in &en {
            let other = zh.get(key).unwrap_or_else(|| panic!("no Chinese text for {key}"));
            assert_eq!(arguments(text), arguments(other), "{key}");
        }
        for key in zh.keys().filter(|k| !k.starts_with("message.") && !k.starts_with("help.")) {
            assert!(en.contains_key(key), "no English text for {key}");
        }
    }

    #[test]
    fn all_codes_have_a_translation() {
        let zh = Texts::new(Language::Chinese).texts;
        for code in Code::ALL.iter().filter(|c| **c != Code::Other) {
            assert!(zh.contains_key(&format!("message.{}", name(*code))), "{code:?}");
        }
        for key in zh.keys() {
            let code = key.strip_prefix("message.").or_else(|| key.strip_prefix("help."));
            let is_known = |n: &str| Code::ALL.iter().any(|c| name(*c) == n);
            assert!(code.is_none_or(is_known), "nothing has the code {key}");
        }
    }

    #[test]
    fn messages_are_translated_if_possible() {
        let zh = Texts::new(Language::Chinese);
        let message = Message::new(Code::UnknownNetwork, &[("network", "{x}")], "no {x}");
        assert!(zh.message(&message).contains("{x}") && !zh.message(&message).contains("no"));
        assert_eq!(Texts::new(Language::English).message(&message), "no {x}");
        assert_eq!(zh.message(&Message::new(Code::Other, &[], "a reason")), "a reason");
        assert_eq!(fill("{a} and {b", &BTreeMap::new()), "? and {b");
    }
}
