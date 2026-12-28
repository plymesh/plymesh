//! The files of the web page, which the program contains.

const HTML: &str = "text/html; charset=utf-8";
const SCRIPT: &str = "text/javascript; charset=utf-8";
const STYLE: &str = "text/css; charset=utf-8";
const JSON: &str = "application/json";
const TEXT: &str = "text/plain; charset=utf-8";

const FILES: &[(&str, &str)] = &[
    ("app.js", include_str!("../ui/app.js")),
    ("index.html", include_str!("../ui/index.html")),
    ("style.css", include_str!("../ui/style.css")),
    ("texts/en.json", include_str!("../ui/texts/en.json")),
    ("texts/zh.json", include_str!("../ui/texts/zh.json")),
];

/// The type and the content.
pub fn find(path: &str) -> Option<(&'static str, &'static str)> {
    let name = path.strip_prefix('/')?;
    let name = if name.is_empty() { "index.html" } else { name };
    let (files, part) = match name.strip_prefix("shared/") {
        Some(name) => (plymesh_page::FILES, name),
        None => (FILES, name),
    };
    let (name, content) = files.iter().find(|(n, _)| *n == part)?;
    let kind = match name.rsplit_once('.')?.1 {
        "html" => HTML,
        "js" => SCRIPT,
        "css" => STYLE,
        "json" => JSON,
        _ => TEXT,
    };
    Some((kind, content))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::events::Action;
    use crate::message::Code;

    type Texts = BTreeMap<String, String>;

    fn texts(name: &str) -> Texts {
        let (kind, content) = find(&format!("/texts/{name}.json")).unwrap();
        assert_eq!(kind, JSON);
        serde_json::from_str(content).unwrap()
    }

    fn arguments(text: &str) -> Vec<&str> {
        let parts = text.split('{').skip(1);
        let mut all: Vec<_> = parts.filter_map(|p| p.split_once('}')).map(|(n, _)| n).collect();
        all.sort_unstable();
        all
    }

    fn name(value: impl serde::Serialize) -> String {
        serde_json::to_value(value).unwrap().as_str().unwrap().to_owned()
    }

    #[test]
    fn everything_has_a_text_in_both_languages() {
        let (zh, en) = (texts("zh"), texts("en"));
        for (key, text) in &en {
            let other = zh.get(key).unwrap_or_else(|| panic!("no Chinese text for {key}"));
            assert_eq!(arguments(text), arguments(other), "{key}");
        }
        for key in zh.keys().filter(|k| !k.starts_with("message.")) {
            assert!(en.contains_key(key), "no English text for {key}");
        }
        for code in Code::ALL.iter().filter(|c| **c != Code::Other) {
            assert!(zh.contains_key(&format!("message.{}", name(code))), "{code:?}");
        }
        for action in Action::ALL {
            assert!(zh.contains_key(&format!("event.{}", name(action))), "{action:?}");
        }
        // Those that the page asks for by their whole name.
        let script = find("/app.js").unwrap().1;
        let calls = script.match_indices("t(\"").filter(|(i, _)| {
            // Not other functions that end with this letter.
            !script[..*i].ends_with(|c: char| c.is_alphanumeric())
        });
        let keys = calls.filter_map(|(i, call)| script[i + call.len()..].split_once('"'));
        let keys: Vec<_> = keys.map(|(key, _)| key).collect();
        assert!(keys.len() > 50);
        for key in keys {
            assert!(zh.contains_key(key), "the page needs a text for {key}");
        }
        for pair in ["minutes", "hours", "days", "logins", "key.uses", "todo.relays"] {
            assert!(["one", "many"].iter().all(|n| zh.contains_key(&format!("{pair}.{n}"))));
        }
    }

    #[test]
    fn only_these_files_are_there() {
        assert!(find("/").unwrap().1.contains("app.js"));
        assert_eq!(find("/shared/style.css").unwrap().0, STYLE);
        for missing in ["", "index.html", "/shared", "/shared/", "/../Cargo.toml", "/web.json"] {
            assert!(find(missing).is_none(), "{missing}");
        }
        // Nothing comes from elsewhere, and nothing is made from texts of others.
        for (name, content) in FILES.iter().chain(plymesh_page::FILES) {
            if name.ends_with(".js") && *name != "preact.js" || name.ends_with(".html") {
                for bad in ["innerHTML", "eval(", "<script>", "style="] {
                    assert!(!content.contains(bad), "{name} has {bad}");
                }
            }
            if name.ends_with(".html") || name.ends_with(".css") {
                assert!(!content.contains("//"), "{name} needs something from elsewhere");
            }
        }
    }
}
