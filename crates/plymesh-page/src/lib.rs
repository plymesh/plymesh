//! Files that the window of the client and the web page of `plymesh-control` have in common.
//!
//! The pages find them in the directory `shared`. There is nothing to build, and they need nothing
//! from the internet.

/// The names of the files, and what they contain.
pub const FILES: &[(&str, &str)] = &[
    ("LICENSES.txt", include_str!("../files/LICENSES.txt")),
    ("parts.js", include_str!("../files/parts.js")),
    ("preact.js", include_str!("../files/preact.js")),
    ("style.css", include_str!("../files/style.css")),
];
