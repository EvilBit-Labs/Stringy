//! Recognizes the paths a Rust toolchain embeds for code that is not the
//! program's own: dependency crates and the standard library.

use crate::classification::looks_like_hex;

/// Directories that hold dependency or standard library sources, with `/` as
/// the separator. Cargo home is often `.cargo`, but not in every build image.
const SOURCE_ROOTS: [&str; 4] = [
    "/.cargo/registry/src/",
    "/cargo/registry/src/",
    "/registry/src/index.crates.io-",
    "/lib/rustlib/src/rust/",
];

const COMMIT_HASH_LEN: usize = 40;
const SHORT_COMMIT_LEN: usize = 7;
const SOURCE_HASH_LEN: usize = 16;

/// Whether `text`, already known to be a file path, is toolchain boilerplate.
///
/// A scanned string must end in `.rs`, because Rust literals can sit against
/// each other with no terminator and the run may hold program text as well.
/// `is_parsed` lifts that for a path read from debug info, which has exact
/// bounds and can be a directory or a compilation unit name.
pub(super) fn is_toolchain_path(text: &str, is_parsed: bool) -> bool {
    if !(is_parsed || text.ends_with(".rs")) {
        return false;
    }
    let path = text.replace('\\', "/");
    SOURCE_ROOTS.iter().any(|root| path.contains(root))
        || path
            .split_once("/git/checkouts/")
            .is_some_and(|(_, checkout)| is_cargo_checkout(checkout))
        // Where the standard library's own dependencies are remapped to.
        || path.starts_with("/rust/deps/")
        || path.strip_prefix("/rustc/").is_some_and(|rest| {
            let hash = rest.split('/').next().unwrap_or_default();
            hash.len() == COMMIT_HASH_LEN && looks_like_hex(hash)
        })
}

/// Whether `path` starts the way cargo lays out a git dependency,
/// `<name>-<16 hex>/<short commit>`, which holds whatever cargo home is called.
fn is_cargo_checkout(path: &str) -> bool {
    let mut parts = path.split('/');
    let repository = parts.next().unwrap_or_default();
    let commit = parts.next().unwrap_or_default();
    repository
        .rsplit_once('-')
        .is_some_and(|(_, hash)| hash.len() == SOURCE_HASH_LEN && looks_like_hex(hash))
        && commit.len() >= SHORT_COMMIT_LEN
        && looks_like_hex(commit)
}
