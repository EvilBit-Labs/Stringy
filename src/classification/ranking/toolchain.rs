//! Recognizes the paths a Rust toolchain embeds for code that is not the
//! program's own: dependency crates and the standard library.

use crate::classification::looks_like_hex;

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
    // Cargo home can be called anything, so its directories are known by layout.
    path.split_once("/registry/src/")
        .is_some_and(|(_, source)| is_hashed_name(source.split('/').next().unwrap_or_default()))
        || path
            .split_once("/git/checkouts/")
            .is_some_and(|(_, checkout)| is_cargo_checkout(checkout))
        || path.contains("/lib/rustlib/src/rust/")
        // Where the standard library's own dependencies are remapped to.
        || path.starts_with("/rust/deps/")
        // The same, as rustc 1.100 and 1.101 name it.
        || path.strip_prefix("/cargo/registry/").is_some_and(|rest| {
            let hash = rest.split('/').next().unwrap_or_default();
            hash.len() == SOURCE_HASH_LEN && looks_like_hex(hash)
        })
        || path.strip_prefix("/rustc/").is_some_and(|rest| {
            let hash = rest.split('/').next().unwrap_or_default();
            hash.len() == COMMIT_HASH_LEN && looks_like_hex(hash)
        })
}

/// Whether `path` starts the way cargo lays out a git dependency,
/// `<name>-<16 hex>/<short commit>`.
fn is_cargo_checkout(path: &str) -> bool {
    let mut parts = path.split('/');
    let repository = parts.next().unwrap_or_default();
    let commit = parts.next().unwrap_or_default();
    is_hashed_name(repository) && commit.len() >= SHORT_COMMIT_LEN && looks_like_hex(commit)
}

/// Whether `name` is `<name>-<16 hex>`, as cargo names a source directory.
fn is_hashed_name(name: &str) -> bool {
    name.rsplit_once('-')
        .is_some_and(|(_, hash)| hash.len() == SOURCE_HASH_LEN && looks_like_hex(hash))
}
