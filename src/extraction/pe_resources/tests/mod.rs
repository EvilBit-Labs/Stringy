//! Tests for PE resource extraction
//!
//! Split into submodules:
//! - `detection`: Phase 1 tests (resource detection, metadata, boundary conditions)
//! - `extraction`: Phase 2 tests (string extraction, encoding detection)

mod detection;
mod extraction;

use super::*;
use std::fs;
use std::path::Path;

/// Helper to get fixture path
fn get_fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

#[test]
fn resource_budget_holds_until_the_cap_is_exceeded() {
    let mut total = 0;
    let largest_single_entry = MAX_RESOURCE_BYTES_PER_KIND - RESOURCE_ENTRY_COST;

    assert!(within_resource_budget(&mut total, largest_single_entry));
    assert!(!within_resource_budget(&mut total, 0));
    assert!(!within_resource_budget(&mut total, usize::MAX));
}

#[test]
fn resource_budget_bounds_the_number_of_empty_entries() {
    let mut total = 0;

    let accepted = (0..1_000_000)
        .take_while(|_| within_resource_budget(&mut total, 0))
        .count();

    assert_eq!(accepted, MAX_RESOURCE_BYTES_PER_KIND / RESOURCE_ENTRY_COST);
}

#[test]
fn panicking_resource_parser_yields_no_strings() {
    fn panics(_data: &[u8]) -> Vec<FoundString> {
        panic!("simulated parser bug")
    }

    assert!(parse_guarded("TEST", panics, &[]).is_empty());
}
