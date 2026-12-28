//! End-to-end CLI tests for PE resource strings (issue #207): VERSIONINFO,
//! STRINGTABLE, and MANIFEST strings must reach output tagged and ranked.
//!
//! These run the binary with `--json`, so they prove the full extraction ->
//! dedup -> classify -> rank -> filter path but not TTY table rendering.

use assert_cmd::{Command, cargo_bin_cmd};
use serde_json::Value;

const RESOURCES_PE: &str = "tests/fixtures/test_binary_with_resources.exe";
const ELF: &str = "tests/fixtures/test_binary_elf";

/// Resource (40) plus Version or Manifest (40) tag boosts; see the tag
/// boosts in `classification/ranking.rs`.
const TWO_TAG_ROW_MIN_BOOST: i64 = 80;
/// Boost of the Resource tag alone.
const RESOURCE_ROW_MIN_BOOST: i64 = 40;

fn stringy() -> Command {
    cargo_bin_cmd!("stringy")
}

/// Run `stringy <file> --json <extra>` and parse each output line as a row.
fn json_rows(file: &str, extra: &[&str]) -> Vec<Value> {
    let mut args = vec![file, "--json"];
    args.extend_from_slice(extra);
    let output = stringy().args(&args).output().expect("stringy should run");
    assert!(
        output.status.success(),
        "stringy should succeed for args {extra:?}"
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("each output line should be JSON"))
        .collect()
}

fn text(row: &Value) -> &str {
    row["text"].as_str().expect("row should have text")
}

/// Case-insensitive tag check: serde renders tags in PascalCase.
fn has_tag(row: &Value, tag: &str) -> bool {
    row["tags"]
        .as_array()
        .expect("row should have tags")
        .iter()
        .any(|t| t.as_str().is_some_and(|t| t.eq_ignore_ascii_case(tag)))
}

fn rows_with_text<'a>(rows: &'a [Value], wanted: &str) -> Vec<&'a Value> {
    rows.iter().filter(|row| text(row) == wanted).collect()
}

#[test]
fn only_tags_version_returns_version_info_values() {
    let rows = json_rows(RESOURCES_PE, &["--only-tags", "version"]);

    assert_eq!(rows_with_text(&rows, "Stringy Test Binary").len(), 1);
    assert_eq!(rows_with_text(&rows, "Stringy Test").len(), 1);
    assert!(rows.iter().all(|row| has_tag(row, "version")));
    assert!(rows.iter().all(|row| has_tag(row, "resource")));
}

#[test]
fn only_tags_resource_returns_string_table_entries() {
    let rows = json_rows(RESOURCES_PE, &["--only-tags", "resource"]);

    assert_eq!(rows_with_text(&rows, "Hello from String Table").len(), 1);
    assert_eq!(rows_with_text(&rows, "Resource extraction test").len(), 1);
}

#[test]
fn default_output_lists_each_resource_string_once() {
    let rows = json_rows(RESOURCES_PE, &[]);

    assert_eq!(rows_with_text(&rows, "Hello from String Table").len(), 1);
}

#[test]
fn repeated_version_value_is_a_single_row() {
    // "1.0.0.0" is both FileVersion and ProductVersion in the fixture.
    let rows = json_rows(RESOURCES_PE, &["--only-tags", "version"]);

    assert_eq!(rows_with_text(&rows, "1.0.0.0").len(), 1);
}

#[test]
fn debug_output_shows_resource_tag_boosts() {
    let rows = json_rows(RESOURCES_PE, &["--debug"]);

    let version_row = rows_with_text(&rows, "Stringy Test Binary");
    let table_row = rows_with_text(&rows, "Hello from String Table");
    let manifest_row: Vec<_> = rows.iter().filter(|r| has_tag(r, "manifest")).collect();
    assert_eq!(version_row.len(), 1);
    assert_eq!(table_row.len(), 1);
    assert_eq!(manifest_row.len(), 1);
    assert!(version_row[0]["semantic_boost"].as_i64() >= Some(TWO_TAG_ROW_MIN_BOOST));
    assert!(manifest_row[0]["semantic_boost"].as_i64() >= Some(TWO_TAG_ROW_MIN_BOOST));
    assert!(table_row[0]["semantic_boost"].as_i64() >= Some(RESOURCE_ROW_MIN_BOOST));
}

#[test]
fn raw_mode_emits_resource_rows_untagged_and_unscored() {
    let rows = json_rows(RESOURCES_PE, &["--raw"]);

    let version_rows = rows_with_text(&rows, "Stringy Test Binary");
    assert!(!version_rows.is_empty());
    for row in version_rows {
        assert!(row["tags"].as_array().is_some_and(Vec::is_empty));
        assert_eq!(row["score"].as_i64(), Some(0));
    }
}

#[test]
fn elf_has_no_version_rows() {
    let rows = json_rows(ELF, &["--only-tags", "version"]);

    assert!(rows.is_empty());
}

#[test]
fn version_number_is_not_reported_as_ipv4() {
    let ipv4_rows = json_rows(RESOURCES_PE, &["--only-tags", "ipv4"]);
    let version_rows = json_rows(RESOURCES_PE, &["--only-tags", "version"]);

    assert!(rows_with_text(&ipv4_rows, "1.0.0.0").is_empty());
    let dotted = rows_with_text(&version_rows, "1.0.0.0");
    assert_eq!(dotted.len(), 1);
    assert!(!has_tag(dotted[0], "ipv4"));
}

#[test]
fn only_tags_manifest_returns_the_whole_manifest() {
    // Line fragments of the same manifest, without the Manifest tag, also
    // appear from the ASCII scan of .rsrc, so every assertion here goes
    // through the Manifest tag.
    let rows = json_rows(RESOURCES_PE, &["--only-tags", "manifest"]);

    assert_eq!(rows.len(), 1);
    assert!(text(&rows[0]).contains("Stringy.Test.Manifest"));
    assert!(has_tag(&rows[0], "manifest"));
    assert!(has_tag(&rows[0], "resource"));
}

#[test]
fn manifest_row_is_also_a_resource_row() {
    let rows = json_rows(RESOURCES_PE, &["--only-tags", "resource"]);

    assert_eq!(
        rows.iter().filter(|row| has_tag(row, "manifest")).count(),
        1
    );
}

#[test]
fn blank_resource_values_do_not_reach_output() {
    // The fixture's VERSIONINFO has an empty, a whitespace-only and an
    // all-NUL value, plus "Padded Build" followed by NUL padding.
    let rows = json_rows(RESOURCES_PE, &[]);
    let yara = stringy()
        .args([RESOURCES_PE, "--yara"])
        .output()
        .expect("stringy should run");

    let yara_rules = String::from_utf8_lossy(&yara.stdout);
    assert!(rows.iter().all(|row| !text(row).trim().is_empty()));
    assert!(rows.iter().all(|row| !text(row).contains('\0')));
    assert_eq!(rows_with_text(&rows, "Padded Build").len(), 1);
    assert!(yara.status.success());
    assert!(!yara_rules.contains("= \"\""));
    assert!(yara_rules.contains("\"Stringy Test Binary\" wide"));
}

#[test]
fn raw_mode_applies_min_len_to_resource_rows() {
    // Raw mode returns before the pipeline's length filter, so extraction
    // itself has to honor --min-len for resource rows.
    let rows = json_rows(RESOURCES_PE, &["--raw", "--min-len", "20"]);

    assert!(rows_with_text(&rows, "1.0.0.0").is_empty());
    assert!(!rows_with_text(&rows, "Hello from String Table").is_empty());
}

#[test]
fn malformed_version_resource_warns_and_keeps_other_strings() {
    // One byte in a VERSIONINFO key terminator makes pelite index out of
    // range. The run must survive it: other resource kinds and all
    // non-resource strings are still reported, with a warning on stderr.
    let key: Vec<u8> = "InternalName"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut bytes = std::fs::read(RESOURCES_PE).expect("fixture should be readable");
    let key_start = bytes
        .windows(key.len())
        .position(|window| window == key)
        .expect("fixture should contain the InternalName key");
    bytes[key_start + key.len()] = 0x80;
    let corrupt = tempfile::NamedTempFile::new().expect("create temp file");
    std::fs::write(corrupt.path(), &bytes).expect("write corrupt fixture");
    let path = corrupt.path().to_str().expect("temp path should be UTF-8");

    let output = stringy()
        .args([path, "--json"])
        .output()
        .expect("stringy should run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("VERSIONINFO"));
    assert!(stdout.contains("Hello from String Table"));
    assert!(!stdout.contains("Stringy Test Binary"));
}
