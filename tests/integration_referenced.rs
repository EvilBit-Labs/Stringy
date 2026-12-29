//! End-to-end tests for the `referenced` flag in JSON output.

use assert_cmd::{Command, cargo_bin_cmd};
use serde_json::Value;

const FIXTURES: [&str; 3] = [
    "tests/fixtures/test_binary_elf",
    "tests/fixtures/test_binary_pe.exe",
    "tests/fixtures/test_binary_macho",
];
/// Held through a data pointer in `test_binary.c`, so a relocation targets it.
const POINTED_AT: &str = "https://github.com/EvilBit-Labs/Stringy";
/// Passed straight to `printf`, so only an instruction refers to it.
const CODE_ONLY: &str = "Hello, world!";

fn stringy() -> Command {
    cargo_bin_cmd!("stringy")
}

fn json_rows(args: &[&str]) -> Vec<Value> {
    let assert = stringy().args(args).assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).expect("UTF-8 output");
    let rows: Vec<Value> = stdout
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("valid JSON line"))
        .collect();
    assert!(!rows.is_empty(), "expected at least one row for {args:?}");
    rows
}

fn row_with_text<'a>(rows: &'a [Value], text: &str, fixture: &str) -> &'a Value {
    rows.iter()
        .find(|row| row["text"] == text)
        .unwrap_or_else(|| panic!("{fixture} must have a row with text {text:?}"))
}

#[test]
fn string_held_through_a_data_pointer_is_referenced_in_every_format() {
    for fixture in FIXTURES {
        let rows = json_rows(&[fixture, "--json"]);

        let row = row_with_text(&rows, POINTED_AT, fixture);

        assert_eq!(row["referenced"], true, "{fixture}: {row}");
    }
}

/// Pins the limit of relocation evidence: a string that only code addresses
/// leaves no relocation.
#[test]
fn string_addressed_only_by_code_has_no_referenced_key() {
    for fixture in FIXTURES {
        let rows = json_rows(&[fixture, "--json"]);

        let row = row_with_text(&rows, CODE_ONLY, fixture);

        assert!(row.get("referenced").is_none(), "{fixture}: {row}");
    }
}

/// The sections whose strings a relocated pointer targets in each fixture.
/// Code sections hold pointer targets too (functions, stubs), and the bytes
/// decoded there must not be flagged.
const STRING_SECTIONS: [&str; 3] = [".rodata", ".rdata", "__TEXT,__cstring"];

#[test]
fn only_section_data_rows_from_string_sections_are_referenced() {
    for fixture in FIXTURES {
        let rows = json_rows(&[fixture, "--json"]);

        for row in rows.iter().filter(|row| row.get("referenced").is_some()) {
            assert_eq!(row["source"], "SectionData", "{fixture}: {row}");
            let section = row["section"]
                .as_str()
                .expect("flagged rows name a section");
            assert!(STRING_SECTIONS.contains(&section), "{fixture}: {row}");
        }
    }
}

#[test]
fn intact_relocation_data_produces_no_warning() {
    for fixture in FIXTURES {
        let assert = stringy().args([fixture, "--json"]).assert().success();

        let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
        assert!(!stderr.contains("relocation data"), "{fixture}: {stderr}");
    }
}

#[test]
fn raw_mode_never_carries_the_referenced_key() {
    for fixture in FIXTURES {
        let rows = json_rows(&[fixture, "--raw", "--json"]);

        assert!(rows.iter().all(|row| row.get("referenced").is_none()));
    }
}

#[test]
fn unknown_format_never_carries_the_referenced_key() {
    let rows = json_rows(&["tests/fixtures/test_unknown.bin", "--json"]);

    assert!(rows.iter().all(|row| row.get("referenced").is_none()));
}
