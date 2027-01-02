//! Mach-O symbol table classification against the committed fixtures.
//!
//! The expected counts come from `nm` on each fixture: `nm -gU` lists the
//! defined external symbols and `nm -u` the undefined ones.

use assert_cmd::cargo_bin_cmd;
use std::fs;
use stringy::container::{ContainerParser, ElfParser, MachoParser, PeParser};
use stringy::types::ContainerInfo;

const MACHO_FIXTURES: [&str; 2] = ["test_binary_macho", "test_binary_macho_arm64"];
const EXPECTED_EXPORTS: usize = 5;
const EXPECTED_IMPORTS: usize = 85;

/// `nm -U` minus `nm -gU` on `test_binary_macho`: defined symbols that are not exported.
const EXPECTED_LOCALS_X86_64: usize = 1644;

fn read_fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    fs::read(&path).expect("read fixture")
}

fn parse_fixture(name: &str) -> ContainerInfo {
    MachoParser::new()
        .parse(&read_fixture(name))
        .expect("parse Mach-O fixture")
}

#[test]
fn exports_are_only_the_defined_external_symbols() {
    for fixture in MACHO_FIXTURES {
        let info = parse_fixture(fixture);
        let names: Vec<&str> = info.exports.iter().map(|e| e.name.as_str()).collect();

        assert_eq!(names.len(), EXPECTED_EXPORTS, "{fixture}: {names:?}");
        assert!(names.contains(&"_main"), "{fixture}: {names:?}");
        assert!(
            names.contains(&"_exported_function"),
            "{fixture}: {names:?}"
        );
    }
}

#[test]
fn imports_are_only_the_undefined_symbols() {
    for fixture in MACHO_FIXTURES {
        let info = parse_fixture(fixture);
        let paths: Vec<&str> = info
            .imports
            .iter()
            .map(|i| i.name.as_str())
            .filter(|name| name.contains('/'))
            .collect();

        assert_eq!(info.imports.len(), EXPECTED_IMPORTS, "{fixture}");
        assert!(
            paths.is_empty(),
            "{fixture}: debug paths tagged import: {paths:?}"
        );
    }
}

#[test]
fn local_symbols_are_the_defined_symbols_that_are_not_exported() {
    let info = parse_fixture("test_binary_macho");

    assert_eq!(info.local_symbols.len(), EXPECTED_LOCALS_X86_64);
    // A local can share a name with an export: the fixture has an exported
    // `__mh_execute_header` in `__TEXT` and a separate local one in `__DATA`.
    assert!(
        info.local_symbols
            .iter()
            .any(|local| local.name == "__mh_execute_header")
    );
    assert!(info.exports.iter().any(|e| e.name == "__mh_execute_header"));
}

#[test]
fn elf_and_pe_containers_report_no_local_symbols() {
    let elf = ElfParser::new()
        .parse(&read_fixture("test_binary_elf"))
        .expect("parse ELF fixture");
    let pe = PeParser::new()
        .parse(&read_fixture("test_binary_pe.exe"))
        .expect("parse PE fixture");

    assert!(elf.local_symbols.is_empty());
    assert!(pe.local_symbols.is_empty());
}

const MACHO: &str = "tests/fixtures/test_binary_macho";
/// A name `nm -U` lists for the fixture and `nm -gU` does not.
const LOCAL_NAME: &str = "_debug.defaultPanic";

/// Runs the CLI with `--json` and returns one parsed value per row.
fn json_rows(args: &[&str]) -> Vec<serde_json::Value> {
    let output = cargo_bin_cmd!("stringy")
        .args(args)
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(output)
        .expect("utf-8 output")
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("a JSON row"))
        .collect()
}

fn has_tag(row: &serde_json::Value, tag: &str) -> bool {
    row["tags"]
        .as_array()
        .is_some_and(|tags| tags.iter().any(|t| t.as_str() == Some(tag)))
}

fn find_row<'a>(rows: &'a [serde_json::Value], text: &str) -> Option<&'a serde_json::Value> {
    rows.iter().find(|row| row["text"] == text)
}

#[test]
fn local_symbols_flag_adds_rows_without_adding_exports() {
    let default = json_rows(&[MACHO]);
    let with_flag = json_rows(&[MACHO, "--local-symbols"]);
    let exports = |rows: &[serde_json::Value]| rows.iter().filter(|r| has_tag(r, "Export")).count();

    assert!(with_flag.len() > default.len());
    assert_eq!(exports(&with_flag), exports(&default));
    assert!(exports(&default) > 0);
}

#[test]
fn local_symbol_name_appears_only_with_the_flag() {
    let default = json_rows(&[MACHO]);
    let with_flag = json_rows(&[MACHO, "--local-symbols"]);

    assert!(find_row(&default, LOCAL_NAME).is_none());
    let row = find_row(&with_flag, LOCAL_NAME).expect("local symbol row");
    assert_eq!(row["source"], "LocalSymbol");
    assert!(!has_tag(row, "Export") && !has_tag(row, "Import"));
}

#[test]
fn import_filter_never_shows_a_path_with_or_without_the_flag() {
    for args in [
        &[MACHO, "--only-tags", "import"][..],
        &[MACHO, "--only-tags", "import", "--local-symbols"],
    ] {
        let rows = json_rows(args);
        assert!(!rows.is_empty());
        assert!(
            rows.iter()
                .all(|row| { row["text"].as_str().is_some_and(|text| !text.contains('/')) })
        );
    }
}

#[test]
fn local_symbols_flag_works_in_raw_mode() {
    let rows = json_rows(&[MACHO, "--local-symbols", "--raw"]);

    assert!(find_row(&rows, LOCAL_NAME).is_some());
}

#[test]
fn local_symbols_flag_changes_nothing_for_elf() {
    let sorted = |args: &[&str]| {
        let mut rows: Vec<String> = json_rows(args).iter().map(ToString::to_string).collect();
        rows.sort();
        rows
    };

    assert_eq!(
        sorted(&["tests/fixtures/test_binary_elf"]),
        sorted(&["tests/fixtures/test_binary_elf", "--local-symbols"])
    );
}
