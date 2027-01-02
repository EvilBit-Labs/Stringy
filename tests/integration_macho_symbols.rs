//! Mach-O symbol table classification against the committed fixtures.
//!
//! The expected counts come from `nm` on each fixture: `nm -gU` lists the
//! defined external symbols and `nm -u` the undefined ones.

use assert_cmd::cargo_bin_cmd;
use std::fs;
use stringy::container::{ContainerParser, ElfParser, MachoParser, PeParser};
use stringy::extraction::{BasicExtractor, ExtractionConfig, StringExtractor};
use stringy::types::{ContainerInfo, StringSource};

const MACHO_FIXTURES: [&str; 2] = ["test_binary_macho", "test_binary_macho_arm64"];
const EXPECTED_EXPORTS: usize = 5;
const EXPECTED_IMPORTS: usize = 85;

/// `nm -U` minus `nm -gU` on `test_binary_macho`: defined symbols that are not exported.
const EXPECTED_LOCALS_X86_64: usize = 1644;
const EXPECTED_LOCALS_ARM64: usize = 1681;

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
fn test_extract_exports_only_defined_external() {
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
fn test_extract_imports_only_undefined() {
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
fn test_extract_local_symbols_defined_not_exported() {
    let info = parse_fixture("test_binary_macho");

    assert_eq!(info.local_symbols.len(), EXPECTED_LOCALS_X86_64);
    assert_eq!(
        parse_fixture("test_binary_macho_arm64").local_symbols.len(),
        EXPECTED_LOCALS_ARM64
    );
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
fn test_parse_elf_and_pe_report_no_local_symbols() {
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
fn test_local_symbols_flag_adds_rows_without_adding_exports() {
    let default = json_rows(&[MACHO]);
    let with_flag = json_rows(&[MACHO, "--local-symbols"]);
    let exports = |rows: &[serde_json::Value]| rows.iter().filter(|r| has_tag(r, "Export")).count();

    let imports = |rows: &[serde_json::Value]| rows.iter().filter(|r| has_tag(r, "Import")).count();
    let locals =
        |rows: &[serde_json::Value]| rows.iter().filter(|r| r["source"] == "LocalSymbol").count();

    for rows in [&default, &with_flag] {
        assert_eq!(exports(rows), EXPECTED_EXPORTS);
        assert_eq!(imports(rows), EXPECTED_IMPORTS);
    }
    assert_eq!(locals(&default), 0);
    // One local shares its name with an export and merges into that row.
    assert_eq!(locals(&with_flag), EXPECTED_LOCALS_X86_64 - 1);
    assert_eq!(with_flag.len(), default.len() + EXPECTED_LOCALS_X86_64 - 1);
}

#[test]
fn test_process_exports_macho_main_is_an_entry_point() {
    // Mach-O spells `main` with the C underscore prefix.
    let rows = json_rows(&[MACHO]);
    let main = find_row(&rows, "_main").expect("_main row");

    assert!(has_tag(main, "Export") && has_tag(main, "entry-point"));
    let other = find_row(&rows, "_exported_function").expect("export row");
    assert!(!has_tag(other, "entry-point"));
}

#[test]
fn test_local_symbols_flag_rows_carry_no_tag_in_the_fixture() {
    // The classifier may tag a local row by its text; no local name in the
    // fixture matches a pattern, so every one of them is untagged here.
    let rows = json_rows(&[MACHO, "--local-symbols"]);

    assert!(
        rows.iter()
            .filter(|row| row["source"] == "LocalSymbol")
            .all(|row| row["tags"].as_array().is_some_and(Vec::is_empty))
    );
}

#[test]
fn test_local_symbols_flag_name_appears_only_with_the_flag() {
    let default = json_rows(&[MACHO]);
    let with_flag = json_rows(&[MACHO, "--local-symbols"]);

    assert!(find_row(&default, LOCAL_NAME).is_none());
    let row = find_row(&with_flag, LOCAL_NAME).expect("local symbol row");
    assert_eq!(row["source"], "LocalSymbol");
    assert!(!has_tag(row, "Export") && !has_tag(row, "Import"));
}

#[test]
fn test_local_symbols_flag_import_and_export_filters_show_no_local_row() {
    let sorted = |args: &[&str]| {
        let mut rows: Vec<String> = json_rows(args).iter().map(ToString::to_string).collect();
        rows.sort();
        rows
    };

    for filter in ["import", "export"] {
        let plain = sorted(&[MACHO, "--only-tags", filter]);
        assert!(!plain.is_empty());
        assert!(plain.iter().all(|row| !row.contains('/')), "{filter}");
        assert_eq!(
            plain,
            sorted(&[MACHO, "--only-tags", filter, "--local-symbols"])
        );
    }
}

#[test]
fn test_local_symbols_flag_exclude_filter_keeps_local_rows() {
    let rows = json_rows(&[MACHO, "--local-symbols", "--no-tags", "export"]);

    assert!(find_row(&rows, LOCAL_NAME).is_some());
    assert!(rows.iter().all(|row| !has_tag(row, "Export")));
}

#[test]
fn test_local_symbols_flag_works_in_raw_mode() {
    let rows = json_rows(&[MACHO, "--local-symbols", "--raw"]);

    let row = find_row(&rows, LOCAL_NAME).expect("local symbol row");
    assert_eq!(row["source"], "LocalSymbol");
    assert!(find_row(&json_rows(&[MACHO, "--raw"]), LOCAL_NAME).is_none());
}

#[test]
fn test_local_symbols_flag_changes_nothing_for_elf_pe_or_unknown_input() {
    let sorted = |args: &[&str]| {
        let mut rows: Vec<String> = json_rows(args).iter().map(ToString::to_string).collect();
        rows.sort();
        rows
    };

    for input in [
        "tests/fixtures/test_binary_elf",
        "tests/fixtures/test_binary_pe.exe",
        "tests/fixtures/test_unknown.bin",
    ] {
        assert_eq!(sorted(&[input]), sorted(&[input, "--local-symbols"]));
    }
}

#[test]
fn test_local_symbols_flag_keeps_the_export_source_on_a_shared_name() {
    // The fixture has an exported `__mh_execute_header` and a separate local
    // symbol of the same name; the two merge into one row.
    let rows = json_rows(&[MACHO, "--local-symbols"]);
    let shared: Vec<_> = rows
        .iter()
        .filter(|row| row["text"] == "__mh_execute_header")
        .collect();

    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0]["source"], "ExportName");
}

#[test]
fn test_local_symbols_flag_works_with_yara() {
    let yara = |args: &[&str]| {
        let output = cargo_bin_cmd!("stringy")
            .args(args)
            .arg("--yara")
            .assert()
            .success();
        String::from_utf8(output.get_output().stdout.clone()).expect("utf-8 output")
    };

    assert!(!yara(&[MACHO]).contains(LOCAL_NAME));
    assert!(yara(&[MACHO, "--local-symbols"]).contains(LOCAL_NAME));
}

#[test]
fn test_collect_all_strings_no_local_rows_when_symbols_are_off() {
    let data = read_fixture("test_binary_macho");
    let info = parse_fixture("test_binary_macho");
    let config = ExtractionConfig::default()
        .with_include_symbols(false)
        .with_include_local_symbols(true);

    let strings = BasicExtractor::new()
        .extract(&data, &info, &config)
        .expect("extract strings");

    assert!(!strings.is_empty());
    assert!(
        strings
            .iter()
            .all(|s| s.source != StringSource::LocalSymbol)
    );
}

/// Runs the CLI on a copy of the Mach-O fixture that `damage` has changed,
/// given the file offset of its `LC_SYMTAB` command and the command itself.
fn run_damaged(
    damage: impl FnOnce(&mut [u8], usize, goblin::mach::load_command::SymtabCommand),
) -> (Vec<serde_json::Value>, Vec<String>) {
    let mut data = read_fixture("test_binary_macho");
    let goblin::Object::Mach(goblin::mach::Mach::Binary(macho)) =
        goblin::Object::parse(&data).expect("parse fixture")
    else {
        panic!("fixture is a thin Mach-O file");
    };
    let (offset, symtab) = macho
        .load_commands
        .iter()
        .find_map(|lc| match lc.command {
            goblin::mach::load_command::CommandVariant::Symtab(symtab) => Some((lc.offset, symtab)),
            _ => None,
        })
        .expect("symbol table load command");
    damage(&mut data, offset, symtab);

    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("damaged_macho");
    fs::write(&path, &data).expect("write damaged fixture");

    let assert = cargo_bin_cmd!("stringy")
        .arg(&path)
        .arg("--json")
        .assert()
        .success();
    let output = assert.get_output();
    let rows = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).expect("json row"))
        .collect();
    let warnings = String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter(|line| line.starts_with("Warning:"))
        .map(str::to_string)
        .collect();
    (rows, warnings)
}

/// Offset of the entry count within an `LC_SYMTAB` command.
const NSYMS_OFFSET: usize = 12;

#[test]
fn test_read_symbols_warns_once_about_unreadable_names_and_keeps_the_rest() {
    // Point the first three symbols' names past the end of the string table.
    let (rows, warnings) = run_damaged(|data, _, symtab| {
        for index in 0..3 {
            let entry = symtab.symoff as usize + index * 16;
            data[entry..entry + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        }
    });

    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("Warning: 3 Mach-O symbol table entries could not be read"),
        "{warnings:?}"
    );
    assert!(warnings[0].contains("3 with an unreadable name"));
    let main = find_row(&rows, "_main").expect("_main row");
    assert!(has_tag(main, "Export"));
    assert!(rows.iter().filter(|r| has_tag(r, "Import")).count() >= EXPECTED_IMPORTS - 3);
}

#[test]
fn test_read_symbols_entry_count_past_the_end_of_the_file_is_reported() {
    // The header claims the most entries the field can hold. Reading must
    // finish and say so; before the count was checked against the file, each
    // claimed entry cost memory.
    let (rows, warnings) = run_damaged(|data, offset, _| {
        let at = offset + NSYMS_OFFSET;
        data[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    });

    assert!(
        warnings
            .iter()
            .any(|w| w.contains("past the end of the file")),
        "{warnings:?}"
    );
    assert!(find_row(&rows, "_main").is_some());
}

#[test]
fn test_read_symbols_entry_count_below_the_symbol_index_is_reported() {
    let (_, warnings) = run_damaged(|data, offset, _| {
        let at = offset + NSYMS_OFFSET;
        data[at..at + 4].copy_from_slice(&10u32.to_le_bytes());
    });

    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("LC_DYSYMTAB indexes"), "{warnings:?}");
}
