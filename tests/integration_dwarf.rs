//! End-to-end tests for DWARF debug info strings (issue #62).
//!
//! The two ELF fixtures carry DWARF for `tests/fixtures/test_binary.c` and the
//! toolchain runtimes linked into it. The PE and Mach-O fixtures carry none.

use assert_cmd::{Command, cargo_bin_cmd};
use goblin::elf::Elf;
use serde_json::Value;
use stringy::container::{ContainerParser, ElfParser};
use stringy::extraction::{BasicExtractor, ExtractionConfig, StringExtractor};
use stringy::types::StringSource;

const ELF: &str = "tests/fixtures/test_binary_elf";
const ELF_ARM64: &str = "tests/fixtures/test_binary_elf_arm64";
const NO_DWARF_FIXTURES: [&str; 2] = [
    "tests/fixtures/test_binary_macho",
    "tests/fixtures/test_binary_pe.exe",
];
/// The compilation unit name of the fixture source, as the compiler was given it.
const MAIN_SOURCE: &str = "tests/fixtures/test_binary.c";
/// In `.rodata`, so it must survive damage to the debug sections.
const DATA_STRING: &str = "https://github.com/EvilBit-Labs/Stringy";

fn stringy() -> Command {
    cargo_bin_cmd!("stringy")
}

/// Runs `stringy <args>`, which must succeed, and returns its JSON rows and stderr.
fn run(args: &[&str]) -> (Vec<Value>, String) {
    let output = stringy().args(args).output().expect("stringy should run");
    assert!(
        output.status.success(),
        "stringy should succeed for {args:?}"
    );
    let rows = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("each output line should be JSON"))
        .collect();
    (rows, String::from_utf8_lossy(&output.stderr).into_owned())
}

fn json_rows(args: &[&str]) -> Vec<Value> {
    run(args).0
}

fn has_tag(row: &Value, tag: &str) -> bool {
    row["tags"]
        .as_array()
        .is_some_and(|tags| tags.iter().any(|t| t == tag))
}

fn is_from_debug_info(row: &Value) -> bool {
    row["source"] == "DebugInfo"
}

fn is_dwarf_row(row: &Value) -> bool {
    is_from_debug_info(row) || has_tag(row, "build-info") || has_tag(row, "debug-symbol")
}

fn rows_with_text<'a>(rows: &'a [Value], text: &str) -> Vec<&'a Value> {
    rows.iter().filter(|row| row["text"] == text).collect()
}

/// An absolute path that is a build fact: the build directory or a unit's
/// main source file. The reader's unit tests pin each kind by exact text.
fn is_absolute_build_path(row: &Value) -> bool {
    let text = row["text"].as_str().unwrap_or_default();
    has_tag(row, "build-info") && has_tag(row, "filepath") && text.starts_with('/')
}

#[test]
fn test_elf_debug_info_reaches_default_json_output() {
    for fixture in [ELF, ELF_ARM64] {
        let (rows, stderr) = run(&[fixture, "--json"]);

        assert!(
            rows.iter()
                .any(|row| is_from_debug_info(row) && row["section"] == ".debug_info"),
            "{fixture}"
        );
        let source = rows_with_text(&rows, MAIN_SOURCE);
        assert_eq!(source.len(), 1, "{fixture}");
        assert!(
            has_tag(source[0], "build-info") && has_tag(source[0], "filepath"),
            "{fixture}"
        );
        assert_ne!(
            source[0]["offset"], 0,
            "{fixture}: the copy scanned from .rodata must keep its offset"
        );
        assert!(!stderr.contains("Warning:"), "{fixture}: {stderr}");
    }
}

#[test]
fn test_a_name_in_both_debug_info_and_the_export_table_is_one_row() {
    let rows = json_rows(&[ELF, "--json"]);

    let main = rows_with_text(&rows, "main");

    assert_eq!(main.len(), 1);
    assert!(has_tag(main[0], "debug-symbol") && has_tag(main[0], "Export"));
}

#[test]
fn test_top_rows_hold_the_build_facts_and_few_symbol_names() {
    let rows = json_rows(&[ELF, "--top", "50", "--json"]);

    assert!(rows.iter().any(|row| {
        has_tag(row, "build-info")
            && row["text"]
                .as_str()
                .is_some_and(|text| text.starts_with("clang version"))
    }));
    assert!(rows.iter().any(is_absolute_build_path));
    assert!(rows_with_text(&rows, MAIN_SOURCE).len() == 1);
    let symbol_names = rows
        .iter()
        .filter(|row| has_tag(row, "debug-symbol"))
        .count();
    assert!(
        symbol_names < 5,
        "{symbol_names} of 50 top rows are symbol names"
    );
    assert!(
        rows_with_text(&rows, DATA_STRING).len() == 1,
        "a data-section URL must stay in the top rows"
    );
}

#[test]
fn test_skip_dwarf_removes_every_debug_info_row_and_warning() {
    let (rows, stderr) = run(&[ELF, "--json", "--skip-dwarf"]);

    assert!(!rows.is_empty());
    assert!(!rows.iter().any(is_dwarf_row));
    assert!(!stderr.contains("Warning:"), "{stderr}");
}

#[test]
fn test_formats_without_dwarf_support_produce_no_debug_info_rows() {
    for fixture in NO_DWARF_FIXTURES {
        let (rows, stderr) = run(&[fixture, "--json"]);

        assert!(!rows.is_empty(), "{fixture}");
        assert!(!rows.iter().any(is_dwarf_row), "{fixture}");
        assert!(!stderr.contains("Warning:"), "{fixture}: {stderr}");
    }
}

#[test]
fn test_only_tags_and_no_tags_filter_on_the_new_tags() {
    let symbols = json_rows(&[ELF, "--json", "--only-tags", "debug-symbol"]);
    assert!(symbols.iter().all(|row| has_tag(row, "debug-symbol")));
    assert_eq!(rows_with_text(&symbols, "main").len(), 1);

    let build_facts = json_rows(&[ELF, "--json", "--only-tags", "build-info"]);
    assert!(build_facts.iter().all(|row| has_tag(row, "build-info")));
    assert_eq!(rows_with_text(&build_facts, MAIN_SOURCE).len(), 1);

    let paths = json_rows(&[ELF, "--json", "--only-tags", "filepath"]);
    assert_eq!(rows_with_text(&paths, MAIN_SOURCE).len(), 1);
    assert!(paths.iter().any(is_absolute_build_path));

    let without_symbols = json_rows(&[ELF, "--json", "--no-tags", "debug-symbol"]);
    assert!(
        !without_symbols
            .iter()
            .any(|row| has_tag(row, "debug-symbol"))
    );
    assert_eq!(rows_with_text(&without_symbols, MAIN_SOURCE).len(), 1);
}

#[test]
fn test_raw_mode_lists_debug_info_rows_untagged_and_unscored() {
    let rows = json_rows(&[ELF, "--raw", "--json"]);

    let row = rows
        .iter()
        .find(|row| is_from_debug_info(row))
        .expect("raw output should include a debug info row");

    assert_eq!(row["score"], 0);
    assert_eq!(row["tags"].as_array().map(Vec::len), Some(0));
}

/// A copy of the ELF fixture with the middle third of `.debug_info` overwritten.
fn damaged_elf() -> tempfile::NamedTempFile {
    let mut data = std::fs::read(ELF).expect("fixture must exist");
    let (start, size) = {
        let elf = Elf::parse(&data).expect("fixture must parse");
        let info = elf
            .section_headers
            .iter()
            .find(|header| elf.shdr_strtab.get_at(header.sh_name) == Some(".debug_info"))
            .expect("fixture must have .debug_info");
        (info.sh_offset as usize, info.sh_size as usize)
    };
    // Overwritten in place: cutting the file instead would lose the section
    // table, and the input would no longer be read as ELF at all.
    data[start + size / 3..start + 2 * size / 3].fill(0xff);
    let file = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(file.path(), &data).expect("write damaged fixture");
    file
}

#[test]
fn test_damaged_debug_info_warns_once_and_keeps_other_strings() {
    let file = damaged_elf();

    let (rows, stderr) = run(&[file.path().to_str().expect("UTF-8 temp path"), "--json"]);

    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|l| l.starts_with("Warning:"))
        .collect();
    assert_eq!(warnings.len(), 1, "{stderr}");
    assert!(
        warnings[0].contains("malformed DWARF debug info"),
        "{stderr}"
    );
    assert_eq!(rows_with_text(&rows, DATA_STRING).len(), 1);
    assert!(
        rows.iter().any(is_from_debug_info),
        "rows read before the damage are kept"
    );
}

/// One megabyte, the smallest `--max-dwarf-size`, holds part of the fixture.
#[test]
fn test_max_dwarf_size_below_what_the_file_needs_warns_once_and_keeps_rows() {
    let unlimited = json_rows(&[ELF, "--json"]);
    let (limited, stderr) = run(&[ELF, "--json", "--max-dwarf-size", "1"]);

    let count = |rows: &[Value]| rows.iter().filter(|row| is_from_debug_info(row)).count();
    assert_eq!(stderr.matches("Warning:").count(), 1, "{stderr}");
    assert!(stderr.contains("--max-dwarf-size"), "{stderr}");
    assert!(count(&limited) > 0);
    assert!(count(&limited) < count(&unlimited));
}

#[test]
fn test_a_limit_below_the_debug_info_size_keeps_only_the_rows_read_before_it() {
    let data = std::fs::read(ELF).expect("fixture must exist");
    let container = ElfParser::new().parse(&data).expect("fixture must parse");
    let debug_info_rows = |config: ExtractionConfig| {
        BasicExtractor::new()
            .extract(&data, &container, &config)
            .expect("extraction should succeed")
            .iter()
            .filter(|s| s.source == StringSource::DebugInfo)
            .count()
    };

    let unlimited = debug_info_rows(ExtractionConfig::default());
    let limited = debug_info_rows(ExtractionConfig::default().with_max_dwarf_bytes(64 * 1024));

    assert!(limited > 0);
    assert!(
        limited < unlimited,
        "{limited} rows under the limit, {unlimited} without"
    );
}

#[test]
fn test_skip_dwarf_reads_no_debug_info_even_when_it_is_damaged() {
    let file = damaged_elf();
    let path = file.path().to_str().expect("UTF-8 temp path");

    let (rows, stderr) = run(&[path, "--json", "--skip-dwarf"]);

    assert!(!stderr.contains("Warning:"), "{stderr}");
    assert!(!rows.iter().any(is_dwarf_row));
}

/// `--min-len` is applied again by the pipeline filter, so the extraction
/// stage is checked through the library.
#[test]
fn test_min_length_applies_to_debug_info_rows_at_extraction() {
    let data = std::fs::read(ELF).expect("fixture must exist");
    let container = ElfParser::new().parse(&data).expect("fixture must parse");

    let strings = BasicExtractor::new()
        .extract(
            &data,
            &container,
            &ExtractionConfig::default().with_min_length(8),
        )
        .expect("extraction should succeed");

    let mut from_debug_info = strings
        .iter()
        .filter(|s| s.source == StringSource::DebugInfo);
    assert!(from_debug_info.clone().count() > 0);
    assert!(from_debug_info.all(|s| s.text.len() >= 8));
}
