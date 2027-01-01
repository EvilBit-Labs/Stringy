//! Tests for the DWARF reader. The ELF fixtures carry DWARF 4 from the C
//! runtime, `tests/fixtures/test_binary.c`, and two toolchain runtimes.

use std::collections::HashSet;

use super::*;
use crate::types::{StringSource, Tag};

const NO_LIMIT: usize = usize::MAX;
const SMALL_LIMIT: usize = 64 * 1024;

fn read_fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
}

fn tags_of<'a>(rows: &'a DwarfStrings, text: &str) -> Vec<&'a [Tag]> {
    rows.strings
        .iter()
        .filter(|s| s.text == text)
        .map(|s| s.tags.as_slice())
        .collect()
}

/// Reads the x86-64 fixture after `change` has edited its section map.
fn read_changed(change: impl FnOnce(&mut Sections<'_>), budget: usize) -> DwarfStrings {
    let data = read_fixture("test_binary_elf");
    let (mut sections, endian) = debug_sections(&data).expect("fixture has debug info");
    change(&mut sections);
    read_sections(&sections, endian, budget)
}

#[test]
fn test_extract_dwarf_strings_reads_both_elf_fixtures_without_damage() {
    for name in ["test_binary_elf", "test_binary_elf_arm64"] {
        let rows = extract_dwarf_strings(&read_fixture(name), NO_LIMIT);

        assert_eq!(rows.stopped, None, "{name}");
        assert_eq!(tags_of(&rows, "main"), [[Tag::DebugSymbol]], "{name}");
        assert_eq!(
            tags_of(&rows, "tests/fixtures/test_binary.c"),
            [[Tag::BuildInfo, Tag::FilePath]],
            "{name}"
        );
        assert!(
            rows.strings
                .iter()
                .any(|s| s.text.starts_with("clang version") && s.tags == [Tag::BuildInfo]),
            "{name}"
        );
        assert!(rows.strings.iter().all(|s| {
            s.source == StringSource::DebugInfo && s.section.as_deref() == Some(".debug_info")
        }));
    }
}

#[test]
fn test_extract_dwarf_strings_unit_name_that_is_not_a_path_has_no_filepath_tag() {
    let rows = extract_dwarf_strings(&read_fixture("test_binary_elf"), NO_LIMIT);

    for name in ["ubsan_rt", "compiler_rt"] {
        assert_eq!(tags_of(&rows, name), [[Tag::BuildInfo]], "{name}");
    }
}

#[test]
fn test_extract_dwarf_strings_emits_no_empty_or_repeated_rows() {
    let rows = extract_dwarf_strings(&read_fixture("test_binary_elf"), NO_LIMIT);

    let mut seen = HashSet::new();
    for row in &rows.strings {
        assert!(!row.text.is_empty());
        assert!(seen.insert(row.text.as_str()), "repeated: {}", row.text);
    }
}

#[test]
fn test_extract_dwarf_strings_returns_nothing_without_elf_debug_info() {
    for name in [
        "test_binary_macho",
        "test_binary_pe.exe",
        "test_unknown.bin",
    ] {
        let rows = extract_dwarf_strings(&read_fixture(name), NO_LIMIT);

        assert!(rows.strings.is_empty(), "{name}");
        assert_eq!(rows.stopped, None, "{name}");
    }
}

#[test]
fn test_read_sections_returns_nothing_for_an_empty_section_map() {
    let rows = read_sections(&Sections::new(), RunTimeEndian::Little, NO_LIMIT);

    assert!(rows.strings.is_empty());
    assert_eq!(rows.stopped, None);
}

#[test]
fn test_read_sections_keeps_rows_and_reports_budget_when_the_limit_is_reached() {
    let all = read_changed(|_| {}, NO_LIMIT);
    let limited = read_changed(|_| {}, SMALL_LIMIT);

    assert_eq!(limited.stopped, Some(StopReason::Budget));
    assert!(!limited.strings.is_empty());
    assert!(limited.strings.len() < all.strings.len());
}

#[test]
fn test_read_sections_keeps_rows_and_reports_damage_for_truncated_debug_info() {
    let rows = read_changed(
        |sections| {
            let info = sections[".debug_info"];
            sections.insert(".debug_info", &info[..info.len() / 2]);
        },
        NO_LIMIT,
    );

    assert_eq!(rows.stopped, Some(StopReason::Damage));
    assert!(!rows.strings.is_empty());
}

#[test]
fn test_read_sections_reports_damage_for_garbage_abbreviations() {
    let rows = read_changed(
        |sections| {
            sections.insert(".debug_abbrev", &[0xff; 4096]);
        },
        NO_LIMIT,
    );

    assert_eq!(rows.stopped, Some(StopReason::Damage));
}

#[test]
fn test_read_sections_reports_damage_when_the_string_section_is_missing() {
    let rows = read_changed(
        |sections| {
            sections.remove(".debug_str");
        },
        NO_LIMIT,
    );

    assert_eq!(rows.stopped, Some(StopReason::Damage));
}

// Abbreviation declarations used by the synthetic units below.
const ROOT_WITH_CHILDREN: [u8; 5] = [1, 0x11, 1, 0, 0]; // 1: compile unit, no attributes
const NAMED_VARIABLE: [u8; 7] = [2, 0x34, 0, 0x03, 0x0e, 0, 0]; // 2: variable, name (strp)
const EXTERNAL_FLAG: [u8; 2] = [0x3f, 0x19]; // external, flag_present: no bytes in the entry

/// Reads one DWARF 4 unit made of `entries`, under the small limit.
fn stop_reason_for(abbrev: &[u8], entries: &[u8], other: (&str, &[u8])) -> Option<StopReason> {
    let mut body = vec![4, 0, 0, 0, 0, 0, 8]; // version, abbreviation offset, address size
    body.extend(entries);
    let mut info = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
    info.extend(body);
    let sections = Sections::from([(".debug_abbrev", abbrev), (".debug_info", &info), other]);
    read_sections(&sections, RunTimeEndian::Little, SMALL_LIMIT).stopped
}

#[test]
fn test_read_sections_charges_every_resolved_string_to_the_budget() {
    // 1000 variables name one 4 KiB string; the unit itself is about 5 KiB.
    let abbrev = [&ROOT_WITH_CHILDREN[..], &NAMED_VARIABLE, &[0]].concat();
    let entries = [&[1][..], &[2, 0, 0, 0, 0].repeat(1000), &[0]].concat();
    let mut name = vec![b'n'; 4096];
    name.push(0);

    let stopped = stop_reason_for(&abbrev, &entries, (".debug_str", &name));

    assert_eq!(stopped, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_charges_the_abbreviation_table_to_the_budget() {
    // One declaration with 40,000 attributes: an 80 KiB table for a two-byte unit.
    let abbrev = [&[1, 0x11, 0][..], &EXTERNAL_FLAG.repeat(40_000), &[0, 0, 0]].concat();

    let stopped = stop_reason_for(&abbrev, &[1, 0], (".debug_str", &[]));

    assert_eq!(stopped, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_charges_the_attributes_of_each_entry_to_the_budget() {
    // 1000 one-byte entries, each declaring 200 attributes that take no bytes.
    let many_flags = [&[2, 0x24, 0][..], &EXTERNAL_FLAG.repeat(200), &[0, 0]].concat();
    let abbrev = [&ROOT_WITH_CHILDREN[..], &many_flags, &[0]].concat();
    let entries = [&[1][..], &[2].repeat(1000), &[0]].concat();

    let stopped = stop_reason_for(&abbrev, &entries, (".debug_str", &[]));

    assert_eq!(stopped, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_charges_the_length_of_each_unit_to_the_budget() {
    // 100,000 one-byte entries with no attributes and no strings.
    let abbrev = [&ROOT_WITH_CHILDREN[..], &[2, 0x24, 0, 0, 0], &[0]].concat();
    let entries = [&[1][..], &[2].repeat(100_000), &[0]].concat();

    let stopped = stop_reason_for(&abbrev, &entries, (".debug_str", &[]));

    assert_eq!(stopped, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_charges_the_line_table_header_to_the_budget() {
    // The unit names a DWARF 4 line table whose header lists 20,000 include
    // directories (80 KiB) and no files, so no row is emitted for it.
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0]; // compile unit: stmt_list (sec_offset)
    let mut fields = vec![1, 1, 1, 0, 1, 1]; // instruction and line settings, opcode base 1
    fields.extend(b"dir\0".repeat(20_000));
    fields.extend([0, 0]); // end of directories, end of files
    let mut header = vec![4, 0]; // version
    header.extend(u32::try_from(fields.len()).unwrap().to_le_bytes());
    header.extend(fields);
    let mut line = u32::try_from(header.len()).unwrap().to_le_bytes().to_vec();
    line.extend(header);

    let stopped = stop_reason_for(&abbrev, &[1, 0, 0, 0, 0], (".debug_line", &line));

    assert_eq!(stopped, Some(StopReason::Budget));
}

#[test]
fn test_stop_reason_warning_names_the_cause_and_the_flag_that_raises_the_limit() {
    let budget = StopReason::Budget.warning();
    let damage = StopReason::Damage.warning();

    assert!(budget.starts_with("Warning: DWARF debug info") && budget.contains("--max-dwarf-size"));
    assert!(damage.starts_with("Warning: malformed DWARF debug info"));
    assert!(!damage.contains("--max-dwarf-size"));
}
