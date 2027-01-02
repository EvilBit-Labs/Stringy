//! Tests for the DWARF reader. The ELF fixtures carry DWARF 4 from the C
//! runtime, `tests/fixtures/test_binary.c`, and two toolchain runtimes.

use std::collections::HashSet;

use super::*;
use crate::types::{StringSource, Tag};

pub(super) const NO_LIMIT: usize = usize::MAX;
pub(super) const SMALL_LIMIT: usize = 64 * 1024;

pub(super) fn read_fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
}

pub(super) fn tags_of<'a>(rows: &'a DwarfStrings, text: &str) -> Vec<&'a [Tag]> {
    rows.strings
        .iter()
        .filter(|s| s.text == text)
        .map(|s| s.tags.as_slice())
        .collect()
}

/// Reads the x86-64 fixture after `change` has edited its section map.
fn read_changed(change: impl FnOnce(&mut Sections<'_>), budget: usize) -> DwarfStrings {
    let data = read_fixture("test_binary_elf");
    let (mut sections, endian, _) = debug_sections(&data).expect("fixture has debug info");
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

/// Reads DWARF 4 units, each given as its entry bytes.
pub(super) fn read_units(
    abbrev: &[u8],
    units: &[&[u8]],
    other: (&str, &[u8]),
    budget: usize,
) -> DwarfStrings {
    let mut info = Vec::new();
    for entries in units {
        let mut body = vec![4, 0, 0, 0, 0, 0, 8]; // version, abbreviation offset, address size
        body.extend(*entries);
        info.extend(u32::try_from(body.len()).unwrap().to_le_bytes());
        info.extend(body);
    }
    let sections = Sections::from([(".debug_abbrev", abbrev), (".debug_info", &info), other]);
    read_sections(&sections, RunTimeEndian::Little, budget)
}

/// A `.debug_line` section holding one line table whose header, after its
/// length, is `fields`.
pub(super) fn line_table(version: u16, fields: &[u8]) -> Vec<u8> {
    let mut header = version.to_le_bytes().to_vec();
    if version >= 5 {
        header.extend([8, 0]); // address size, segment selector size
    }
    header.extend(u32::try_from(fields.len()).unwrap().to_le_bytes());
    header.extend(fields);
    let mut line = u32::try_from(header.len()).unwrap().to_le_bytes().to_vec();
    line.extend(header);
    line
}

/// Reads one unit made of `entries`, under the small limit.
pub(super) fn stop_reason_for(
    abbrev: &[u8],
    entries: &[u8],
    other: (&str, &[u8]),
) -> Option<StopReason> {
    read_units(abbrev, &[entries], other, SMALL_LIMIT).stopped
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
fn test_read_sections_charges_a_shared_abbreviation_table_to_every_unit() {
    // Declaration 1 is what the units use; declaration 2 only makes the table
    // 20,000 bytes, which fits the limit once but not for each of ten units.
    let padding = [&[2, 0x24, 0][..], &EXTERNAL_FLAG.repeat(10_000), &[0, 0]].concat();
    let abbrev = [&[1, 0x11, 0, 0, 0][..], &padding, &[0]].concat();

    let unit: &[u8] = &[1];

    let rows = read_units(&abbrev, &[unit; 10], (".debug_str", &[]), SMALL_LIMIT);

    assert_eq!(rows.stopped, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_charges_the_memory_an_abbreviation_table_needs() {
    // Declaration 2 is never used: 10,000 attributes in 20,000 bytes, which
    // fits the limit as file bytes but not as the table gimli builds from it.
    let padding = [&[2, 0x24, 0][..], &EXTERNAL_FLAG.repeat(10_000), &[0, 0]].concat();
    let abbrev = [&[1, 0x11, 0, 0, 0][..], &padding, &[0]].concat();

    let rows = read_units(&abbrev, &[&[1]], (".debug_str", &[]), SMALL_LIMIT);

    assert_eq!(rows.stopped, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_charges_each_new_row_to_the_budget() {
    // 1000 variables with distinct four-byte inline names: a unit of about
    // 6 KiB whose rows take far more memory than that.
    let variable = [2, 0x34, 0, 0x03, 0x08, 0, 0];
    let abbrev = [&ROOT_WITH_CHILDREN[..], &variable, &[0]].concat();
    let mut entries = vec![1];
    for i in 0..1000 {
        entries.push(2);
        entries.extend(format!("{i:04}\0").bytes());
    }
    entries.push(0);

    let stopped = stop_reason_for(&abbrev, &entries, (".debug_str", &[]));

    assert_eq!(stopped, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_charges_a_directory_each_time_a_file_is_joined_to_it() {
    // A DWARF 4 table of about 8 KiB: one 1000-byte directory and 1000 files in it.
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0]; // compile unit: line table
    let mut fields = vec![1, 1, 1, 0, 1, 1];
    fields.extend([b'd'; 1000]);
    fields.extend([0, 0]);
    for i in 0..1000 {
        fields.extend(format!("{i:04}\0").bytes());
        fields.extend([1, 0, 0]);
    }
    fields.push(0);
    let line = line_table(4, &fields);

    // The rows cost about 1.2 MB and the joins another 1 MB, so this limit
    // holds the rows and only the charge for each join can pass it.
    let unit: &[u8] = &[1, 0, 0, 0, 0];
    let rows = read_units(&abbrev, &[unit], (".debug_line", &line), 1_800_000);

    assert_eq!(rows.stopped, Some(StopReason::Budget));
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
fn test_read_sections_charges_the_directories_of_a_line_table_to_the_budget() {
    // The unit names a DWARF 4 line table that lists 20,000 include
    // directories and no files, so no row is emitted for it. The header is
    // 40 KB, under the limit, so only the charge per directory can stop it.
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0]; // compile unit: stmt_list (sec_offset)
    let mut fields = vec![1, 1, 1, 0, 1, 1]; // instruction and line settings, opcode base 1
    fields.extend(b"d\0".repeat(20_000));
    fields.extend([0, 0]); // end of directories, end of files
    let line = line_table(4, &fields);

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

#[test]
fn test_read_sections_tags_each_kind_of_row_and_reads_past_a_damaged_unit() {
    // 1: compile unit with producer, name and build directory as inline strings.
    let mut abbrev = vec![1, 0x11, 1, 0x25, 0x08, 0x03, 0x08, 0x1b, 0x08, 0, 0];
    // 2-5: structure, class, union, enumeration. 6: function. 7: variable.
    // 8: base type, which is not reported. Each has an inline name; the
    // function also has a linkage name, which is not reported.
    for (code, tag) in [
        (2, 0x13),
        (3, 0x02),
        (4, 0x17),
        (5, 0x04),
        (6, 0x2e),
        (7, 0x34),
        (8, 0x24),
    ] {
        abbrev.extend([code, tag, 0, 0x03, 0x08]);
        if code == 6 {
            abbrev.extend([0x6e, 0x08]);
        }
        abbrev.extend([0, 0]);
    }
    abbrev.push(0);
    let damaged = [9]; // an abbreviation code the table does not declare
    let good = b"\x01cc 1.0\0src/a.c\0/build\0\x02Widget\0\x03Gadget\0\x04Either\0\x05Color\0\
                 \x06run\0_Z3runv\0\x07count\0\x07 \0\x08int\0\0";

    let rows = read_units(&abbrev, &[&damaged, good], (".debug_str", &[]), NO_LIMIT);

    assert_eq!(rows.stopped, Some(StopReason::Damage));
    assert_eq!(tags_of(&rows, "cc 1.0"), [[Tag::BuildInfo]]);
    for path in ["src/a.c", "/build"] {
        assert_eq!(
            tags_of(&rows, path),
            [[Tag::BuildInfo, Tag::FilePath]],
            "{path}"
        );
    }
    for name in ["Widget", "Gadget", "Either", "Color", "run", "count"] {
        assert_eq!(tags_of(&rows, name), [[Tag::DebugSymbol]], "{name}");
    }
    assert_eq!(
        rows.strings.len(),
        9,
        "the base type and the blank name are not rows"
    );
}

#[test]
fn test_extract_dwarf_strings_joins_a_source_file_to_its_directory() {
    let rows = extract_dwarf_strings(&read_fixture("test_binary_elf"), NO_LIMIT);

    assert!(rows.strings.iter().any(|s| {
        s.text.starts_with('/')
            && s.text.ends_with("/compiler_rt/absvdi2.zig")
            && s.tags == [Tag::FilePath]
    }));
}

/// File offset of the 64-bit section header named `name`.
pub(super) fn section_header_at(data: &[u8], name: &str) -> usize {
    let elf = Elf::parse(data).expect("ELF must parse");
    let index = elf
        .section_headers
        .iter()
        .position(|header| elf.shdr_strtab.get_at(header.sh_name) == Some(name))
        .expect("section must exist");
    elf.header.e_shoff as usize + index * usize::from(elf.header.e_shentsize)
}

#[test]
fn test_extract_dwarf_strings_skips_relocatable_objects_and_compressed_debug_sections() {
    let data = read_fixture("test_binary_elf");
    // sh_flags is 8 bytes into a 64-bit section header.
    let flags_at = section_header_at(&data, DEBUG_INFO) + 8;
    let mut relocatable = data.clone();
    relocatable[16..18].copy_from_slice(&ET_REL.to_le_bytes()); // e_type
    let mut compressed = data.clone();
    compressed[flags_at..flags_at + 8].copy_from_slice(&u64::from(SHF_COMPRESSED).to_le_bytes());
    // A compressed section the reader depends on, beside plain `.debug_info`.
    let flags_at = section_header_at(&data, ".debug_str") + 8;
    // Legacy GNU compression renames a section `.zdebug_*`, and only the
    // sections it shrinks, so plain and renamed sections sit side by side.
    let mut gnu_compressed = data.clone();
    let name_at = gnu_compressed
        .windows(14)
        .rposition(|name| name == b".debug_abbrev\0")
        .expect("section name must exist");
    gnu_compressed[name_at..name_at + 13].copy_from_slice(b".zdebug_abbre");
    let mut compressed_strings = data;
    compressed_strings[flags_at..flags_at + 8]
        .copy_from_slice(&u64::from(SHF_COMPRESSED).to_le_bytes());

    let cases = [
        ("relocatable", relocatable),
        ("compressed", compressed),
        ("compressed strings", compressed_strings),
        ("GNU compressed", gnu_compressed),
    ];
    for (case, data) in cases {
        let rows = extract_dwarf_strings(&data, NO_LIMIT);

        assert!(rows.strings.is_empty(), "{case}");
        assert_eq!(rows.stopped, None, "{case}");
    }
}
