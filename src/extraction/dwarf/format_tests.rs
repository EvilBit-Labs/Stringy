//! Tests on hand-built DWARF: the versions and forms the fixtures do not
//! carry, and input built to make the reader work without paying for it.

use super::tests::{
    NO_LIMIT, line_table, read_fixture, read_units, section_header_at, stop_reason_for, tags_of,
};
use super::*;

/// A 64-bit ELF executable holding `sections`, in either byte order.
fn elf(sections: &[(&str, &[u8])], is_big_endian: bool) -> Vec<u8> {
    let u16_bytes = |v: u16| {
        if is_big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let u32_bytes = |v: u32| {
        if is_big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let u64_bytes = |v: usize| {
        let v = u64::try_from(v).unwrap();
        if is_big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut names = vec![0];
    let mut body: Vec<u8> = Vec::new();
    let mut headers = vec![0u8; 64]; // the null section header
    let mut push = |name: &str, kind: u32, data: &[u8], names: &mut Vec<u8>| {
        headers.extend(u32_bytes(u32::try_from(names.len()).unwrap()));
        headers.extend(u32_bytes(kind));
        headers.extend([0; 16]); // flags, address
        headers.extend(u64_bytes(64 + body.len()));
        headers.extend(u64_bytes(data.len()));
        headers.extend([0; 24]); // link, info, alignment, entry size
        names.extend(name.bytes().chain([0]));
        body.extend(data);
    };
    for (name, data) in sections {
        push(name, 1, data, &mut names); // SHT_PROGBITS
    }
    let mut table = names.clone();
    table.extend(b".shstrtab\0");
    push(".shstrtab", 3, &table, &mut names); // SHT_STRTAB
    let count = u16::try_from(sections.len() + 2).unwrap();

    let class_and_order = [2, if is_big_endian { 2 } else { 1 }, 1];
    let mut file = b"\x7fELF".to_vec();
    file.extend(class_and_order);
    file.extend([0; 9]);
    file.extend(u16_bytes(2)); // ET_EXEC
    file.extend(u16_bytes(62)); // EM_X86_64
    file.extend(u32_bytes(1));
    file.extend([0; 16]); // entry, program header offset
    file.extend(u64_bytes(64 + body.len())); // section header offset
    file.extend([0; 4]); // flags
    for field in [64, 56, 0, 64, count, count - 1] {
        file.extend(u16_bytes(field));
    }
    file.extend(body);
    file.extend(headers);
    file
}

#[test]
fn test_read_sections_reads_dwarf_5_forms_and_merges_the_tags_of_one_text() {
    // 1: compile unit with an indexed name, the offsets base it needs (after
    // the name), a line table, and a constant kept in the abbreviation table.
    // 2: function with an inline name and a second such constant. The table
    // has no closing zero, so a scan that takes a constant for an attribute
    // runs off its end.
    let abbrev = [
        1, 0x11, 1, 0x03, 0x25, 0x72, 0x17, 0x10, 0x17, 0x13, 0x21, 12, 0, 0, //
        2, 0x2e, 0, 0x03, 0x08, 0x3a, 0x21, 1, 0, 0,
    ];
    let mut body = vec![5, 0, 1, 8, 0, 0, 0, 0]; // version, compile unit, address size, table
    body.extend([1, 0, 12, 0, 0, 0, 0, 0, 0, 0]); // name index 0, offsets base 12, line table 0
    body.extend(b"\x02run\0\0");
    let mut info = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
    info.extend(body);
    // Length, version, padding, then an offset the default base would pick, then offset 0.
    let offsets = [12, 0, 0, 0, 5, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0];
    let mut fields = vec![1, 1, 1, 0, 1, 1]; // instruction and line settings, opcode base 1
    fields.extend([1, 1, 0x1f, 2]); // directories: path as line_strp; two of them
    fields.extend([0, 0, 0, 0, 7, 0, 0, 0]);
    fields.extend([2, 1, 0x1f, 2, 0x0f, 2]); // files: path, directory index (udata); two
    fields.extend([15, 0, 0, 0, 0, 22, 0, 0, 0, 1]);
    let line = line_table(5, &fields);
    let sections = Sections::from([
        (".debug_abbrev", &abbrev[..]),
        (".debug_info", &info),
        (".debug_str", b"main.c\0"),
        (".debug_str_offsets", &offsets),
        (".debug_line", &line),
        (".debug_line_str", b"/build\0include\0main.c\0util.h\0"),
    ]);

    let rows = read_sections(&sections, RunTimeEndian::Little, NO_LIMIT);

    assert_eq!(rows.stopped, None);
    // The unit name and a file in directory 0 are one text: one row, both tags.
    assert_eq!(tags_of(&rows, "main.c"), [[Tag::BuildInfo, Tag::FilePath]]);
    assert_eq!(tags_of(&rows, "include/util.h"), [[Tag::FilePath]]);
    assert_eq!(tags_of(&rows, "run"), [[Tag::DebugSymbol]]);
    assert_eq!(rows.strings.len(), 3);
}

#[test]
fn test_read_sections_reads_a_version_4_file_list() {
    let abbrev = [1, 0x11, 0, 0x03, 0x08, 0x10, 0x17, 0, 0, 0]; // name (inline), line table
    let mut fields = vec![1, 1, 1, 0, 1, 1];
    fields.extend(b"inc\0\0"); // one include directory
    fields.extend(b"/abs.h\0\x01\0\0C:/w.h\0\x01\0\0a:b.h\0\x01\0\0b.h\0\x01\0\0c.c\0\0\0\0\0");
    let line = line_table(4, &fields);
    let unit: &[u8] = b"\x01C:\\src\\c.c\0\0\0\0\0";

    let rows = read_units(&abbrev, &[unit], (".debug_line", &line), NO_LIMIT);

    assert_eq!(rows.stopped, None);
    let name = tags_of(&rows, "C:\\src\\c.c");
    assert_eq!(name, [[Tag::BuildInfo, Tag::FilePath]]);
    for path in ["/abs.h", "C:/w.h", "inc/a:b.h", "inc/b.h", "c.c"] {
        assert_eq!(tags_of(&rows, path), [[Tag::FilePath]], "{path}");
    }
    assert_eq!(rows.strings.len(), 6);
}

#[test]
fn test_read_sections_reads_indexed_supplementary_and_vendor_fields_of_a_file_list() {
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0]; // compile unit: line table
    let mut fields = vec![1, 1, 1, 0, 1, 1]; // instruction and line settings
    // One directory, whose path is in a supplementary file (GNU_strp_alt).
    fields.extend([1, 1, 0xa1, 0x3e, 1, 9, 0, 0, 0]);
    // Two files: path as strx1, then a vendor field (0x2001) as a flag.
    fields.extend([2, 1, 0x25, 0x81, 0x40, 0x0c, 2, 0, 1, 1, 0]);
    let line = line_table(5, &fields);
    let offsets = [0, 0, 0, 0, 4, 0, 0, 0]; // a DWARF 4 unit has no offsets header
    let sections = Sections::from([
        (".debug_abbrev", &abbrev[..]),
        (
            ".debug_info",
            &[12, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1, 0, 0, 0, 0][..],
        ),
        (".debug_str", b"a.c\0b.h\0"),
        (".debug_str_offsets", &offsets),
        (".debug_line", &line),
    ]);

    let rows = read_sections(&sections, RunTimeEndian::Little, NO_LIMIT);

    assert_eq!(rows.stopped, None);
    assert_eq!(tags_of(&rows, "a.c"), [[Tag::FilePath]]);
    assert_eq!(tags_of(&rows, "b.h"), [[Tag::FilePath]]);
    assert_eq!(rows.strings.len(), 2);
}

#[test]
fn test_read_sections_reports_damage_for_a_directory_index_past_the_list_and_keeps_the_name() {
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0]; // compile unit: line table
    let line = line_table(4, b"\x01\x01\x01\0\x01\x01\0a.h\0\x02\0\0\0"); // no directories; a.h in directory 2

    let rows = read_units(
        &abbrev,
        &[&[1, 0, 0, 0, 0]],
        (".debug_line", &line),
        NO_LIMIT,
    );

    assert_eq!(rows.stopped, Some(StopReason::Damage));
    assert_eq!(tags_of(&rows, "a.h"), [[Tag::FilePath]]);
}

#[test]
fn test_read_sections_charges_a_line_table_string_that_no_file_uses() {
    // One 80,000-byte directory, with and without its terminator, and no
    // files: every unit that names the table scans all of it.
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0]; // compile unit: line table
    for end in [&[0, 0, 0][..], &[]] {
        let fields = [&[1, 1, 1, 0, 1, 1][..], &[b'd'; 80_000], end].concat();
        let line = line_table(4, &fields);

        let stopped = stop_reason_for(&abbrev, &[1, 0, 0, 0, 0], (".debug_line", &line));

        assert_eq!(stopped, Some(StopReason::Budget));
    }
}

#[test]
fn test_read_sections_accepts_an_abbreviation_table_without_its_closing_zero() {
    let abbrev = [1, 0x11, 0, 0x25, 0x08, 0, 0]; // compile unit: producer (inline)
    let unit: &[u8] = b"\x01cc 1.0\0";

    let rows = read_units(&abbrev, &[unit], (".debug_str", &[]), NO_LIMIT);

    assert_eq!(rows.stopped, None);
    assert_eq!(tags_of(&rows, "cc 1.0"), [[Tag::BuildInfo]]);
}

#[test]
fn test_read_sections_skips_a_string_kept_in_a_supplementary_file() {
    // The producer uses DW_FORM_GNU_strp_alt (0x1f21), which names a dwz file.
    let abbrev = [
        1, 0x11, 1, 0x25, 0xa1, 0x3e, 0, 0, //
        2, 0x2e, 0, 0x03, 0x08, 0, 0, 0,
    ];
    let unit: &[u8] = b"\x01\0\0\0\0\x02run\0\0";

    let rows = read_units(&abbrev, &[unit], (".debug_str", &[]), NO_LIMIT);

    assert_eq!(rows.stopped, None);
    assert_eq!(tags_of(&rows, "run"), [[Tag::DebugSymbol]]);
    assert_eq!(rows.strings.len(), 1);
}

#[test]
fn test_read_sections_reports_damage_for_an_unreadable_name_and_keeps_later_rows() {
    // The unit name points past the end of the string section.
    let abbrev = [
        1, 0x11, 1, 0x03, 0x0e, 0, 0, //
        2, 0x2e, 0, 0x03, 0x08, 0, 0, 0,
    ];
    let unit: &[u8] = b"\x01\xe7\x03\0\0\x02run\0\0";

    let rows = read_units(&abbrev, &[unit], (".debug_str", b"x\0"), NO_LIMIT);

    assert_eq!(rows.stopped, Some(StopReason::Damage));
    assert_eq!(tags_of(&rows, "run"), [[Tag::DebugSymbol]]);
}

#[test]
fn test_read_sections_reads_the_entries_of_a_unit_whose_line_table_is_damaged() {
    // The line table offset points past the end of the section.
    let abbrev = [
        1, 0x11, 1, 0x10, 0x17, 0, 0, //
        2, 0x2e, 0, 0x03, 0x08, 0, 0, 0,
    ];
    let unit: &[u8] = b"\x01\xff\xff\xff\x7f\x02run\0\0";

    let rows = read_units(&abbrev, &[unit], (".debug_line", &[]), NO_LIMIT);

    assert_eq!(rows.stopped, Some(StopReason::Damage));
    assert_eq!(tags_of(&rows, "run"), [[Tag::DebugSymbol]]);
}

#[test]
fn test_read_sections_charges_a_string_that_has_no_terminator() {
    let abbrev = [1, 0x11, 0, 0x25, 0x0e, 0, 0, 0]; // compile unit: producer (strp)
    let unit = [1, 0, 0, 0, 0];

    // A short one is damage; one longer than the limit stops the read there.
    let short = read_units(&abbrev, &[&unit], (".debug_str", b"cut"), NO_LIMIT);
    let long = stop_reason_for(&abbrev, &unit, (".debug_str", &[b'n'; 80_000]));

    assert_eq!(short.stopped, Some(StopReason::Damage));
    assert!(short.strings.is_empty());
    assert_eq!(long, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_looks_no_further_into_a_table_than_the_limit_allows() {
    // A sound 80,000-byte abbreviation table: under the small limit the scan
    // stops at the limit, and the stop is reported as the limit, not damage.
    let mut abbrev = vec![1, 0x11, 0];
    abbrev.extend([0x3f, 0x19].repeat(40_000));
    abbrev.extend([0, 0, 0]);

    let stopped = stop_reason_for(&abbrev, &[1], (".debug_str", &[]));

    assert_eq!(stopped, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_charges_an_abbreviation_table_that_never_ends() {
    // One declaration whose 80,000 bytes of attributes run to the end of the
    // section. Every unit that names the table would scan all of it again.
    let mut abbrev = vec![1, 0x11, 0];
    abbrev.extend([0x3f, 0x19].repeat(40_000));

    let stopped = stop_reason_for(&abbrev, &[1], (".debug_str", &[]));

    assert_eq!(stopped, Some(StopReason::Budget));
}

#[test]
fn test_read_sections_charges_each_entry_of_a_file_list_that_takes_no_bytes() {
    // A version 5 list that describes its entries with no fields and claims
    // a million of them: first as directories, then as files.
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0]; // compile unit: line table
    let count = [0xc0, 0x84, 0x3d];
    for before_count in [&[1, 1, 1, 0, 1, 1, 0][..], &[1, 1, 1, 0, 1, 1, 0, 0, 0]] {
        let line = line_table(5, &[before_count, &count].concat());

        let stopped = stop_reason_for(&abbrev, &[1, 0, 0, 0, 0], (".debug_line", &line));

        assert_eq!(stopped, Some(StopReason::Budget));
    }
}

#[test]
fn test_extract_dwarf_strings_reads_a_big_endian_file() {
    let abbrev = [1, 0x11, 0, 0x25, 0x0e, 0, 0, 0]; // compile unit: producer (strp)
    let info = [0, 0, 0, 12, 0, 4, 0, 0, 0, 0, 8, 1, 0, 0, 0, 3];
    let sections: [(&str, &[u8]); 3] = [
        (".debug_abbrev", &abbrev),
        (".debug_info", &info),
        (".debug_str", b"ab\0cc 1.0\0"),
    ];

    let rows = extract_dwarf_strings(&elf(&sections, true), NO_LIMIT);

    assert_eq!(rows.stopped, None);
    assert_eq!(tags_of(&rows, "cc 1.0"), [[Tag::BuildInfo]]);
}

#[test]
fn test_extract_dwarf_strings_reports_damage_for_a_section_the_file_does_not_hold() {
    let abbrev = [1, 0x11, 0, 0x25, 0x08, 0, 0, 0]; // compile unit: producer (inline)
    let info = [12, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1, b'c', b'c', 0, 0];
    let sections: [(&str, &[u8]); 3] = [
        (".debug_abbrev", &abbrev),
        (".debug_info", &info),
        (".debug_aranges", &[0; 4]),
    ];
    let whole = elf(&sections, false);
    // sh_offset is 24 bytes into a 64-bit section header and sh_size is 32.
    let mut oversized = whole.clone();
    let size_at = section_header_at(&whole, ".debug_aranges") + 32;
    oversized[size_at..size_at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut misplaced = whole.clone();
    let offset_at = section_header_at(&whole, DEBUG_INFO) + 24;
    misplaced[offset_at..offset_at + 8].copy_from_slice(&u64::MAX.to_le_bytes());

    let (whole, oversized, misplaced) = (
        extract_dwarf_strings(&whole, NO_LIMIT),
        extract_dwarf_strings(&oversized, NO_LIMIT),
        extract_dwarf_strings(&misplaced, NO_LIMIT),
    );

    assert_eq!(whole.stopped, None);
    assert_eq!(tags_of(&whole, "cc"), [[Tag::BuildInfo]]);
    assert_eq!(oversized.stopped, Some(StopReason::Damage));
    assert_eq!(tags_of(&oversized, "cc"), [[Tag::BuildInfo]]);
    assert_eq!(misplaced.stopped, Some(StopReason::Damage));
    assert!(misplaced.strings.is_empty());
}

#[test]
fn test_extract_dwarf_strings_reads_the_fixture_under_two_mebibytes() {
    // About 4,000 rows: their memory charge alone is most of one mebibyte.
    let rows = extract_dwarf_strings(&read_fixture("test_binary_elf"), 2 * 1024 * 1024);

    assert_eq!(rows.stopped, None);
}

#[test]
fn test_read_sections_reads_a_version_3_file_list() {
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0]; // compile unit: line table
    let unit: &[u8] = &[1, 0, 0, 0, 0];
    // Version 3 has no maximum-operations byte before the opcode base.
    let old = line_table(3, b"\x01\x01\0\x01\x01inc\0\0b.h\0\x01\0\0\0");

    let rows = read_units(&abbrev, &[unit], (".debug_line", &old), NO_LIMIT);

    assert_eq!(rows.stopped, None);
    assert_eq!(tags_of(&rows, "inc/b.h"), [[Tag::FilePath]]);
}

#[test]
fn test_read_sections_reads_inline_paths_and_md5_sums_in_version_5_and_rejects_version_6() {
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0];
    let mut fields = vec![1, 1, 1, 0, 1, 1];
    fields.extend([1, 1, 0x08, 1]); // directories: path (inline); one
    fields.extend(b"/b\0");
    fields.extend([3, 1, 0x08, 2, 0x0f, 5, 0x1e, 2]); // files: path, directory, MD5 (data16); two
    for name in [&b"a.c\0"[..], b"b.h\0"] {
        fields.extend(name);
        fields.push(0);
        fields.extend([0xaa; 16]);
    }
    let (line, unknown) = (line_table(5, &fields), line_table(6, &fields));
    let unit: &[u8] = &[1, 0, 0, 0, 0];

    let rows = read_units(&abbrev, &[unit], (".debug_line", &line), NO_LIMIT);
    let rejected = read_units(&abbrev, &[unit], (".debug_line", &unknown), NO_LIMIT);

    assert_eq!(rows.stopped, None);
    assert_eq!(tags_of(&rows, "a.c"), [[Tag::FilePath]]);
    assert_eq!(tags_of(&rows, "b.h"), [[Tag::FilePath]]);
    assert_eq!(rows.strings.len(), 2);
    assert_eq!(rejected.stopped, Some(StopReason::Damage));
    assert!(rejected.strings.is_empty());
}

#[test]
fn test_read_sections_reads_a_line_table_that_many_units_name_once() {
    // Type units name their compile unit's line table. This one has a
    // 40,000-byte directory no file uses: it fits the limit once, not twice.
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0];
    let mut fields = vec![1, 1, 1, 0, 1, 1];
    fields.extend([b'd'; 40_000]);
    fields.extend(b"\0\0a.c\0\0\0\0\0");
    let line = line_table(4, &fields);
    let unit: &[u8] = &[1, 0, 0, 0, 0];

    let rows = read_units(&abbrev, &[unit; 3], (".debug_line", &line), 64 * 1024);

    assert_eq!(rows.stopped, None);
    assert_eq!(tags_of(&rows, "a.c"), [[Tag::FilePath]]);
}

#[test]
fn test_read_sections_reports_damage_for_a_name_that_is_not_a_string() {
    // 2: function whose name is a one-byte constant. 3: variable, inline name.
    let abbrev = [
        1, 0x11, 1, 0, 0, //
        2, 0x2e, 0, 0x03, 0x0b, 0, 0, //
        3, 0x34, 0, 0x03, 0x08, 0, 0, 0,
    ];

    let rows = read_units(
        &abbrev,
        &[b"\x01\x02\x07\x03run\0\0"],
        (".debug_str", &[]),
        NO_LIMIT,
    );

    assert_eq!(rows.stopped, Some(StopReason::Damage));
    assert_eq!(tags_of(&rows, "run"), [[Tag::DebugSymbol]]);
}

#[test]
fn test_read_sections_reports_damage_not_the_limit_for_a_bad_number_in_a_long_table() {
    // The table is longer than the limit, but the scan fails on its first
    // number, an over-long LEB128, long before the limit cuts it.
    let abbrev = [&[0x80; 11][..], &[0; 80_000]].concat();

    let stopped = stop_reason_for(&abbrev, &[1], (".debug_str", &[]));

    assert_eq!(stopped, Some(StopReason::Damage));
}

#[test]
fn test_read_sections_reports_damage_for_a_line_table_reference_of_the_wrong_form() {
    let abbrev = [1, 0x11, 0, 0x10, 0x08, 0, 0, 0]; // compile unit: line table as a string

    let rows = read_units(&abbrev, &[b"\x01x\0"], (".debug_line", &[]), NO_LIMIT);

    assert_eq!(rows.stopped, Some(StopReason::Damage));
}

#[test]
fn test_read_sections_reports_damage_for_a_directory_index_that_is_not_a_number() {
    let abbrev = [1, 0x11, 0, 0x10, 0x17, 0, 0, 0];
    let mut fields = vec![1, 1, 1, 0, 1, 1];
    fields.extend([1, 1, 0x08, 1]); // directories: path (inline); one
    fields.extend(b"/b\0");
    fields.extend([2, 1, 0x08, 2, 0x08, 1]); // files: path, directory index as a string; one
    fields.extend(b"a.c\0x\0");
    let line = line_table(5, &fields);

    let rows = read_units(
        &abbrev,
        &[&[1, 0, 0, 0, 0]],
        (".debug_line", &line),
        NO_LIMIT,
    );

    assert_eq!(rows.stopped, Some(StopReason::Damage));
}
