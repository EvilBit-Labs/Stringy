//! End-to-end tests for the `referenced` flag in JSON output.

use assert_cmd::{Command, cargo_bin_cmd};
use goblin::mach::MachO;
use goblin::mach::load_command::CommandVariant;
use serde_json::Value;

const X86_64_FIXTURES: [&str; 3] = [
    "tests/fixtures/test_binary_elf",
    "tests/fixtures/test_binary_pe.exe",
    "tests/fixtures/test_binary_macho",
];
const ARM64_FIXTURES: [&str; 2] = [
    "tests/fixtures/test_binary_elf_arm64",
    "tests/fixtures/test_binary_macho_arm64",
];

/// Every fixture built from `test_binary.c`.
fn fixtures() -> impl Iterator<Item = &'static str> {
    X86_64_FIXTURES.into_iter().chain(ARM64_FIXTURES)
}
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

/// Whether the row's `referenced_by` array names `kind`.
fn has_kind(row: &Value, kind: &str) -> bool {
    row["referenced_by"]
        .as_array()
        .is_some_and(|kinds| kinds.iter().any(|k| k == kind))
}

#[test]
fn test_string_held_through_a_data_pointer_is_referenced_in_every_format() {
    for fixture in fixtures() {
        let rows = json_rows(&[fixture, "--json"]);

        let row = row_with_text(&rows, POINTED_AT, fixture);

        assert_eq!(row["referenced"], true, "{fixture}: {row}");
        assert!(has_kind(row, "relocation"), "{fixture}: {row}");
    }
}

/// Strings that code in `test_binary.c` passes straight to a function. No
/// relocation targets them: the instruction that loads the address is the
/// only evidence.
const CODE_ONLY_STRINGS: [&str; 3] = [CODE_ONLY, "Project: %s", "Helper called"];

fn assert_code_only_strings_are_referenced(fixture: &str) {
    let rows = json_rows(&[fixture, "--json"]);

    for text in CODE_ONLY_STRINGS {
        let row = row_with_text(&rows, text, fixture);

        assert_eq!(row["referenced"], true, "{fixture}: {row}");
        assert!(has_kind(row, "code"), "{fixture}: {row}");
    }
}

#[cfg(feature = "disasm-x86")]
#[test]
fn test_strings_addressed_only_by_x86_64_code_are_referenced_in_every_format() {
    for fixture in X86_64_FIXTURES {
        assert_code_only_strings_are_referenced(fixture);
    }
}

/// Holds with and without the `disasm-arm64` feature: the built-in matcher
/// takes over when the decoder is not compiled in.
#[test]
fn test_strings_addressed_only_by_arm64_code_are_referenced_in_every_format() {
    for fixture in ARM64_FIXTURES {
        assert_code_only_strings_are_referenced(fixture);
    }
}

/// Without the x86 decoder an x86-64 binary yields no code evidence, and
/// relocation evidence is unaffected.
#[cfg(not(feature = "disasm-x86"))]
#[test]
fn test_x86_64_rows_carry_no_code_evidence_without_the_decoder() {
    for fixture in X86_64_FIXTURES {
        let rows = json_rows(&[fixture, "--json"]);

        assert!(rows.iter().all(|row| !has_kind(row, "code")), "{fixture}");
        let code_only = row_with_text(&rows, CODE_ONLY, fixture);
        assert!(code_only.get("referenced").is_none(), "{fixture}");
        let pointed_at = row_with_text(&rows, POINTED_AT, fixture);
        assert!(has_kind(pointed_at, "relocation"), "{fixture}");
    }
}

/// A sweep also lands on tables and constants; the fragments scanned from
/// them are two or three characters long and must not be flagged.
#[test]
fn test_code_evidence_alone_never_flags_text_under_four_characters() {
    for fixture in fixtures() {
        let rows = json_rows(&[fixture, "--json"]);

        for row in rows.iter().filter(|row| !has_kind(row, "relocation")) {
            let text = row["text"].as_str().expect("rows carry text");
            if text.chars().count() < 4 {
                assert!(row.get("referenced").is_none(), "{fixture}: {row}");
            }
        }
    }
}

/// The sections whose strings a pointer or instruction targets in each fixture.
/// Code sections hold pointer targets too (functions, stubs), and the bytes
/// decoded there must not be flagged.
const STRING_SECTIONS: [&str; 5] = [
    ".rodata",
    ".rdata",
    "__TEXT,__cstring",
    "__TEXT,__const",
    "__DATA,__const",
];

#[test]
fn test_only_section_data_rows_from_string_sections_are_referenced() {
    for fixture in fixtures() {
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

const RELOCATION_WARNING: &str = "Warning: Mach-O relocation data is malformed or truncated";

fn stderr_of(path: &str) -> String {
    let assert = stringy().args([path, "--json"]).assert().success();
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}

#[test]
fn test_intact_relocation_data_produces_no_warning() {
    for fixture in fixtures() {
        let stderr = stderr_of(fixture);

        assert!(!stderr.contains("relocation data"), "{fixture}: {stderr}");
    }
}

#[test]
fn test_rebase_stream_outside_the_file_warns_and_still_succeeds() {
    let mut data = std::fs::read("tests/fixtures/test_binary_macho").expect("fixture must exist");
    let command = MachO::parse(&data, 0)
        .expect("fixture must parse")
        .load_commands
        .iter()
        .find(|lc| {
            matches!(
                lc.command,
                CommandVariant::DyldInfo(_) | CommandVariant::DyldInfoOnly(_)
            )
        })
        .expect("fixture must have dyld info")
        .offset;
    // rebase_off is 8 bytes into the dyld info command.
    data[command + 8..command + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    let file = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(file.path(), &data).expect("write patched fixture");

    let stderr = stderr_of(file.path().to_str().expect("UTF-8 temp path"));

    assert!(stderr.contains(RELOCATION_WARNING), "{stderr}");
    assert!(
        stderr.contains("LC_DYLD_INFO rebase stream at offset 0xffffffff"),
        "{stderr}"
    );
}

/// Byte offset of `sh_size` in a 64-bit ELF section header.
const ELF64_SH_SIZE_OFFSET: usize = 32;

/// The code sweep reads bytes an attacker controls. Two patches of each ELF
/// fixture, applied separately because a section whose header runs past the
/// file is not loaded and so is not swept: `.text` filled with bytes that are
/// not code, and `.text` stretched past the end of the file.
#[test]
fn test_garbage_or_oversized_code_section_still_analyzes() {
    for fixture in [
        "tests/fixtures/test_binary_elf",
        "tests/fixtures/test_binary_elf_arm64",
    ] {
        let data = std::fs::read(fixture).expect("fixture must exist");
        let elf = goblin::elf::Elf::parse(&data).expect("fixture must parse");
        let (index, text) = elf
            .section_headers
            .iter()
            .enumerate()
            .find(|(_, header)| elf.shdr_strtab.get_at(header.sh_name) == Some(".text"))
            .expect("fixture must have .text");
        let start = usize::try_from(text.sh_offset).expect("offset fits");
        let end = start + usize::try_from(text.sh_size).expect("size fits");
        let size_field = usize::try_from(elf.header.e_shoff).expect("offset fits")
            + index * usize::from(elf.header.e_shentsize)
            + ELF64_SH_SIZE_OFFSET;

        let mut garbage = data.clone();
        for (position, byte) in garbage[start..end].iter_mut().enumerate() {
            *byte = (position.wrapping_mul(2_654_435_761) >> 13) as u8;
        }
        let mut oversized = data.clone();
        oversized[size_field..size_field + 8].copy_from_slice(&(u64::MAX / 2).to_le_bytes());

        for patched in [garbage, oversized] {
            let file = tempfile::NamedTempFile::new().expect("temp file");
            std::fs::write(file.path(), &patched).expect("write patched fixture");

            let rows = json_rows(&[file.path().to_str().expect("UTF-8 temp path"), "--json"]);

            assert!(
                rows.iter().any(|row| row["section"] == ".rodata"),
                "{fixture}: still parsed as ELF, not scanned as an unknown blob"
            );
        }
    }
}

#[test]
fn test_raw_mode_never_carries_the_referenced_key() {
    for fixture in fixtures() {
        let rows = json_rows(&[fixture, "--raw", "--json"]);

        assert!(rows.iter().all(|row| row.get("referenced").is_none()));
        assert!(rows.iter().all(|row| row.get("referenced_by").is_none()));
    }
}

#[test]
fn test_unknown_format_never_carries_the_referenced_key() {
    let rows = json_rows(&["tests/fixtures/test_unknown.bin", "--json"]);

    assert!(rows.iter().all(|row| row.get("referenced").is_none()));
}
