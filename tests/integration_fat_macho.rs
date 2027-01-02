//! End-to-end tests for universal (fat) Mach-O input.
//!
//! The fat files are built at test time around the committed thin fixture.

use assert_cmd::cargo_bin_cmd;
use serde_json::Value;

const FIXTURE: &str = "tests/fixtures/test_binary_macho";
/// Held through a data pointer in `test_binary.c`, so a relocation targets it.
const POINTED_AT: &str = "https://github.com/EvilBit-Labs/Stringy";
const SLICE_OFFSET: u32 = 4096;
const CUT_WARNING: &str = "runs past the end of its architecture slice";

/// A fat file holding `slice` as its only x86-64 architecture, with `tail`
/// after it and outside the architecture.
fn fat(slice: &[u8], tail: &[u8]) -> Vec<u8> {
    let size = u32::try_from(slice.len()).expect("slice fits in u32");
    let mut data = Vec::new();
    for word in [0xcafe_babe_u32, 1, 0x0100_0007, 3, SLICE_OFFSET, size, 12] {
        data.extend(word.to_be_bytes());
    }
    data.resize(SLICE_OFFSET as usize, 0);
    data.extend(slice);
    data.extend(tail);
    data
}

/// The JSON rows and stderr of a run over `data`.
fn run(data: &[u8]) -> (Vec<Value>, String) {
    let file = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(file.path(), data).expect("write input");
    let assert = cargo_bin_cmd!("stringy")
        .arg(file.path())
        .arg("--json")
        .assert()
        .success();
    let output = assert.get_output();
    let rows = String::from_utf8(output.stdout.clone())
        .expect("UTF-8 output")
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("valid JSON line"))
        .collect();
    (rows, String::from_utf8_lossy(&output.stderr).into_owned())
}

/// The thin fixture with `bytes` written `at` bytes into one section header.
fn with_patched_section(section: &str, segment: &str, at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut thin = std::fs::read(FIXTURE).expect("fixture must exist");
    // A section header starts with `sectname` and `segname`.
    let mut name = [0_u8; 32];
    name[..section.len()].copy_from_slice(section.as_bytes());
    name[16..16 + segment.len()].copy_from_slice(segment.as_bytes());
    let header = thin
        .windows(name.len())
        .position(|window| window == name)
        .expect("fixture must have the section header");
    thin[header + at..header + at + bytes.len()].copy_from_slice(bytes);
    thin
}

/// The thin fixture with one section's size patched to run past the file.
fn with_oversized_section(section: &str, segment: &str) -> Vec<u8> {
    // `size` is 40 bytes into the header.
    with_patched_section(section, segment, 40, &u64::from(u32::MAX).to_le_bytes())
}

fn pointed_at(rows: &[Value]) -> &Value {
    rows.iter()
        .find(|row| row["text"] == POINTED_AT)
        .expect("a row for the pointed-at URL")
}

#[test]
fn test_run_fat_macho_rows_carry_file_offsets_and_referenced() {
    let thin = std::fs::read(FIXTURE).expect("fixture must exist");
    let data = fat(&thin, &[]);

    let (thin_rows, _) = run(&thin);
    let (rows, stderr) = run(&data);

    let row = pointed_at(&rows);
    let offset = usize::try_from(row["offset"].as_u64().expect("offset")).expect("fits");
    assert!(data[offset..].starts_with(POINTED_AT.as_bytes()), "{row}");
    assert_eq!(row["rva"], pointed_at(&thin_rows)["rva"], "{row}");
    assert_eq!(row["referenced"], true, "{row}");
    let kinds = row["referenced_by"].as_array().expect("kinds");
    assert!(kinds.iter().any(|kind| kind == "relocation"), "{row}");
    assert!(!stderr.contains(CUT_WARNING), "{stderr}");
}

#[test]
fn test_run_fat_macho_section_past_its_slice_is_cut_and_warns() {
    const MARKER: &str = "Outside.The.Slice.Marker";
    let thin = with_oversized_section("__cstring", "__TEXT");

    let (rows, stderr) = run(&fat(&thin, MARKER.as_bytes()));

    assert!(pointed_at(&rows)["section"] == "__TEXT,__cstring");
    assert!(
        !rows
            .iter()
            .any(|row| row["text"].as_str().is_some_and(|t| t.contains(MARKER)))
    );
    assert!(stderr.contains(CUT_WARNING), "{stderr}");
    assert!(
        stderr.contains(r#""__TEXT,__cstring" at offset 0x"#),
        "{stderr}"
    );
}

/// A zero-fill section is usually larger than its slice's bytes, so cutting
/// it is not worth a warning.
#[test]
fn test_run_fat_macho_oversized_zero_fill_section_does_not_warn() {
    let thin = with_oversized_section("__bss", "__DATA");

    let (rows, stderr) = run(&fat(&thin, &[]));

    assert_eq!(pointed_at(&rows)["referenced"], true);
    assert!(!stderr.contains(CUT_WARNING), "{stderr}");
}

#[test]
fn test_run_fat_macho_slice_past_the_file_reports_the_extent() {
    let thin = std::fs::read(FIXTURE).expect("fixture must exist");
    let mut data = fat(&thin, &[]);
    data.pop();

    let (_, stderr) = run(&data);

    let extent = format!(
        "offset 0x1000, size {:#x} extends beyond the {}-byte file",
        thin.len(),
        data.len()
    );
    assert!(stderr.contains(&extent), "{stderr}");
}

/// The code sweep reads the same section, so it must not warn about the cut
/// a second time.
#[test]
fn test_run_fat_macho_cut_code_section_warns_once() {
    let thin = with_oversized_section("__text", "__TEXT");

    let (_, stderr) = run(&fat(&thin, &[]));

    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("Warning:"))
        .collect();
    assert_eq!(warnings.len(), 1, "{stderr}");
    assert!(warnings[0].contains(CUT_WARNING), "{stderr}");
}

#[test]
fn test_extract_load_command_strings_reads_the_slice_of_a_fat_macho() {
    let thin = std::fs::read(FIXTURE).expect("fixture must exist");
    let texts = |data: &[u8]| -> Vec<String> {
        stringy::extraction::extract_load_command_strings(data)
            .into_iter()
            .map(|string| string.text)
            .collect()
    };

    let expected = texts(&thin);

    assert!(!expected.is_empty());
    assert_eq!(texts(&fat(&thin, &[])), expected);
}

#[test]
fn test_run_fat_macho_section_starting_past_its_slice_reads_nothing() {
    const MARKER: &str = "Outside.The.Slice.Marker";
    const GAP: usize = 64;
    let thin_len = std::fs::read(FIXTURE).expect("fixture must exist").len();
    let start = u32::try_from(thin_len + GAP).expect("offset fits in u32");
    // `offset` is 48 bytes into the header.
    let thin = with_patched_section("__cstring", "__TEXT", 48, &start.to_le_bytes());
    let mut tail = vec![0_u8; GAP];
    tail.extend(MARKER.as_bytes());

    let (rows, stderr) = run(&fat(&thin, &tail));

    assert!(
        !rows
            .iter()
            .any(|row| row["text"].as_str().is_some_and(|t| t.contains(MARKER)))
    );
    assert!(stderr.contains(CUT_WARNING), "{stderr}");
}

#[test]
fn test_run_thin_macho_section_past_the_file_has_no_slice_warning() {
    let thin = with_oversized_section("__text", "__TEXT");

    let (_, stderr) = run(&thin);

    assert!(!stderr.contains(CUT_WARNING), "{stderr}");
    assert!(stderr.contains("past the end of the file"), "{stderr}");
}
