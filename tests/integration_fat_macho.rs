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
    let mut thin = std::fs::read(FIXTURE).expect("fixture must exist");
    // `sectname` and `segname` of the section header; `size` is 40 bytes in.
    let mut name = [0_u8; 32];
    name[..9].copy_from_slice(b"__cstring");
    name[16..22].copy_from_slice(b"__TEXT");
    let header = thin
        .windows(name.len())
        .position(|window| window == name)
        .expect("fixture must have a __cstring header");
    thin[header + 40..header + 48].copy_from_slice(&u64::from(u32::MAX).to_le_bytes());

    let (rows, stderr) = run(&fat(&thin, MARKER.as_bytes()));

    assert!(pointed_at(&rows)["section"] == "__TEXT,__cstring");
    assert!(
        !rows
            .iter()
            .any(|row| row["text"].as_str().is_some_and(|t| t.contains(MARKER)))
    );
    assert!(stderr.contains(CUT_WARNING), "{stderr}");
}
