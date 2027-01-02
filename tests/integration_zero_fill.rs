//! Zero-fill sections (`SHT_NOBITS`, Mach-O zero-fill types) have no bytes in
//! the file, so nothing is scanned on their behalf.

use assert_cmd::cargo_bin_cmd;
use serde_json::Value;
use stringy::container::{ContainerParser, ElfParser, MachoParser};
use stringy::extraction::{BasicExtractor, ExtractionConfig, StringExtractor};
use stringy::types::{ContainerInfo, FoundString};

const ELF: &str = "tests/fixtures/test_binary_elf";
const MACHO: &str = "tests/fixtures/test_binary_macho";

/// Every occurrence, so that deduplication cannot hide a misattributed row.
fn occurrences(data: &[u8], info: &ContainerInfo) -> Vec<FoundString> {
    let config = ExtractionConfig::default().with_deduplication(false);
    BasicExtractor::new()
        .extract(data, info, &config)
        .expect("extraction must succeed")
}

fn in_section<'a>(rows: &'a [FoundString], name: &str) -> Vec<&'a FoundString> {
    rows.iter()
        .filter(|row| row.section.as_deref() == Some(name))
        .filter(|row| row.source == stringy::types::StringSource::SectionData)
        .collect()
}

#[test]
fn test_extract_elf_zero_fill_sections_yield_no_rows() {
    let data = std::fs::read(ELF).expect("fixture must exist");
    let info = ElfParser::new().parse(&data).expect("fixture must parse");

    let rows = occurrences(&data, &info);

    assert!(in_section(&rows, ".tbss").is_empty());
    assert!(in_section(&rows, ".bss").is_empty());
    // Not mapped at run time, but its bytes are in the file.
    assert!(!in_section(&rows, ".comment").is_empty());
}

#[test]
fn test_extract_macho_zero_fill_sections_yield_no_rows() {
    let data = std::fs::read(MACHO).expect("fixture must exist");
    let info = MachoParser::new().parse(&data).expect("fixture must parse");

    let rows = occurrences(&data, &info);

    assert!(in_section(&rows, "__DATA,__thread_bss").is_empty());
    assert!(in_section(&rows, "__DATA,__bss").is_empty());
    assert!(!in_section(&rows, "__TEXT,__cstring").is_empty());
}

/// The JSON rows of a run over `data`.
fn run(data: &[u8], args: &[&str]) -> Vec<Value> {
    let file = tempfile::NamedTempFile::new().expect("temp file");
    std::fs::write(file.path(), data).expect("write input");
    let assert = cargo_bin_cmd!("stringy")
        .arg(file.path())
        .arg("--json")
        .args(args)
        .assert()
        .success();
    String::from_utf8(assert.get_output().stdout.clone())
        .expect("UTF-8 output")
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("valid JSON line"))
        .collect()
}

/// The Mach-O fixture with `__bss` claiming as many bytes as the file holds.
/// Its header offset is 0, so that range covers the symbol string table.
fn with_zero_fill_over_linkedit() -> Vec<u8> {
    let mut data = std::fs::read(MACHO).expect("fixture must exist");
    // A section header starts with `sectname` and `segname`; `size` is at 40.
    let mut name = [0_u8; 32];
    name[..5].copy_from_slice(b"__bss");
    name[16..22].copy_from_slice(b"__DATA");
    let header = data
        .windows(name.len())
        .position(|window| window == name)
        .expect("fixture must have the __bss header");
    let size = data.len() as u64;
    data[header + 40..header + 48].copy_from_slice(&size.to_le_bytes());
    data
}

#[test]
fn test_run_macho_zero_fill_over_linkedit_hides_local_symbol_names() {
    let original = std::fs::read(MACHO).expect("fixture must exist");
    let local_only: std::collections::HashSet<String> = run(&original, &["--local-symbols"])
        .iter()
        .filter(|row| row["source"] == "LocalSymbol")
        .map(|row| row["text"].to_string())
        .collect();
    assert!(!local_only.is_empty());

    let patched = with_zero_fill_over_linkedit();
    let leaked: Vec<String> = run(&patched, &[])
        .iter()
        .map(|row| row["text"].to_string())
        .filter(|text| local_only.contains(text))
        .collect();

    assert!(
        leaked.is_empty(),
        "{} local names, e.g. {:?}",
        leaked.len(),
        &leaked[..leaked.len().min(3)]
    );
}
