//! Mach-O symbol table classification against the committed fixtures.
//!
//! The expected counts come from `nm` on each fixture: `nm -gU` lists the
//! defined external symbols and `nm -u` the undefined ones.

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
    let exported: Vec<&str> = info.exports.iter().map(|e| e.name.as_str()).collect();

    assert_eq!(info.local_symbols.len(), EXPECTED_LOCALS_X86_64);
    assert!(
        info.local_symbols
            .iter()
            .all(|local| !exported.contains(&local.name.as_str()))
    );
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
