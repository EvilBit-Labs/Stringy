//! Mach-O symbol table classification against the committed fixtures.
//!
//! The expected counts come from `nm` on each fixture: `nm -gU` lists the
//! defined external symbols and `nm -u` the undefined ones.

use std::fs;
use stringy::container::{ContainerParser, MachoParser};
use stringy::types::ContainerInfo;

const MACHO_FIXTURES: [&str; 2] = ["test_binary_macho", "test_binary_macho_arm64"];
const EXPECTED_EXPORTS: usize = 5;
const EXPECTED_IMPORTS: usize = 85;

fn parse_fixture(name: &str) -> ContainerInfo {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    let data = fs::read(&path).expect("read Mach-O fixture");
    MachoParser::new()
        .parse(&data)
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
