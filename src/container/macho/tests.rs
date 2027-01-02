use super::*;

#[test]
fn test_macho_detection() {
    // Invalid data
    let invalid_data = b"NOT_MACHO_DATA";
    assert!(!MachoParser::detect(invalid_data));

    // For valid Mach-O detection, we'd need a complete Mach-O binary
    // which would be better tested with actual binary files
}

#[test]
fn test_section_classification() {
    // Test string data sections
    assert_eq!(
        MachoParser::classify_section("__TEXT", "__cstring"),
        SectionType::StringData
    );
    assert_eq!(
        MachoParser::classify_section("__TEXT", "__const"),
        SectionType::StringData
    );
    assert_eq!(
        MachoParser::classify_section("__DATA_CONST", "__cfstring"),
        SectionType::StringData
    );
    assert_eq!(
        MachoParser::classify_section("__TEXT", "__objc_methname"),
        SectionType::StringData
    );
    assert_eq!(
        MachoParser::classify_section("__TEXT", "__objc_classname"),
        SectionType::StringData
    );
    assert_eq!(
        MachoParser::classify_section("__TEXT", "__ustring"),
        SectionType::StringData
    );

    // Test read-only data sections
    assert_eq!(
        MachoParser::classify_section("__DATA_CONST", "__const"),
        SectionType::ReadOnlyData
    );

    // Test writable data sections
    assert_eq!(
        MachoParser::classify_section("__DATA", "__data"),
        SectionType::WritableData
    );

    // Test code sections
    assert_eq!(
        MachoParser::classify_section("__TEXT", "__text"),
        SectionType::Code
    );
    assert_eq!(
        MachoParser::classify_section("__TEXT", "__stubs"),
        SectionType::Code
    );

    // Test debug sections
    assert_eq!(
        MachoParser::classify_section("__DWARF", "__debug_info"),
        SectionType::Debug
    );

    // Test other sections
    assert_eq!(
        MachoParser::classify_section("__UNKNOWN", "__unknown"),
        SectionType::Other
    );
}

#[test]
fn test_macho_parser_creation() {
    let _parser = MachoParser::new();
    let _default_parser = MachoParser;
    // Verify we can create the parser through both methods
}

#[test]
fn test_segment_section_name_formatting() {
    let segment = "__TEXT";
    let section = "__cstring";
    let expected = "__TEXT,__cstring";
    let actual = MachoParser::format_section_name(segment, section);
    assert_eq!(actual, expected);
}

/// Builds a symbol table entry with only the fields classification reads.
fn nlist(n_type: u8, n_sect: usize, n_value: u64) -> goblin::mach::symbols::Nlist {
    goblin::mach::symbols::Nlist {
        n_strx: 0,
        n_type,
        n_sect,
        n_desc: 0,
        n_value,
    }
}

#[test]
fn test_is_export_symbol_external_defined() {
    let symbol = nlist(0x0f, 1, 0x1000);
    assert!(MachoParser::is_export_symbol(&symbol));
    assert!(!MachoParser::is_import_symbol(&symbol));
}

#[test]
fn test_is_export_symbol_local_defined() {
    let symbol = nlist(0x0e, 1, 0x1000);
    assert!(!MachoParser::is_export_symbol(&symbol));
    assert!(!MachoParser::is_import_symbol(&symbol));
}

#[test]
fn test_is_export_symbol_private_extern() {
    let symbol = nlist(0x1f, 1, 0x1000);
    assert!(!MachoParser::is_export_symbol(&symbol));
    assert!(!MachoParser::is_import_symbol(&symbol));
}

#[test]
fn test_is_export_symbol_function_stab() {
    // N_FUN carries a section and an address like a real function symbol.
    let symbol = nlist(0x24, 1, 0x1000);
    assert!(!MachoParser::is_export_symbol(&symbol));
    assert!(!MachoParser::is_import_symbol(&symbol));
}

#[test]
fn test_is_defined_symbol_stab_whose_low_bits_read_as_a_symbol() {
    // Without the stab test each of these would pass another one: N_GSYM
    // (0x20) reads as undefined, N_OPT (0x3c) as prebound undefined, and 0x2f
    // as a defined external symbol in a section.
    for stab in [nlist(0x20, 0, 0), nlist(0x3c, 0, 0), nlist(0x2f, 1, 0x1000)] {
        assert!(!MachoParser::is_import_symbol(&stab));
        assert!(!MachoParser::is_export_symbol(&stab));
        assert!(!MachoParser::is_local_symbol(&stab));
    }
}

#[test]
fn test_is_import_symbol_source_file_stab() {
    // N_SO has no section and no value, like an undefined symbol.
    let symbol = nlist(0x64, 0, 0);
    assert!(!MachoParser::is_import_symbol(&symbol));
    assert!(!MachoParser::is_export_symbol(&symbol));
}

#[test]
fn test_is_import_symbol_undefined_external() {
    let symbol = nlist(0x01, 0, 0);
    assert!(MachoParser::is_import_symbol(&symbol));
    assert!(!MachoParser::is_export_symbol(&symbol));
}

#[test]
fn test_is_import_symbol_common() {
    // A common symbol has the undefined type and its size as the value; the
    // object file itself provides it.
    let symbol = nlist(0x01, 0, 8);
    assert!(!MachoParser::is_import_symbol(&symbol));
    assert!(MachoParser::is_export_symbol(&symbol));
}

#[test]
fn test_is_import_symbol_prebound_undefined() {
    // Prebound undefined: another file defines it, and the value is the
    // address prebinding gave it, so it can be nonzero.
    for value in [0, 0x1000] {
        let symbol = nlist(0x0d, 0, value);
        assert!(MachoParser::is_import_symbol(&symbol));
        assert!(!MachoParser::is_export_symbol(&symbol));
        assert!(!MachoParser::is_local_symbol(&symbol));
    }
}

#[test]
fn test_is_export_symbol_defined_at_address_zero() {
    assert!(MachoParser::is_export_symbol(&nlist(0x0f, 1, 0)));
    assert!(MachoParser::is_local_symbol(&nlist(0x0e, 1, 0)));
}

#[test]
fn test_symbol_address_indirect_symbol_has_none() {
    // An indirect symbol's value is the string table offset of the name it
    // stands for.
    let indirect = nlist(0x0b, 0, 50);
    assert!(MachoParser::is_export_symbol(&indirect));
    assert_eq!(MachoParser::symbol_address(&indirect), None);
    assert_eq!(
        MachoParser::symbol_address(&nlist(0x0f, 1, 0x1000)),
        Some(0x1000)
    );
    assert_eq!(MachoParser::symbol_address(&nlist(0x0f, 1, 0)), Some(0));
}

#[test]
fn test_symbol_address_common_symbol_has_none() {
    // A common symbol's value is its size.
    assert_eq!(MachoParser::symbol_address(&nlist(0x01, 0, 8)), None);
}

#[test]
fn test_extract_imports_carries_the_value_and_skips_defined_symbols() {
    let symbols = [
        ("_printf", nlist(0x01, 0, 0)),
        ("_prebound", nlist(0x0d, 0, 0x4000)),
        ("_common", nlist(0x01, 0, 8)),
        ("_main", nlist(0x0f, 1, 0x1000)),
    ];
    let imports = MachoParser::extract_imports(&symbols);

    let found: Vec<_> = imports
        .iter()
        .map(|i| (i.name.as_str(), i.address))
        .collect();
    assert_eq!(found, [("_printf", Some(0)), ("_prebound", Some(0x4000))]);
}

#[test]
fn test_extract_local_symbols_address_and_name_filter() {
    let symbols = [
        ("_helper", nlist(0x0e, 1, 0x1000)),
        ("_alias", nlist(0x1b, 0, 50)),
        ("_", nlist(0x0e, 1, 0x2000)),
        ("_main", nlist(0x0f, 1, 0x3000)),
    ];
    let locals = MachoParser::extract_local_symbols(&symbols);

    let found: Vec<_> = locals
        .iter()
        .map(|l| (l.name.as_str(), l.address))
        .collect();
    assert_eq!(found, [("_helper", Some(0x1000)), ("_alias", None)]);
}

#[test]
fn test_extract_exports_indirect_symbol_gets_address_zero() {
    let symbols = [
        ("_alias", nlist(0x0b, 0, 50)),
        ("_common", nlist(0x01, 0, 8)),
        ("_real", nlist(0x0f, 1, 0x1000)),
    ];
    let exports = MachoParser::extract_exports(&symbols);

    let address = |name: &str| exports.iter().find(|e| e.name == name).map(|e| e.address);
    assert_eq!(address("_alias"), Some(0));
    assert_eq!(address("_common"), Some(0));
    assert_eq!(address("_real"), Some(0x1000));
}

#[test]
fn test_is_local_symbol_local_and_private_extern() {
    assert!(MachoParser::is_local_symbol(&nlist(0x0e, 1, 0x1000)));
    assert!(MachoParser::is_local_symbol(&nlist(0x1f, 1, 0x1000)));
}

#[test]
fn test_is_local_symbol_exports_imports_and_stabs() {
    assert!(!MachoParser::is_local_symbol(&nlist(0x0f, 1, 0x1000)));
    assert!(!MachoParser::is_local_symbol(&nlist(0x01, 0, 0)));
    assert!(!MachoParser::is_local_symbol(&nlist(0x24, 1, 0x1000)));
    assert!(!MachoParser::is_local_symbol(&nlist(0x64, 0, 0)));
}

#[test]
fn test_meaningful_symbol_detection() {
    // Meaningful symbols
    assert!(MachoParser::is_meaningful_symbol("main"));
    assert!(MachoParser::is_meaningful_symbol("_start"));
    assert!(MachoParser::is_meaningful_symbol("function_name"));

    // Non-meaningful symbols
    assert!(!MachoParser::is_meaningful_symbol("_"));
    assert!(!MachoParser::is_meaningful_symbol(""));
}

#[test]
fn test_section_properties() {
    // Test executable section detection
    assert!(MachoParser::is_executable_section("__TEXT", "__text"));
    assert!(!MachoParser::is_executable_section("__DATA", "__data"));
    assert!(!MachoParser::is_executable_section("__TEXT", "__cstring"));

    // Test writable section detection
    assert!(MachoParser::is_writable_section("__DATA"));
    assert!(MachoParser::is_writable_section("__DATA_DIRTY"));
    assert!(!MachoParser::is_writable_section("__TEXT"));
    assert!(!MachoParser::is_writable_section("__DATA_CONST"));
}

#[test]
fn test_section_weight_calculation() {
    // Test weight calculation for different section types and names
    // Uses the same 1.0-10.0 scale as ELF and PE parsers

    // String data sections should get highest weights
    assert_eq!(
        MachoParser::calculate_section_weight(SectionType::StringData, "__TEXT", "__cstring"),
        10.0
    );
    assert_eq!(
        MachoParser::calculate_section_weight(SectionType::StringData, "__TEXT", "__const"),
        7.0
    );
    assert_eq!(
        MachoParser::calculate_section_weight(
            SectionType::StringData,
            "__DATA_CONST",
            "__cfstring"
        ),
        7.0
    );
    assert_eq!(
        MachoParser::calculate_section_weight(SectionType::StringData, "__TEXT", "__objc_methname"),
        10.0
    );
    assert_eq!(
        MachoParser::calculate_section_weight(
            SectionType::StringData,
            "__TEXT",
            "__objc_classname"
        ),
        10.0
    );
    assert_eq!(
        MachoParser::calculate_section_weight(SectionType::StringData, "__TEXT", "__ustring"),
        7.0
    );

    // Read-only data sections
    assert_eq!(
        MachoParser::calculate_section_weight(SectionType::ReadOnlyData, "__DATA_CONST", "__const"),
        4.0
    );

    // Writable data sections
    assert_eq!(
        MachoParser::calculate_section_weight(SectionType::WritableData, "__DATA", "__data"),
        3.0
    );

    // Code sections should get low weight
    assert_eq!(
        MachoParser::calculate_section_weight(SectionType::Code, "__TEXT", "__text"),
        1.0
    );

    // Debug sections
    assert_eq!(
        MachoParser::calculate_section_weight(SectionType::Debug, "__DWARF", "__debug_info"),
        2.0
    );

    // Other sections
    assert_eq!(
        MachoParser::calculate_section_weight(SectionType::Other, "__UNKNOWN", "__unknown"),
        1.0
    );
}
