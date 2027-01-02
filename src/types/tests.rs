//! Tests for the types module

use super::*;

/// Creates a test FoundString with all optional fields set to None
fn create_test_found_string() -> FoundString {
    FoundString::new(
        "test_string".to_string(),
        Encoding::Ascii,
        0x1000,
        11,
        StringSource::SectionData,
    )
    .with_rva(0x2000)
    .with_section(".rodata".to_string())
    .with_tags(vec![Tag::Url])
    .with_score(100)
    .with_confidence(0.85)
}

#[test]
fn test_found_string_serde_optional_fields_none() {
    // Test that optional fields are skipped when None
    let found_string = create_test_found_string();
    let json = serde_json::to_string(&found_string).expect("Serialization failed");

    // Verify optional fields are not present in JSON
    assert!(!json.contains("original_text"));
    assert!(!json.contains("section_weight"));
    assert!(!json.contains("semantic_boost"));
    assert!(!json.contains("noise_penalty"));
    assert!(!json.contains("display_score"));

    // Verify required fields are present
    assert!(json.contains("text"));
    assert!(json.contains("encoding"));
    assert!(json.contains("offset"));
}

#[test]
fn test_found_string_serde_optional_fields_some() {
    // Test that optional fields are included when Some
    let mut found_string = create_test_found_string();
    found_string.original_text = Some("_ZN4test6mangled".to_string());
    found_string.section_weight = Some(50);
    found_string.semantic_boost = Some(25);
    found_string.noise_penalty = Some(-10);
    found_string.display_score = Some(65);

    let json = serde_json::to_string(&found_string).expect("Serialization failed");

    // Verify optional fields are present in JSON
    assert!(json.contains("original_text"));
    assert!(json.contains("_ZN4test6mangled"));
    assert!(json.contains("section_weight"));
    assert!(json.contains("semantic_boost"));
    assert!(json.contains("noise_penalty"));
    assert!(json.contains("display_score"));
}

#[test]
fn test_found_string_serde_roundtrip() {
    // Test serialization/deserialization roundtrip with all fields
    let mut found_string = create_test_found_string();
    found_string.original_text = Some("mangled_name".to_string());
    found_string.section_weight = Some(75);
    found_string.semantic_boost = Some(30);
    found_string.noise_penalty = Some(-5);
    found_string.display_score = Some(100);

    let json = serde_json::to_string(&found_string).expect("Serialization failed");
    let deserialized: FoundString = serde_json::from_str(&json).expect("Deserialization failed");

    assert_eq!(found_string.text, deserialized.text);
    assert_eq!(found_string.original_text, deserialized.original_text);
    assert_eq!(found_string.section_weight, deserialized.section_weight);
    assert_eq!(found_string.semantic_boost, deserialized.semantic_boost);
    assert_eq!(found_string.noise_penalty, deserialized.noise_penalty);
    assert_eq!(found_string.display_score, deserialized.display_score);
}

#[test]
fn test_found_string_deserialize_missing_optional_fields() {
    // Test that missing optional fields default to None during deserialization
    let json = r#"{
        "text": "test",
        "encoding": "Ascii",
        "offset": 0,
        "rva": null,
        "section": null,
        "length": 4,
        "tags": [],
        "score": 0,
        "source": "SectionData",
        "confidence": 1.0
    }"#;

    let deserialized: FoundString = serde_json::from_str(json).expect("Deserialization failed");

    assert_eq!(deserialized.text, "test");
    assert_eq!(deserialized.original_text, None);
    assert_eq!(deserialized.section_weight, None);
    assert_eq!(deserialized.semantic_boost, None);
    assert_eq!(deserialized.noise_penalty, None);
    assert_eq!(deserialized.display_score, None);
}

#[test]
fn test_with_display_score_builder() {
    let fs = FoundString::new(
        "hello".to_string(),
        Encoding::Ascii,
        0x100,
        5,
        StringSource::SectionData,
    )
    .with_display_score(42);

    assert_eq!(fs.display_score, Some(42));
}

#[test]
fn test_tag_from_str_all_variants() {
    use std::str::FromStr;

    let cases = [
        ("url", Tag::Url),
        ("domain", Tag::Domain),
        ("ipv4", Tag::IPv4),
        ("ipv6", Tag::IPv6),
        ("filepath", Tag::FilePath),
        ("regpath", Tag::RegistryPath),
        ("guid", Tag::Guid),
        ("email", Tag::Email),
        ("b64", Tag::Base64),
        ("fmt", Tag::FormatString),
        ("user-agent-ish", Tag::UserAgent),
        ("demangled", Tag::DemangledSymbol),
        ("import", Tag::Import),
        ("export", Tag::Export),
        ("version", Tag::Version),
        ("manifest", Tag::Manifest),
        ("resource", Tag::Resource),
        ("dylib-path", Tag::DylibPath),
        ("rpath", Tag::Rpath),
        ("rpath-var", Tag::RpathVariable),
        ("framework-path", Tag::FrameworkPath),
        ("crypto", Tag::Crypto),
        ("network", Tag::Network),
        ("fileio", Tag::FileIO),
        ("entry-point", Tag::EntryPoint),
        ("build-info", Tag::BuildInfo),
        ("debug-symbol", Tag::DebugSymbol),
    ];

    for (input, expected) in cases {
        let result = <Tag as FromStr>::from_str(input);
        assert_eq!(result, Ok(expected), "failed for input: {input}");
    }
}

#[test]
fn test_tag_from_str_unknown() {
    use std::str::FromStr;

    let result = <Tag as FromStr>::from_str("bogus");
    assert_eq!(result, Err("unknown tag: bogus".to_string()));
}

#[test]
fn test_tag_display_renders_cli_name_and_round_trips() {
    use clap::ValueEnum;
    use std::str::FromStr;

    // Display must render the canonical CLI form (the token users type), not
    // the PascalCase Debug variant name, and every rendered name must parse
    // back to the same tag.
    for tag in Tag::value_variants() {
        let name = tag.to_string();
        assert_eq!(
            <Tag as FromStr>::from_str(&name),
            Ok(tag.clone()),
            "Display name {name:?} must parse back to the same tag"
        );
    }

    // Spot-check the specific Debug-vs-CLI mismatches this guards against.
    assert_eq!(Tag::Import.to_string(), "import");
    assert_eq!(Tag::DemangledSymbol.to_string(), "demangled");
    assert_eq!(Tag::UserAgent.to_string(), "user-agent-ish");
}

#[test]
fn test_found_string_referenced_is_omitted_from_json_when_false() {
    let json = serde_json::to_string(&create_test_found_string()).expect("Serialization failed");

    assert!(!json.contains("referenced"));
}

#[test]
fn test_found_string_referenced_is_serialized_when_true() {
    let found_string = create_test_found_string().with_referenced(true);

    let json = serde_json::to_string(&found_string).expect("Serialization failed");

    assert!(json.contains("\"referenced\":true"));
}

#[test]
fn test_found_string_referenced_by_is_serialized_in_lowercase_when_set() {
    let found_string = create_test_found_string()
        .with_referenced_by(vec![ReferenceKind::Code, ReferenceKind::Relocation]);

    let json = serde_json::to_string(&found_string).expect("Serialization failed");

    assert!(json.contains("\"referenced\":true"));
    assert!(json.contains("\"referenced_by\":[\"relocation\",\"code\"]"));
}

#[test]
fn test_found_string_with_referenced_by_removes_duplicate_kinds() {
    let found_string = create_test_found_string()
        .with_referenced_by(vec![ReferenceKind::Code, ReferenceKind::Code]);

    assert_eq!(found_string.referenced_by, [ReferenceKind::Code]);
}

#[test]
fn test_found_string_with_empty_referenced_by_keeps_the_flag() {
    let found_string = create_test_found_string()
        .with_referenced(true)
        .with_referenced_by(Vec::new());

    assert!(found_string.referenced);
}

#[test]
fn test_found_string_without_referenced_key_deserializes_as_unreferenced() {
    let json = serde_json::to_string(&create_test_found_string()).expect("Serialization failed");

    let parsed: FoundString = serde_json::from_str(&json).expect("Deserialization failed");

    assert!(!parsed.referenced);
    assert!(parsed.referenced_by.is_empty());
}

#[test]
fn test_container_info_relocation_targets_default_empty_and_builder_replaces() {
    let info = ContainerInfo::new(BinaryFormat::Elf, Vec::new(), Vec::new(), Vec::new(), None);
    assert!(info.relocation_targets.is_empty());

    let info = info.with_relocation_targets(vec![0x1000, 0x2000]);

    assert_eq!(info.relocation_targets, vec![0x1000, 0x2000]);
}

#[test]
fn test_section_info_has_loaded_data_by_default_and_builder_clears() {
    let section = SectionInfo::new(".bss".to_string(), 0, 16, SectionType::Other, 1.0);
    assert!(section.has_loaded_data);

    let section = section.with_loaded_data(false);

    assert!(!section.has_loaded_data);
}

#[test]
fn test_section_info_has_file_data_by_default_and_builder_clears() {
    let section = SectionInfo::new(".bss".to_string(), 0, 16, SectionType::Other, 1.0);
    assert!(section.has_file_data);

    let section = section.with_file_data(false);

    assert!(!section.has_file_data);
}
