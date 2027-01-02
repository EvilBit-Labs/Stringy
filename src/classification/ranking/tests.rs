//! Tests for the ranking engine

use super::*;
use crate::types::{Encoding, ReferenceKind, StringSource};

fn make_section_info(section_type: SectionType) -> SectionInfo {
    SectionInfo::new("test".to_string(), 0, 0, section_type, 1.0)
}

fn make_found_string(tags: Vec<Tag>, confidence: f32) -> FoundString {
    FoundString::new(
        "test".to_string(),
        Encoding::Ascii,
        0,
        4,
        StringSource::SectionData,
    )
    .with_tags(tags)
    .with_confidence(confidence)
}

#[test]
fn test_default_config_values() {
    let config = RankingConfig::default();

    assert_eq!(
        config.section_weights.get(&SectionType::StringData),
        Some(&100)
    );
    assert_eq!(
        config.section_weights.get(&SectionType::ReadOnlyData),
        Some(&70)
    );
    assert_eq!(
        config.section_weights.get(&SectionType::Resources),
        Some(&100)
    );
    assert_eq!(
        config.section_weights.get(&SectionType::WritableData),
        Some(&50)
    );
    assert_eq!(config.section_weights.get(&SectionType::Code), Some(&10));
    assert_eq!(config.section_weights.get(&SectionType::Debug), Some(&30));
    assert_eq!(config.section_weights.get(&SectionType::Other), Some(&20));

    assert_eq!(config.tag_boosts.get(&Tag::Url), Some(&50));
    assert_eq!(config.tag_boosts.get(&Tag::Domain), Some(&40));
    assert_eq!(config.tag_boosts.get(&Tag::IPv4), Some(&45));
    assert_eq!(config.tag_boosts.get(&Tag::IPv6), Some(&45));
    assert_eq!(config.tag_boosts.get(&Tag::FilePath), Some(&35));
    assert_eq!(config.tag_boosts.get(&Tag::RegistryPath), Some(&40));
    assert_eq!(config.tag_boosts.get(&Tag::Guid), Some(&30));
    assert_eq!(config.tag_boosts.get(&Tag::Email), Some(&35));
    assert_eq!(config.tag_boosts.get(&Tag::DemangledSymbol), Some(&25));
    assert_eq!(config.tag_boosts.get(&Tag::Import), Some(&60));
    assert_eq!(config.tag_boosts.get(&Tag::Export), Some(&60));
    assert_eq!(config.tag_boosts.get(&Tag::Version), Some(&40));
    assert_eq!(config.tag_boosts.get(&Tag::Manifest), Some(&40));
    assert_eq!(config.tag_boosts.get(&Tag::Resource), Some(&40));
    assert_eq!(config.tag_boosts.get(&Tag::DylibPath), Some(&35));
    assert_eq!(config.tag_boosts.get(&Tag::Rpath), Some(&35));
    assert_eq!(config.tag_boosts.get(&Tag::RpathVariable), Some(&35));
    assert_eq!(config.tag_boosts.get(&Tag::FrameworkPath), Some(&35));
    assert_eq!(config.tag_boosts.get(&Tag::Base64), Some(&10));
    assert_eq!(config.tag_boosts.get(&Tag::FormatString), Some(&15));
    assert_eq!(config.tag_boosts.get(&Tag::UserAgent), Some(&20));
    assert_eq!(config.tag_boosts.get(&Tag::Crypto), Some(&50));
    assert_eq!(config.tag_boosts.get(&Tag::Network), Some(&45));
    assert_eq!(config.tag_boosts.get(&Tag::FileIO), Some(&35));
    assert_eq!(config.tag_boosts.get(&Tag::EntryPoint), Some(&40));
    assert_eq!(config.tag_boosts.get(&Tag::BuildInfo), Some(&1100));
    assert_eq!(config.tag_boosts.get(&Tag::DebugSymbol), None);

    assert_eq!(config.noise_penalty_multiplier, 100);
}

/// An ELF debug section and `.rodata`, with the weights the ELF parser gives.
fn debug_and_rodata_sections() -> (SectionInfo, SectionInfo) {
    (
        SectionInfo::new(".debug_info".to_string(), 0, 0, SectionType::Debug, 2.0),
        SectionInfo::new(".rodata".to_string(), 0, 0, SectionType::StringData, 10.0),
    )
}

#[test]
fn test_calculate_score_build_info_outranks_a_referenced_url_in_rodata() {
    let engine = RankingEngine::new(false);
    let (debug, rodata) = debug_and_rodata_sections();

    let mut build_fact = make_found_string(vec![Tag::BuildInfo], 1.0);
    let mut best_data = make_found_string(vec![Tag::Url, Tag::FilePath], 1.0).with_referenced(true);
    engine.calculate_score(&mut build_fact, Some(&debug));
    engine.calculate_score(&mut best_data, Some(&rodata));

    assert!(build_fact.score > best_data.score);
}

#[test]
fn test_calculate_score_debug_symbol_stays_below_untagged_data_row() {
    let engine = RankingEngine::new(false);
    let (debug, rodata) = debug_and_rodata_sections();

    let mut name = make_found_string(vec![Tag::DebugSymbol, Tag::FilePath], 1.0);
    let mut plain_data = make_found_string(vec![], 1.0);
    engine.calculate_score(&mut name, Some(&debug));
    engine.calculate_score(&mut plain_data, Some(&rodata));

    assert!(name.score < plain_data.score);
}

#[test]
fn test_crypto_tag_outranks_untagged_peer() {
    let engine = RankingEngine::new(false);
    let section_info = make_section_info(SectionType::StringData);

    let mut crypto = make_found_string(vec![Tag::Crypto], 1.0);
    let mut untagged = make_found_string(vec![], 1.0);
    engine.calculate_score(&mut crypto, Some(&section_info));
    engine.calculate_score(&mut untagged, Some(&section_info));

    // The Crypto boost (+50) lifts the score at least 50 above an
    // otherwise identical untagged string.
    assert!(crypto.score >= untagged.score + 50);
}

#[test]
fn test_score_calculation_high_value_url() {
    let engine = RankingEngine::new(true);
    let mut found_string = make_found_string(vec![Tag::Url], 0.9);
    let section_info = make_section_info(SectionType::StringData);

    engine.calculate_score(&mut found_string, Some(&section_info));

    assert_eq!(found_string.score, 140);
    assert_eq!(found_string.section_weight, Some(100));
    assert_eq!(found_string.semantic_boost, Some(50));
    assert_eq!(found_string.noise_penalty, Some(10));
}

#[test]
fn test_score_calculation_file_path_code_section() {
    let engine = RankingEngine::new(true);
    let mut found_string = make_found_string(vec![Tag::FilePath], 0.6);
    let section_info = make_section_info(SectionType::Code);

    engine.calculate_score(&mut found_string, Some(&section_info));

    // Note: (1.0 - 0.6) as f32 is ~0.39999998, so penalty is 39, not 40
    assert_eq!(found_string.score, 6);
    assert_eq!(found_string.section_weight, Some(10));
    assert_eq!(found_string.semantic_boost, Some(35));
    assert_eq!(found_string.noise_penalty, Some(39));
}

#[test]
fn test_score_calculation_low_confidence_noise() {
    let engine = RankingEngine::new(true);
    let mut found_string = make_found_string(Vec::new(), 0.2);
    let section_info = make_section_info(SectionType::Other);

    engine.calculate_score(&mut found_string, Some(&section_info));

    assert_eq!(found_string.score, -60);
    assert_eq!(found_string.section_weight, Some(20));
    assert_eq!(found_string.semantic_boost, Some(0));
    assert_eq!(found_string.noise_penalty, Some(80));
}

#[test]
fn test_multiple_tags_accumulate() {
    let engine = RankingEngine::new(true);
    let mut found_string = make_found_string(vec![Tag::Url, Tag::Domain], 1.0);
    let section_info = make_section_info(SectionType::StringData);

    engine.calculate_score(&mut found_string, Some(&section_info));

    assert_eq!(found_string.semantic_boost, Some(90));
    assert_eq!(found_string.score, 190);
}

#[test]
fn test_debug_mode_population() {
    let section_info = make_section_info(SectionType::StringData);

    let mut debug_string = make_found_string(vec![Tag::Url], 0.9);
    let debug_engine = RankingEngine::new(true);
    debug_engine.calculate_score(&mut debug_string, Some(&section_info));

    assert!(debug_string.section_weight.is_some());
    assert!(debug_string.semantic_boost.is_some());
    assert!(debug_string.noise_penalty.is_some());

    let mut release_string = make_found_string(vec![Tag::Url], 0.9);
    let release_engine = RankingEngine::new(false);
    release_engine.calculate_score(&mut release_string, Some(&section_info));

    assert!(release_string.section_weight.is_none());
    assert!(release_string.semantic_boost.is_none());
    assert!(release_string.noise_penalty.is_none());
}

#[test]
fn test_ranking_sorting() {
    let engine = RankingEngine::new(false);
    let mut strings = vec![
        make_found_string(Vec::new(), 1.0).with_score(10),
        make_found_string(Vec::new(), 1.0).with_score(50),
        make_found_string(Vec::new(), 1.0).with_score(30),
        make_found_string(Vec::new(), 1.0).with_score(5),
        make_found_string(Vec::new(), 1.0).with_score(40),
    ];

    engine.rank_strings(&mut strings);

    let scores: Vec<i32> = strings.iter().map(|item| item.score).collect();
    assert_eq!(scores, vec![50, 40, 30, 10, 5]);
}

#[test]
fn test_edge_cases() {
    let engine = RankingEngine::new(true);

    let mut no_section_info = make_found_string(vec![Tag::Url], 1.0);
    engine.calculate_score(&mut no_section_info, None);
    assert_eq!(no_section_info.section_weight, Some(20));

    let mut rpath_variable_string = make_found_string(vec![Tag::RpathVariable], 1.0);
    engine.calculate_score(&mut rpath_variable_string, None);
    assert_eq!(rpath_variable_string.semantic_boost, Some(35));

    let mut zero_confidence = make_found_string(Vec::new(), 0.0);
    engine.calculate_score(&mut zero_confidence, None);
    assert_eq!(zero_confidence.noise_penalty, Some(100));

    let mut full_confidence = make_found_string(Vec::new(), 1.0);
    engine.calculate_score(&mut full_confidence, None);
    assert_eq!(full_confidence.noise_penalty, Some(0));
}

fn score_pair(engine: &RankingEngine, tags: Vec<Tag>) -> (FoundString, FoundString) {
    let section = make_section_info(SectionType::StringData);
    let mut plain = make_found_string(tags, 0.9);
    let mut referenced = plain.clone().with_referenced(true);
    engine.calculate_score(&mut plain, Some(&section));
    engine.calculate_score(&mut referenced, Some(&section));
    (plain, referenced)
}

#[test]
fn referenced_string_scores_exactly_fifty_above_its_unreferenced_twin() {
    let (plain, referenced) = score_pair(&RankingEngine::new(false), Vec::new());

    assert_eq!(referenced.score - plain.score, 50);
}

#[test]
fn test_calculate_score_applies_the_referenced_boost_once_for_two_evidence_kinds() {
    let engine = RankingEngine::new(false);
    let section = make_section_info(SectionType::StringData);
    let mut plain = make_found_string(Vec::new(), 0.9);
    let mut both = plain
        .clone()
        .with_referenced_by(vec![ReferenceKind::Relocation, ReferenceKind::Code]);

    engine.calculate_score(&mut plain, Some(&section));
    engine.calculate_score(&mut both, Some(&section));

    assert_eq!(both.score - plain.score, 50);
}

#[test]
fn referenced_boost_adds_to_tag_boosts() {
    let (plain, referenced) = score_pair(&RankingEngine::new(false), vec![Tag::Url]);
    let (untagged, _) = score_pair(&RankingEngine::new(false), Vec::new());

    assert!(plain.score > untagged.score, "the tag boost must apply");
    assert_eq!(referenced.score - plain.score, 50);
}

#[test]
fn referenced_boost_is_reported_in_the_debug_semantic_boost() {
    let (plain, referenced) = score_pair(&RankingEngine::new(true), vec![Tag::Url]);

    assert_eq!(
        referenced.semantic_boost.expect("debug field")
            - plain.semantic_boost.expect("debug field"),
        50
    );
    for string in [&plain, &referenced] {
        let components = string.section_weight.expect("debug field")
            + string.semantic_boost.expect("debug field")
            - string.noise_penalty.expect("debug field");
        assert_eq!(string.score, components);
    }
}

#[test]
fn test_referenced_boost_saturates_instead_of_overflowing() {
    let mut config = RankingConfig::default();
    config.tag_boosts.insert(Tag::Url, i32::MAX - 20);
    let engine = RankingEngine::with_config(config, false);
    let mut found_string = make_found_string(vec![Tag::Url], 1.0).with_referenced(true);

    engine.calculate_score(&mut found_string, None);

    assert_eq!(found_string.score, i32::MAX);
}

/// Scores `text` as a referenced row of the best data section.
fn score_of(text: &str, tags: Vec<Tag>) -> FoundString {
    let section = SectionInfo::new("__cstring".to_string(), 0, 0, SectionType::StringData, 10.0);
    let mut row = FoundString::new(
        text.to_string(),
        Encoding::Utf8,
        0,
        4,
        StringSource::SectionData,
    )
    .with_tags(tags);
    row.referenced = true;
    RankingEngine::new(true).calculate_score(&mut row, Some(&section));
    row
}

#[test]
fn test_calculate_score_toolchain_path_is_demoted() {
    let paths = [
        "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/a-1.0/src/lib.rs",
        "/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/a-1.0/src/lib.rs",
        "/opt/ch/registry/src/index.crates.io-1949cf8c6b5b557f/a-1.0/src/lib.rs",
        "/opt/ch/registry/src/packages.example.com-0123456789abcdef/a-1.0/src/lib.rs",
        r"C:\Users\u\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\a-1.0\src\lib.rs",
        "/home/u/.cargo/git/checkouts/a-0123456789abcdef/0123456/src/lib.rs",
        "/opt/ch/git/checkouts/a-0123456789abcdef/0123456/src/lib.rs",
        r"D:\ch\git\checkouts\a-0123456789abcdef\0123456\src\lib.rs",
        "/rustc/48a229ceaefd4985c50990b14116b6d856af0985/library/core/src/fmt/mod.rs",
        r"/rustc/48a229ceaefd4985c50990b14116b6d856af0985/library\alloc\src\string.rs",
        "/home/u/.rustup/toolchains/stable/lib/rustlib/src/rust/library/std/src/io/mod.rs",
        "/rust/deps/gimli-0.32.3/src/read/unit.rs",
        // The same dependencies as rustc 1.100 and 1.101 name them.
        "/cargo/registry/25cdd57fae9f0462/gimli-0.34.0/src/read/line.rs",
    ];
    for path in paths {
        let row = score_of(path, vec![Tag::FilePath]);
        assert_eq!(row.score, 20, "{path}");
        assert_eq!(row.section_weight, Some(20), "{path}");
        assert_eq!(row.semantic_boost, Some(0), "{path}");
        assert_eq!(row.noise_penalty, Some(0), "{path}");
    }
}

#[test]
fn test_calculate_score_toolchain_build_info_is_demoted() {
    // The shapes DWARF unit names and build directories take.
    let paths = [
        "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/a-1.0",
        "/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/a-1.0/src/lib.rs/@/a.d09e-cgu.0",
        "/rustc/48a229ceaefd4985c50990b14116b6d856af0985",
        "/opt/ch/registry/src/packages.example.com-0123456789abcdef/a-1.0",
        "/cargo/registry/25cdd57fae9f0462/memchr-2.8.3",
    ];
    for path in paths {
        let row = score_of(path, vec![Tag::BuildInfo, Tag::FilePath]);
        assert_eq!(row.score, 20, "{path}");
    }
}

#[test]
fn test_calculate_score_other_paths_keep_their_boosts() {
    let paths = [
        "/home/u/project/src/main.rs",
        "/opt/rustc/notes.txt",
        // Not the layout cargo gives a registry or a git checkout.
        "/home/u/mycargo/registry/src/app/main.rs",
        "/home/u/mycargo/git/checkouts/app/src/main.rs",
        "/srv/git/checkouts/app-0123456789abcdef/src/main.rs",
        "/rustc/nightly/library/core/src/lib.rs",
        // Only the remapped root, followed by a 16 hex digit directory.
        "/cargo/registry/app/src/main.rs",
        "/home/u/cargo/registry/25cdd57fae9f0462/app/main.rs",
        // Not a source file: something dropped into a cargo directory.
        "/home/u/.cargo/registry/src/x-0123456789abcdef/payload.sh",
        // A path packed against other program text is not a bare path.
        "/home/u/.cargo/registry/src/x-0123456789abcdef/a.rsconnection refused",
    ];
    for path in paths {
        let row = score_of(path, vec![Tag::FilePath]);
        assert_eq!(row.score, 1085, "{path}");
    }
    let own_build_directory = score_of("/home/u/project", vec![Tag::BuildInfo, Tag::FilePath]);
    assert_eq!(own_build_directory.score, 2185);
    // The rule is about path rows only.
    let url = score_of(
        "https://example.com/cargo/registry/src/lib.rs",
        vec![Tag::Url],
    );
    assert_eq!(url.score, 1100);
}
