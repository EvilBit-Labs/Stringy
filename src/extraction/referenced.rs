//! Flags the strings that evidence in the binary points at
//!
//! The evidence is a set of addresses in the unit `FoundString::rva` uses,
//! one set per [`ReferenceKind`].
//!
//! Marking runs per section, before deduplication: deduplication keeps only
//! the first occurrence's address, and a pointer may target any copy.

use std::collections::BTreeSet;

use crate::types::{FoundString, ReferenceKind, SectionInfo, SectionType};

/// Fewest characters a string needs before code evidence flags it.
///
/// A sweep also lands on tables and constants, and the two and three
/// character fragments scanned from them are not text. Real strings that
/// short (`%s`, `no`) lose code evidence with them. Relocation evidence has
/// no minimum.
pub(super) const MIN_CODE_REFERENCED_CHARS: usize = 4;

/// Whether the strings scanned from `section` can be pointer targets.
///
/// Zero-fill and unmapped sections are scanned from whatever file bytes sit
/// at their offset, yet carry addresses that overlap other sections' targets.
/// Code is excluded because relocated pointers also target functions, jump
/// tables and stubs, and the bytes decoded there are instructions, not text.
pub(super) fn can_hold_referenced_strings(section: &SectionInfo) -> bool {
    section.has_loaded_data && section.section_type != SectionType::Code && !section.is_executable
}

/// Sets `referenced` and records `kind` on every string whose address range
/// holds a target and whose text has at least `min_chars` characters.
/// Never clears a flag.
///
/// A pointer may land past the start of a string (linkers merge a literal
/// into the tail of a longer one), so the whole range counts.
pub(super) fn mark_referenced(
    strings: &mut [FoundString],
    targets: &BTreeSet<u64>,
    kind: ReferenceKind,
    min_chars: usize,
) {
    if targets.is_empty() {
        return;
    }
    for string in strings.iter_mut() {
        let Some(start) = string.rva else {
            continue;
        };
        if string.text.chars().take(min_chars).count() < min_chars {
            continue;
        }
        let end = start.saturating_add(u64::from(string.length));
        if targets.range(start..end).next().is_some() {
            string.referenced = true;
            if let Err(position) = string.referenced_by.binary_search(&kind) {
                string.referenced_by.insert(position, kind);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extraction::{BasicExtractor, ExtractionConfig, StringExtractor};
    use crate::types::{BinaryFormat, ContainerInfo, Encoding, StringSource};

    const STRING_RVA: u64 = 0x2000;
    const STRING_LENGTH: u32 = 16;

    fn string_at(rva: u64) -> FoundString {
        FoundString::new(
            "sixteen byte str".to_string(),
            Encoding::Utf8,
            0x400,
            STRING_LENGTH,
            StringSource::SectionData,
        )
        .with_rva(rva)
    }

    fn marked(
        string: FoundString,
        targets: &[u64],
        kind: ReferenceKind,
        min: usize,
    ) -> FoundString {
        let mut strings = [string];
        mark_referenced(&mut strings, &targets.iter().copied().collect(), kind, min);
        let [string] = strings;
        string
    }

    fn is_marked(string: FoundString, targets: &[u64]) -> bool {
        marked(string, targets, ReferenceKind::Relocation, 0).referenced
    }

    #[test]
    fn test_mark_referenced_records_the_kind_once() {
        let once = marked(
            string_at(STRING_RVA),
            &[STRING_RVA],
            ReferenceKind::Relocation,
            0,
        );
        let twice = marked(once.clone(), &[STRING_RVA], ReferenceKind::Relocation, 0);

        assert_eq!(once.referenced_by, [ReferenceKind::Relocation]);
        assert_eq!(twice.referenced_by, [ReferenceKind::Relocation]);
    }

    #[test]
    fn test_mark_referenced_keeps_kinds_sorted_whatever_the_call_order() {
        let code_first = marked(string_at(STRING_RVA), &[STRING_RVA], ReferenceKind::Code, 0);
        let both = marked(code_first, &[STRING_RVA], ReferenceKind::Relocation, 0);

        assert_eq!(
            both.referenced_by,
            [ReferenceKind::Relocation, ReferenceKind::Code]
        );
    }

    #[test]
    fn test_mark_referenced_skips_text_shorter_than_the_minimum() {
        let text_chars = "sixteen byte str".chars().count();

        let too_short = marked(
            string_at(STRING_RVA),
            &[STRING_RVA],
            ReferenceKind::Code,
            text_chars + 1,
        );
        let long_enough = marked(
            string_at(STRING_RVA),
            &[STRING_RVA],
            ReferenceKind::Code,
            text_chars,
        );

        assert!(!too_short.referenced);
        assert!(too_short.referenced_by.is_empty());
        assert_eq!(long_enough.referenced_by, [ReferenceKind::Code]);
    }

    #[test]
    fn test_string_whose_address_equals_a_target_is_flagged() {
        assert!(is_marked(string_at(STRING_RVA), &[STRING_RVA]));
    }

    #[test]
    fn test_string_with_a_target_inside_its_range_is_flagged() {
        assert!(is_marked(string_at(STRING_RVA), &[STRING_RVA + 15]));
    }

    #[test]
    fn test_target_just_past_the_end_of_a_string_does_not_flag_it() {
        let targets = [STRING_RVA + 16, STRING_RVA - 1];

        assert!(!is_marked(string_at(STRING_RVA), &targets));
    }

    #[test]
    fn test_string_at_the_top_of_the_address_space_does_not_overflow() {
        let string = string_at(u64::MAX - 4);

        assert!(is_marked(string.clone(), &[u64::MAX - 1]));
        assert!(!is_marked(string, &[u64::MAX - 5]));
    }

    #[test]
    fn test_string_without_an_address_is_not_flagged() {
        let string = FoundString::new(
            "no address".to_string(),
            Encoding::Utf8,
            0,
            10,
            StringSource::SectionData,
        );

        assert!(!is_marked(string, &[0, STRING_RVA]));
    }

    #[test]
    fn test_no_string_is_flagged_without_targets() {
        assert!(!is_marked(string_at(STRING_RVA), &[]));
    }

    #[test]
    fn test_marking_never_clears_a_flag_already_set() {
        let string = string_at(STRING_RVA).with_referenced(true);

        assert!(is_marked(string, &[0x9000]));
    }

    const TEXT: &str = "https://example.com/referenced/path";
    const FIRST_OFFSET: u64 = 0x100;
    const SECOND_OFFSET: u64 = 0x300;
    const SECTION_SIZE: u64 = 0x100;
    const FIRST_RVA: u64 = 0x1000;
    const SECOND_RVA: u64 = 0x5000;

    /// A file holding `TEXT` at the start of two sections' bytes.
    fn file_with_two_copies() -> Vec<u8> {
        let mut data = vec![0u8; 0x400];
        for offset in [FIRST_OFFSET, SECOND_OFFSET] {
            let start = offset as usize;
            data[start..start + TEXT.len()].copy_from_slice(TEXT.as_bytes());
        }
        data
    }

    fn data_section(name: &str, offset: u64, rva: u64) -> SectionInfo {
        SectionInfo::new(
            name.to_string(),
            offset,
            SECTION_SIZE,
            SectionType::StringData,
            10.0,
        )
        .with_rva(rva)
    }

    /// Extracts from `sections` and reports whether the `TEXT` row is flagged.
    fn is_text_flagged(sections: Vec<SectionInfo>, targets: Vec<u64>) -> bool {
        let info = ContainerInfo::new(BinaryFormat::Elf, sections, Vec::new(), Vec::new(), None)
            .with_relocation_targets(targets);
        let strings = BasicExtractor::new()
            .extract(&file_with_two_copies(), &info, &ExtractionConfig::default())
            .expect("extraction must succeed");
        let rows: Vec<_> = strings.iter().filter(|s| s.text == TEXT).collect();
        assert_eq!(rows.len(), 1, "the copies must deduplicate into one row");
        rows[0].referenced
    }

    #[test]
    fn test_string_in_a_loaded_data_section_at_a_target_is_flagged() {
        let sections = vec![data_section(".rodata", FIRST_OFFSET, FIRST_RVA)];

        assert!(is_text_flagged(sections, vec![FIRST_RVA]));
    }

    #[test]
    fn test_pointer_at_a_later_copy_flags_the_deduplicated_string() {
        let sections = vec![
            data_section(".rodata", FIRST_OFFSET, FIRST_RVA),
            data_section(".data", SECOND_OFFSET, SECOND_RVA),
        ];

        assert!(is_text_flagged(sections.clone(), vec![SECOND_RVA]));
        assert!(is_text_flagged(sections, vec![FIRST_RVA]));
    }

    #[test]
    fn test_string_from_a_section_without_loaded_data_is_not_flagged() {
        let sections = vec![data_section(".bss", FIRST_OFFSET, FIRST_RVA).with_loaded_data(false)];

        assert!(!is_text_flagged(sections, vec![FIRST_RVA]));
    }

    #[test]
    fn test_unloaded_section_does_not_suppress_a_loaded_one_with_the_same_name() {
        let sections = vec![
            data_section("", FIRST_OFFSET, FIRST_RVA).with_loaded_data(false),
            data_section("", SECOND_OFFSET, SECOND_RVA),
        ];

        assert!(is_text_flagged(sections, vec![SECOND_RVA]));
    }

    #[test]
    fn test_bytes_in_a_code_section_at_a_target_are_not_flagged() {
        let code = SectionInfo::new(
            ".text".to_string(),
            FIRST_OFFSET,
            SECTION_SIZE,
            SectionType::Code,
            1.0,
        )
        .with_rva(FIRST_RVA);
        let executable_data = data_section(".plt", FIRST_OFFSET, FIRST_RVA).with_executable(true);

        assert!(!is_text_flagged(vec![code], vec![FIRST_RVA]));
        assert!(!is_text_flagged(vec![executable_data], vec![FIRST_RVA]));
    }
}
