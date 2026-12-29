//! Flags the strings that evidence in the binary points at
//!
//! The evidence is a set of addresses in the unit `FoundString::rva` uses.
//! Today it comes from relocation data alone; another source of evidence only
//! has to add its addresses to the set.

use std::collections::{BTreeSet, HashSet};

use crate::types::{ContainerInfo, FoundString, StringSource};

/// Sets `referenced` on every string whose address range holds a target.
///
/// A pointer may land past the start of a string (linkers merge a literal
/// into the tail of a longer one), so the whole range counts.
pub(super) fn mark_referenced(strings: &mut [FoundString], container_info: &ContainerInfo) {
    if container_info.relocation_targets.is_empty() {
        return;
    }
    let targets: BTreeSet<u64> = container_info.relocation_targets.iter().copied().collect();
    // Zero-fill sections are scanned from whatever file bytes sit at their
    // offset, yet carry real addresses that overlap other sections' targets.
    let unloaded_sections: HashSet<&str> = container_info
        .sections
        .iter()
        .filter(|section| !section.has_loaded_data)
        .map(|section| section.name.as_str())
        .collect();
    for string in strings.iter_mut() {
        string.referenced = is_targeted(string, &targets, &unloaded_sections);
    }
}

fn is_targeted(
    string: &FoundString,
    targets: &BTreeSet<u64>,
    unloaded_sections: &HashSet<&str>,
) -> bool {
    // Import and export rows carry a symbol address, not a string address.
    if string.source != StringSource::SectionData {
        return false;
    }
    let in_unloaded_section = string
        .section
        .as_deref()
        .is_some_and(|name| unloaded_sections.contains(name));
    if in_unloaded_section {
        return false;
    }
    let Some(start) = string.rva else {
        return false;
    };
    let end = start.saturating_add(u64::from(string.length));
    targets.range(start..end).next().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BinaryFormat, Encoding, SectionInfo, SectionType};

    const STRING_RVA: u64 = 0x2000;
    const STRING_LENGTH: u32 = 16;

    fn string_at_rva(source: StringSource) -> FoundString {
        FoundString::new(
            "sixteen byte str".to_string(),
            Encoding::Utf8,
            0x400,
            STRING_LENGTH,
            source,
        )
        .with_rva(STRING_RVA)
        .with_section(".rodata".to_string())
    }

    fn container(targets: Vec<u64>, sections: Vec<SectionInfo>) -> ContainerInfo {
        ContainerInfo::new(BinaryFormat::Elf, sections, Vec::new(), Vec::new(), None)
            .with_relocation_targets(targets)
    }

    fn is_marked(string: FoundString, info: &ContainerInfo) -> bool {
        let mut strings = [string];
        mark_referenced(&mut strings, info);
        strings[0].referenced
    }

    #[test]
    fn string_whose_address_equals_a_target_is_flagged() {
        let info = container(vec![STRING_RVA], Vec::new());

        assert!(is_marked(string_at_rva(StringSource::SectionData), &info));
    }

    #[test]
    fn string_with_a_target_inside_its_range_is_flagged() {
        let info = container(vec![STRING_RVA + 15], Vec::new());

        assert!(is_marked(string_at_rva(StringSource::SectionData), &info));
    }

    #[test]
    fn target_just_past_the_end_of_a_string_does_not_flag_it() {
        let info = container(vec![STRING_RVA + 16, STRING_RVA - 1], Vec::new());

        assert!(!is_marked(string_at_rva(StringSource::SectionData), &info));
    }

    #[test]
    fn string_without_an_address_is_not_flagged() {
        let info = container(vec![0, STRING_RVA], Vec::new());
        let string = FoundString::new(
            "no address".to_string(),
            Encoding::Utf8,
            0,
            10,
            StringSource::SectionData,
        );

        assert!(!is_marked(string, &info));
    }

    #[test]
    fn export_row_at_a_target_address_is_not_flagged() {
        let info = container(vec![STRING_RVA], Vec::new());

        assert!(!is_marked(string_at_rva(StringSource::ExportName), &info));
        assert!(!is_marked(string_at_rva(StringSource::ImportName), &info));
    }

    #[test]
    fn string_from_a_section_without_loaded_data_is_not_flagged() {
        let zero_fill =
            SectionInfo::new(".rodata".to_string(), 0x400, 0x100, SectionType::Other, 1.0)
                .with_loaded_data(false);
        let info = container(vec![STRING_RVA], vec![zero_fill]);

        assert!(!is_marked(string_at_rva(StringSource::SectionData), &info));
    }

    #[test]
    fn no_string_is_flagged_without_targets() {
        let info = container(Vec::new(), Vec::new());

        assert!(!is_marked(string_at_rva(StringSource::SectionData), &info));
    }
}
