//! Tests for relocation target collection

use super::*;
use crate::container::{ContainerParser, ElfParser, PeParser};
use goblin::Object;
use goblin::pe::relocation::IMAGE_REL_BASED_ABSOLUTE;

pub(super) const FIXTURE_URL: &[u8] = b"https://github.com/EvilBit-Labs/Stringy";

pub(super) fn read_fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
}

/// File offset of the first occurrence of `needle`.
pub(super) fn find_offset(data: &[u8], needle: &[u8]) -> u64 {
    data.windows(needle.len())
        .position(|window| window == needle)
        .expect("fixture must contain the needle") as u64
}

/// Address of the string at `file_offset`, from the parsed section table.
pub(super) fn address_of(info: &crate::types::ContainerInfo, file_offset: u64) -> u64 {
    info.sections
        .iter()
        .filter(|s| s.has_loaded_data)
        .find(|s| (s.offset..s.offset + s.size).contains(&file_offset))
        .and_then(|s| Some(s.rva? + (file_offset - s.offset)))
        .expect("offset must fall in a loaded section with an address")
}

pub(super) fn has_file_data(info: &crate::types::ContainerInfo, name: &str) -> bool {
    info.sections
        .iter()
        .find(|s| s.name == name)
        .expect("fixture must have the section")
        .has_file_data
}

pub(super) fn has_loaded_data(info: &crate::types::ContainerInfo, name: &str) -> bool {
    info.sections
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("section {name} must exist"))
        .has_loaded_data
}

#[test]
fn test_read_pointer_reads_both_widths_and_byte_orders() {
    let data = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    assert_eq!(
        read_pointer(&data, 0, true, true),
        Some(0x8877_6655_4433_2211)
    );
    assert_eq!(
        read_pointer(&data, 0, true, false),
        Some(0x1122_3344_5566_7788)
    );
    assert_eq!(read_pointer(&data, 4, false, true), Some(0x8877_6655));
    assert_eq!(read_pointer(&data, 4, false, false), Some(0x5566_7788));
}

#[test]
fn test_read_pointer_rejects_reads_past_the_end() {
    let data = [0u8; 8];

    assert_eq!(read_pointer(&data, 1, true, true), None);
    assert_eq!(read_pointer(&data, 5, false, true), None);
    assert_eq!(read_pointer(&data, u64::MAX, false, true), None);
}

#[test]
fn test_rela_entry_targets_its_addend_without_reading_the_slot() {
    let entries = [(0x4000, Some(0x1234))].into_iter();

    let targets = relative_targets(entries, |_| panic!("RELA must not read the slot"));

    assert_eq!(targets, vec![0x1234]);
}

#[test]
fn test_rel_entry_with_unreadable_slot_is_skipped_and_the_rest_are_kept() {
    let entries = [(0x4000, None), (0x9999_0000, None), (0x4008, None)].into_iter();

    let targets = relative_targets(entries, |slot| match slot {
        0x4000 => Some(0x1000),
        0x4008 => Some(0x2000),
        _ => None,
    });

    assert_eq!(targets, vec![0x1000, 0x2000]);
}

#[test]
fn test_negative_rela_addend_contributes_no_target() {
    let targets = relative_targets([(0x4000, Some(-8))].into_iter(), |_| None);

    assert!(targets.is_empty());
}

#[test]
fn test_elf_fixture_targets_include_the_url_string_address() {
    let data = read_fixture("test_binary_elf");
    let info = ElfParser::new().parse(&data).expect("fixture must parse");

    let url_address = address_of(&info, find_offset(&data, FIXTURE_URL));

    assert!(info.relocation_targets.contains(&url_address));
}

#[test]
fn test_elf_import_slot_relocations_contribute_no_targets() {
    let data = read_fixture("test_binary_elf");
    let Object::Elf(elf) = Object::parse(&data).expect("fixture must parse") else {
        panic!("fixture must be an ELF");
    };
    let relative_count = elf
        .dynrelas
        .iter()
        .filter(|r| r.r_type == R_X86_64_RELATIVE)
        .count();
    assert!(relative_count < elf.dynrelas.len() + elf.pltrelocs.len());

    let targets = elf_targets(&elf, &data);

    assert_eq!(targets.len(), relative_count);
}

#[test]
fn test_elf_without_dynamic_relocations_yields_no_targets() {
    // A bare 64-bit little-endian x86-64 ELF header with no tables at all.
    let mut data = vec![0u8; 64];
    data[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    data[16] = 2; // ET_EXEC
    data[18] = 62; // EM_X86_64
    data[20] = 1; // EV_CURRENT
    data[52] = 64; // e_ehsize
    data[54] = 56; // e_phentsize
    data[58] = 64; // e_shentsize

    let info = ElfParser::new()
        .parse(&data)
        .expect("bare header must parse");

    assert!(info.relocation_targets.is_empty());
}

#[test]
fn test_elf_sections_without_file_bytes_or_mapping_are_not_loaded_data() {
    let data = read_fixture("test_binary_elf");

    let info = ElfParser::new().parse(&data).expect("fixture must parse");

    assert!(!has_loaded_data(&info, ".tbss"));
    assert!(!has_loaded_data(&info, ".bss"));
    assert!(!has_loaded_data(&info, ".comment"));
    assert!(has_loaded_data(&info, ".rodata"));
    // Unmapped is not the same as zero-fill: `.comment` has file bytes.
    assert!(!has_file_data(&info, ".tbss"));
    assert!(!has_file_data(&info, ".bss"));
    assert!(has_file_data(&info, ".comment"));
    assert!(has_file_data(&info, ".rodata"));
}

const PE_IMAGE_BASE: u64 = 0x1_4000_0000;

#[test]
fn test_pe_fixture_targets_include_the_url_string_rva() {
    let data = read_fixture("test_binary_pe.exe");
    let info = PeParser::new().parse(&data).expect("fixture must parse");

    let url_rva = address_of(&info, find_offset(&data, FIXTURE_URL));

    assert!(info.relocation_targets.contains(&url_rva));
}

#[test]
fn test_pe_dir64_and_highlow_slots_yield_image_relative_targets() {
    let words = [
        (0x2000, IMAGE_REL_BASED_DIR64 as u8),
        (0x2008, IMAGE_REL_BASED_HIGHLOW as u8),
    ];

    let targets = pe_slot_targets(words.into_iter(), PE_IMAGE_BASE, |rva, is_64| {
        assert_eq!(is_64, rva == 0x2000);
        Some(PE_IMAGE_BASE + u64::from(rva) + 0x10)
    });

    assert_eq!(targets, vec![0x2010, 0x2018]);
}

#[test]
fn test_pe_absolute_padding_words_contribute_no_targets() {
    let words = [(0x2000, IMAGE_REL_BASED_ABSOLUTE as u8)];

    let targets = pe_slot_targets(words.into_iter(), PE_IMAGE_BASE, |_, _| {
        panic!("padding words must not be read")
    });

    assert!(targets.is_empty());
}

#[test]
fn test_pe_slot_value_below_the_image_base_contributes_no_target() {
    let words = [(0x2000, IMAGE_REL_BASED_DIR64 as u8)];

    let targets = pe_slot_targets(words.into_iter(), PE_IMAGE_BASE, |_, _| Some(0x1000));

    assert!(targets.is_empty());
}

#[test]
fn test_pe_without_a_relocation_directory_yields_no_targets() {
    let mut data = read_fixture("test_binary_pe.exe");
    let pe_header = u32::from_le_bytes(data[0x3c..0x40].try_into().expect("4 bytes")) as usize;
    // PE32+ optional header starts 24 bytes in; its data directories start at
    // 112, and the base relocation directory is entry 5 of 8 bytes each.
    let reloc_dir = pe_header + 24 + 112 + 5 * 8;
    data[reloc_dir..reloc_dir + 8].fill(0);

    let info = PeParser::new()
        .parse(&data)
        .expect("fixture must still parse");

    assert!(info.relocation_targets.is_empty());
}

/// A 32-bit x86 ELF with one `R_386_RELATIVE` REL entry.
///
/// One `PT_LOAD` maps the whole file at 0x1000, so address = 0x1000 + offset.
fn rel_elf32(slot_value: u32, little_endian: bool) -> Vec<u8> {
    let half = |v: u16| {
        if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let word = |v: u32| {
        if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let words = |values: &[u32]| -> Vec<u8> { values.iter().flat_map(|v| word(*v)).collect() };
    let ei_data = if little_endian { 1 } else { 2 };
    let mut file = vec![
        0x7f, b'E', b'L', b'F', 1, ei_data, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    file.extend([3u16, 3].iter().flat_map(|v| half(*v))); // ET_DYN, EM_386
    file.extend(words(&[1, 0, 0x34, 0, 0])); // version, entry, phoff, shoff, flags
    file.extend([52u16, 32, 2, 40, 0, 0].iter().flat_map(|v| half(*v)));
    // PT_LOAD: whole file. PT_DYNAMIC: the dynamic table at 0x80.
    file.extend(words(&[1, 0, 0x1000, 0x1000, 0xac, 0xac, 6, 0x1000]));
    file.extend(words(&[2, 0x80, 0x1080, 0x1080, 0x20, 0x20, 6, 4]));
    file.resize(0x80, 0);
    // DT_REL at 0x10a0, DT_RELSZ 8, DT_RELENT 8, DT_NULL.
    file.extend(words(&[17, 0x10a0, 18, 8, 19, 8, 0, 0]));
    file.extend(words(&[0x10a8, R_386_RELATIVE])); // slot address, r_info
    file.extend(words(&[slot_value]));
    file
}

#[test]
fn test_elf_rel_entry_targets_the_value_stored_in_its_slot() {
    for little_endian in [true, false] {
        let data = rel_elf32(0x1234, little_endian);
        let elf = Elf::parse(&data).expect("hand-built ELF must parse");
        assert_eq!(elf.dynrels.len(), 1, "the REL table must be found");

        assert_eq!(elf_targets(&elf, &data), vec![0x1234]);
    }
}

#[test]
fn test_elf_rel_slot_that_straddles_the_end_of_its_segment_is_skipped() {
    let mut data = rel_elf32(0x1234, true);
    // Shrink the PT_LOAD's p_filesz so the segment ends inside the slot, and
    // leave bytes after it in the file for a careless read to pick up.
    data[0x34 + 16..0x34 + 20].copy_from_slice(&0xaa_u32.to_le_bytes());
    data.extend([0xff; 8]);
    let elf = Elf::parse(&data).expect("hand-built ELF must parse");
    assert_eq!(elf.dynrels.len(), 1, "the REL table must be found");

    assert!(elf_targets(&elf, &data).is_empty());
}

#[test]
fn test_each_supported_elf_machine_maps_to_its_own_relative_type() {
    use goblin::elf::header::EM_MIPS;

    assert_eq!(elf_relative_type(EM_X86_64), Some(R_X86_64_RELATIVE));
    assert_eq!(elf_relative_type(EM_386), Some(R_386_RELATIVE));
    assert_eq!(elf_relative_type(EM_AARCH64), Some(R_AARCH64_RELATIVE));
    assert_eq!(elf_relative_type(EM_ARM), Some(R_ARM_RELATIVE));
    assert_eq!(elf_relative_type(EM_MIPS), None);
}

fn extent(start: u64, len: u64, file_offset: u64) -> Extent {
    Extent {
        start,
        len,
        file_offset,
    }
}

#[test]
fn test_extents_resolve_only_slots_wholly_inside_a_file_backed_range() {
    let extents = Extents::new(vec![
        extent(0x3000, 0x10, 0x300),
        extent(0x1000, 0x20, 0x100),
    ]);

    assert_eq!(extents.file_offset(0x1000, 8), Some(0x100));
    assert_eq!(extents.file_offset(0x1018, 8), Some(0x118));
    assert_eq!(extents.file_offset(0x1019, 8), None);
    assert_eq!(extents.file_offset(0x101c, 4), Some(0x11c));
    assert_eq!(extents.file_offset(0x1020, 4), None);
    assert_eq!(extents.file_offset(0x3008, 8), Some(0x308));
    assert_eq!(extents.file_offset(0xfff, 4), None);
    assert_eq!(extents.file_offset(u64::MAX, 4), None);
}

#[test]
fn test_extent_whose_file_offset_would_overflow_resolves_nothing() {
    let extents = Extents::new(vec![extent(0, 0x10, u64::MAX)]);

    assert_eq!(extents.file_offset(1, 4), None);
}

/// File offset of the PE fixture's base relocation table.
fn pe_reloc_table_offset(data: &[u8], pe: &PE) -> usize {
    let pe_header = u32::from_le_bytes(data[0x3c..0x40].try_into().expect("4 bytes")) as usize;
    let reloc_dir = pe_header + 24 + 112 + 5 * 8;
    let rva = u32::from_le_bytes(data[reloc_dir..reloc_dir + 4].try_into().expect("4 bytes"));
    pe_extents(pe)
        .file_offset(u64::from(rva), 8)
        .expect("the relocation table must be file-backed") as usize
}

#[test]
fn test_pe_fixture_relocation_table_is_read_to_its_end() {
    let data = read_fixture("test_binary_pe.exe");
    let pe = PE::parse(&data).expect("fixture must parse");

    let (targets, fault) = pe_walk(&pe, &data);
    let is_complete = fault.is_none();

    assert!(is_complete);
    let image_size = pe
        .sections
        .iter()
        .map(|s| u64::from(s.virtual_address) + u64::from(s.virtual_size))
        .max()
        .expect("fixture has sections");
    assert!(targets.iter().all(|target| *target < image_size));
}

#[test]
fn test_pe_malformed_block_ends_the_walk_and_keeps_earlier_targets() {
    let mut data = read_fixture("test_binary_pe.exe");
    let pe = PE::parse(&data).expect("fixture must parse");
    let (all_targets, _) = pe_walk(&pe, &data);
    let table = pe_reloc_table_offset(&data, &pe);
    let first_size =
        u32::from_le_bytes(data[table + 4..table + 8].try_into().expect("4 bytes")) as usize;
    // A block size below the 8-byte header is malformed.
    let second_size = table + first_size + 4;
    data[second_size..second_size + 4].copy_from_slice(&4u32.to_le_bytes());
    let pe = PE::parse(&data).expect("fixture must still parse");

    let (targets, fault) = pe_walk(&pe, &data);
    let is_complete = fault.is_none();

    assert!(!is_complete);
    assert!(!targets.is_empty());
    assert!(targets.len() < all_targets.len());
}

#[test]
fn test_overlapping_extents_resolve_every_address_some_range_covers() {
    // The second range starts inside the first and ends before it does.
    let nested = Extents::new(vec![
        extent(0x1000, 0x2000, 0),
        extent(0x1800, 0x100, 0x9000),
    ]);
    // The second range runs past the end of the first.
    let staggered = Extents::new(vec![extent(0x1000, 0x100, 0), extent(0x1080, 0x100, 0x500)]);

    assert_eq!(nested.file_offset(0x1900, 8), Some(0x900));
    assert_eq!(nested.file_offset(0x2ff8, 8), Some(0x1ff8));
    assert_eq!(staggered.file_offset(0x1090, 8), Some(0x90));
    assert_eq!(staggered.file_offset(0x1100, 8), Some(0x580));
    assert_eq!(staggered.file_offset(0x1180, 8), None);
}

/// Parses the ELF fixture after `patch` has edited its bytes.
fn patched_elf_fixture(patch: impl FnOnce(&mut Vec<u8>, &Elf)) -> Vec<u8> {
    let original = read_fixture("test_binary_elf");
    let elf = Elf::parse(&original).expect("fixture must parse");
    let mut data = original.clone();
    patch(&mut data, &elf);
    data
}

#[test]
fn test_elf_rela_entry_whose_slot_is_outside_loaded_memory_contributes_no_target() {
    let data = patched_elf_fixture(|data, elf| {
        let rela_address = elf.dynamic.as_ref().expect("fixture is dynamic").info.rela as u64;
        let table = elf_extents(elf)
            .file_offset(rela_address, 24)
            .expect("the RELA table must be file-backed") as usize;
        // r_offset is the first field of the first entry.
        data[table..table + 8].copy_from_slice(&0x7fff_ffff_0000_u64.to_le_bytes());
    });
    let elf = Elf::parse(&data).expect("patched fixture must parse");
    let relative_count = elf
        .dynrelas
        .iter()
        .filter(|r| r.r_type == R_X86_64_RELATIVE)
        .count();
    assert_eq!(
        elf.dynrelas.iter().next().map(|r| r.r_type),
        Some(R_X86_64_RELATIVE)
    );

    assert_eq!(elf_targets(&elf, &data).len(), relative_count - 1);
}

#[test]
fn test_elf_section_whose_address_no_segment_maps_is_not_loaded_data() {
    let data = patched_elf_fixture(|data, elf| {
        let index = elf
            .section_headers
            .iter()
            .position(|sh| elf.shdr_strtab.get_at(sh.sh_name) == Some(".rodata"))
            .expect("fixture has .rodata");
        let header = elf.header.e_shoff as usize + index * usize::from(elf.header.e_shentsize);
        let moved = elf.section_headers[index].sh_addr + 0x1000;
        // sh_addr is 16 bytes into a 64-bit section header.
        data[header + 16..header + 24].copy_from_slice(&moved.to_le_bytes());
    });

    let info = ElfParser::new()
        .parse(&data)
        .expect("patched fixture must parse");

    assert!(!has_loaded_data(&info, ".rodata"));
    assert!(has_loaded_data(&info, ".data"));
}
