//! Relocation target collection
//!
//! A relocation that the loader applies to an absolute pointer names the
//! pointer's slot. The address the slot holds is what the pointer refers to,
//! so that address (the "target") is what gets matched against string
//! addresses. Each collector here returns targets in the unit
//! [`crate::types::FoundString::rva`] uses for its format.
//!
//! Collection is best effort: anything missing, truncated or out of bounds is
//! skipped and whatever was read is returned.

mod macho;

pub(crate) use macho::macho_targets;

use goblin::elf::Elf;
use goblin::elf::header::{EM_386, EM_AARCH64, EM_ARM, EM_X86_64};
use goblin::elf::program_header::PT_LOAD;
use goblin::elf::reloc::{R_386_RELATIVE, R_AARCH64_RELATIVE, R_ARM_RELATIVE, R_X86_64_RELATIVE};
use goblin::pe::PE;
use goblin::pe::relocation::{IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW};

/// Reads one pointer-sized value from `data` at `offset`.
fn read_pointer(data: &[u8], offset: u64, is_64: bool, little_endian: bool) -> Option<u64> {
    let start = usize::try_from(offset).ok()?;
    let width = if is_64 { 8 } else { 4 };
    let bytes = data.get(start..start.checked_add(width)?)?;
    let mut buf = [0u8; 8];
    if little_endian {
        buf[..width].copy_from_slice(bytes);
        Some(u64::from_le_bytes(buf))
    } else {
        buf[8 - width..].copy_from_slice(bytes);
        Some(u64::from_be_bytes(buf))
    }
}

/// Resolves relative relocations to their targets.
///
/// Each entry is a slot address and, for RELA, the addend. A RELA target is
/// the addend itself; a REL target is whatever `read_slot` finds in the slot.
fn relative_targets(
    entries: impl Iterator<Item = (u64, Option<i64>)>,
    read_slot: impl Fn(u64) -> Option<u64>,
) -> Vec<u64> {
    entries
        .filter_map(|(slot, addend)| match addend {
            Some(addend) => u64::try_from(addend).ok(),
            None => read_slot(slot),
        })
        .collect()
}

/// The relative relocation type for an ELF machine, if this module reads it.
fn elf_relative_type(machine: u16) -> Option<u32> {
    match machine {
        EM_X86_64 => Some(R_X86_64_RELATIVE),
        EM_386 => Some(R_386_RELATIVE),
        EM_AARCH64 => Some(R_AARCH64_RELATIVE),
        EM_ARM => Some(R_ARM_RELATIVE),
        _ => None,
    }
}

/// File-backed address ranges, for mapping a slot address to a file offset.
///
/// Sorted so each lookup is a binary search: section and segment counts come
/// from the file, and so does the number of slots looked up.
struct Extents(Vec<(u64, u64, u64)>);

impl Extents {
    /// Takes `(start address, file-backed length, file offset)` ranges.
    fn new(mut ranges: Vec<(u64, u64, u64)>) -> Self {
        ranges.sort_unstable();
        Self(ranges)
    }

    // shortcut: only the nearest range starting at or below the address is
    // checked, so overlapping ranges (malformed input) can miss a slot;
    // upgrade to an interval structure if that ever matters.
    fn file_offset(&self, address: u64) -> Option<u64> {
        let index = self
            .0
            .partition_point(|&(start, _, _)| start <= address)
            .checked_sub(1)?;
        let &(start, length, offset) = self.0.get(index)?;
        let delta = address.checked_sub(start)?;
        (delta < length).then(|| offset.checked_add(delta))?
    }
}

/// The file-backed ranges of an ELF's loadable segments.
fn elf_extents(elf: &Elf) -> Extents {
    Extents::new(
        elf.program_headers
            .iter()
            .filter(|ph| ph.p_type == PT_LOAD)
            .map(|ph| (ph.p_vaddr, ph.p_filesz, ph.p_offset))
            .collect(),
    )
}

/// Collects the virtual addresses that an ELF's relative dynamic relocations
/// point at.
pub(crate) fn elf_targets(elf: &Elf, data: &[u8]) -> Vec<u64> {
    let Some(relative_type) = elf_relative_type(elf.header.e_machine) else {
        return Vec::new();
    };
    let entries = elf
        .dynrelas
        .iter()
        .chain(elf.dynrels.iter())
        .filter(|reloc| reloc.r_type == relative_type)
        .map(|reloc| (reloc.r_offset, reloc.r_addend));
    let extents = elf_extents(elf);
    relative_targets(entries, |slot| {
        let offset = extents.file_offset(slot)?;
        read_pointer(data, offset, elf.is_64, elf.little_endian)
    })
}

/// Resolves PE base relocation words to image-relative targets.
///
/// Each word is a slot RVA and a relocation type. `read_slot` is given the
/// slot RVA and whether to read 64 bits. Padding and other word types are
/// skipped, and so is a stored value below the image base.
fn pe_slot_targets(
    words: impl Iterator<Item = (u32, u8)>,
    image_base: u64,
    read_slot: impl Fn(u32, bool) -> Option<u64>,
) -> Vec<u64> {
    words
        .filter_map(|(slot_rva, reloc_type)| {
            let is_64 = match u16::from(reloc_type) {
                IMAGE_REL_BASED_DIR64 => true,
                IMAGE_REL_BASED_HIGHLOW => false,
                _ => return None,
            };
            read_slot(slot_rva, is_64)?.checked_sub(image_base)
        })
        .collect()
}

/// The file-backed ranges of a PE's sections, keyed by RVA.
fn pe_extents(pe: &PE) -> Extents {
    Extents::new(
        pe.sections
            .iter()
            .map(|section| {
                (
                    u64::from(section.virtual_address),
                    u64::from(section.size_of_raw_data),
                    u64::from(section.pointer_to_raw_data),
                )
            })
            .collect(),
    )
}

/// Collects the image-relative addresses that a PE's base relocations point at.
pub(crate) fn pe_targets(pe: &PE, data: &[u8]) -> Vec<u64> {
    let Some(relocations) = pe.relocation_data.as_ref() else {
        return Vec::new();
    };
    // A malformed block or word ends that walk; what came before is kept.
    let words = relocations
        .blocks()
        .map_while(Result::ok)
        .flat_map(|block| {
            block
                .words()
                .map_while(Result::ok)
                .filter_map(|word| {
                    let slot_rva = block.rva.checked_add(u32::from(word.offset()))?;
                    Some((slot_rva, word.reloc_type()))
                })
                .collect::<Vec<_>>()
        });
    let extents = pe_extents(pe);
    pe_slot_targets(words, pe.image_base, |slot_rva, is_64| {
        read_pointer(data, extents.file_offset(u64::from(slot_rva))?, is_64, true)
    })
}

#[cfg(test)]
mod tests;
