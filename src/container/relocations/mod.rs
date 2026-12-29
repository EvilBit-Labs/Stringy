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

/// Tells the user that a relocation table could not be read to its end.
///
/// Without this, a damaged or tampered table looks like a binary that has no
/// relocated pointers.
fn warn_cut_short(format: &str, detail: &str) {
    eprintln!(
        "Warning: {format} relocation data is malformed or truncated ({detail}); \
         some strings may be missing the referenced flag"
    );
}

/// Width in bytes of a pointer slot.
fn pointer_width(is_64: bool) -> u64 {
    if is_64 { 8 } else { 4 }
}

/// Reads one pointer-sized value from `data` at `offset`.
fn read_pointer(data: &[u8], offset: u64, is_64: bool, little_endian: bool) -> Option<u64> {
    let start = usize::try_from(offset).ok()?;
    let width = usize::try_from(pointer_width(is_64)).ok()?;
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
///
/// Other machines (MIPS, PowerPC, RISC-V, ...) yield no targets.
fn elf_relative_type(machine: u16) -> Option<u32> {
    match machine {
        EM_X86_64 => Some(R_X86_64_RELATIVE),
        EM_386 => Some(R_386_RELATIVE),
        EM_AARCH64 => Some(R_AARCH64_RELATIVE),
        EM_ARM => Some(R_ARM_RELATIVE),
        _ => None,
    }
}

/// One address range that has bytes in the file.
#[derive(Debug, Clone, Copy)]
struct Extent {
    start: u64,
    len: u64,
    file_offset: u64,
}

/// File-backed address ranges, for mapping a slot address to a file offset.
///
/// Sorted by start address so each lookup is a binary search: section and
/// segment counts come from the file, and so does the number of slots looked
/// up.
pub(crate) struct Extents(Vec<Extent>);

impl Extents {
    /// Sorts the ranges and clips each to the part no lower-starting range
    /// already covers, so the result is disjoint and a lookup is exact even
    /// when a malformed file declares overlapping ranges.
    fn new(mut ranges: Vec<Extent>) -> Self {
        ranges.sort_by_key(|extent| extent.start);
        let mut covered_until = 0u64;
        let mut disjoint = Vec::with_capacity(ranges.len());
        for extent in ranges {
            let end = extent.start.saturating_add(extent.len);
            let clip = covered_until.saturating_sub(extent.start).min(extent.len);
            if let Some(file_offset) = extent.file_offset.checked_add(clip)
                && clip < extent.len
            {
                disjoint.push(Extent {
                    start: extent.start + clip,
                    len: extent.len - clip,
                    file_offset,
                });
            }
            covered_until = covered_until.max(end);
        }
        Self(disjoint)
    }

    /// File offset of the `width`-byte slot at `address`.
    ///
    /// `None` unless the whole slot lies inside one range: a slot that
    /// straddles the end would take its high bytes from whatever follows in
    /// the file and yield a wrong address instead of none.
    pub(crate) fn file_offset(&self, address: u64, width: u64) -> Option<u64> {
        let index = self
            .0
            .partition_point(|extent| extent.start <= address)
            .checked_sub(1)?;
        let extent = self.0.get(index)?;
        let delta = address.checked_sub(extent.start)?;
        if delta.checked_add(width)? > extent.len {
            return None;
        }
        extent.file_offset.checked_add(delta)
    }
}

/// The address ranges an ELF's loadable segments occupy in memory, zero-fill
/// tails included. The file offsets are unused.
fn elf_memory_extents(elf: &Elf) -> Extents {
    Extents::new(
        elf.program_headers
            .iter()
            .filter(|ph| ph.p_type == PT_LOAD)
            .map(|ph| Extent {
                start: ph.p_vaddr,
                len: ph.p_memsz,
                file_offset: 0,
            })
            .collect(),
    )
}

/// The file-backed ranges of an ELF's loadable segments.
pub(crate) fn elf_extents(elf: &Elf) -> Extents {
    Extents::new(
        elf.program_headers
            .iter()
            .filter(|ph| ph.p_type == PT_LOAD)
            .map(|ph| Extent {
                start: ph.p_vaddr,
                len: ph.p_filesz,
                file_offset: ph.p_offset,
            })
            .collect(),
    )
}

/// Collects the virtual addresses that an ELF's relative dynamic relocations
/// point at.
///
/// Reads x86-64, x86, AArch64 and ARM; any other machine yields no targets.
pub(crate) fn elf_targets(elf: &Elf, data: &[u8]) -> Vec<u64> {
    let Some(relative_type) = elf_relative_type(elf.header.e_machine) else {
        return Vec::new();
    };
    let width = pointer_width(elf.is_64);
    // A RELA entry's target is its addend, so nothing reads its slot; an
    // entry whose slot is not in loaded memory is still not a real pointer.
    let memory = elf_memory_extents(elf);
    let entries = elf
        .dynrelas
        .iter()
        .chain(elf.dynrels.iter())
        .filter(|reloc| reloc.r_type == relative_type)
        .filter(|reloc| memory.file_offset(reloc.r_offset, width).is_some())
        .map(|reloc| (reloc.r_offset, reloc.r_addend));
    let extents = elf_extents(elf);
    relative_targets(entries, |slot| {
        let offset = extents.file_offset(slot, width)?;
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
            .map(|section| Extent {
                start: u64::from(section.virtual_address),
                len: u64::from(section.size_of_raw_data),
                file_offset: u64::from(section.pointer_to_raw_data),
            })
            .collect(),
    )
}

/// [`pe_targets`] plus, when the relocation table could not be read to its
/// end, what stopped the walk.
///
/// A malformed block ends the walk and a malformed word ends its block; the
/// targets found before it are kept. Words are resolved one block at a time,
/// so memory does not grow with the size of the table.
fn pe_walk(pe: &PE, data: &[u8]) -> (Vec<u64>, Option<String>) {
    let Some(relocations) = pe.relocation_data.as_ref() else {
        return (Vec::new(), None);
    };
    let extents = pe_extents(pe);
    let read_slot = |slot_rva: u32, is_64: bool| {
        let offset = extents.file_offset(u64::from(slot_rva), pointer_width(is_64))?;
        read_pointer(data, offset, is_64, true)
    };
    let mut targets = Vec::new();
    let mut fault = None;
    for (index, block) in relocations.blocks().enumerate() {
        let block = match block {
            Ok(block) => block,
            Err(error) => {
                fault = Some(format!("base relocation block {index}: {error}"));
                break;
            }
        };
        let mut words = Vec::new();
        for word in block.words() {
            match word {
                Ok(word) => {
                    if let Some(slot_rva) = block.rva.checked_add(u32::from(word.offset())) {
                        words.push((slot_rva, word.reloc_type()));
                    }
                }
                Err(error) => {
                    fault = Some(format!(
                        "base relocation block {index} at RVA {:#x}: {error}",
                        block.rva
                    ));
                    break;
                }
            }
        }
        targets.extend(pe_slot_targets(words.into_iter(), pe.image_base, read_slot));
    }
    (targets, fault)
}

/// Collects the image-relative addresses that a PE's base relocations point at.
pub(crate) fn pe_targets(pe: &PE, data: &[u8]) -> Vec<u64> {
    let (targets, fault) = pe_walk(pe, data);
    if let Some(detail) = fault {
        warn_cut_short("PE", &detail);
    }
    targets
}

#[cfg(test)]
mod tests;
