//! Code reference target collection
//!
//! Code reaches most strings with an instruction that forms the string's
//! address from the program counter, which leaves no relocation. The sweeps
//! here read every executable section and return the addresses such
//! instructions form.
//!
//! Each section is decoded with its own address as the instruction address,
//! so the results are in the unit [`crate::types::FoundString::rva`] uses for
//! every format, with no conversion.
//!
//! A linear sweep also decodes data that sits between functions, so a result
//! is evidence, not proof. Collection is best effort and cannot fail: bytes
//! that do not decode are skipped.

#[cfg(feature = "disasm-arm64")]
mod aarch64;
#[cfg(any(not(feature = "disasm-arm64"), test))]
mod aarch64_fallback;
#[cfg(feature = "disasm-x86")]
mod x86;

#[cfg(test)]
mod tests;

#[cfg(test)]
use crate::types::SectionType;
use crate::types::{ContainerInfo, SectionInfo};

/// An instruction set a sweep exists for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeArch {
    /// x86-64
    X86_64,
    /// 64-bit ARM
    Aarch64,
}

impl CodeArch {
    /// The architecture of an ELF `e_machine` value.
    pub(crate) fn from_elf_machine(machine: u16) -> Option<Self> {
        match machine {
            goblin::elf::header::EM_X86_64 => Some(Self::X86_64),
            goblin::elf::header::EM_AARCH64 => Some(Self::Aarch64),
            _ => None,
        }
    }

    /// The architecture of a PE COFF `machine` value.
    pub(crate) fn from_pe_machine(machine: u16) -> Option<Self> {
        match machine {
            goblin::pe::header::COFF_MACHINE_X86_64 => Some(Self::X86_64),
            goblin::pe::header::COFF_MACHINE_ARM64 => Some(Self::Aarch64),
            _ => None,
        }
    }

    /// The architecture of a Mach-O `cputype` value.
    pub(crate) fn from_macho_cputype(cputype: u32) -> Option<Self> {
        match cputype {
            goblin::mach::cputype::CPU_TYPE_X86_64 => Some(Self::X86_64),
            goblin::mach::cputype::CPU_TYPE_ARM64 => Some(Self::Aarch64),
            _ => None,
        }
    }
}

/// The file bytes and address of every section a sweep reads: executable,
/// with bytes the loader maps at the section's address.
///
/// A section that runs past the end of the file is cut at the end.
fn code_sections<'a>(
    data: &'a [u8],
    sections: &'a [SectionInfo],
) -> impl Iterator<Item = (&'a [u8], u64)> {
    sections
        .iter()
        .filter(|s| s.is_code() && s.has_loaded_data)
        .filter_map(|s| {
            let start = usize::try_from(s.offset).ok()?;
            let size = usize::try_from(s.size).ok()?;
            let end = start.checked_add(size)?.min(data.len());
            Some((data.get(start..end)?, s.rva?))
        })
}

/// Whether a section a sweep reads claims bytes past the end of the file.
fn runs_past_file(data: &[u8], section: &SectionInfo) -> bool {
    section.is_code()
        && section.has_loaded_data
        && section
            .offset
            .checked_add(section.size)
            .and_then(|end| usize::try_from(end).ok())
            .is_none_or(|end| end > data.len())
}

/// Collects the addresses that address-forming instructions in `sections`
/// produce.
///
/// Returns nothing when `arch` is `None`, or is x86-64 in a build without
/// the x86 decoder.
///
/// Sweeps at most `data.len()` bytes in total. Sections that do not overlap
/// cannot hold more, and without the limit headers aliased over the same
/// bytes would multiply the work and the targets.
fn collect(data: &[u8], sections: &[SectionInfo], arch: Option<CodeArch>) -> Vec<u64> {
    let Some(arch) = arch else {
        return Vec::new();
    };
    let mut budget = data.len();
    let mut is_cut = sections.iter().any(|s| runs_past_file(data, s));
    let mut targets = Vec::new();
    for (code, address) in code_sections(data, sections) {
        let take = code.len().min(budget);
        is_cut |= take < code.len();
        budget -= take;
        targets.extend(sweep(arch, code.get(..take).unwrap_or_default(), address));
    }
    if is_cut {
        eprintln!(
            "Warning: code sections overlap or run past the end of the file; \
             some strings may be missing the referenced flag"
        );
    }
    targets
}

/// The addresses the sweep for `arch` finds in one section.
fn sweep(arch: CodeArch, code: &[u8], address: u64) -> Vec<u64> {
    match arch {
        #[cfg(feature = "disasm-x86")]
        CodeArch::X86_64 => x86::sweep(code, address),
        #[cfg(not(feature = "disasm-x86"))]
        CodeArch::X86_64 => Vec::new(),
        #[cfg(feature = "disasm-arm64")]
        CodeArch::Aarch64 => aarch64::sweep(code, address),
        #[cfg(not(feature = "disasm-arm64"))]
        CodeArch::Aarch64 => aarch64_fallback::sweep(code, address),
    }
}

/// Adds the code reference targets found in `data` to `info`.
pub(crate) fn with_code_references(
    info: ContainerInfo,
    data: &[u8],
    arch: Option<CodeArch>,
) -> ContainerInfo {
    let targets = collect(data, &info.sections, arch);
    info.with_code_reference_targets(targets)
}
