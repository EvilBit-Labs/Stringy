//! DWARF debug info strings (ELF only).
//!
//! Reads the compiler identification, build directory, source file names and
//! the names of functions, variables and types from an ELF file's `.debug_*`
//! sections with `gimli`. Every string comes from a parsed structure, so the
//! rows skip the byte-scan gates the same way PE resource strings do.

use std::collections::HashMap;
use std::convert::Infallible;

use gimli::{EndianSlice, Reader, RunTimeEndian, Section, SectionId};
use goblin::elf::Elf;
use goblin::elf::header::ET_REL;
use goblin::elf::section_header::{SHF_COMPRESSED, SHT_NOBITS};

use crate::types::{Encoding, FoundString, StringSource, Tag};

#[cfg(test)]
mod tests;

const DEBUG_INFO: &str = ".debug_info";

// Tags by kind of row. A unit name that is not a path is a build fact only.
const BUILD_FACT: &[Tag] = &[Tag::BuildInfo];
const BUILD_PATH: &[Tag] = &[Tag::BuildInfo, Tag::FilePath];
const SOURCE_PATH: &[Tag] = &[Tag::FilePath];
const SYMBOL: &[Tag] = &[Tag::DebugSymbol];

/// Why reading stopped before the end of the debug info.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopReason {
    /// The work limit was reached; the rows read so far are kept.
    Budget,
    /// Some debug info could not be parsed; the rows that could be read are kept.
    Damage,
}

impl StopReason {
    /// The one line printed to stderr when reading stopped early.
    pub(crate) fn warning(self) -> &'static str {
        match self {
            Self::Budget => {
                "Warning: DWARF debug info is larger than the read limit; strings read before \
                 the limit are kept (raise it with --max-dwarf-size)"
            }
            Self::Damage => {
                "Warning: malformed DWARF debug info could not be fully parsed; strings that \
                 could be read are kept"
            }
        }
    }
}

impl From<gimli::Error> for StopReason {
    fn from(_: gimli::Error) -> Self {
        Self::Damage
    }
}

/// Rows read from debug info, and why reading stopped early if it did.
#[derive(Debug, Default)]
pub(crate) struct DwarfStrings {
    pub strings: Vec<FoundString>,
    pub stopped: Option<StopReason>,
}

/// Debug sections of an ELF file by name.
type Sections<'a> = HashMap<&'a str, &'a [u8]>;
type Slice<'a> = EndianSlice<'a, RunTimeEndian>;
type Dwarf<'a> = gimli::Dwarf<Slice<'a>>;
type Unit<'a> = gimli::Unit<Slice<'a>>;

/// Reads the DWARF strings of an ELF file, doing at most `budget` bytes of work.
///
/// Returns nothing, and no stop reason, for input that is not ELF, is a
/// relocatable object, has no `.debug_info`, or keeps it compressed.
pub(crate) fn extract_dwarf_strings(data: &[u8], budget: usize) -> DwarfStrings {
    let Some((sections, endian)) = debug_sections(data) else {
        return DwarfStrings::default();
    };
    // gimli aims never to panic on bad input; the guard keeps a case where it
    // does from aborting the run, as `parse_guarded` does for PE resources.
    std::panic::catch_unwind(|| read_sections(&sections, endian, budget)).unwrap_or(DwarfStrings {
        strings: Vec::new(),
        stopped: Some(StopReason::Damage),
    })
}

fn debug_sections(data: &[u8]) -> Option<(Sections<'_>, RunTimeEndian)> {
    let elf = Elf::parse(data).ok()?;
    if elf.header.e_type == ET_REL {
        return None;
    }
    let mut sections = Sections::new();
    for header in &elf.section_headers {
        let Some(name) = elf.shdr_strtab.get_at(header.sh_name) else {
            continue;
        };
        // A compressed section is treated as absent; gimli does not decompress.
        let is_compressed = header.sh_flags & u64::from(SHF_COMPRESSED) != 0;
        if !name.starts_with(".debug_") || header.sh_type == SHT_NOBITS || is_compressed {
            continue;
        }
        let bytes = usize::try_from(header.sh_offset)
            .ok()
            .and_then(|start| data.get(start..))
            .map(|rest| {
                let size = usize::try_from(header.sh_size).unwrap_or(usize::MAX);
                rest.get(..size).unwrap_or(rest)
            });
        if let Some(bytes) = bytes {
            sections.entry(name).or_insert(bytes);
        }
    }
    let endian = if elf.little_endian {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    sections
        .contains_key(DEBUG_INFO)
        .then_some((sections, endian))
}

fn read_sections(sections: &Sections<'_>, endian: RunTimeEndian, budget: usize) -> DwarfStrings {
    let section = |id: SectionId| {
        let bytes = sections.get(id.name()).copied().unwrap_or_default();
        Ok::<_, Infallible>(EndianSlice::new(bytes, endian))
    };
    let Ok(dwarf) = Dwarf::load(section);
    let mut out = Collector {
        budget,
        ..Collector::default()
    };
    let mut stopped = None;
    let mut headers = dwarf.units();
    loop {
        let header = match headers.next() {
            Ok(Some(header)) => header,
            Ok(None) => break,
            Err(_) => {
                // A bad unit header hides where the next unit starts.
                stopped = Some(StopReason::Damage);
                break;
            }
        };
        match read_unit(&dwarf, header, &mut out) {
            Ok(()) => {}
            // A damaged unit is skipped; the units after it are still read.
            Err(StopReason::Damage) => stopped = Some(StopReason::Damage),
            Err(StopReason::Budget) => {
                stopped = Some(StopReason::Budget);
                break;
            }
        }
    }
    DwarfStrings {
        strings: out.strings,
        stopped,
    }
}

/// Rows read so far, one per distinct text, and the work still allowed.
#[derive(Default)]
struct Collector {
    budget: usize,
    row_by_text: HashMap<String, usize>,
    strings: Vec<FoundString>,
}

impl Collector {
    fn charge(&mut self, cost: usize) -> Result<(), StopReason> {
        self.budget = self.budget.checked_sub(cost).ok_or(StopReason::Budget)?;
        Ok(())
    }

    /// Adds a row for `text`, or adds `tags` to the row that already has it.
    fn emit(&mut self, tags: &[Tag], text: &[u8]) -> Result<(), StopReason> {
        // Charged before decoding: many entries can name one long string.
        self.charge(text.len())?;
        let text = String::from_utf8_lossy(text);
        if text.trim().is_empty() {
            return Ok(());
        }
        let known = self.row_by_text.get(text.as_ref()).copied();
        if let Some(row) = known.and_then(|index| self.strings.get_mut(index)) {
            for tag in tags {
                if !row.tags.contains(tag) {
                    row.tags.push(tag.clone());
                }
            }
            return Ok(());
        }
        let text = text.into_owned();
        self.row_by_text.insert(text.clone(), self.strings.len());
        let length = u32::try_from(text.len()).unwrap_or(u32::MAX);
        self.strings.push(
            FoundString::new(text, Encoding::Utf8, 0, length, StringSource::DebugInfo)
                .with_section(DEBUG_INFO.to_string())
                .with_tags(tags.to_vec()),
        );
        Ok(())
    }
}

fn read_unit<'a>(
    dwarf: &Dwarf<'a>,
    header: gimli::UnitHeader<Slice<'a>>,
    out: &mut Collector,
) -> Result<(), StopReason> {
    out.charge(header.length_including_self())?;
    charge_abbreviations(dwarf, &header, out)?;
    let unit = match dwarf.unit(header) {
        Ok(unit) => unit,
        Err(_) => {
            // gimli parses the unit's line-table header before it can fail,
            // so a unit that cannot be set up is charged the most that costs.
            out.charge(dwarf.debug_line.reader().len())?;
            return Err(StopReason::Damage);
        }
    };

    if let Some(name) = unit.name {
        let is_path = name.slice().iter().any(|b| matches!(b, b'/' | b'\\'));
        out.emit(if is_path { BUILD_PATH } else { BUILD_FACT }, name.slice())?;
    }
    if let Some(directory) = unit.comp_dir {
        out.emit(BUILD_PATH, directory.slice())?;
    }
    read_source_files(dwarf, &unit, out)?;
    read_entries(dwarf, &unit, out)
}

/// Charges the abbreviation table a unit names before gimli parses it. Units
/// can share or overlap tables, and gimli parses the table once per unit.
fn charge_abbreviations<'a>(
    dwarf: &Dwarf<'a>,
    header: &gimli::UnitHeader<Slice<'a>>,
    out: &mut Collector,
) -> Result<(), StopReason> {
    let mut table = *dwarf.debug_abbrev.reader();
    table.skip(header.debug_abbrev_offset().0)?;
    loop {
        let before = table.len();
        if table.read_uleb128()? == 0 {
            return Ok(());
        }
        table.read_uleb128()?; // tag
        table.read_u8()?; // has children
        loop {
            let (name, form) = (table.read_uleb128()?, table.read_uleb128()?);
            if form == u64::from(gimli::DW_FORM_implicit_const.0) {
                table.read_sleb128()?;
            }
            if name == 0 && form == 0 {
                break;
            }
        }
        out.charge(before.saturating_sub(table.len()))?;
    }
}

fn read_source_files<'a>(
    dwarf: &Dwarf<'a>,
    unit: &Unit<'a>,
    out: &mut Collector,
) -> Result<(), StopReason> {
    let Some(program) = &unit.line_program else {
        return Ok(());
    };
    let header = program.header();
    out.charge(header.header_length())?;
    for file in header.file_names() {
        let name = dwarf.attr_string(unit, file.path_name())?;
        // Directory 0 is the build directory. It has its own row and is not
        // prepended, so paths read as the compiler was given them.
        let directory = match file.directory_index() {
            0 => None,
            _ => file.directory(header),
        };
        match directory {
            Some(directory) if !name.slice().starts_with(b"/") => {
                let directory = dwarf.attr_string(unit, directory)?;
                let path = [directory.slice(), b"/", name.slice()].concat();
                out.emit(SOURCE_PATH, &path)?;
            }
            _ => out.emit(SOURCE_PATH, name.slice())?,
        }
    }
    Ok(())
}

fn read_entries<'a>(
    dwarf: &Dwarf<'a>,
    unit: &Unit<'a>,
    out: &mut Collector,
) -> Result<(), StopReason> {
    let mut entries = unit.entries_raw(None)?;
    while !entries.is_empty() {
        let Some(abbreviation) = entries.read_abbreviation()? else {
            continue;
        };
        let attributes = abbreviation.attributes();
        // An entry one byte long can still declare many attributes.
        out.charge(attributes.len())?;
        let (wanted, tags) = match abbreviation.tag() {
            gimli::DW_TAG_compile_unit => (gimli::DW_AT_producer, BUILD_FACT),
            gimli::DW_TAG_subprogram
            | gimli::DW_TAG_variable
            | gimli::DW_TAG_structure_type
            | gimli::DW_TAG_class_type
            | gimli::DW_TAG_union_type
            | gimli::DW_TAG_enumeration_type => (gimli::DW_AT_name, SYMBOL),
            _ => {
                entries.skip_attributes(attributes)?;
                continue;
            }
        };
        for spec in attributes {
            let attribute = entries.read_attribute(*spec)?;
            if attribute.name() == wanted {
                out.emit(tags, dwarf.attr_string(unit, attribute.value())?.slice())?;
            }
        }
    }
    Ok(())
}
