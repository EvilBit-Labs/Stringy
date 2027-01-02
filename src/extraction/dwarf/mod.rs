//! DWARF debug info strings (ELF only).
//!
//! Reads the compiler identification, build directory, source file names and
//! the names of functions, variables and types from an ELF file's `.debug_*`
//! sections with `gimli`. Every string comes from a parsed structure, so the
//! rows skip the byte-scan gates the same way PE resource strings do.
//!
//! The input is untrusted, so the reader never hands gimli a job it has not
//! bounded: it walks each unit's entries and file list itself and charges the
//! work to a budget as it reads, whether the read then succeeds or fails.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::panic::{AssertUnwindSafe, catch_unwind};

use gimli::{AttributeValue, EndianSlice, Reader, RunTimeEndian, Section, SectionId};
use goblin::elf::Elf;
use goblin::elf::header::ET_REL;
use goblin::elf::section_header::{SHF_COMPRESSED, SHT_NOBITS};

use crate::types::{Encoding, FoundString, StringSource, Tag};

#[cfg(test)]
mod format_tests;
mod line_table;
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
                "Warning: DWARF debug info reading reached its work limit; strings read before \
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
type Value<'a> = AttributeValue<Slice<'a>>;

/// Reads the DWARF strings of an ELF file, doing at most `budget` bytes of work.
///
/// Returns nothing, and no stop reason, for input that is not ELF, is a
/// relocatable object, has no `.debug_info`, or compresses a debug section.
pub(crate) fn extract_dwarf_strings(data: &[u8], budget: usize) -> DwarfStrings {
    let Some((sections, endian, is_cut)) = debug_sections(data) else {
        return DwarfStrings::default();
    };
    let mut rows = read_sections(&sections, endian, budget);
    if is_cut {
        rows.stopped.get_or_insert(StopReason::Damage);
    }
    rows
}

/// The debug sections of an ELF file, its byte order, and whether any of
/// them claims bytes the file does not hold.
fn debug_sections(data: &[u8]) -> Option<(Sections<'_>, RunTimeEndian, bool)> {
    let elf = Elf::parse(data).ok()?;
    if elf.header.e_type == ET_REL {
        return None;
    }
    let mut sections = Sections::new();
    let mut is_cut = false;
    for header in &elf.section_headers {
        let Some(name) = elf.shdr_strtab.get_at(header.sh_name) else {
            continue;
        };
        // Legacy GNU compression renames a section `.zdebug_*`, and only the
        // sections it shrinks, so one such name means the set is incomplete.
        if name.starts_with(".zdebug_") {
            return None;
        }
        if !name.starts_with(".debug_") || header.sh_type == SHT_NOBITS {
            continue;
        }
        // gimli does not decompress, and reading the rest without one
        // compressed section would report sound debug info as damaged.
        if header.sh_flags & u64::from(SHF_COMPRESSED) != 0 {
            return None;
        }
        // goblin checks the bounds of string and relocation tables only.
        let rest = usize::try_from(header.sh_offset)
            .ok()
            .and_then(|start| data.get(start..))
            .unwrap_or_default();
        let size = usize::try_from(header.sh_size).unwrap_or(usize::MAX);
        is_cut |= size > rest.len();
        sections
            .entry(name)
            .or_insert(rest.get(..size).unwrap_or(rest));
    }
    let endian = if elf.little_endian {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    sections
        .contains_key(DEBUG_INFO)
        .then_some((sections, endian, is_cut))
}

fn read_sections(sections: &Sections<'_>, endian: RunTimeEndian, budget: usize) -> DwarfStrings {
    let mut out = Collector {
        budget,
        ..Collector::default()
    };
    let section = |id: SectionId| {
        let bytes = sections.get(id.name()).copied().unwrap_or_default();
        Ok::<_, Infallible>(EndianSlice::new(bytes, endian))
    };
    let Ok(dwarf) = Dwarf::load(section);
    // gimli aims never to panic on bad input; the guard keeps a case where it
    // does from aborting the run, and keeps the rows read before it.
    let stop = catch_unwind(AssertUnwindSafe(|| read_units(&dwarf, &mut out)))
        .unwrap_or(Err(StopReason::Damage));
    let stopped = match stop {
        Err(StopReason::Budget) => Some(StopReason::Budget),
        _ if out.is_damaged || stop.is_err() => Some(StopReason::Damage),
        _ => None,
    };
    DwarfStrings {
        strings: out.strings,
        stopped,
    }
}

fn read_units(dwarf: &Dwarf<'_>, out: &mut Collector) -> Result<(), StopReason> {
    let mut headers = dwarf.units();
    // A bad unit header hides where the next unit starts, so it ends the read.
    while let Some(header) = headers.next()? {
        // A damaged unit is skipped; the units after it are still read.
        let read = read_unit(dwarf, header, out);
        out.tolerate(read)?;
    }
    Ok(())
}

/// Rows read so far, one per distinct text, and the work still allowed.
#[derive(Default)]
struct Collector {
    budget: usize,
    is_damaged: bool,
    /// Line tables already read, by offset and string offsets base.
    line_tables_read: HashSet<(usize, usize)>,
    row_by_text: HashMap<String, usize>,
    strings: Vec<FoundString>,
}

impl Collector {
    fn charge(&mut self, cost: usize) -> Result<(), StopReason> {
        self.budget = self.budget.checked_sub(cost).ok_or(StopReason::Budget)?;
        Ok(())
    }

    /// Records damage and carries on; only a budget stop is passed to the caller.
    fn tolerate<T: Default>(&mut self, read: Result<T, StopReason>) -> Result<T, StopReason> {
        match read {
            Err(StopReason::Damage) => {
                self.is_damaged = true;
                Ok(T::default())
            }
            other => other,
        }
    }

    /// Adds a row for `text`, or adds `tags` to the row that already has it.
    fn emit(&mut self, tags: &[Tag], text: &[u8]) -> Result<(), StopReason> {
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
        // A row costs memory however few bytes of the file produced it: units
        // that share one file list can each resolve it to different text.
        self.charge(size_of::<FoundString>().saturating_add(text.len()))?;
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

/// What resolving a string attribute of one unit needs.
struct UnitStrings<'d, 'a> {
    dwarf: &'d Dwarf<'a>,
    format: gimli::Format,
    offsets_base: gimli::DebugStrOffsetsBase<usize>,
}

impl<'a> UnitStrings<'_, 'a> {
    /// The string `value` names, charged to the budget. `None` when `value`
    /// is not a string this file holds; a string that cannot be read is damage.
    fn text(&self, out: &mut Collector, value: Value<'a>) -> Result<Option<&'a [u8]>, StopReason> {
        let dwarf = self.dwarf;
        let (section, offset) = match value {
            AttributeValue::String(text) => {
                out.charge(text.len())?;
                return Ok(Some(text.slice()));
            }
            AttributeValue::DebugStrRef(offset) => (dwarf.debug_str.reader(), offset.0),
            AttributeValue::DebugLineStrRef(offset) => (dwarf.debug_line_str.reader(), offset.0),
            AttributeValue::DebugStrOffsetsIndex(index) => {
                let offsets = &dwarf.debug_str_offsets;
                let offset = offsets.get_str_offset(self.format, self.offsets_base, index);
                match out.tolerate(offset.map(Some).map_err(StopReason::from))? {
                    Some(offset) => (dwarf.debug_str.reader(), offset.0),
                    None => return Ok(None),
                }
            }
            // A supplementary (dwz) file is not read.
            AttributeValue::DebugStrRefSup(_) => return Ok(None),
            // Any other value is not a string: the attribute or field is damaged.
            _ => {
                out.is_damaged = true;
                return Ok(None);
            }
        };
        // gimli's own lookup scans to the terminator, or to the end of the
        // section, before the caller can charge it. This scan looks one byte
        // past the budget at most, so a scan the budget cut short fails its
        // charge, and a scan that finds no terminator is charged too.
        let rest = section.slice().get(offset..).unwrap_or_default();
        let window = rest.get(..out.budget.saturating_add(1)).unwrap_or(rest);
        let Some(length) = window.iter().position(|byte| *byte == 0) else {
            out.charge(window.len())?;
            out.is_damaged = true;
            return Ok(None);
        };
        // Charged before it is decoded: many entries can name one long string.
        out.charge(length)?;
        Ok(rest.get(..length))
    }

    fn emit(&self, out: &mut Collector, tags: &[Tag], value: Value<'a>) -> Result<(), StopReason> {
        match self.text(out, value)? {
            Some(text) => out.emit(tags, text),
            None => Ok(()),
        }
    }
}

fn read_unit<'a>(
    dwarf: &Dwarf<'a>,
    header: gimli::UnitHeader<Slice<'a>>,
    out: &mut Collector,
) -> Result<(), StopReason> {
    out.charge(header.length_including_self())?;
    charge_abbreviations(dwarf, &header, out)?;
    let abbreviations = dwarf.abbreviations(&header)?;
    let mut strings = UnitStrings {
        dwarf,
        format: header.format(),
        offsets_base: gimli::DebugStrOffsetsBase::default_for_encoding_and_file(
            header.encoding(),
            dwarf.file_type,
        ),
    };
    let mut entries = header.entries_raw(&abbreviations, None)?;
    let mut is_root = true;
    while !entries.is_empty() {
        let Some(abbreviation) = entries.read_abbreviation()? else {
            continue;
        };
        let attributes = abbreviation.attributes();
        // An entry one byte long can still declare many attributes.
        out.charge(attributes.len())?;
        if std::mem::take(&mut is_root) {
            read_root(&mut strings, &mut entries, attributes, out)?;
            continue;
        }
        let is_named = matches!(
            abbreviation.tag(),
            gimli::DW_TAG_subprogram
                | gimli::DW_TAG_variable
                | gimli::DW_TAG_structure_type
                | gimli::DW_TAG_class_type
                | gimli::DW_TAG_union_type
                | gimli::DW_TAG_enumeration_type
        );
        if !is_named {
            entries.skip_attributes(attributes)?;
            continue;
        }
        for spec in attributes {
            let attribute = entries.read_attribute(*spec)?;
            if attribute.name() == gimli::DW_AT_name {
                strings.emit(out, SYMBOL, attribute.value())?;
            }
        }
    }
    Ok(())
}

/// Reads the build facts of a unit from its first entry.
fn read_root<'a>(
    strings: &mut UnitStrings<'_, 'a>,
    entries: &mut gimli::EntriesRaw<'_, Slice<'a>>,
    attributes: &[gimli::AttributeSpecification],
    out: &mut Collector,
) -> Result<(), StopReason> {
    let (mut name, mut directory, mut producer, mut line_table) = (None, None, None, None);
    for spec in attributes {
        let attribute = entries.read_attribute(*spec)?;
        match (attribute.name(), attribute.value()) {
            (gimli::DW_AT_name, value) => name = Some(value),
            (gimli::DW_AT_comp_dir, value) => directory = Some(value),
            (gimli::DW_AT_producer, value) => producer = Some(value),
            (gimli::DW_AT_stmt_list, AttributeValue::DebugLineRef(offset)) => {
                line_table = Some(offset);
            }
            (gimli::DW_AT_stmt_list, _) => out.is_damaged = true,
            (gimli::DW_AT_str_offsets_base, AttributeValue::DebugStrOffsetsBase(base)) => {
                strings.offsets_base = base;
            }
            _ => {}
        }
    }
    // Resolved after the loop: an indexed string needs the offsets base,
    // which can come after the attribute that uses it.
    if let Some(producer) = producer {
        strings.emit(out, BUILD_FACT, producer)?;
    }
    if let Some(name) = name.map(|name| strings.text(out, name)).transpose()? {
        let name = name.unwrap_or_default();
        let is_path = name.iter().any(|byte| matches!(byte, b'/' | b'\\'));
        out.emit(if is_path { BUILD_PATH } else { BUILD_FACT }, name)?;
    }
    if let Some(directory) = directory {
        strings.emit(out, BUILD_PATH, directory)?;
    }
    // A type unit names its compile unit's line table; a second read of the
    // same table with the same offsets base adds no rows.
    let is_new = |offset: gimli::DebugLineOffset<usize>, out: &mut Collector| {
        let key = (offset.0, strings.offsets_base.0);
        out.line_tables_read.insert(key)
    };
    if let Some(offset) = line_table.filter(|offset| is_new(*offset, out)) {
        let read = line_table::read_source_files(strings, offset, out);
        out.tolerate(read)?;
    }
    Ok(())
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
    // The scan looks no further than the budget allows.
    let is_cut = table.len() > out.budget;
    if is_cut {
        table.truncate(out.budget)?;
    }
    let start = table.len();
    let scanned = scan_abbreviations(&mut table);
    // Charged even when the table is cut short: every unit that names it
    // would otherwise scan it again for free.
    out.charge(start.saturating_sub(table.len()))?;
    // gimli keeps the whole table in memory, at several times its file size.
    out.charge(*scanned.as_ref().unwrap_or(&0))?;
    // Only a scan that ran off the cut window is the limit; any other error
    // is damage in the table itself.
    let ran_out = matches!(scanned, Err(gimli::Error::UnexpectedEof(_))) || table.is_empty();
    if is_cut && ran_out {
        return Err(StopReason::Budget);
    }
    scanned.map(drop).map_err(StopReason::from)
}

/// Scans one abbreviation table and returns the memory gimli needs to hold it.
fn scan_abbreviations(table: &mut Slice<'_>) -> gimli::Result<usize> {
    let mut storage = 0_usize;
    // gimli accepts a table that ends without its closing zero.
    while !table.is_empty() && table.read_uleb128()? != 0 {
        table.read_uleb128()?; // tag
        table.read_u8()?; // has children
        storage = storage.saturating_add(size_of::<gimli::Abbreviation>());
        loop {
            storage = storage.saturating_add(size_of::<gimli::AttributeSpecification>());
            let (name, form) = (table.read_uleb128()?, table.read_uleb128()?);
            if form == u64::from(gimli::DW_FORM_implicit_const.0) {
                table.read_sleb128()?;
            }
            if name == 0 && form == 0 {
                break;
            }
        }
    }
    Ok(storage)
}
