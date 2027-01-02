use crate::container::ContainerParser;
use crate::container::code_refs::{CodeArch, with_code_references};
use crate::types::{
    BinaryFormat, ContainerInfo, ExportInfo, ImportInfo, LocalSymbolInfo, Result, SectionInfo,
    SectionType, StringyError,
};
use goblin::Object;
use goblin::mach::symbols::{N_INDR, N_PBUD, N_PEXT, N_UNDF, Nlist};
use goblin::mach::{Mach, MachO};

/// Parser for Mach-O (Mach Object) binaries.
///
/// Supports both single architecture binaries and universal (fat) binaries.
/// Extracts sections, imports, and exports from Mach-O format executables,
/// dynamic libraries, and object files.
///
/// # Examples
///
/// ```rust
/// use stringy::container::{ContainerParser, macho::MachoParser};
///
/// let parser = MachoParser::new();
/// // Example usage (would require actual Mach-O binary data):
/// // let data = std::fs::read("example.dylib")?;
/// // if MachoParser::detect(&data) {
/// //     let container_info = parser.parse(&data)?;
/// //     println!("Found {} sections", container_info.sections.len());
/// // }
/// ```
pub struct MachoParser;

impl Default for MachoParser {
    fn default() -> Self {
        Self::new()
    }
}

impl MachoParser {
    /// Creates a new Mach-O parser instance.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Calculate section weight based on likelihood of containing meaningful strings
    ///
    /// Uses the same 1.0-10.0 scale as ELF and PE parsers for consistent ranking
    /// across formats.
    fn calculate_section_weight(
        section_type: SectionType,
        segment_name: &str,
        section_name: &str,
    ) -> f32 {
        match section_type {
            // String data sections get highest weight
            SectionType::StringData => {
                match (segment_name, section_name) {
                    // __cstring is the primary string section in Mach-O
                    ("__TEXT", "__cstring") => 10.0,
                    // Objective-C method names - high priority identifiers
                    ("__TEXT", "__objc_methname") => 10.0,
                    // Objective-C class names - high priority identifiers
                    ("__TEXT", "__objc_classname") => 10.0,
                    // __const may contain string constants
                    ("__TEXT", "__const") => 7.0,
                    // Unicode string literals
                    ("__TEXT", "__ustring") => 7.0,
                    // Core Foundation strings
                    ("__DATA_CONST", "__cfstring") => 7.0,
                    _ => 7.0,
                }
            }
            // Read-only data sections are likely to contain strings
            SectionType::ReadOnlyData => 4.0,
            // Writable data sections may contain strings but less likely
            SectionType::WritableData => 3.0,
            // Code sections unlikely to contain meaningful strings
            SectionType::Code => 1.0,
            // Debug sections may contain some strings but usually not user-facing
            SectionType::Debug => 2.0,
            // Resources (not applicable to Mach-O but included for completeness)
            SectionType::Resources => 7.0,
            // Other sections get minimal weight
            SectionType::Other => 1.0,
        }
    }

    /// Classifies Mach-O section based on its segment and section name.
    ///
    /// Returns the appropriate `SectionType` for string extraction prioritization.
    /// String data sections receive highest priority, followed by read-only data,
    /// then writable data, code, debug info, and finally other sections.
    fn classify_section(segment_name: &str, section_name: &str) -> SectionType {
        use SectionType::*;

        match (segment_name, section_name) {
            // String data sections - highest priority for string extraction
            ("__TEXT", "__cstring")
            | ("__TEXT", "__const")
            | ("__DATA_CONST", "__cfstring")
            | ("__TEXT", "__objc_methname")
            | ("__TEXT", "__objc_classname")
            | ("__TEXT", "__ustring") => StringData,

            // Read-only data sections
            ("__DATA_CONST", _) => ReadOnlyData,

            // Writable data sections
            ("__DATA", _) => WritableData,

            // Executable code sections
            ("__TEXT", "__text") | ("__TEXT", "__stubs") | ("__TEXT", "__stub_helper") => Code,

            // Debug sections
            ("__DWARF", _) => Debug,
            (_, name) if name.starts_with("__debug") => Debug,

            // Everything else
            _ => Other,
        }
    }

    /// Lists the imports: undefined symbols with no value, and prebound
    /// undefined symbols, that are not debug entries (stabs).
    fn extract_imports(symbols: &[(&str, Nlist)]) -> Vec<ImportInfo> {
        symbols
            .iter()
            .filter(|(_, nlist)| Self::is_import_symbol(nlist))
            .map(|(name, nlist)| ImportInfo::new((*name).to_string()).with_address(nlist.n_value))
            .collect()
    }

    /// Checks if a symbol is one the binary imports: not a stab, and either
    /// undefined with no value or prebound undefined.
    ///
    /// The stab test comes first because a stab's other fields do not mean what
    /// they mean on an ordinary symbol. The value test excludes common symbols,
    /// which have the undefined type but carry their size as the value and are
    /// provided by the file itself. A prebound undefined symbol is an import
    /// whatever its value.
    fn is_import_symbol(nlist: &Nlist) -> bool {
        !nlist.is_stab()
            && ((nlist.is_undefined() && nlist.n_value == 0) || nlist.get_type() == N_PBUD)
    }

    /// Lists the exports: defined external symbols that are neither private
    /// extern nor debug entries (stabs). Local symbols are not exports.
    fn extract_exports(symbols: &[(&str, Nlist)]) -> Vec<ExportInfo> {
        symbols
            .iter()
            .filter(|(name, nlist)| {
                Self::is_export_symbol(nlist) && Self::is_meaningful_symbol(name)
            })
            .map(|(name, nlist)| {
                // `ExportInfo::address` is not optional: 0 stands for "none".
                let address = Self::symbol_address(nlist).unwrap_or(0);
                ExportInfo::new((*name).to_string(), address)
            })
            .collect()
    }

    /// Checks if a symbol is one the binary exports: defined, external, and
    /// not private extern (the linker keeps those out of the exported interface).
    fn is_export_symbol(nlist: &Nlist) -> bool {
        Self::is_defined_symbol(nlist) && nlist.is_global() && nlist.n_type & N_PEXT == 0
    }

    /// Lists the symbols the binary defines but does not export: local and
    /// private extern symbols. Stabs never land here.
    fn extract_local_symbols(symbols: &[(&str, Nlist)]) -> Vec<LocalSymbolInfo> {
        symbols
            .iter()
            .filter(|(name, nlist)| {
                Self::is_local_symbol(nlist) && Self::is_meaningful_symbol(name)
            })
            .map(|(name, nlist)| {
                LocalSymbolInfo::new((*name).to_string(), Self::symbol_address(nlist))
            })
            .collect()
    }

    /// Checks if a symbol is defined by this file but not exported.
    fn is_local_symbol(nlist: &Nlist) -> bool {
        Self::is_defined_symbol(nlist) && !Self::is_export_symbol(nlist)
    }

    /// Checks if a symbol is defined by this file: not a stab and not an import.
    fn is_defined_symbol(nlist: &Nlist) -> bool {
        !nlist.is_stab() && !Self::is_import_symbol(nlist)
    }

    /// The value of a defined symbol when that value is an address.
    ///
    /// An indirect symbol is another symbol under a second name; its value is
    /// the string table offset of that other name. A common symbol (a defined
    /// entry of the undefined type) carries its size. Neither has an address.
    fn symbol_address(nlist: &Nlist) -> Option<u64> {
        (!matches!(nlist.get_type(), N_INDR | N_UNDF)).then_some(nlist.n_value)
    }

    /// Determines if a symbol name is meaningful for analysis.
    /// Filters out an empty name and a lone underscore, which name nothing.
    fn is_meaningful_symbol(name: &str) -> bool {
        !matches!(name, "" | "_")
    }

    /// Parses a single Mach-O binary and extracts container information.
    ///
    /// Processes all segments and their sections, extracting metadata needed
    /// for string analysis including section types, addresses, and permissions.
    ///
    /// `data` is the bytes `macho` was parsed from: the whole file, or one
    /// architecture's slice of a fat file (`is_slice`). Section offsets in
    /// the result are relative to `data`.
    fn parse_single_macho(
        &self,
        macho: &MachO,
        data: &[u8],
        is_slice: bool,
    ) -> Result<ContainerInfo> {
        let mut sections = self.extract_sections(macho)?;
        // Before the code sweep, which would otherwise warn about the same
        // overrun a second time.
        if is_slice {
            Self::cut_at_slice_end(&mut sections, data.len() as u64);
        }
        let symbols = symtab::read_symbols(macho, data);
        let imports = Self::extract_imports(&symbols);
        let exports = Self::extract_exports(&symbols);
        // TODO: Load command strings are not part of the extraction pipeline yet;
        // `stringy::extraction::extract_load_command_strings()` reads them.

        let info = ContainerInfo::new(BinaryFormat::MachO, sections, imports, exports, None)
            .with_local_symbols(Self::extract_local_symbols(&symbols))
            .with_relocation_targets(super::relocations::macho_targets(macho, data));
        let arch = CodeArch::from_macho_cputype(macho.header.cputype);
        Ok(with_code_references(info, data, arch))
    }

    /// Extracts section information from all segments in the Mach-O binary.
    fn extract_sections(&self, macho: &MachO) -> Result<Vec<SectionInfo>> {
        let mut sections = Vec::new();

        for segment in &macho.segments {
            let segment_name = segment.name().unwrap_or("unknown");

            for (section, _data) in segment.sections()? {
                if let Some(section_info) = self.process_section(segment_name, &section) {
                    sections.push(section_info);
                }
            }
        }

        Ok(sections)
    }

    /// Processes a single section and returns section info if the section is non-empty.
    fn process_section(
        &self,
        segment_name: &str,
        section: &goblin::mach::segment::Section,
    ) -> Option<SectionInfo> {
        // Skip empty sections
        if section.size == 0 {
            return None;
        }

        let section_name = section.name().unwrap_or("unknown");
        let section_type = Self::classify_section(segment_name, section_name);
        let weight = Self::calculate_section_weight(section_type, segment_name, section_name);
        let full_name = Self::format_section_name(segment_name, section_name);
        let has_file_data = !Self::is_zero_fill_section(section.flags);

        Some(
            SectionInfo::new(
                full_name,
                section.offset as u64,
                section.size,
                section_type,
                weight,
            )
            .with_rva(section.addr)
            .with_executable(
                Self::is_executable_section(segment_name, section_name)
                    || Self::has_instructions(section.flags),
            )
            .with_writable(Self::is_writable_section(segment_name))
            .with_loaded_data(has_file_data)
            .with_file_data(has_file_data),
        )
    }

    /// Whether a section's flags say it holds machine instructions. Unlike
    /// its name, the flags are what the loader and linker act on.
    fn has_instructions(flags: u32) -> bool {
        use goblin::mach::constants::{S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS};
        flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0
    }

    /// Whether a section's flags give it a zero-fill type (no bytes in the file).
    fn is_zero_fill_section(flags: u32) -> bool {
        use goblin::mach::constants::{
            S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL, SECTION_TYPE,
        };
        matches!(
            flags & SECTION_TYPE,
            S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
        )
    }

    /// Formats the full section name as "segment,section".
    fn format_section_name(segment_name: &str, section_name: &str) -> String {
        format!("{},{}", segment_name, section_name)
    }

    /// Determines if a section is executable based on segment and section names.
    fn is_executable_section(segment_name: &str, section_name: &str) -> bool {
        segment_name == "__TEXT" && section_name == "__text"
    }

    /// Determines if a section is writable based on segment name.
    fn is_writable_section(segment_name: &str) -> bool {
        matches!(segment_name, "__DATA" | "__DATA_DIRTY")
    }
}

impl ContainerParser for MachoParser {
    /// Detects if the provided data is a Mach-O binary format.
    ///
    /// Returns `true` if the data can be parsed as either a single Mach-O binary
    /// or a universal (fat) binary containing Mach-O architectures.
    fn detect(data: &[u8]) -> bool {
        matches!(Object::parse(data), Ok(Object::Mach(_)))
    }

    /// Parses Mach-O binary data and extracts container information.
    ///
    /// Supports both single architecture binaries and universal (fat) binaries.
    /// For fat binaries, parses the first available architecture.
    ///
    /// # Errors
    ///
    /// Returns `StringyError::ParseError` if:
    /// - The data is not a valid Mach-O format
    /// - Fat binary parsing fails
    /// - Section parsing encounters errors
    fn parse(&self, data: &[u8]) -> Result<ContainerInfo> {
        let mach = self.parse_mach_object(data)?;
        self.parse_from(&mach, data)
    }
}

impl MachoParser {
    /// Parse from an already-parsed goblin Mach object (avoids double-parse).
    pub fn parse_from(&self, mach: &Mach, data: &[u8]) -> Result<ContainerInfo> {
        match mach {
            Mach::Binary(macho) => self.parse_single_macho(macho, data, false),
            Mach::Fat(fat) => self.parse_fat_binary(fat, data),
        }
    }
}

impl MachoParser {
    /// Parses the raw data into a Mach object.
    fn parse_mach_object<'a>(&self, data: &'a [u8]) -> Result<Mach<'a>> {
        match Object::parse(data)? {
            Object::Mach(mach) => Ok(mach),
            _ => Err(StringyError::ParseError("Not a Mach-O file".to_string())),
        }
    }

    /// Parses a fat (universal) binary by extracting the first architecture.
    ///
    /// TODO: Consider parsing all architectures instead of just the first one
    /// for more comprehensive analysis in future versions.
    fn parse_fat_binary(
        &self,
        fat: &goblin::mach::MultiArch,
        data: &[u8],
    ) -> Result<ContainerInfo> {
        let arch = fat.iter_arches().next().ok_or_else(|| {
            StringyError::ParseError("No architectures found in fat binary".to_string())
        })?;

        let arch = arch?;
        let arch_data = fat_slice(&arch, data).ok_or_else(|| {
            StringyError::ParseError(format!(
                "Architecture data at offset {:#x}, size {:#x} extends beyond the {}-byte file",
                arch.offset,
                arch.size,
                data.len()
            ))
        })?;

        match Object::parse(arch_data)? {
            Object::Mach(Mach::Binary(macho)) => {
                let mut info = self.parse_single_macho(&macho, arch_data, true)?;
                // Extraction reads the whole file, so the offsets must be
                // file offsets.
                for section in &mut info.sections {
                    section.offset += u64::from(arch.offset);
                }
                Ok(info)
            }
            _ => Err(StringyError::ParseError(
                "Invalid architecture data in fat binary".to_string(),
            )),
        }
    }

    /// Cuts each section at the end of its slice, so that it cannot reach the
    /// bytes of another architecture. A zero-fill section has no bytes of its
    /// own to lose, so cutting it is not reported.
    fn cut_at_slice_end(sections: &mut [SectionInfo], slice_size: u64) {
        // The first one cut, as it was claimed: one line however many there are.
        let mut first_cut = None;
        for section in sections {
            let start = section.offset.min(slice_size);
            let size = section.size.min(slice_size - start);
            if size < section.size && section.has_loaded_data {
                first_cut
                    .get_or_insert_with(|| (section.name.clone(), section.offset, section.size));
            }
            section.offset = start;
            section.size = size;
        }
        if let Some((name, offset, size)) = first_cut {
            // The name comes from the file, so it is printed escaped.
            eprintln!(
                "Warning: a Mach-O section runs past the end of its architecture slice; \
                 only the part inside the slice is read (first: {name:?} at offset {offset:#x}, \
                 size {size:#x})"
            );
        }
    }
}

/// The bytes of one architecture's slice of a fat file, or `None` when its
/// declared extent does not lie inside the file.
pub(crate) fn fat_slice<'a>(arch: &goblin::mach::fat::FatArch, data: &'a [u8]) -> Option<&'a [u8]> {
    let offset = arch.offset as usize;
    data.get(offset..offset.checked_add(arch.size as usize)?)
}

mod symtab;

#[cfg(test)]
mod tests;
