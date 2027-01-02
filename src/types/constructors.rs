//! Constructors and builder methods for container-related types

use super::{
    ContainerInfo, ExportInfo, ImportInfo, LocalSymbolInfo, ResourceMetadata, ResourceStringEntry,
    ResourceStringTable, ResourceType, SectionInfo, SectionType,
};

impl ContainerInfo {
    /// Create a new `ContainerInfo` instance
    ///
    /// This constructor should be used instead of struct literals to ensure
    /// all fields are properly initialized, especially when new fields are added.
    #[must_use]
    pub fn new(
        format: super::BinaryFormat,
        sections: Vec<SectionInfo>,
        imports: Vec<ImportInfo>,
        exports: Vec<ExportInfo>,
        resources: Option<Vec<ResourceMetadata>>,
    ) -> Self {
        Self {
            format,
            sections,
            imports,
            exports,
            resources,
            relocation_targets: Vec::new(),
            code_reference_targets: Vec::new(),
            local_symbols: Vec::new(),
        }
    }

    /// Sets the symbols the binary defines but does not export
    #[must_use]
    pub fn with_local_symbols(mut self, local_symbols: Vec<LocalSymbolInfo>) -> Self {
        self.local_symbols = local_symbols;
        self
    }

    /// Sets the addresses that address-forming instructions produce
    #[must_use]
    pub fn with_code_reference_targets(mut self, code_reference_targets: Vec<u64>) -> Self {
        self.code_reference_targets = code_reference_targets;
        self
    }

    /// Sets the addresses that relocated data pointers point at
    #[must_use]
    pub fn with_relocation_targets(mut self, relocation_targets: Vec<u64>) -> Self {
        self.relocation_targets = relocation_targets;
        self
    }
}

impl SectionInfo {
    /// Whether the section holds instructions: typed as code, or executable
    /// whatever its type.
    pub(crate) fn is_code(&self) -> bool {
        self.section_type == SectionType::Code || self.is_executable
    }

    /// Create a new `SectionInfo` instance
    #[must_use]
    pub fn new(
        name: String,
        offset: u64,
        size: u64,
        section_type: SectionType,
        weight: f32,
    ) -> Self {
        Self {
            name,
            offset,
            size,
            rva: None,
            section_type,
            is_executable: false,
            is_writable: false,
            weight,
            has_loaded_data: true,
            has_file_data: true,
        }
    }

    /// Sets whether the section has file bytes of its own and is mapped at run time
    #[must_use]
    pub fn with_loaded_data(mut self, has_loaded_data: bool) -> Self {
        self.has_loaded_data = has_loaded_data;
        self
    }

    /// Sets whether the section has bytes of its own in the file
    #[must_use]
    pub fn with_file_data(mut self, has_file_data: bool) -> Self {
        self.has_file_data = has_file_data;
        self
    }

    /// Sets the Relative Virtual Address
    #[must_use]
    pub fn with_rva(mut self, rva: u64) -> Self {
        self.rva = Some(rva);
        self
    }

    /// Sets the executable flag
    #[must_use]
    pub fn with_executable(mut self, is_executable: bool) -> Self {
        self.is_executable = is_executable;
        self
    }

    /// Sets the writable flag
    #[must_use]
    pub fn with_writable(mut self, is_writable: bool) -> Self {
        self.is_writable = is_writable;
        self
    }
}

impl ImportInfo {
    /// Create a new `ImportInfo` instance
    #[must_use]
    pub fn new(name: String) -> Self {
        Self {
            name,
            library: None,
            address: None,
            ordinal: None,
        }
    }

    /// Sets the library name
    #[must_use]
    pub fn with_library(mut self, library: String) -> Self {
        self.library = Some(library);
        self
    }

    /// Sets the address
    #[must_use]
    pub fn with_address(mut self, address: u64) -> Self {
        self.address = Some(address);
        self
    }

    /// Sets the ordinal
    #[must_use]
    pub fn with_ordinal(mut self, ordinal: u16) -> Self {
        self.ordinal = Some(ordinal);
        self
    }
}

impl ExportInfo {
    /// Create a new `ExportInfo` instance
    #[must_use]
    pub fn new(name: String, address: u64) -> Self {
        Self {
            name,
            address,
            ordinal: None,
        }
    }

    /// Sets the ordinal
    #[must_use]
    pub fn with_ordinal(mut self, ordinal: u16) -> Self {
        self.ordinal = Some(ordinal);
        self
    }
}

impl LocalSymbolInfo {
    /// Create a new `LocalSymbolInfo` instance
    #[must_use]
    pub fn new(name: String, address: Option<u64>) -> Self {
        Self { name, address }
    }

    /// Sets the address
    #[must_use]
    pub fn with_address(mut self, address: u64) -> Self {
        self.address = Some(address);
        self
    }
}

impl ResourceMetadata {
    /// Create a new `ResourceMetadata` instance
    #[must_use]
    pub fn new(resource_type: ResourceType, language: u32, data_size: usize) -> Self {
        Self {
            resource_type,
            language,
            data_size,
            offset: None,
        }
    }

    /// Sets the file offset
    #[must_use]
    pub fn with_offset(mut self, offset: u64) -> Self {
        self.offset = Some(offset);
        self
    }
}

impl ResourceStringTable {
    /// Create a new `ResourceStringTable` instance
    #[must_use]
    pub fn new(language: u32, entries: Vec<ResourceStringEntry>) -> Self {
        Self { language, entries }
    }
}

impl ResourceStringEntry {
    /// Create a new `ResourceStringEntry` instance
    #[must_use]
    pub fn new(id: u32, value: String) -> Self {
        Self { id, value }
    }
}
