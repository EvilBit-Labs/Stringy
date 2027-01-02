//! Pipeline orchestrator for Stringy.
//!
//! Wires together all processing stages (parsing, extraction, classification,
//! ranking, normalization, filtering, output) into a single `Pipeline::run`
//! entry point.

pub mod config;
pub mod filter;
pub mod normalizer;

pub use config::{EncodingFilter, FilterConfig, PipelineConfig};
pub use filter::FilterEngine;
pub use normalizer::ScoreNormalizer;

use std::path::Path;
use std::time::Instant;

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};

use crate::classification::{RankingEngine, SemanticClassifier, SymbolDemangler};
use crate::container::elf::ElfParser;
use crate::container::macho::MachoParser;
use crate::container::pe::PeParser;
use crate::extraction::{BasicExtractor, StringExtractor};
use crate::output::{OutputMetadata, format_output};
use crate::types::{
    BinaryFormat, ContainerInfo, FoundString, SectionInfo, SectionType, StringContext,
    StringyError, Tag,
};
use goblin::Object;

/// Top-level pipeline orchestrator.
#[derive(Debug)]
pub struct Pipeline {
    config: PipelineConfig,
}

impl Pipeline {
    /// Create a new `Pipeline` with the given configuration.
    #[must_use]
    pub fn new(config: PipelineConfig) -> Self {
        Self { config }
    }

    /// Run the full Stringy pipeline: load, parse, extract, classify, rank,
    /// normalize, filter, and output.
    ///
    /// # Errors
    ///
    /// Returns `StringyError` on I/O failure, parse failure, extraction
    /// failure, or output formatting failure.
    pub fn run(&self, file_path: &Path) -> crate::types::Result<()> {
        let start_time = Instant::now();
        let data = load_file(file_path)?;

        let pb = create_spinner();

        // -- Parsing --
        set_stage(&pb, "Parsing...");
        let container_info = parse_container(&data);

        // -- Extracting --
        set_stage(&pb, "Extracting...");
        let mut strings = extract_strings(&data, &container_info, &self.config)?;

        // -- Raw-mode early exit --
        // Raw mode bypasses classification, ranking, and normalization.
        // Reset dedup-assigned scores/tags and restore extraction offset order.
        if self.config.raw_mode {
            for s in &mut strings {
                s.score = 0;
                s.display_score = Some(0);
                s.tags = Vec::new();
                s.referenced = false;
                s.referenced_by = Vec::new();
            }
            strings.sort_by_key(|s| s.offset);
            pb.finish_and_clear();
            let elapsed = start_time.elapsed();
            return emit_output(
                &strings,
                &self.config,
                &container_info,
                strings.len(),
                elapsed,
            );
        }

        // -- Classifying --
        set_stage(&pb, "Classifying...");
        let (demangle_failures, classification_failures) =
            classify_strings(&mut strings, &container_info);

        // -- Ranking --
        set_stage(&pb, "Ranking...");
        rank_strings(&mut strings, &container_info, self.config.debug_mode);

        // -- Score normalization --
        // Map raw internal scores to a bounded 0-100 display range for all
        // non-raw executions so that output always shows normalized values.
        ScoreNormalizer::new().normalize(&mut strings);

        // -- Filtering --
        let total_count = strings.len();
        let filtered = FilterEngine::new().apply(strings, &self.config.filter_config);

        // -- Finish spinner, emit warnings --
        pb.finish_and_clear();
        emit_processing_warnings(demangle_failures, classification_failures);

        // -- Informational diagnostic when filters match nothing --
        if filtered.is_empty() && total_count > 0 {
            eprintln!(
                "Info: No strings matched the current filters \
                 ({total_count} extracted, 0 shown)\n  \
                 Try adjusting --min-len, --only-tags, --no-tags, or --enc to see more results"
            );
        }

        // -- Output --
        let elapsed = start_time.elapsed();
        emit_output(
            &filtered,
            &self.config,
            &container_info,
            total_count,
            elapsed,
        )
    }
}

// ---------------------------------------------------------------------------
// Private helpers -- each keeps `Pipeline::run` readable and `mod.rs` under
// the 500-line file limit.
// ---------------------------------------------------------------------------

/// Load file contents via memory-mapped I/O.
///
/// Uses [`mmap_guard::map_file()`] for zero-copy read-only access with
/// advisory locking and pre-flight validation. `map_file` returns an empty
/// buffer for an empty regular file, and an error for a zero-size input that
/// is not one (a device or pseudo-file).
fn load_file(file_path: &Path) -> crate::types::Result<mmap_guard::FileData> {
    mmap_guard::map_file(file_path).map_err(|e| {
        StringyError::IoError(std::io::Error::new(
            e.kind(),
            format!("{}: {}", file_path.display(), e),
        ))
    })
}

/// Create an `indicatif` spinner targeting stderr.
///
/// Returns a hidden (no-op) spinner when `NO_COLOR` is set or stderr is not a
/// terminal, respecting the <https://no-color.org> convention.
fn create_spinner() -> ProgressBar {
    if std::env::var_os("NO_COLOR").is_some()
        || !std::io::IsTerminal::is_terminal(&std::io::stderr())
    {
        return ProgressBar::hidden();
    }

    let pb = ProgressBar::with_draw_target(None, ProgressDrawTarget::stderr());
    if let Ok(style) = ProgressStyle::default_spinner().template("{spinner} {msg}") {
        pb.set_style(style);
    }
    pb.enable_steady_tick(std::time::Duration::from_millis(120));
    pb
}

/// Update the spinner message.
fn set_stage(pb: &ProgressBar, msg: &str) {
    pb.set_message(msg.to_string());
}

/// Parse container with a single `Object::parse()` call, avoiding the
/// double-parse that occurred when `detect_format()` and `parser.parse()`
/// each parsed independently.
fn parse_container(data: &[u8]) -> ContainerInfo {
    let parsed = match Object::parse(data) {
        Ok(obj) => obj,
        Err(e) => {
            eprintln!(
                "Info: Source identified as unknown data ({e}); \
                 proceeding with unstructured byte scan"
            );
            return build_unknown_container(data);
        }
    };

    let result = match parsed {
        Object::Elf(elf) => ElfParser::new().parse_with_data(&elf, data),
        Object::PE(pe) => PeParser::new().parse_from(&pe, data),
        Object::Mach(mach) => MachoParser::new().parse_from(&mach, data),
        _ => {
            eprintln!(
                "Info: Unsupported container format; \
                 proceeding with unstructured byte scan"
            );
            return build_unknown_container(data);
        }
    };

    match result {
        Ok(info) => info,
        Err(e) => {
            eprintln!(
                "Info: Container parse failed ({e}); \
                 proceeding with unstructured byte scan"
            );
            build_unknown_container(data)
        }
    }
}

/// Build a synthetic `ContainerInfo` for unknown/unparseable data.
fn build_unknown_container(data: &[u8]) -> ContainerInfo {
    let section = SectionInfo::new(
        "raw-bytes".to_string(),
        0,
        data.len() as u64,
        SectionType::Other,
        1.0,
    );
    ContainerInfo::new(BinaryFormat::Unknown, vec![section], vec![], vec![], None)
}

/// Run the extraction stage.
fn extract_strings(
    data: &[u8],
    container_info: &ContainerInfo,
    config: &PipelineConfig,
) -> crate::types::Result<Vec<FoundString>> {
    let extractor = BasicExtractor::new();
    extractor.extract(data, container_info, &config.extraction_config)
}

/// Classify and demangle all strings. Returns (demangle_failures, classification_failures).
///
/// In debug builds, the environment variables `STRINGY_TEST_INJECT_DEMANGLE_FAILURES`
/// and `STRINGY_TEST_INJECT_CLASSIFY_FAILURES` can inject additional failure counts
/// for integration testing of the warning emission path.
fn classify_strings(strings: &mut [FoundString], container_info: &ContainerInfo) -> (usize, usize) {
    let classifier = SemanticClassifier::new();
    let demangler = SymbolDemangler::new();

    let mut demangle_failures: usize = 0;
    let mut classification_failures: usize = 0;

    // Debug-only failure injection for integration testing of warning paths.
    #[cfg(debug_assertions)]
    {
        if let Ok(val) = std::env::var("STRINGY_TEST_INJECT_DEMANGLE_FAILURES")
            && let Ok(n) = val.parse::<usize>()
        {
            demangle_failures += n;
        }
        if let Ok(val) = std::env::var("STRINGY_TEST_INJECT_CLASSIFY_FAILURES")
            && let Ok(n) = val.parse::<usize>()
        {
            classification_failures += n;
        }
    }

    // Build section lookup map once for O(1) per-string access
    let section_map: std::collections::HashMap<&str, SectionType> = container_info
        .sections
        .iter()
        .map(|sec| (sec.name.as_str(), sec.section_type))
        .collect();

    // Suppress panic output from catch_unwind -- the default hook prints to stderr
    // before we can catch the panic, which pollutes user output.
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));

    for s in strings.iter_mut() {
        // Demangle (wrapping in catch_unwind for safety against third-party crate panics).
        // Only clone text for strings that look like mangled symbols to avoid
        // unconditional allocation overhead.
        let looks_mangled =
            s.text.starts_with("_Z") || s.text.starts_with("_R") || s.text.starts_with('?');
        let text_backup = if looks_mangled {
            Some(s.text.clone())
        } else {
            None
        };
        if looks_mangled {
            let demangle_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                demangler.demangle(s);
            }));
            if demangle_result.is_err() {
                demangle_failures += 1;
                if let Some(backup) = text_backup {
                    s.text = backup;
                }
            }
        }

        // Classify (catch panics from classifier as actual failures)
        let section_type = s
            .section
            .as_deref()
            .and_then(|name| section_map.get(name).copied())
            .unwrap_or(SectionType::Other);

        let context = StringContext::new(section_type, container_info.format, s.encoding, s.source);
        let context = match &s.section {
            Some(name) => context.with_section_name(name.clone()),
            None => context,
        };

        let text_ref = s.text.as_str();
        let classify_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            classifier.classify(text_ref, &context)
        }));

        match classify_result {
            Ok(tags) => {
                // A dotted file version such as "1.0.0.0" parses as an IPv4
                // address, so a bare dotted quad in version info is not tagged
                // IPv4. The Version tag is on every version-info field, so
                // this also hides a real address that is the whole value of,
                // say, Comments; one with a port is unambiguous and is kept.
                let is_bare_version = s.tags.contains(&Tag::Version) && !s.text.contains(':');
                for tag in tags {
                    if !s.tags.contains(&tag) && !(is_bare_version && tag == Tag::IPv4) {
                        s.tags.push(tag);
                    }
                }
            }
            Err(_) => {
                classification_failures += 1;
            }
        }
    }

    // Restore the previous panic hook
    std::panic::set_hook(prev_hook);

    (demangle_failures, classification_failures)
}

/// Score every string using the ranking engine.
fn rank_strings(strings: &mut [FoundString], container_info: &ContainerInfo, debug_mode: bool) {
    let ranking_engine = RankingEngine::new(debug_mode);

    // Build section lookup map once for O(1) per-string access
    let section_map: std::collections::HashMap<&str, &SectionInfo> = container_info
        .sections
        .iter()
        .map(|sec| (sec.name.as_str(), sec))
        .collect();

    for s in strings.iter_mut() {
        let section_info = s
            .section
            .as_deref()
            .and_then(|name| section_map.get(name).copied());
        ranking_engine.calculate_score(s, section_info);
    }
}

/// Format a processing-warning message when counters are non-zero.
///
/// Returns `Some(message)` when at least one counter is positive, `None`
/// otherwise. The returned message always starts with "Warning:" and only
/// includes non-zero counters.
#[must_use]
fn format_processing_warnings(
    demangle_failures: usize,
    classification_failures: usize,
) -> Option<String> {
    if demangle_failures == 0 && classification_failures == 0 {
        return None;
    }
    let mut parts = Vec::new();
    if demangle_failures > 0 {
        parts.push(format!(
            "{demangle_failures} symbol(s) could not be demangled (invalid mangled names)"
        ));
    }
    if classification_failures > 0 {
        parts.push(format!(
            "{classification_failures} string(s) failed semantic classification (unexpected content)"
        ));
    }
    Some(format!(
        "Warning: {}. Results may be incomplete for affected strings.",
        parts.join("; ")
    ))
}

/// Emit processing warnings to stderr when counters are non-zero.
fn emit_processing_warnings(demangle_failures: usize, classification_failures: usize) {
    if let Some(msg) = format_processing_warnings(demangle_failures, classification_failures) {
        eprintln!("{msg}");
    }
}

/// Split off the rows past `limit`, returning the rows to show and how many were cut.
fn apply_row_limit(strings: &[FoundString], limit: Option<usize>) -> (&[FoundString], usize) {
    let shown = limit.map_or(strings.len(), |n| n.min(strings.len()));
    (&strings[..shown], strings.len() - shown)
}

/// Apply the row limit and describe the result for the formatter.
fn output_view<'a>(
    strings: &'a [FoundString],
    config: &PipelineConfig,
    format: BinaryFormat,
    total_count: usize,
    elapsed: std::time::Duration,
) -> (&'a [FoundString], OutputMetadata) {
    // Top tags describe every matching row, not only those the limit shows.
    let top_tags = config
        .show_summary
        .then(|| OutputMetadata::compute_top_tags(strings, 5));
    let (strings, hidden_count) = apply_row_limit(strings, config.row_limit);
    let filtered_count = strings.len();

    let mut metadata = OutputMetadata::new(
        config.binary_name.clone(),
        config.output_format,
        total_count,
        filtered_count,
    )
    .with_show_summary(config.show_summary)
    .with_binary_format(format)
    .with_analysis_duration(elapsed)
    .with_hidden_strings(hidden_count);

    if let Some(top_tags) = top_tags {
        metadata = metadata.with_top_tags(top_tags);
    }

    (strings, metadata)
}

/// Format and print the final output.
fn emit_output(
    strings: &[FoundString],
    config: &PipelineConfig,
    container_info: &ContainerInfo,
    total_count: usize,
    elapsed: std::time::Duration,
) -> crate::types::Result<()> {
    let (strings, metadata) =
        output_view(strings, config, container_info.format, total_count, elapsed);

    let output = format_output(strings, &metadata)?;
    if !output.is_empty() {
        print!("{output}");
        if !output.ends_with('\n') {
            println!();
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests;
