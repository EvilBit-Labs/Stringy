# GOTCHAS.md

Hard-won lessons, edge cases, and "watch out for" patterns. Organized by domain.

## Struct Literals

### `FoundString`

Adding a field to `FoundString` requires updating its constructor and the struct literals in the deduplication tests (`extraction/dedup/tests/`). Search for an adjacent field (e.g., `noise_penalty: None,`) to find all sites. Outside test code, build a `FoundString` with `FoundString::new()` + builder methods, never a struct literal (`CODING_STANDARDS.md`, Public API); in tests the constructor is still preferred.

### `SectionInfo`

`SectionInfo` is `#[non_exhaustive]` -- struct literals are NOT valid outside the crate. Always construct via `SectionInfo::new()` and configure optional fields with `with_*` builder methods. When adding a field, update the struct definition, initialize it with a sensible default in `SectionInfo::new()`, and add the relevant builder method.

### `OutputMetadata`

Adding a field to `OutputMetadata` requires: (1) add field to struct, (2) initialize in `new()` with a sensible default, (3) add `with_*` builder method, (4) update unit tests in `output/mod.rs` for default assertion and builder test, (5) update TTY formatter if the field affects display (rename `_metadata` to `metadata` if unused).

### `ExtractionConfig`

Changing default values in `ExtractionConfig::default()` requires updating assertions in both `src/extraction/tests.rs` (`test_extraction_config_default`) and `tests/integration_extraction.rs` (`test_extraction_config_defaults`). Search for the field name (e.g., `min_length`) in both files.

## CLI

- `clap::value_parser!(usize).range(..)` does not exist -- use a custom `fn(s: &str) -> Result<usize, String>` value parser for range-constrained `usize` args
- `--only-tags`/`--no-tags` use `value_enum` (Tag derives `clap::ValueEnum`); clap owns parsing and the help "possible values" list. `Tag`'s `FromStr` delegates to `ValueEnum` and its `Display` renders the canonical CLI name -- all sourced from the `#[value(name = ...)]` attributes, so add or change a tag name in one place
- CLI flag changes in `main.rs` require updating `tests/integration_cli.rs` (uses `Command` with flag names)
- `Tag::from_str` accepts lowercase (`"url"`) but serde serializes PascalCase (`"Url"`) for variants without `#[serde(rename)]` -- tests comparing JSON output must use case-insensitive comparison or the serialized form
- `--raw` mode performs extraction only and then early-exits: ranking, normalization, and pipeline-level classification are skipped. `tags` are cleared, `score` is forced to 0, and `display_score` is set to `Some(0)`. `assert_cmd` tests run piped (non-TTY); use `format_table_with_mode(&strings, &metadata, true)` to test TTY table rendering
- Exit codes are typed: 0=success, 2=config/validation error, 3=file not found, 4=permission denied, 1=other. Tests asserting exit codes must match `StringyError::exit_code()` in `types/error.rs`
- `--no-tags` is the canonical flag name (kebab-case). Previously was `--notags` -- update all references when touching CLI flag names
- Short flags: `-j` (json), `-m` (min-len), `-t` (top). Do not add short flags for infrequent flags (--enc, --yara, --raw, --summary, --debug)
- `NO_COLOR` env var disables progress spinner. The spinner is also hidden when stderr is not a TTY
- `--enc ascii` is a CONTENT filter (`EncodingFilter::AsciiContent`), not a stored-encoding match. Extraction labels ASCII content as `Encoding::Utf8` (ASCII is a UTF-8 subset), so no row is ever `Encoding::Ascii`; `--enc ascii` matches rows whose `text.is_ascii()` and whose encoding is not UTF-16. `--enc utf8`/`--enc utf16*` still match the stored encoding. JSON output no longer emits `"encoding":"Ascii"` for narrow strings -- it emits `"Utf8"`
- Clap derive attributes (`long_help`, `about`, etc.) require string literals -- `const` values and `concat!` with consts do not work. The `cli_help_lists_all_canonical_tags` test in `integration_cli.rs` verifies the `ValueEnum`-generated "possible values" list in help contains every canonical tag name

## Dependencies

- `mmap-guard` -- wraps `memmap2` behind a safe API. Stringy uses it unconditionally via `mmap_guard::map_file()` in `pipeline/mod.rs`. The `unsafe` boundary lives in `mmap-guard`, not in Stringy. `mmap_guard::FileData` is an opaque type (since 0.4.0): values come only from `mmap_guard`'s own functions and cannot be built or matched. Access data via `Deref<Target = [u8]>`. The `FileData` value must be kept alive for the duration of data access to maintain the advisory lock.
- `memmap2` -- transitive dependency via `mmap-guard`. Never use directly; `Mmap::map` requires `unsafe`, which is forbidden by `#![forbid(unsafe_code)]` in both `lib.rs` and `main.rs`.
- `Cargo.lock` is committed. Do NOT run a blanket `cargo update`: a fresh resolve pulls `windows-sys` 0.101.0 (with `windows-link` 0.101.0; via `fs4`, `rustix`, `console`, `anstyle-*`) next to `windows-sys` 0.61.2 (with `windows-link` 0.2.1; required by `tempfile` `<0.62` and `winapi-util` `<=0.61`), and `deny.toml`'s `multiple-versions = "deny"` then fails `just deny`. Until those two accept `windows-sys` 0.101, update crates individually (`cargo update -p <crate>`) and re-run `just deny`. Never mask the duplicate with a `deny.toml` skip entry.

## CI

- cargo subcommands installed via mise (e.g. cargo-dist) must be invoked as standalone binaries (`dist plan`) not cargo subcommands (`cargo dist plan`) -- cargo can't find mise-managed subcommands
- Mergify merge protections evaluate from the **main branch** config, not the PR branch
- Quality/MSRV jobs use `dtolnay/rust-toolchain` -- do NOT use `just` recipes here (they use `mise exec --` which conflicts)

## Justfile Recipes

- All tool invocations must use `{{ mise_exec }}` prefix to ensure mise-managed versions
- Use `just rmrf` for cross-platform file/directory cleanup (not raw `rm` or `Remove-Item`)
- Unix shebang recipes use `set -euo pipefail`; Windows recipes need `$ErrorActionPreference = "Stop"` for parity
- Keep recipe output minimal -- no excessive echo/Write-Host; let tools speak for themselves

## Test Fixtures

- When gitignoring already-tracked files, always `git rm --cached` them too -- `.gitignore` only affects untracked files
- Compiled binary fixtures (ELF, PE, Mach-O) are committed -- tests run from a fresh clone with no fixture step. The `.pdb` files `zig cc` writes next to the PE fixtures stay gitignored
- `test_binary.c` changes require rebuilding all fixtures and regenerating insta snapshots
- All fixtures are cross-compiled via `zig cc` (managed by mise) -- no Docker or platform-specific compilers needed
- Changing the Zig version in `mise.toml` may alter compiled layouts, breaking insta snapshots
- CI does not build fixtures: it tests the committed binaries. After changing `test_binary.c`, `test_binary_with_resources.c`/`.rc` or the Zig version, run `just gen-fixtures` locally and commit the regenerated binaries with the source change, or CI keeps testing the old ones
- No `mise-action` step in any workflow passes `install_args`: each installs every tool in `mise.toml`, so all jobs and workflows on the same runner image share one cache, keyed on the mise config. Do not add `install_args`: it gives that job its own cache key, and `exec_auto_install = true` then makes the first `mise exec` install whatever is missing after the cache is saved, rebuilding the `cargo:` tools from source on every run. That, not fixture compilation, was the multi-minute cost of the old "Generate test fixtures" step
- `just gen-fixtures` rewrites the two PE fixtures with different bytes on every run (they are not byte-reproducible; the ELF and Mach-O are). Do not run it casually, and if you did not mean to regenerate, restore only the binaries (`git restore tests/fixtures/test_binary_elf tests/fixtures/test_binary_pe.exe tests/fixtures/test_binary_with_resources.exe tests/fixtures/test_binary_macho`) so edits to the fixture sources survive
- `test_unknown.bin` and `test_empty.bin` are regenerated by `just gen-fixtures` -- to change their content, edit the Justfile recipes (both Unix and Windows), not the files directly
- `test_unknown.bin` contains a URL string (`http://example.com/test`) to enable tag-coverage assertions in unknown-binary fallback tests

## Pipeline

- `load_file` adds no empty-file handling of its own: `mmap_guard::map_file` returns an empty buffer for an empty regular file. A zero-size input that is not an empty regular file (a device such as `/dev/null`, a pseudo-file) is an `InvalidInput` error, not empty input. Unit tests for all five cases (happy path, empty, zero-size device, missing, permission-denied) live in `pipeline/tests.rs` (the `#[cfg(test)] mod tests` of `pipeline/mod.rs`). The zero-size device and permission-denied tests are `#[cfg(unix)]` only.
- Unknown/unparseable formats (plain text, etc.) do NOT error -- the pipeline falls back to unstructured raw byte scanning and succeeds. Tests should NOT expect failure when feeding non-binary files like `Cargo.toml`.
- Raw mode extraction order is non-deterministic across runs (HashMap iteration order in dedup/import processing). Do not write tests asserting deterministic row ordering in `--raw` output.
- `FoundString::referenced` means the binary holds evidence that the program uses the string's address, and `referenced_by` names the evidence: `Relocation` (a relocated data pointer targets it) or `Code` (an instruction forms its address). An unset flag says nothing about use. In the fixtures built from `test_binary.c`, the URL (held in a `const char *`) carries `relocation` and `Hello, world!` (passed straight to `printf`) carries `code`. `tests/integration_referenced.rs` pins both.
- Code evidence comes from `container/code_refs/`: a linear sweep of every executable section for x86-64 `lea` with a RIP-relative operand and ARM64 `ADR` or `ADRP` + `ADD`. Each section is decoded with `SectionInfo::rva` as the instruction address, so the results are already in the unit `FoundString::rva` uses for all three formats. Do not add an image base or convert them.
- Code evidence marks only text of at least four characters (`MIN_CODE_REFERENCED_CHARS`); relocation evidence has no minimum. A sweep also lands on tables and constants, and in the x86-64 fixtures every two and three character row it reached was such a fragment. "The address must be the string's first byte" was tried and does not separate them: 30 of the 35 short ELF rows were first-byte hits.
- The decoders are Cargo features, on by default: `disasm-x86` (`iced-x86`) and `disasm-arm64` (`fARM64`). With `disasm-x86` off, x86-64 gets no code evidence. With `disasm-arm64` off, `code_refs/aarch64_fallback.rs` takes over; it is best effort and need not match the decoder. Tests that depend on x86-64 code evidence, including score snapshots, are gated `#[cfg(feature = "disasm-x86")]`, and `just test-min` runs the suite with both off.
- The sweep reads at most as many bytes as the file holds, summed over all executable sections: section headers can alias the same bytes any number of times. When that budget cuts a section, or an executable section claims bytes past the end of the file, collection keeps what it has and prints one `Warning:` line to stderr. An ELF code section that fails the `PT_LOAD` mapping check is skipped without a warning, because a debug-only file (`objcopy --only-keep-debug`) looks the same.
- fARM64 reports the immediate of `ADD` as `Operand::ImmShiftedMove { imm, lsl }`; `op_immediate()` returns 0 for it.
- The ARM64 fixtures (`test_binary_elf_arm64`, `test_binary_macho_arm64`) are byte-reproducible, so to rebuild only them run their two `zig cc` lines from `tests/fixtures/README.md` instead of `just gen-fixtures`. A new fixture also needs a `!` line in `.gitignore`, which ignores `tests/fixtures/*`.
- Referenced marking runs in extraction, per section and before deduplication (`extraction/referenced.rs`, called from `collect_all_strings`). Deduplication keeps only the first occurrence's address, so the flag is carried on each `StringOccurrence` and a merged row is `referenced` when any copy is. Do not move marking after deduplication: a pointer at a later copy would be lost. `Pipeline::run` clears the flag in `--raw` mode.
- Strings scanned from code sections (`SectionType::Code` or `is_executable`) are never marked, by either kind of evidence. Relocated pointers also target functions, jump tables and stubs, and the bytes decoded there are instructions: before this rule, 7 of 12 flagged rows in the PE fixture were function prologues in `.text` and 20 of 23 in the Mach-O fixture were `__stub_helper` bytes. A real literal stored in a code section loses the flag.
- Relocation collection reads ELF relative relocations for x86-64, x86, AArch64 and ARM only; other machines (MIPS, PowerPC, RISC-V, ...) yield no targets. A PE block or Mach-O rebase stream that is malformed or cut short keeps the targets read so far and prints one `Warning:` line to stderr, so a tampered table does not look like a binary with no relocations.
- Relocation targets, not slots: a relocation's own address is the pointer slot. The string is at the address the slot holds (the addend for ELF RELA; the stored value for ELF REL, PE, and Mach-O). `ContainerInfo::relocation_targets` must be in the unit `FoundString::rva` uses, so PE targets have the image base subtracted while ELF and Mach-O targets are virtual addresses as stored.
- Zero-fill sections (`SHT_NOBITS`, Mach-O zero-fill types) and unmapped ELF sections are still scanned for strings from whatever file bytes sit at their offset, and they carry real addresses that overlap other sections (the ELF fixture's `.tbss` covers `.got` and `.data`). `SectionInfo::has_loaded_data` is false for them, and their rows are never marked. Only rows scanned from a section are marked at all: import and export rows carry a symbol address in `rva`. Eligibility is decided per section while it is scanned, never by section name, because names are not unique and can be wiped. For the same reason an ELF section counts as loaded only when a `PT_LOAD` segment maps its file bytes to its header address, a Mach-O section is executable when its flags carry `S_ATTR_PURE_INSTRUCTIONS` or `S_ATTR_SOME_INSTRUCTIONS` whatever it is called, and an ELF RELA entry is ignored unless its slot lies in loaded memory.
- `ElfParser::parse_from` takes no file bytes and so reports no relocation or code reference targets; the pipeline and `ElfParser::parse` use the crate-private `parse_with_data`. Fat Mach-O input reports none either.
- PE resource strings (`StringSource::ResourceString`, section `.rsrc`) are appended last in `collect_all_strings()` and have `offset: 0` like import/export rows, unless deduplicated into a byte-scanned row with the same text and encoding. They skip the extraction-time gates (`enabled_encodings`, noise filtering, `max_length`) because they come from parsed structures, so version and string-table rows are `Utf16Le` even though UTF-16 byte scanning is off by default. `min_length` and the pipeline filters (`--enc`, `--min-len`, tags, `--top`) still apply: `--enc utf8` or `--enc ascii` hides version and string-table rows. Blank values are dropped at that call site, and trailing NUL padding on version values is trimmed in the parser.
- `classify_strings()` does not add `IPv4` to a row already tagged `Version` unless the text has a port: a file version like `1.0.0.0` parses as an IPv4 address. `Version` is on every version-info field, so a bare address that is the whole value of `Comments` or `CompanyName` is not tagged either.
- An ASCII/UTF-8 manifest shows up more than once by design: one whole-manifest row tagged `Manifest` + `Resource` (offset 0), plus one row per line from the ASCII scan of `.rsrc` (real offsets, no `Manifest`/`Resource` tag, though the classifier may add others). Filter on the `Manifest` tag in tests.
- `extract_resource_strings()` runs each resource parser under `catch_unwind` (pelite panics on some malformed VERSIONINFO data) and prints a `Warning:` line for a parser that panicked (after the default panic message; the process-global panic hook is deliberately not swapped there); the other resource kinds still run. Each kind has a 16 MiB accounting budget (`MAX_RESOURCE_BYTES_PER_KIND`) and stops taking entries once it is spent, since a resource directory can point thousands of entries at one blob. It is a budget on what is charged, not a hard limit on bytes read or memory: manifests and string-table blocks charge the raw resource size before decoding, version info charges the trimmed UTF-8 length of each value after decoding, and every entry adds a flat 1024 bytes so empty entries are bounded too.
- Import/export strings have `offset: 0` (no meaningful file offset). Only `SectionData` source has real offsets, and even those are NOT globally monotonic (sections processed by weight priority).
- Homogeneous strings (e.g. `"A".repeat(250)`) are filtered as noise by the extractor. Use varied character patterns for test fixtures that must survive extraction.
- Do NOT make pipeline helpers `pub` solely for test access -- keep them private and add `#[cfg(test)] mod tests` within the module for format-contract checks; use e2e CLI assertions (env var injection) for integration tests
- Debug-build env vars `STRINGY_TEST_INJECT_DEMANGLE_FAILURES` and `STRINGY_TEST_INJECT_CLASSIFY_FAILURES` inject failure counts for e2e warning-path testing (only active under `#[cfg(debug_assertions)]`)
- Classification is performed once in the pipeline's `classify_strings()` with `catch_unwind` safety. Extraction does NOT classify strings.
- DWARF debug strings (`extraction/dwarf/`) are read for ELF only. Like PE resource rows they are appended last in `collect_all_strings()` with `offset: 0`, skip the encoding and noise gates, and obey `min_length` and the pipeline filters. Section is `.debug_info`, source is `DebugInfo`, encoding is UTF-8. They appear in `--raw` output.
- A DWARF row merges into any row with the same text and encoding, and the first occurrence keeps its source and section. `main` stays an `ExportName` row and gains `debug-symbol`. So `--no-tags debug-symbol` also hides imports, exports and data strings that share a name with a debug symbol: 98 such rows in the x86-64 ELF fixture. For YARA output recommend `--skip-dwarf`, not that filter.
- `build-info` ranks by a tag boost of 1100 (`BUILD_INFO_BOOST`), above the best data-section base score of 1000. `debug-symbol` has no boost, and a debug-info row's base score is 60 (`.debug_*` weight 2.0 times 30).
- DWARF reading is bounded by `ExtractionConfig::max_dwarf_bytes` (100 MiB; `--max-dwarf-size` takes megabytes). It is a limit on work, not on section size: each unit's length, abbreviation table, line-table header, per-entry attribute count and every resolved string is charged. A unit gimli cannot set up is charged the whole `.debug_line` section, because gimli parses the line-table header before it fails. Each charge has one test in `extraction/dwarf/tests.rs` that fails when that charge is removed; keep that property when changing the reader.
- DWARF reading says nothing (no rows, no warning) for input that is not ELF, is a relocatable object (`ET_REL`), has no `.debug_info`, or has a compressed `.debug_info`. At the limit or on unparseable debug info it keeps the rows read, prints one `Warning:` line and exits 0. A damaged unit is skipped and later units are still read; a bad unit header ends the reading.
- To test damaged debug info, overwrite bytes inside `.debug_info` in place. Cutting the file short removes the section table at its end, the input is then no longer read as ELF, and the run falls back to a plain byte scan with no warning.
- Both ELF fixtures carry DWARF 4 for six compilation units: `test_binary.c`, the C runtime start files and two Zig runtimes (`compiler_rt`, `ubsan_rt`), about 4,000 distinct names. The PE and Mach-O fixtures carry none. A byte search for debug section names does not show that a file has DWARF: the PE fixtures contain `.debug_info` and the Mach-O fixture `__debug_str` as string literals from the linked runtime. Read the section headers.
- `flow1_top3_json` passes `--skip-dwarf` so it keeps pinning the code-evidence ranking; without it all three rows are build facts.
