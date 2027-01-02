# AI Agent Guidelines for Stringy

@GOTCHAS.md

## Critical Rules

**These rules are non-negotiable. Violations of rules 1 and 2 fail CI; rules 3 to 5 have no automated check and are enforced in review.**

1. **No `unsafe` code** - `#![forbid(unsafe_code)]` enforced
2. **Zero warnings** - `cargo clippy -- -D warnings` must pass
3. **ASCII only** - No emojis, em-dashes, smart quotes, or Unicode punctuation (except when explicitly testing or working with Unicode strings or emojis)
4. **File size limit** - Keep files under 500 lines; split larger files
5. **No blanket `#[allow]`** - Any `allow` requires inline justification

`CODING_STANDARDS.md` holds the rules code in this repository follows. Read it before writing or reviewing code, and update it when a change establishes or retires a rule.

`REVIEW.md` holds this repository's review policy: what reviewers should not flag. Read it before reviewing a change.

`STRATEGY.md` holds what Stringy is for, who it serves, what it will not do, and the tracks of work it invests in. Read it before proposing or planning a feature, and check the proposal against its Boundaries section.

## Project Summary

Stringy extracts meaningful strings from ELF, PE, and Mach-O binaries using format-specific knowledge and semantic classification. Unlike standard `strings`, it is section-aware and semantically intelligent.

- **Rust**: Edition 2024, MSRV 1.91
- **Data flow**: Binary -> Format Detection -> Container Parsing -> String Extraction -> Referenced Marking -> Deduplication -> Classification -> Ranking -> Output

## Module Structure

| Module            | Purpose                                                                                                                                                                         |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `container/`      | Format detection, section analysis, imports/exports via `goblin`; `relocations/` collects the addresses relocated pointers target, `code_refs/` the addresses instructions form |
| `extraction/`     | ASCII/UTF-8/UTF-16 extraction, referenced-string marking, deduplication, PE resources, ELF DWARF debug strings (`dwarf/`)                                                       |
| `classification/` | Semantic tagging (URLs, IPs, domains, paths, GUIDs), ranking                                                                                                                    |
| `output/`         | Formatters: `json/`, `table/` (tty/plain), `yara/`                                                                                                                              |
| `pipeline/`       | Orchestrator: config, filtering, score normalization, `Pipeline::run`                                                                                                           |
| `types/`          | Core data structures, error handling with `thiserror`                                                                                                                           |

## Key Patterns

### Section Weights

Container parsers assign weights (1.0-10.0) based on string likelihood. Higher = more valuable. See existing parsers in `container/*.rs` for reference values.

### Current CLI Flags (main.rs)

| Flag               | Short | Type                  | Notes                                                                                                                                                                          |
| ------------------ | ----- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `FILE`             |       | positional            | Input binary (use `-` for stdin)                                                                                                                                               |
| `--json`           | `-j`  | bool                  | Conflicts with `--yara`                                                                                                                                                        |
| `--yara`           |       | bool                  | Conflicts with `--json`                                                                                                                                                        |
| `--only-tags`      |       | `Vec<Tag>`            | Repeatable, `value_enum` (Tag derives `ValueEnum`)                                                                                                                             |
| `--no-tags`        |       | `Vec<Tag>`            | Repeatable, runtime overlap check against the resolved include set (`--only-tags` plus the convenience flags)                                                                  |
| `--imports`        |       | bool                  | Shorthand for `--only-tags import`; conflicts with `--only-tags`/`--raw`, compatible with `--no-tags` unless the excluded tag is in the include set                            |
| `--exports`        |       | bool                  | Shorthand for `--only-tags export`; conflicts with `--only-tags`/`--raw`, compatible with `--no-tags` unless the excluded tag is in the include set                            |
| `--symbols`        |       | bool                  | Shorthand for `--only-tags demangled` (DemangledSymbol only); conflicts with `--only-tags`/`--raw`, compatible with `--no-tags` unless the excluded tag is in the include set  |
| `--min-len`        | `-m`  | `Option<usize>`       | Custom parser enforces >= 1                                                                                                                                                    |
| `--top`            | `-t`  | `Option<usize>`       | Custom parser enforces >= 1                                                                                                                                                    |
| `--enc`            |       | `Option<CliEncoding>` | utf8, utf16, utf16le, utf16be filter by stored encoding; `ascii` is content-based (matches pure-ASCII text that is not UTF-16, since extraction labels ASCII content as UTF-8) |
| `--raw`            |       | bool                  | Conflicts with `--only-tags`, `--no-tags`, `--top`, `--debug`, `--yara`, `--imports`, `--exports`, `--symbols`                                                                 |
| `--summary`        |       | bool                  | Conflicts with `--json`, `--yara`; runtime TTY check                                                                                                                           |
| `--debug`          |       | bool                  | Conflicts with `--raw`                                                                                                                                                         |
| `--skip-dwarf`     |       | bool                  | Turns off DWARF debug info reading (ELF); works with `--raw`                                                                                                                   |
| `--max-dwarf-size` |       | `Option<usize>`       | Megabytes of DWARF reading work, default 100; custom parser enforces >= 1; works with `--raw`                                                                                  |
| `--local-symbols`  |       | bool                  | Adds names of symbols a Mach-O file defines but does not export (source `LocalSymbol`, no `export`/`import` tag); no effect on other formats; works with `--raw`               |

## Development Commands

```bash
just gen-fixtures # Regenerate the committed test fixtures (ELF/PE/Mach-O via Zig cross-compilation)
just check      # Pre-commit: fmt + lint + test
just test       # Run tests with nextest
just test-min   # Run tests with the decoder features off
just lint       # Full lint suite
just fix        # Auto-fix clippy warnings
just ci-check   # Full CI suite locally
just build      # Debug build
just run <args> # Run stringy with arguments
just bench      # Run benchmarks
just format     # Format all (Rust, JSON, YAML, Markdown, Justfile)
```

Do feature work in a separate git worktree, not the main checkout: the maintainer keeps working and pushing from the main checkout.

## CI Architecture

- CI workflows use `just` recipes as single source of truth, except Quality/MSRV jobs
- **All other jobs**: Use `jdx/mise-action@v3` for tooling -- `just` recipes work here
- See GOTCHAS.md for CI edge cases (Quality/MSRV jobs, mise cargo subcommands, Mergify).

## Testing

- Use `insta` for snapshot testing
- Binary fixtures in `tests/fixtures/`
- Integration tests use two naming patterns: `integration_*.rs` (CLI and format tests) and `test_*.rs` (extraction and filter tests)
- Compiled fixtures (ELF, PE, Mach-O) are committed -- run `just gen-fixtures` and commit the result only after changing a fixture source or the Zig version
- Fixtures are cross-compiled via Zig (managed by mise) -- no Docker required
- `test_empty.bin` and `test_unknown.bin` are committed (platform-independent)
- Regenerate snapshots after changing `test_binary.c`: `INSTA_UPDATE=always cargo nextest run`
- `integration_flows_1_5.rs` contains end-to-end CLI flow tests (quick analysis, filtering, top-N, JSON, YARA)
- `assert_cmd` is non-TTY; use `format_table_with_mode(..., true)` to test TTY table output at the library level

## Key Dependencies

- `goblin` - Binary format parsing (ELF, PE, Mach-O)
- `iced-x86` - x86-64 instruction decoding for code-referenced strings (optional, feature `disasm-x86`, on by default)
- `fARM64` - ARM64 instruction decoding for code-referenced strings (optional, feature `disasm-arm64`, on by default; a built-in matcher replaces it when off)
- `mmap-guard` - Safe memory-mapped file I/O (wraps `memmap2`)
- `pelite` - PE resource extraction
- `gimli` - DWARF debug info reading for ELF files (`read` feature only, no transitive dependencies)
- `msvc-demangler` - MSVC symbol demangling for PE binaries (Windows `?`-prefixed symbols)
- `thiserror` - Error type definitions
- `indicatif` - Progress bars and spinners for CLI output
- `tempfile` - Temporary file creation for stdin-to-Pipeline bridging in `main.rs`
- `insta` - Snapshot testing (dev)
- `criterion` - Benchmarking (dev)

## Adding Features

**New semantic tag**: Add variant to `Tag` enum in `types/mod.rs`, implement pattern in `classification/patterns/` or `classification/mod.rs`

**New section weight**: Add match arm in the relevant `container/*.rs` parser

**New string extractor**: Follow patterns in `extraction/` module

**Splitting large files**: When a file exceeds 500 lines, convert to a module directory: `foo.rs` -> `foo/mod.rs` + `foo/submodule.rs`. Move related code to submodules while keeping public re-exports in `mod.rs`.

## Open-Source Quality Standards (OSSF Best Practices)

Maintain these standards for OSSF Scorecard compliance:

### Every PR Must

- Sign off commits with `git commit -s` (DCO enforced by GitHub App)
- Pass CI (clippy, rustfmt, tests, CodeQL, cargo-deny) before merge
- Include tests for new functionality -- this is policy, not optional
- Be reviewed (human or CodeRabbit) for correctness, safety, and style
- Follow `CODING_STANDARDS.md`: no `unwrap()` in library code, unchecked errors, or unvalidated input
- Fix every valid review finding in the same PR; do not list findings as deferred or unapplied

### Every Release Must

- Have human-readable release notes via git-cliff (not raw git log)
- Use unique SemVer identifiers (`vX.Y.Z` tags)
- Be built reproducibly (pinned toolchain, committed `Cargo.lock`, cargo-dist)

### Security

- Vulnerabilities go through private reporting (GitHub advisories or <support@evilbitlabs.io>), never public issues
- `cargo-deny` and `cargo-audit` run in CI -- fix findings promptly
- Medium+ severity vulnerabilities: we aim to release a fix within 90 days of confirmation (see SECURITY.md for canonical policy)

### Documentation

- Exported APIs require rustdoc comments with examples where appropriate
- CONTRIBUTING.md documents code review criteria, test policy, DCO, and governance
- SECURITY.md documents vulnerability reporting with scope, safe harbor, and PGP key
- AGENTS.md must accurately reflect implemented features (not aspirational)
- `docs/solutions/` (created when the first learning is captured) holds documented solutions to past problems (bugs, best practices, workflow patterns), organized by category with YAML frontmatter (`module`, `tags`, `problem_type`); it is relevant when implementing or debugging in a documented area
- After a solved, verified problem, automatically invoke the `ce-compound` skill with `mode:non-interactive` at the completion checkpoint when the work corrected a wrong belief about how something behaves: an approach that failed, a review finding that exposed a real defect, or an assumption, document, or first diagnosis that turned out wrong. A naming, style, or preference change does not count. Work that went as first planned does not need it. Do not judge whether the lesson deserves a document: `ce-compound` decides whether it qualifies and what holds it (a test, a lint rule, a coding standard, or a learning), and writes nothing when nothing qualifies. Capture at the checkpoint so what it writes can ship in the PR that produced it, and only where the repository treats captured learnings as tracked, committed knowledge.
