# Coding Standards

Rules that code in this repository follows. Code review checks every change against this file. Commands, setup and anything a compiler, linter or CI check already enforces are not listed here; see `AGENTS.md` for those.

## Untrusted binary input

Every byte of an input file is attacker-controlled, including headers, tables and declared sizes.

- Offsets, sizes, counts and scores derived from input use checked or saturating arithmetic. A structure is trusted only after its declared extents are validated against the data that holds it, and a value read from a range must lie wholly inside that range.
- Malformed or truncated input is reported with a warning or an error. It is never handled the same way as input that has nothing to report, because a tampered file would then look like a clean one.
- Work and memory driven by input are bounded. A bound counts entries and rows as well as payload bytes, and a table is processed in pieces instead of being buffered whole.
- No input can make library code panic. This includes values of public types passed by a caller and text cut at a multibyte boundary.

## Output

- Text taken from the input is escaped or sanitized for the format it is written to (terminal, JSON, YARA) before it is emitted.

## Classification and extraction

- A classifier follows the real semantics of what it matches: case-insensitive where the platform is, prefix versus substring as the format defines, real top-level domains, and bytes in code sections treated as instructions, not text.
- A change that adds or alters an option or limit decides, for every code path that can produce output (raw mode, a direct call to an extractor, each string source), whether it applies there, and documents each path it leaves out. The paths existing options leave out: rows built from parsed structures (imports, exports, section names, PE resources, DWARF debug info) are not byte-scanned, so the byte-scanning gates do not apply to them, and raw mode returns before the pipeline filters run. `GOTCHAS.md` records which gates each of those paths skips.

## Error handling

- Errors use `thiserror`. An error message includes the context a user needs to locate the problem (offset, section name, file path) wherever the call site has it. External errors are converted with `From` implementations.
- Library code does not call `unwrap()`. Compiled regexes live in `std::sync::LazyLock` and use `.expect("descriptive message")`, so an invalid pattern fails fast with a clear message.
- Library code does not replace process-wide state such as the panic hook. The one existing exception is the classification loop in `pipeline/`, which silences the hook around `catch_unwind` and restores it; it is not a precedent for new code.

## Public API

- A new public struct or enum that may gain fields or variants is `#[non_exhaustive]`. Such a struct provides a constructor and `with_*` builder methods.
- Code inside the crate builds a `#[non_exhaustive]` struct through its constructor, not a struct literal: a literal bypasses the forward-compatibility guarantee. The exceptions are the type's own constructor, which has to use a literal, and test code. `GOTCHAS.md` lists the sites to update when a field is added.
- Code outside the crate imports a type from the shallowest path that re-exports it (the crate root or a top-level module), not from a nested submodule. A public pipeline type meant for library users is re-exported from both the pipeline module and the crate root.
- Exported items have rustdoc comments, with examples where they help.

## CLI

- Argument validation that clap can express (`value_parser`, `ValueEnum`, custom value parsers, conflict declarations) lives in clap. A check after parsing is only for what clap cannot express, such as a TTY test or a conflict between resolved sets. `main.rs` stays thin.

## Tests

- A test must be able to fail. No empty bodies, tautologies, assertions that pass when a fixture is missing, or substring checks loose enough to match unrelated output.
- New tests are named `test_<function>_<scenario>`.
- A type or helper that exists only for tests carries `#[cfg(test)]` on its definition and on every impl block, uses `pub(crate)` visibility, and lives in a `#[cfg(test)] mod tests` block. A helper is not made `pub` only so a test can reach it.

## Documentation

- Docs, rustdoc, help text and `AGENTS.md` describe the behavior the same pull request ships. A change that alters behavior updates them in that pull request. A statement about how the code behaves, including a rule in this file or a claim that a check enforces something, is checked against the code and the CI configuration before it is written; where existing code does not conform, the statement names the exception.

## Structure

- Logic used in more than one place is extracted into a shared function instead of being copied.
- The crate is synchronous. No async code or async runtime.

## Rules owned by AGENTS.md

`AGENTS.md`, section "Critical Rules", owns the rules below. They are repeated here because no automated check enforces them and reviewers read this file.

- ASCII only in code and documentation: no emojis, em-dashes, smart quotes or Unicode punctuation, except when explicitly testing or working with Unicode strings or emojis.
- Files stay under 500 lines. A larger file is split into a module directory. Some older integration test files exceed the limit; they are debt to split, not a precedent.
- Any `#[allow]` carries an inline justification and never covers a whole file or module.

## Maintaining this file

A rule enters this file only when the mistake it describes appeared in a review finding the author fixed, a fix commit, a cleanup that removed it across the codebase, or a documented solution under `docs/solutions/`, and no automated check covers it. When a new case is the same mistake as a rule already here, widen that rule until it covers the case; do not add a second rule beside it. Remove a rule once a check enforces it. State each rule as a condition that stays true without naming specific symbols or numbers that will change.
