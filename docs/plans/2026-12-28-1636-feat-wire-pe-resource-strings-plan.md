---
title: Wire PE Resource Strings Into Extraction - Plan
type: feat
date: 2026-12-28
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
issue: 207
---

# Wire PE Resource Strings Into Extraction - Plan

## Goal Capsule

- **Objective:** An analyst who runs `stringy` on a PE binary sees its version-info values, string-table entries, and manifest text in the output, tagged and ranked as resource strings, and can filter down to them with `--only-tags`.
- **Means:** One PE-gated call to the existing resource extractor inside the shared collection step (KTD1).
- **Authority:** Issue #207 acceptance criteria, then this plan, then `AGENTS.md` and `GOTCHAS.md` for how the work is done.
- **Execution profile:** Lightweight, one pull request, three units in order.
- **Stop conditions:** Stop and report if existing ELF or Mach-O snapshots change, if any PE snapshot changes in a way the new resource rows do not explain, or if `zig rc` cannot embed a manifest by either route in U2.
- **Who finishes:** The executor implements, verifies, commits, and opens the PR. The maintainer merges.

## Product Contract

### Summary

Call the already-tested PE resource string extractor from the extraction step so its rows flow through deduplication, classification, ranking, and output. Add a manifest to the resource fixture and cover the whole path with CLI-level tests.

### Problem Frame

`extract_resource_strings()` in `src/extraction/pe_resources/mod.rs` has no call site outside tests. The PE parser fills `ContainerInfo.resources` with metadata only, and nothing downstream reads it. Because the pipeline scans sections with `enabled_encodings` of ASCII and UTF-8 only, the UTF-16 text stored in `.rsrc` does not surface through byte scanning either. A PE's version info and string tables are therefore absent from output. An ASCII manifest surfaces only as untagged line fragments from the ASCII scan of `.rsrc`. `--only-tags version`, `manifest`, and `resource` match nothing, and the `Version`, `Manifest`, and `Resource` boosts in `src/classification/ranking.rs` never apply.

### Requirements

**Output**

- R1. For a PE with resources, default CLI output includes each non-blank VERSIONINFO string value, each STRINGTABLE entry, and the manifest text.
- R2. Each resource row carries its extractor tags: `Version` and `Resource` for version info, `Resource` for string tables, `Manifest` and `Resource` for manifests.
- R3. `--only-tags version`, `--only-tags manifest`, and `--only-tags resource` each return exactly the rows carrying that tag.
- R4. A resource value that occurs more than once with the same text and encoding appears as one row.
- R8. No resource row has empty or whitespace-only text, so `--yara` output never contains an empty string literal from a resource.
- R9. A row tagged `Version` is not also tagged `IPv4`, so a dotted file version such as "1.0.0.0" is not reported as a network indicator.

**Ranking**

- R5. Resource rows receive the existing tag boosts, visible as the semantic boost in `--debug` output.

**Compatibility**

- R6. Output for ELF, Mach-O, unknown-format input, and PE binaries without resources is unchanged.
- R7. `--raw` keeps its contract for resource rows: tags cleared, score 0.

### Scope Boundaries

- Dialog and menu resource parsing stays unimplemented, as the issue states.
- Resource rows keep offset 0; computing real file offsets is not part of this work.
- Boost values in `RankingConfig` are not changed.
- Considered and not built: a new `ExtractionConfig` flag to disable resource extraction. Nothing asks for it, `--no-tags resource` already hides the rows, and adding a field later is cheap. A user report of slow extraction on resource-heavy PEs would change the call.
- Considered and not built: splitting the manifest into per-element strings. The extractor emits the manifest as one row today; changing its shape is a separate product decision.

#### Deferred to Follow-Up Work

- The fixture-missing panic messages in `tests/integration_pe.rs` still describe a Docker and mingw build that `just gen-fixtures` replaced.

## Planning Contract

### Key Technical Decisions

- KTD1. **Call the extractor from `collect_all_strings()` in `src/extraction/basic_extractor.rs`, gated on `BinaryFormat::Pe`.** This is the single collection point shared by `extract()` and `extract_canonical()`, so both get resource rows and the dedup and rank stages need no change. The classify stage needs the single guard in KTD5. The pipeline was the alternative; it would bypass deduplication and `src/pipeline/mod.rs` is already over the 500-line limit.
- KTD2. **Append resource rows after section and symbol rows.** `CanonicalString::to_found_string()` takes offset, source, and section from the first occurrence, so a byte-scanned occurrence with a real offset wins over the resource occurrence at offset 0 when both exist.
- KTD3. **No length or encoding filtering of resource rows at extraction; only blank rows are dropped, at the call site.** One blank check where the rows are appended covers all three resource kinds and owns R8. `--min-len` is already applied by `FilterEngine` after ranking. Filtering by `enabled_encodings` would drop every version and string-table row, because they are `Utf16Le` and the default set is ASCII and UTF-8.
- KTD4. **New tests go in a new file, `tests/integration_pe_resources.rs`.** `tests/integration_pe.rs` is 557 lines, past the project limit.
- KTD5. **Suppress the `IPv4` tag where `classify_strings` merges classifier tags into a row that already carries `Version`.** The classifier itself cannot see existing tags, and `StringSource::ResourceString` does not distinguish version values from string-table entries, which may hold real addresses. This owns R9.

### Assumptions

These are unconfirmed bets made without a maintainer answer.

- The manifest acceptance criterion is met by adding a small manifest to `tests/fixtures/test_binary_with_resources.rc`, rather than by unit coverage alone.
- Stacked boosts are intended: a version row carries two boosted tags and so receives both boosts.
- Resource rows appearing in `--raw` output with offset 0 is acceptable.
- The noise filter is not applied to resource rows, since they come from parsed structures rather than byte scanning.
- R9 is wanted: version values are never network indicators, even though the request did not ask for a classification change.

### Sources

- `src/extraction/basic_extractor.rs`: `collect_all_strings()` and the `include_symbols` block the new call sits beside.
- `src/extraction/dedup/mod.rs`: grouping key is `(text, encoding)`; `merge_tags` unions tags.
- `src/pipeline/mod.rs`: `classify_strings` only appends tags; `rank_strings` resolves `.rsrc` by section name; raw mode clears tags.
- `src/pipeline/filter.rs`: min-length filtering happens here.
- `tests/integration_cli_convenience_flags.rs`: the CLI-plus-JSON row helper pattern to follow.
- `GOTCHAS.md`: JSON tags serialize in PascalCase, raw-mode ordering is not deterministic, fixtures are regenerated by `just gen-fixtures`.

## Implementation Units

### U1. Emit resource strings from the collection step

- **Goal:** Resource rows reach CLI output with their tags and boosts.
- **Requirements:** R1, R2, R3, R4, R5, R6, R7, R8, R9
- **Dependencies:** none
- **Files:** `src/extraction/basic_extractor.rs`, `src/pipeline/mod.rs`, `tests/integration_pe_resources.rs` (new)
- **Approach:** Add the call per KTD1 in the position KTD2 names with the blank check from KTD3, add the guard from KTD5, and update the collection function's doc comment to list resources as a source. `src/pipeline/mod.rs` is already over 500 lines, so the guard stays a line or two.
- **Execution note:** Write the CLI tests first and watch them fail against the unwired build.
- **Patterns to follow:** The `include_symbols` block in the same function; the `elf_rows` helper in `tests/integration_cli_convenience_flags.rs`.
- **Test scenarios** (fixture `tests/fixtures/test_binary_with_resources.exe`, CLI with `--json`; this seam proves the full path but not TTY table rendering):
  - `--only-tags version` returns rows including "Stringy Test Binary" and "Stringy Test", and every row carries the Version tag.
  - `--only-tags resource` returns rows including "Hello from String Table" and "Resource extraction test".
  - Default output contains "Hello from String Table" exactly once.
  - "1.0.0.0", which is both FileVersion and ProductVersion, appears as one row under `--only-tags version`.
  - With `--debug`, the "Stringy Test Binary" row reports a semantic boost of at least 80, and the "Hello from String Table" row at least 40.
  - With `--raw`, a row with text "Stringy Test Binary" is present and has no tags and score 0.
  - `--only-tags version` on `tests/fixtures/test_binary_elf` returns no rows and exits 0.
  - `--only-tags ipv4` on the resource fixture does not return "1.0.0.0", and the "1.0.0.0" row under `--only-tags version` carries no IPv4 tag.
  - A unit test beside `classify_strings` shows a `Version`-tagged "1.0.0.0" row gains no IPv4 tag, while an untagged "1.0.0.0" row still does.
- **Verification:** The new tests pass. Existing ELF, Mach-O, and unknown-format snapshots are unchanged, and any PE snapshot diff consists only of added resource rows, which are accepted after reading the diff.

### U2. Add a manifest to the resource fixture and cover it

- **Goal:** The manifest path and the blank-value guard are exercised end to end.
- **Requirements:** R1, R2, R3, R8
- **Dependencies:** U1
- **Files:** `tests/fixtures/test_binary_with_resources.rc`, `tests/integration_pe.rs`, `tests/snapshots/integration_pe__pe_resource_strings.snap`, `tests/integration_pe_resources.rs`, `justfile` only if the fixture recipe needs a new input
- **Approach:**
  1. Add a short application manifest resource to the `.rc` file, containing a distinctive assembly name to assert on, and one version value with empty text.
  2. Regenerate fixtures and update the manifest expectations in `tests/integration_pe.rs`, which currently assert zero manifests.
  3. Accept the updated resource-strings snapshot after reading the diff.
- **Test scenarios:**
  - `--only-tags manifest --json` returns one row whose text contains the manifest's assembly name and which carries both Manifest and Resource tags.
  - The manifest row also appears under `--only-tags resource`.
  - Default `--json` output for the fixture contains no row with blank text, and `--yara` output contains no empty string literal.
  - Manifest assertions filter on the Manifest tag, because untagged line fragments of the same manifest also appear from the ASCII scan.
  - The existing metadata test reports one manifest resource for the fixture.
- **Verification:** Fixture regeneration succeeds on a clean checkout, and the snapshot diff beyond U1's resource rows shows only the manifest and the fixture's new version value.

### U3. Bring the docs in line

- **Goal:** Documentation describes resource strings as live output.
- **Requirements:** R1
- **Dependencies:** U1, U2
- **Files:** `src/extraction/mod.rs`, `src/extraction/pe_resources/mod.rs`, `AGENTS.md`, `tests/fixtures/README.md`, and any page under `docs/src/` that describes PE resources as not yet integrated
- **Approach:** Replace "Phase 2, not wired" wording with the current behavior, and note the fixture's manifest in the fixture README.
- **Test expectation:** none -- documentation only; doctests in the touched modules must still compile.
- **Verification:** A search for wording that says resource strings are unintegrated finds nothing.

## Verification Contract

| Gate                         | Command              | Applies to                  |
| ---------------------------- | -------------------- | --------------------------- |
| Fixtures present and current | `just gen-fixtures`  | U2, and before any test run |
| Tests                        | `just test`          | U1, U2                      |
| Snapshot review              | `cargo insta review` | U2                          |
| Full local CI                | `just ci-check`      | all units, final gate       |

## Definition of Done

- R1 through R9 hold, each demonstrated by a test in U1 or U2.
- `just ci-check` exits 0.
- No file touched by this work newly exceeds 500 lines. `tests/integration_pe.rs` and `src/pipeline/mod.rs`, already over the limit, receive only the edits U1 and U2 name.
- The only snapshot changes are the ones U1 and U2 describe.
- No abandoned experiment code or unused fixture files remain in the diff.

## Open Questions

Deferred to implementation; none blocks starting.

- Whether `zig rc` accepts the manifest inline in the `.rc` file or needs a separate manifest file next to it. Use whichever works; the CLI-level manifest tests stay either way.
- Whether the empty version value survives `zig rc` and pelite as an empty string. If it does not, the blank-row tests pass without exercising the guard; say so in the PR.
- Whether a multi-line manifest row needs any handling in table output. Record what the CLI prints; changing it is out of scope here.
