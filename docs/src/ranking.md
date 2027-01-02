# Ranking Algorithm

Stringy's ranking system prioritizes strings by relevance, helping analysts focus on the most important findings first. The algorithm combines multiple factors to produce a comprehensive relevance score.

## Scoring Formula

```text
Final Score = SectionWeight + SemanticBoost - NoisePenalty
```

Each component contributes to the overall relevance assessment. The resulting internal score is then mapped to a display score (0-100) via band mapping.

> **Note:** Section weights use a 1.0-10.0 scale, and semantic boosts add to the internal score. The pipeline's normalizer then maps the combined internal score to a 0-100 display score using the band table shown in [Display Score Mapping](#display-score-mapping) below.

## Section Weight

Different sections have varying likelihood of containing meaningful strings. Container parsers assign weights (1.0-10.0) to each section based on its type and name.

### Weight Ranges

| Section Type             | Typical Weight | Examples                               |
| ------------------------ | -------------- | -------------------------------------- |
| Dedicated string storage | 8.0-10.0       | `.rodata`, `__TEXT,__cstring`, `.rsrc` |
| Read-only data           | 7.0            | `.data.rel.ro`, `__DATA_CONST`         |
| General data             | 5.0            | `.data`                                |
| Code sections            | 1.0            | `.text`                                |

Format-specific adjustments are applied based on section names. For example, ELF `.rodata.str1.1` (aligned strings) and PE `.rsrc` (rich resources) receive additional priority.

## Semantic Boost

Strings with recognized semantic meaning receive score boosts based on their tags.

### Boost Categories

| Tag Category                            | Boost Level | Examples                       |
| --------------------------------------- | ----------- | ------------------------------ |
| Network (URL, Domain, IP)               | High        | `https://api.evil.com`         |
| Identifiers (GUID, Email)               | High        | `{12345678-1234-...}`          |
| File System (Path, Registry)            | Medium-High | `C:\Windows\System32\evil.dll` |
| User-Agent-like strings                 | Medium-High | `Mozilla/5.0 ...`              |
| Version/Manifest                        | Medium      | `MyApp v1.2.3`                 |
| Code Artifacts (Format strings, Base64) | Medium      | `Error: %s at line %d`         |
| Symbols (Import, Export)                | Low-Medium  | `CreateFileW`, `main`          |
| Build facts (`build-info`)              | Highest     | `clang version 21.1.0`         |
| Debug symbols (`debug-symbol`)          | None        | `parse_config`                 |

Strings with multiple semantic tags receive additional (diminishing) bonuses for each extra tag.

### Build Facts and Debug Symbols

Rows read from ELF debug info come from a low-weight section, so on their own they rank below program strings. Two tags set them apart:

- `build-info` marks the compiler identification, the build directory and each compilation unit's main source file. It carries a boost of 1100, more than the best data-section weight (1000), so these few rows rank at or near the top. Outside [toolchain paths](#toolchain-paths), the lowest build fact scores 1160 (its section score of 60 plus the boost), so a data-section string passes one only when its own tag and reference boosts add up to more than 160. A debug build of a large program has one main source file per compilation unit, which can be hundreds of rows.
- `debug-symbol` marks the names of functions, variables and types. It carries no boost. There can be thousands of them, and they stay below tagged and untagged data-section strings.

A source path that is not a unit's main file carries only `filepath` and ranks with the low rows. A unit or build directory that belongs to a dependency or to the standard library is ranked low too; see [Toolchain Paths](#toolchain-paths).

When the same text is also found elsewhere in the file, the rows merge. The merged row keeps the section of the copy found first, which is the byte-scanned one because debug info rows are added last, and it keeps every tag. `main` in an export table stays one row and gains `debug-symbol`.

### Toolchain Paths

A Rust binary carries the source paths of its dependencies and of the standard library, mostly for panic messages. There are often hundreds, and they say little about the program itself. A `filepath` string is treated as one of these when it names:

- a cargo registry (`registry/src/<name>-<16 hex digits>/`)
- a cargo git checkout (`git/checkouts/<name>-<16 hex digits>/<commit>`)
- the standard library or its dependencies (`/rustc/<commit hash>`, `/rust/deps/`, `/cargo/registry/<16 hex digits>/`, `lib/rustlib/src/rust/`)

Either path separator is accepted. The string must also end in `.rs`, except on a `build-info` row, whose build directories and compilation unit names count too.

Such a string scores 20 minus any noise penalty: its section weight, tag boosts and referenced boost do not apply, including the `build-info` boost. The row is still listed and keeps its tags. The match goes by path alone. Your program's own sources rank as before when built from an ordinary checkout, but a program built from a cargo registry or git checkout (as `cargo install` does) has its own source paths ranked low too.

### Referenced Strings

A string is *referenced* when the binary holds evidence that the program uses its address. Stringy reads two kinds of evidence, and both survive stripping:

- **Relocation**: a relocated data pointer points at the string. Position-independent binaries record every absolute pointer the loader has to adjust, and a pointer to a string is one of them. This finds strings held through a pointer in data (a pointer table, a global `const char *`, a struct field).
- **Code**: an instruction forms the string's address. Stringy sweeps the executable sections of x86-64 and ARM64 binaries for instructions that produce an address relative to the program counter, which is how code passes a string to a function.

A referenced string receives a fixed boost of 50, the same as the default URL tag boost, on top of any tag boosts. A string with both kinds of evidence gets the boost once. With `--debug` the 50 is included in `semantic_boost`. JSON output marks the string with `"referenced": true` and names the evidence in `"referenced_by"` (see [Output Formats](./output-formats.md)).

A string that is **not** marked may still be used. Only the forms listed under [Binary Formats](./binary-formats.md#referenced-strings) are read, so these inputs produce few or no referenced strings:

- Code for architectures other than x86-64 and ARM64, including 32-bit x86 and ARM: no code evidence
- Executables with no relocation table, which is most that are not position-independent: no relocation evidence
- ELF binaries that pack their relative relocations (`DT_RELR`), common on current Linux distributions: most pointers are missed
- Mach-O binaries that use chained fixups (`LC_DYLD_CHAINED_FIXUPS`), common on current arm64 macOS: no relocation evidence
- Architectures after the first in a universal (fat) Mach-O binary, which are not read
- ELF object files (`.o`) and unrecognized formats
- Anything run with `--raw`

Code evidence has limits of its own:

- Only instructions that form an address count: `lea` with a RIP-relative operand on x86-64, and `ADR` or `ADRP` followed by `ADD` on ARM64. An instruction that reads the string's bytes directly, an address loaded through a pointer slot, and an address built across several instructions in any other way are not followed.
- The sweep reads each executable section from start to end, so it also decodes data stored between functions. A mark from code is evidence, not proof. Two cases leave bytes unread, and both print the same `Warning:` line to stderr. A section that claims bytes past the end of the file is read up to the end of the file, and the sweep goes on to the next section. Separately, the sweep reads no more bytes in total than the file holds: sections whose headers overlap can use that budget up, and once it is spent the rest of that section and every later section are not read. Strings referenced only from unread bytes stay unmarked. In a universal (fat) Mach-O binary, "the file" in both cases means the slice of the architecture being read, and a section that runs past its slice is cut there before the sweep, so it prints the warning that it `runs past the end of its architecture slice` instead.
- Code evidence marks a string only when it has at least four characters. Shorter fragments a sweep lands on are almost always pieces of tables and constants, so real strings that short (`%s`, `no`) are marked only by a relocation.

Bytes in code sections are never marked, even when a pointer or instruction targets them: such addresses usually lead to functions. This is a limitation for the rare binary that stores text in a code section. When the same text appears at more than one address, evidence for any copy marks the string.

If relocation data is malformed or cut short, Stringy keeps what it read and prints a warning to stderr, since some strings may be missing the mark. Code that does not decode is skipped without a warning.

#### Building without a decoder

The instruction decoders are Cargo features, both on by default:

| Feature        | Crate      | With the feature off                                                                                 |
| -------------- | ---------- | ---------------------------------------------------------------------------------------------------- |
| `disasm-x86`   | `iced-x86` | x86-64 binaries get no code evidence                                                                 |
| `disasm-arm64` | `fARM64`   | A small built-in matcher reads ARM64 code. It is best effort and may mark fewer or different strings |

## Noise Penalty

Various factors indicate low-quality or noisy strings, and receive penalties. The penalty is derived from each string's confidence value (0.0-1.0): lower confidence produces a larger penalty.

### Penalty Categories

- **High Entropy**: Strings with high Shannon entropy (randomness) are likely binary data or encoded content and receive significant penalties.

- **Excessive Length**: Very long strings are often noise (padding, embedded data). Longer strings receive progressively larger penalties.

- **Repeated Patterns**: Strings with excessive character repetition (e.g., `AAAAAAA...`) are penalized based on the repetition ratio.

- **Common Noise Patterns**: Known noise patterns receive penalties, including padding characters, hex dump patterns, and table-like data with excessive delimiters.

### Encoding Quality

Encoding-quality signals also feed the confidence value (and therefore the noise penalty) -- there is no separate encoding term in the scoring formula:

- **UTF-16 strings**: Extraction computes an encoding-specific confidence (unicode validity, printability, interior-null patterns) and combines it with the noise-filter confidence by taking the minimum.

- **Narrow (ASCII/UTF-8) strings**: A string cut off mid-content by a non-null, non-whitespace byte has its confidence capped at 0.9, since real C strings in string-bearing sections are normally null-terminated. Cleanly-delimited strings are unaffected: null-terminated strings, strings running to the end of a section, and lines of multi-line text separated by ASCII whitespace (tab, newline, form feed, carriage return). The cap is deliberately small: binaries that store strings without terminators (length-prefixed or packed data) are nudged, never buried.

UTF-16 termination-byte quality is not evaluated; the UTF-16 null terminator is used only to trim string bytes.

## Display Score Mapping

The internal score is mapped to a display score (0-100) using bands:

| Internal Score | Display Score | Meaning       |
| -------------- | ------------- | ------------- |
| \<= 0          | 0             | Low relevance |
| 1-79           | 1-49          | Low relevance |
| 80-119         | 50-69         | Moderate      |
| 120-159        | 70-89         | Meaningful    |
| 160-220        | 90-100        | High-value    |
| > 220          | 100 (clamped) | High-value    |

### Filtering Recommendations

- **Interactive analysis**: Show display scores >= 50
- **Automated processing**: Use display scores >= 70
- **YARA rules**: Focus on display scores >= 80
- **High-confidence indicators**: Display scores >= 90
