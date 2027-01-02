# Command Line Interface

## Basic Syntax

```bash
stringy [OPTIONS] <FILE>
stringy [OPTIONS] -        # read from stdin
```

## Options

### Input/Output

| Option      | Description                                | Default |
| ----------- | ------------------------------------------ | ------- |
| `<FILE>`    | Binary file to analyze (use `-` for stdin) | -       |
| `--json`    | JSONL output; conflicts with `--yara`      | -       |
| `--yara`    | YARA rule output; conflicts with `--json`  | -       |
| `--help`    | Show help                                  | -       |
| `--version` | Show version                               | -       |

### Filtering

| Option            | Description                                                                                                                 | Default |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------- | ------- |
| `--min-len N`     | Minimum string length (must be >= 1)                                                                                        | 4       |
| `--top N`         | Limit to top N strings by score (applied after all filters); see [Default Row Limit](#default-row-limit)                    | -       |
| `--enc ENCODING`  | Filter by encoding: `ascii`, `utf8`, `utf16`, `utf16le`, `utf16be`                                                          | all     |
| `--only-tags TAG` | Include strings with any of these tags (OR); repeatable                                                                     | all     |
| `--no-tags TAG`   | Exclude strings with any of these tags; repeatable. A tag also in the resolved include set fails validation                 | none    |
| `--imports`       | Shorthand for `--only-tags import`; conflicts with `--only-tags`/`--raw`, compatible with `--no-tags` (fails on overlap)    | all     |
| `--exports`       | Shorthand for `--only-tags export`; conflicts with `--only-tags`/`--raw`, compatible with `--no-tags` (fails on overlap)    | all     |
| `--symbols`       | Shorthand for `--only-tags demangled`; conflicts with `--only-tags`/`--raw`, compatible with `--no-tags` (fails on overlap) | all     |

### Default Row Limit

When stdout is a terminal, the table shows the 100 highest-scoring rows and then one line saying how many more there are. To see them, pass `--top N` with a larger N, or pipe or redirect the output:

```bash
stringy binary               # terminal: 100 rows
stringy --top 5000 binary    # terminal: up to 5000 rows
stringy binary | less        # every row
```

`--raw`, `--json`, `--yara` and piped or redirected output are never limited by default. Filters such as `--only-tags` are applied first, so the limit counts matching rows. `--summary` reports the rows shown, and counts its top tags over every matching row.

### Mode Flags

| Option      | Description                                                                                                                                                            |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--raw`     | Extraction-only mode (no tagging, ranking, or scoring); conflicts with `--only-tags`, `--no-tags`, `--top`, `--debug`, `--yara`, `--imports`, `--exports`, `--symbols` |
| `--summary` | Append summary block (TTY table mode only); conflicts with `--json`, `--yara`                                                                                          |
| `--debug`   | Include score-breakdown fields (`section_weight`, `semantic_boost`, `noise_penalty`) in JSON output; conflicts with `--raw`                                            |

### Symbols (Mach-O)

| Option            | Description                                                         | Default |
| ----------------- | ------------------------------------------------------------------- | ------- |
| `--local-symbols` | Also list the names of symbols the file defines but does not export | -       |

The `export` tag marks only the symbols a Mach-O file really exports, and `import` only the ones it imports. Every other symbol the file defines (a static function, a private extern symbol) is left out by default, and `--local-symbols` adds them back as rows with no `export` or `import` tag. Debug entries in the symbol table are never listed. `--imports`, `--exports` and `--only-tags import` or `export` therefore never show them, and other include filters show only the ones whose name the classifier tagged. For a fat (universal) file only the first architecture is read. The flag works with `--raw` and does nothing for ELF, PE or unrecognized input. See [Binary Formats](./binary-formats.md#symbol-classification).

### Debug Info (ELF)

| Option                | Description                                                                                                                        | Default |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `--skip-dwarf`        | Do not read DWARF debug info                                                                                                       | -       |
| `--max-dwarf-size MB` | Stop reading DWARF debug info after about this many megabytes of work; the strings read so far are kept and one warning is printed | 100     |

An ELF file that still has its debug info gets extra rows: the compiler, the build directory and each compilation unit's main source file (tag `build-info`, ranked at or near the top, except [toolchain paths](./ranking.md#toolchain-paths), which rank low), the other source paths (tag `filepath`), and the names of functions, variables and types (tag `debug-symbol`, ranked low). See [Binary Formats](./binary-formats.md#debug-info-dwarf) for what is and is not read. Both flags work with `--raw`.

## Encoding Options

The `--enc` flag accepts exactly one encoding value per invocation:

| Value     | Description                          |
| --------- | ------------------------------------ |
| `ascii`   | 7-bit ASCII only                     |
| `utf8`    | UTF-8 (includes ASCII)               |
| `utf16`   | UTF-16 (both little- and big-endian) |
| `utf16le` | UTF-16 Little Endian only            |
| `utf16be` | UTF-16 Big Endian only               |

### Examples

```bash
# ASCII only
stringy --enc ascii binary

# UTF-16 only (common for Windows)
stringy --enc utf16 app.exe

# UTF-8 only
stringy --enc utf8 binary
```

## Tag Filtering

Tags are specified with the repeatable `--only-tags` and `--no-tags` flags. Repeat the flag for each tag value:

```bash
# Network indicators only
stringy --only-tags url --only-tags domain --only-tags ipv4 --only-tags ipv6 malware.exe

# Exclude noisy Base64
stringy --no-tags b64 binary

# File system related
stringy --only-tags filepath --only-tags regpath app.exe
```

### Available Tags

| Tag              | Description                     | Example                          |
| ---------------- | ------------------------------- | -------------------------------- |
| `url`            | HTTP/HTTPS URLs                 | `https://api.example.com`        |
| `domain`         | Domain names                    | `example.com`                    |
| `ipv4`           | IPv4 addresses                  | `192.168.1.1`                    |
| `ipv6`           | IPv6 addresses                  | `2001:db8::1`                    |
| `filepath`       | File paths                      | `/usr/bin/app`                   |
| `regpath`        | Registry paths                  | `HKEY_LOCAL_MACHINE\...`         |
| `guid`           | GUIDs/UUIDs                     | `{12345678-1234-...}`            |
| `email`          | Email addresses                 | `user@example.com`               |
| `b64`            | Base64 data                     | `SGVsbG8=`                       |
| `fmt`            | Format strings                  | `Error: %s`                      |
| `user-agent-ish` | User-agent-like strings         | `Mozilla/5.0 ...`                |
| `demangled`      | Demangled symbols               | `std::io::Read::read`            |
| `import`         | Import names                    | `CreateFileW`                    |
| `export`         | Export names                    | `main`                           |
| `version`        | Version strings                 | `v1.2.3`                         |
| `manifest`       | Manifest data                   | XML/JSON config                  |
| `resource`       | Resource strings                | UI text                          |
| `dylib-path`     | Dynamic library paths           | `/usr/lib/libfoo.dylib`          |
| `rpath`          | Runtime search paths            | `/usr/local/lib`                 |
| `rpath-var`      | Rpath variables                 | `@loader_path/../lib`            |
| `framework-path` | Framework paths (macOS)         | `/System/Library/Frameworks/...` |
| `build-info`     | Build facts from ELF debug info | `clang version 21.1.0`           |
| `debug-symbol`   | Names from ELF debug info       | `parse_config`                   |

## Output Formats

### Table (Default, TTY)

When stdout is a TTY, results are shown as a table with columns:

```text
String | Tags | Score | Section
```

When piped (non-TTY), output is plain text with one string per line and no headers.

### JSON Lines (`--json`)

Each line is a JSON object with full metadata. See [Output Formats](./output-formats.md) for the schema.

### YARA (`--yara`)

Generates a YARA rule template. See [Output Formats](./output-formats.md) for details.

## Exit Codes

| Code | Meaning                                                                    |
| ---- | -------------------------------------------------------------------------- |
| 0    | Success (including unknown binary format, empty binary, no filter matches) |
| 1    | General runtime error                                                      |
| 2    | Configuration or validation error (tag overlap, `--summary` in non-TTY)    |
| 3    | File not found                                                             |
| 4    | Permission denied                                                          |

Clap argument parsing errors (invalid flag, flag conflict, invalid tag name) use clap's own exit code (typically 2).

## Advanced Usage

### Pipeline Integration

```bash
# Extract URLs and check them
stringy --only-tags url --json binary | jq -r '.text' | xargs -I {} curl -I {}

# Find high-score strings
stringy --json binary | jq 'select(.score > 80)'

# Count strings by tag
stringy --json binary | jq -r '.tags[]' | sort | uniq -c
```

### Batch Processing

```bash
# Process multiple files
find /path/to/binaries -type f -exec stringy --json {} \; > all_strings.jsonl

# Compare two versions
stringy --json old_binary > old.jsonl
stringy --json new_binary > new.jsonl
diff <(jq -r '.text' old.jsonl | sort) <(jq -r '.text' new.jsonl | sort)
```

### Focused Analysis

```bash
# Fast scan for high-value strings only
stringy --top 20 --min-len 8 --only-tags url --only-tags guid --only-tags filepath large_binary

# Extraction-only mode (no classification overhead)
stringy --raw binary
```
