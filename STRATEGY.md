---
name: Stringy
last_updated: 2026-12-29
---

# Stringy Strategy

## Purpose

Admins, red teamers, incident responders, and developers regularly end up holding a file they cannot identify and cannot simply `cat`. `strings` is the common first look for incident response and reverse engineering, and it cannot tell valid text from binary junk, so the time it saves on the run is spent weeding through the results.

## Positioning

Stringy is `strings` with format awareness: it uses the format of an ELF, PE, or Mach-O file to find the text that is really there, and falls back to a plain byte scan for anything else. You point it at the file and read the output, or take the same results as parsable JSON in a pipeline. A disassembler is a heavy answer to a question that gets asked routinely and quickly: "What the hell is this binary?"

## Users

**Primary:** A technical person at a terminal (admin, red teamer, incident responder, developer) holding an unknown file such as `1.bin` - They're hiring Stringy to peek inside quickly, without wrecking their TTY or crashing their system.

**Secondary:** A pipeline consuming `--json` output. When defaults conflict, the person at the terminal decides.

## Boundaries

- No emulation or deobfuscation. Stringy reports strings present in the file; recovering stack strings or encoded strings by running code is FLOSS's job.
- Not a disassembler or reverse-engineering workbench. No projects, sessions, or interactive analysis; an internal disassembly pass is fine if the user still just points and reads.
- No parity promise with `strings`. Default output is filtered and may omit byte runs `strings` would print; `--raw` skips classification and ranking, but still drops noise and merges duplicates.

_Resist a change when:_ it makes the user do more than point Stringy at a file and read, or it recovers strings by executing or emulating the file's code.

## Key metrics

- **Recall against `strings`** - of the real text `strings` finds in a corpus binary, the share Stringy also reports. Lives in a corpus test in the repo; not built yet.
- **Junk in the top 50** - share of the top 50 rows (`--top 50`) that are not real text, against a hand-labeled list per corpus binary. Same corpus test; not built yet.
- **Clean-run rate** - share of corpus files, including malformed and non-binary ones, where Stringy exits 0 with no panic and bounded time and memory. Corpus test plus fuzzing; not built yet.
- **Distribution packaging** - whether Stringy is installable from Homebrew, Debian/Kali, REMnux, and FLARE-VM. Checked by hand per release. GitHub stars and mentions are a secondary signal here.
- **"Failed on my file" and "missed this string" reports** - count and time-to-fix for issues where a real user's file broke the tool or lost a string. Lives in GitHub issues, under a label.

## Tracks

Core features for ELF, PE, and Mach-O are still being finished. That work comes first; wider formats, Advanced analysis, and profiles follow it.

### Format awareness

Use what the file format says (sections, imports, resources, relocations) to find real strings and rank them, starting with ELF, PE, and Mach-O and extending to any file a person might peek at. Includes the corpus and the measurement of output quality.

_Why it serves the approach:_ it is the approach; it is what separates Stringy's output from a raw byte scan.

### Distribution

Get Stringy into the places the user already installs tools.

_Why it serves the approach:_ "point it at the file" only works if the tool is already on the machine, and it is how Stringy becomes a common unix tool.

### Advanced analysis

Analyst features beyond the first look, such as diffing two binaries, masking common library strings, profiles, and a config file. A run with no flags and no config must still work by pointing at a file and reading.

_Why it serves the approach:_ it helps the same user answer the same question faster once the core output is trusted.

## Brand

**One-liner:** `strings`, but with format awareness.

**Key message:** "What the hell is this binary?" Point Stringy at it and read the output.
