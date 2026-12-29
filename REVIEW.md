# Review Policy

@CODING_STANDARDS.md

This file holds this repository's review policy: how a review of a change here should behave. The rules the code itself must follow are in `CODING_STANDARDS.md`.

## What not to flag

The maintainers have declined findings of these kinds across several pull requests. Do not raise them again.

- The shared plugin configuration in `.claude/settings.json`. It is committed on purpose.
- Deliberate CI and toolchain setup: which jobs use `just` recipes, how tools are pinned through mise, and which workflows run on which triggers. `GOTCHAS.md` records the reasons.
- The ASCII-only rule applied to content that is intentionally not ASCII: test data about Unicode strings, and `:shortcode:` text.
