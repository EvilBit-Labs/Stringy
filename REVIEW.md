# Review Policy

@CODING_STANDARDS.md

This file holds this repository's review policy: how a review of a change here should behave. The rules the code itself must follow are in `CODING_STANDARDS.md`.

## What not to flag

The maintainers have declined findings of these kinds across several pull requests. Do not raise them again.

- The shared plugin configuration in `.claude/settings.json`. It is committed on purpose.
- Deliberate CI and toolchain setup: which jobs use `just` recipes, how tools are pinned through mise, and which workflows run on which triggers. `GOTCHAS.md` records the reasons for the `just` and mise choices. This covers the setup as it stands. A change that removes CI coverage (for example, drops a `pull_request` trigger), loosens a tool pin or weakens a security check is still reviewed.
- The ASCII-only rule applied to test data that is intentionally not ASCII because the test is about Unicode strings or emojis. Emoji written as `:shortcode:` text are ASCII and do not violate the rule.
