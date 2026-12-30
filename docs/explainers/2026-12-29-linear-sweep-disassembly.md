---
title: Linear sweep disassembly as evidence
date: 2026-12-29
input_shape: concept
subject: linear sweep disassembly
---

# Linear sweep disassembly as evidence

## What it is

A linear sweep decodes a code section from its first byte to its last, one instruction after another, without following jumps or calls. It needs no function table, no symbols and no entry point, so it works on stripped binaries.

Stringy uses it to answer one narrow question: which addresses do instructions form? On x86-64 that is `lea reg, [rip + disp]`. On ARM64 it is `ADR`, or `ADRP` followed by `ADD`. A string whose address range holds one of those addresses is marked `referenced`, with `code` in `referenced_by`.

## Why here, and not a real disassembler pass

The alternative is recursive descent: start at known entry points and follow control flow. It decodes fewer bytes that are not code, and it needs function discovery, which a stripped binary does not give for free.

Stringy does not need a correct listing. It needs evidence that a string is used, and a wrong hit costs one row a ranking boost it did not earn. A sweep is a few milliseconds per binary and cannot fail.

## Example from this change

`printf("Hello, world!\n")` compiles to a `lea` of the literal's address. No relocation points at the literal, so before this change the row was unflagged. The sweep in `src/container/code_refs/x86.rs` decodes the `lea`, and the row now carries `"referenced_by": ["code"]`.

## Limits

- A sweep also decodes data that sits between functions. A result is evidence, not proof.
- x86-64 instructions vary in length, so after bytes that are not code the sweep can decode a few instructions out of step before it lines up again.
- It follows no values. Apart from the ARM64 `ADRP` + `ADD` pair, an address built across several instructions, or loaded through a pointer slot, is not found.
- Do not use it when a wrong answer is expensive, for example to patch or rewrite code.
