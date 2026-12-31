//! AArch64 sweep without a decoder crate
//!
//! Used when the `disasm-arm64` feature is off. It matches the same two
//! instruction forms by bit pattern and is best effort: it does not follow
//! register writes or control flow, so it may flag fewer or different
//! strings than the decoder-backed sweep.

/// Instructions an `ADRP` page stays usable for. The matcher cannot see every
/// write to a register, so a page expires instead.
const PAGE_LIFETIME: usize = 8;

const INSTRUCTION_BYTES: usize = 4;
const REGISTERS: usize = 32;
const REGISTER_MASK: u32 = 0x1F;

/// `ADR` and `ADRP`: bit 31 picks `ADRP`.
const ADR_MASK: u32 = 0x1F00_0000;
const ADR_BITS: u32 = 0x1000_0000;
/// 64-bit `ADD` with an immediate; bit 22 shifts the immediate left by 12.
const ADD_IMM64_MASK: u32 = 0xFF80_0000;
const ADD_IMM64_BITS: u32 = 0x9100_0000;
const ADD_SHIFT_BIT: u32 = 1 << 22;
const IMM12_MASK: u32 = 0xFFF;
const PAGE_SHIFT: u32 = 12;

/// The signed 21-bit immediate of `ADR` and `ADRP`: `immhi` in bits 23 to 5,
/// `immlo` in bits 30 and 29.
fn adr_immediate(word: u32) -> i64 {
    let raw = (((word >> 5) & 0x7_FFFF) << 2) | ((word >> 29) & 3);
    // Move the sign bit (bit 20) to the top, then shift back arithmetically.
    i64::from((raw << 11).cast_signed() >> 11)
}

/// The addresses `ADR` and `ADRP` + `ADD` form in `code`.
pub(super) fn sweep(code: &[u8], address: u64) -> Vec<u64> {
    let mut targets = Vec::new();
    // The page an `ADRP` left in each register and where it was written.
    let mut pages: [Option<(u64, usize)>; REGISTERS] = [None; REGISTERS];
    for (index, bytes) in code.as_chunks::<INSTRUCTION_BYTES>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*bytes);
        let pc = address.wrapping_add((index as u64).wrapping_mul(INSTRUCTION_BYTES as u64));
        let rd = (word & REGISTER_MASK) as usize;
        let rn = ((word >> 5) & REGISTER_MASK) as usize;

        if word & ADR_MASK == ADR_BITS {
            let immediate = adr_immediate(word);
            if word >> 31 == 1 {
                let page =
                    (pc & !u64::from(IMM12_MASK)).wrapping_add_signed(immediate << PAGE_SHIFT);
                pages[rd] = Some((page, index));
            } else {
                targets.push(pc.wrapping_add_signed(immediate));
                pages[rd] = None;
            }
        } else if word & ADD_IMM64_MASK == ADD_IMM64_BITS {
            if let Some((page, written)) = pages[rn]
                && index - written <= PAGE_LIFETIME
            {
                let immediate = u64::from((word >> 10) & IMM12_MASK);
                let shift = if word & ADD_SHIFT_BIT == 0 {
                    0
                } else {
                    PAGE_SHIFT
                };
                targets.push(page.wrapping_add(immediate << shift));
            }
            pages[rd] = None;
        }
    }
    targets
}
