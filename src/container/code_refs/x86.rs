//! x86-64 sweep, decoded with `iced-x86`

use iced_x86::{Code, Decoder, DecoderOptions, Instruction};

/// The address every RIP-relative `lea` in `code` forms.
///
/// Only `lea` counts: it produces an address, which is how code passes a
/// string to a function. Instructions that read or write memory at a
/// RIP-relative address mostly reach numeric and SIMD constants.
///
/// A 32-bit destination keeps only the low half of the address, and a 16-bit
/// one does not hold an address at all.
pub(super) fn sweep(code: &[u8], address: u64) -> Vec<u64> {
    let mut targets = Vec::new();
    let mut decoder = Decoder::with_ip(64, code, address, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        if !instruction.is_ip_rel_memory_operand() {
            continue;
        }
        let target = instruction.ip_rel_memory_address();
        match instruction.code() {
            Code::Lea_r64_m => targets.push(target),
            Code::Lea_r32_m => targets.push(target & u64::from(u32::MAX)),
            _ => {}
        }
    }
    targets
}
