//! AArch64 sweep, decoded with `fARM64`

use fARM64::{
    Code, Decoder, DecoderOptions, FlowControl, MemIndexMode, Mnemonic, OpKind, Operand, RegClass,
    Register,
};

/// General-purpose registers a page can be tracked in (`x0` to `x30`).
const TRACKED_REGISTERS: usize = 31;

/// The pages `ADRP` instructions have left in each register.
type Pages = [Option<u64>; TRACKED_REGISTERS];

/// The slot of a general-purpose register, or `None` for `sp`, `xzr` and
/// every other register file: `d0` has the same number as `x0`.
fn slot(register: Register) -> Option<usize> {
    let number = usize::from(register.number());
    (register.class() == RegClass::Gp && number < TRACKED_REGISTERS).then_some(number)
}

/// The slot of operand `n` when it is a register.
fn register_operand(instruction: &fARM64::Instruction, n: usize) -> Option<usize> {
    (instruction.op_kind(n) == OpKind::Register)
        .then(|| slot(instruction.op_register(n)))
        .flatten()
}

/// The addresses `ADR` and `ADRP` + `ADD` form in `code`.
///
/// An `ADD` counts while its source register still holds the page an `ADRP`
/// left there. A page is dropped when a later instruction names the register
/// as its first operand, which is the destination for most instructions, and
/// every page is dropped at a call, an unconditional branch or a return,
/// after which the following code is not known to run next. A conditional
/// branch keeps the pages, since the fall-through path still holds them.
///
/// A load or store that writes back to its base register drops that page
/// too. The first-operand rule is an approximation: a store or compare drops
/// a page it did not overwrite.
///
/// An address read through a pointer slot (`ADRP` + load) does not count.
pub(super) fn sweep(code: &[u8], address: u64) -> Vec<u64> {
    let mut targets = Vec::new();
    let mut pages: Pages = [None; TRACKED_REGISTERS];
    let mut decoder = Decoder::new(code, address, DecoderOptions::default());
    for instruction in &mut decoder {
        if instruction.is_invalid() {
            // Not code, so nothing that follows can rely on earlier pages.
            pages = [None; TRACKED_REGISTERS];
            continue;
        }
        let destination = register_operand(&instruction, 0);
        match instruction.mnemonic() {
            Mnemonic::Adrp => {
                if let (Some(rd), Operand::Label(page)) = (destination, instruction.op(1)) {
                    pages[rd] = Some(page);
                }
                continue;
            }
            Mnemonic::Adr => {
                if let Operand::Label(target) = instruction.op(1) {
                    targets.push(target);
                }
            }
            _ => {}
        }
        // fARM64 reports this immediate as a shifted move; `op_immediate`
        // returns 0 for it.
        if instruction.code() == Code::AddImm64
            && let Some(page) = register_operand(&instruction, 1).and_then(|rn| pages[rn])
            && let Operand::ImmShiftedMove { imm, lsl } = instruction.op(2)
        {
            targets.push(page.wrapping_add(u64::from(imm) << lsl));
        }
        match instruction.flow_control() {
            FlowControl::ConditionalBranch => {}
            FlowControl::Next => {
                if let Some(rd) = destination {
                    pages[rd] = None;
                }
                // A pair load writes its second register too.
                if matches!(instruction.mnemonic(), Mnemonic::Ldp | Mnemonic::Ldpsw)
                    && let Some(rt2) = register_operand(&instruction, 1)
                {
                    pages[rt2] = None;
                }
                // Pre- and post-indexed addressing writes the base register.
                for n in 0..instruction.op_count() {
                    if let Operand::MemImm { base, mode, .. } = instruction.op(n)
                        && mode != MemIndexMode::Offset
                        && let Some(rn) = slot(base)
                    {
                        pages[rn] = None;
                    }
                }
            }
            _ => pages = [None; TRACKED_REGISTERS],
        }
    }
    targets
}
