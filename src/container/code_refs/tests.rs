//! Tests for code reference target collection

use super::*;

const SECTION_ADDRESS: u64 = 0x1000;

/// About 4 KiB of pseudo-random bytes, not a multiple of any instruction size.
fn garbage() -> Vec<u8> {
    (0..4099u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

fn code_section(offset: u64, size: u64) -> SectionInfo {
    SectionInfo::new(".text".to_string(), offset, size, SectionType::Code, 1.0)
        .with_rva(SECTION_ADDRESS)
        .with_executable(true)
}

#[test]
fn test_collect_returns_nothing_without_an_architecture() {
    let data = garbage();
    let sections = [code_section(0, data.len() as u64)];

    assert!(collect(&data, &sections, None).is_empty());
}

#[test]
fn test_code_sections_skips_sections_that_are_not_loaded_code() {
    let data = [0u8; 64];
    let sections = [
        SectionInfo::new(".rodata".to_string(), 0, 16, SectionType::StringData, 1.0)
            .with_rva(0x2000),
        code_section(16, 16).with_loaded_data(false),
        SectionInfo::new(".stub".to_string(), 32, 16, SectionType::Other, 1.0)
            .with_rva(0x3000)
            .with_executable(true),
    ];

    let read: Vec<(usize, u64)> = code_sections(&data, &sections)
        .map(|(bytes, address)| (bytes.len(), address))
        .collect();

    assert_eq!(read, [(16, 0x3000)]);
}

#[test]
fn test_runs_past_file_is_true_only_for_swept_sections_that_overrun() {
    let data = [0u8; 64];
    let unloaded = code_section(48, 1 << 40).with_loaded_data(false);

    assert!(runs_past_file(&data, &code_section(48, 17)));
    assert!(runs_past_file(&data, &code_section(u64::MAX - 4, 16)));
    assert!(!runs_past_file(&data, &code_section(48, 16)));
    assert!(!runs_past_file(&data, &unloaded));
}

#[test]
fn test_code_sections_cuts_a_section_that_runs_past_the_file() {
    let data = [0u8; 64];
    let sections = [
        code_section(48, 1 << 40),
        code_section(u64::MAX - 4, 16),
        code_section(128, 16),
    ];

    let lengths: Vec<usize> = code_sections(&data, &sections)
        .map(|(bytes, _)| bytes.len())
        .collect();

    assert_eq!(lengths, [16]);
}

#[cfg(feature = "disasm-x86")]
mod x86 {
    use super::super::x86::sweep;
    use super::*;

    /// `lea rdi, [rip+0x10]`
    const LEA_RIP: [u8; 7] = [0x48, 0x8D, 0x3D, 0x10, 0x00, 0x00, 0x00];
    /// `mov rax, [rip+0x10]`
    const MOV_RIP: [u8; 7] = [0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00];
    /// `cmp byte ptr [rip+0x10], 0`
    const CMP_RIP: [u8; 7] = [0x80, 0x3D, 0x10, 0x00, 0x00, 0x00, 0x00];
    /// `lea rdi, [rax+0x10]`
    const LEA_RAX: [u8; 4] = [0x48, 0x8D, 0x78, 0x10];

    #[test]
    fn test_sweep_returns_the_address_a_rip_relative_lea_forms() {
        // The displacement counts from the end of the 7-byte instruction.
        assert_eq!(sweep(&LEA_RIP, SECTION_ADDRESS), [0x1017]);
    }

    #[test]
    fn test_sweep_keeps_the_low_half_for_a_32_bit_lea_destination() {
        /// `lea eax, [rip+0x10]`
        const LEA_EAX_RIP: [u8; 6] = [0x8D, 0x05, 0x10, 0x00, 0x00, 0x00];
        /// `lea ax, [rip+0x10]`
        const LEA_AX_RIP: [u8; 7] = [0x66, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00];
        let high = 0x1_0000_0000;

        assert_eq!(sweep(&LEA_RIP, high), [high + 0x17]);
        assert_eq!(sweep(&LEA_EAX_RIP, high), [0x16]);
        assert!(sweep(&LEA_AX_RIP, high).is_empty());
    }

    #[test]
    fn test_sweep_ignores_rip_relative_reads_and_compares() {
        let code = [MOV_RIP, CMP_RIP].concat();

        assert!(sweep(&code, SECTION_ADDRESS).is_empty());
    }

    #[test]
    fn test_sweep_ignores_a_lea_with_a_register_base() {
        assert!(sweep(&LEA_RAX, SECTION_ADDRESS).is_empty());
    }

    #[test]
    fn test_sweep_finds_a_lea_after_other_instructions() {
        let code = [&MOV_RIP[..], &LEA_RAX[..], &LEA_RIP[..]].concat();

        assert_eq!(sweep(&code, SECTION_ADDRESS), [0x1000 + 7 + 4 + 7 + 0x10]);
    }

    #[test]
    fn test_sweep_survives_garbage_and_truncated_input() {
        let data = garbage();

        for cut in [0, 1, 2, 3, 5, 7, data.len()] {
            sweep(&data[..cut], SECTION_ADDRESS);
        }
        sweep(&LEA_RIP[..6], SECTION_ADDRESS);
        sweep(&data, u64::MAX - 8);
    }

    #[test]
    fn test_collect_decodes_each_section_at_its_own_address() {
        let mut data = vec![0u8; 32];
        data[16..23].copy_from_slice(&LEA_RIP);
        let sections = [code_section(16, 7)];

        let targets = collect(&data, &sections, Some(CodeArch::X86_64));

        assert_eq!(targets, [0x1017]);
    }
}

/// AArch64 instruction words, written as the sweeps read them.
mod aarch64 {
    use super::super::aarch64_fallback;
    use super::*;

    /// `adrp x0, <page of pc + 0x1000>`
    const ADRP_X0: u32 = 0xB000_0000;
    /// `adrp x19, <page of pc + 0x1000>`
    const ADRP_X19: u32 = 0xB000_0013;
    /// `add x0, x0, #0x10`
    const ADD_X0_X0: u32 = 0x9100_4000;
    /// `add x0, x19, #0x10`
    const ADD_X0_X19: u32 = 0x9100_4260;
    /// `add x0, x0, #1, lsl #12`
    const ADD_X0_X0_SHIFTED: u32 = 0x9140_0400;
    /// `add w0, w0, #0x10`
    const ADD_W0_W0: u32 = 0x1100_4000;
    /// `adr x0, pc + 8`
    const ADR_FORWARD: u32 = 0x1000_0040;
    /// `adr x0, pc - 4`
    const ADR_BACKWARD: u32 = 0x10FF_FFE0;
    /// `ldr x0, [x0, #16]`
    const LDR_X0_X0: u32 = 0xF940_0800;
    /// `cbz x1, pc + 8`
    const CBZ_X1: u32 = 0xB400_0041;

    fn bytes(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    /// What every sweep compiled into this build finds in `words`. The two
    /// agree on each case here; where they may differ, a test names one.
    fn swept(words: &[u32]) -> Vec<u64> {
        let code = bytes(words);
        let fallback = aarch64_fallback::sweep(&code, SECTION_ADDRESS);
        #[cfg(feature = "disasm-arm64")]
        assert_eq!(
            super::super::aarch64::sweep(&code, SECTION_ADDRESS),
            fallback
        );
        fallback
    }

    #[test]
    fn test_sweep_returns_the_address_an_adrp_and_add_pair_forms() {
        assert_eq!(swept(&[ADRP_X0, ADD_X0_X0]), [0x2010]);
    }

    #[test]
    fn test_sweep_applies_the_shift_of_an_add_immediate() {
        assert_eq!(swept(&[ADRP_X0, ADD_X0_X0_SHIFTED]), [0x3000]);
    }

    #[test]
    fn test_sweep_returns_the_address_an_adr_forms() {
        // The second ADR sits at 0x1004.
        assert_eq!(swept(&[ADR_FORWARD, ADR_BACKWARD]), [0x1008, 0x1000]);
    }

    #[test]
    fn test_sweep_keeps_a_page_across_a_conditional_branch() {
        assert_eq!(swept(&[ADRP_X19, CBZ_X1, ADD_X0_X19]), [0x2010]);
    }

    #[test]
    fn test_sweep_ignores_an_address_read_through_a_pointer_slot() {
        assert!(swept(&[ADRP_X0, LDR_X0_X0]).is_empty());
    }

    #[test]
    fn test_sweep_ignores_an_add_with_no_page_in_its_source() {
        assert!(swept(&[ADD_X0_X0, ADRP_X19, ADD_X0_X0]).is_empty());
    }

    #[test]
    fn test_sweep_ignores_a_32_bit_add() {
        assert!(swept(&[ADRP_X0, ADD_W0_W0]).is_empty());
    }

    #[test]
    fn test_sweep_uses_a_page_once() {
        assert_eq!(swept(&[ADRP_X0, ADD_X0_X0, ADD_X0_X0]), [0x2010]);
    }

    #[test]
    fn test_fallback_sweep_drops_a_page_after_its_lifetime() {
        let mut words = vec![ADRP_X19];
        words.extend([CBZ_X1; 8]);
        words.push(ADD_X0_X19);

        assert!(aarch64_fallback::sweep(&bytes(&words), SECTION_ADDRESS).is_empty());
    }

    #[test]
    fn test_fallback_sweep_keeps_a_page_for_its_whole_lifetime() {
        let mut words = vec![ADRP_X19];
        words.extend([CBZ_X1; 7]);
        words.push(ADD_X0_X19);

        assert_eq!(
            aarch64_fallback::sweep(&bytes(&words), SECTION_ADDRESS),
            [0x2010]
        );
    }

    #[test]
    fn test_fallback_sweep_survives_garbage_and_truncated_input() {
        let data = garbage();

        for cut in [0, 1, 3, 4, 5, data.len()] {
            aarch64_fallback::sweep(&data[..cut], SECTION_ADDRESS);
        }
        aarch64_fallback::sweep(&data, u64::MAX - 8);
    }

    #[test]
    fn test_collect_sweeps_aarch64_code() {
        let data = bytes(&[ADRP_X0, ADD_X0_X0]);
        let sections = [code_section(0, 8)];

        let targets = collect(&data, &sections, Some(CodeArch::Aarch64));

        assert_eq!(targets, [0x2010]);
    }

    #[test]
    fn test_collect_sweeps_no_more_bytes_than_the_file_holds() {
        let data = bytes(&[ADRP_X0, ADD_X0_X0]);
        let sections = vec![code_section(0, 8); 100];

        let targets = collect(&data, &sections, Some(CodeArch::Aarch64));

        assert_eq!(targets, [0x2010]);
    }

    #[cfg(feature = "disasm-arm64")]
    mod decoded {
        use super::super::super::aarch64::sweep;
        use super::*;

        /// `mov x0, x1`
        const MOV_X0_X1: u32 = 0xAA01_03E0;
        /// `ldp x1, x0, [sp]`
        const LDP_X1_X0: u32 = 0xA940_03E1;
        /// `bl pc + 8`
        const BL: u32 = 0x9400_0002;
        /// `ldr d0, [x1]`
        const LDR_D0: u32 = 0xFD40_0020;
        /// `ldr x1, [x0]`
        const LDR_X1_FROM_X0: u32 = 0xF940_0001;
        /// `ldr x1, [x0], #8`
        const LDR_X1_FROM_X0_POST: u32 = 0xF840_8401;

        #[test]
        fn test_sweep_keeps_a_page_when_a_simd_register_of_the_same_number_is_written() {
            let code = bytes(&[ADRP_X0, LDR_D0, ADD_X0_X0]);

            assert_eq!(sweep(&code, SECTION_ADDRESS).len(), 1);
        }

        #[test]
        fn test_sweep_drops_a_page_only_when_a_load_writes_back_to_its_base() {
            let plain = bytes(&[ADRP_X0, LDR_X1_FROM_X0, ADD_X0_X0]);
            let post_indexed = bytes(&[ADRP_X0, LDR_X1_FROM_X0_POST, ADD_X0_X0]);

            assert_eq!(sweep(&plain, SECTION_ADDRESS).len(), 1);
            assert!(sweep(&post_indexed, SECTION_ADDRESS).is_empty());
        }

        #[test]
        fn test_sweep_drops_a_page_when_its_register_is_written() {
            let code = bytes(&[ADRP_X0, MOV_X0_X1, ADD_X0_X0]);

            assert!(sweep(&code, SECTION_ADDRESS).is_empty());
        }

        #[test]
        fn test_sweep_drops_a_page_when_a_pair_load_writes_its_register() {
            let code = bytes(&[ADRP_X0, LDP_X1_X0, ADD_X0_X0]);

            assert!(sweep(&code, SECTION_ADDRESS).is_empty());
        }

        #[test]
        fn test_sweep_drops_every_page_at_an_invalid_instruction() {
            let code = bytes(&[ADRP_X0, u32::MAX, ADD_X0_X0]);

            assert!(sweep(&code, SECTION_ADDRESS).is_empty());
        }

        #[test]
        fn test_sweep_drops_every_page_at_a_call() {
            let code = bytes(&[ADRP_X19, BL, ADD_X0_X19]);

            assert!(sweep(&code, SECTION_ADDRESS).is_empty());
        }

        #[test]
        fn test_sweep_survives_garbage_and_truncated_input() {
            let data = garbage();

            for cut in [0, 1, 3, 4, 5, data.len()] {
                sweep(&data[..cut], SECTION_ADDRESS);
            }
            sweep(&data, u64::MAX - 8);
        }
    }
}
