//! Tests for code reference target collection

use super::*;

const SECTION_ADDRESS: u64 = 0x1000;

/// 4 KiB of bytes that follow no instruction encoding on purpose.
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
