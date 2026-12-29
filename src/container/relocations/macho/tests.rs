//! Tests for the Mach-O rebase interpreter

use super::super::tests::{FIXTURE_URL, address_of, find_offset, has_loaded_data, read_fixture};
use super::*;
use crate::container::{ContainerParser, MachoParser};

const POINTER_SIZE: u64 = 8;
const NO_CAP: usize = usize::MAX;
/// One segment whose file bytes hold exactly four pointers.
const FOUR_SLOTS: [SegmentExtent; 1] = [SegmentExtent {
    fileoff: 0x1000,
    filesize: 32,
}];
/// ULEB128 encoding of `u64::MAX`.
const ULEB_MAX: [u8; 10] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];

/// Opcodes that select the pointer type and segment 0 at `offset` (< 128).
fn pointer_run_at(offset: u8) -> Vec<u8> {
    vec![
        REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER,
        REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
        offset,
    ]
}

#[test]
fn macho_fixture_targets_include_the_url_string_address() {
    let data = read_fixture("test_binary_macho");
    let info = MachoParser::new().parse(&data).expect("fixture must parse");

    let url_address = address_of(&info, find_offset(&data, FIXTURE_URL));

    assert!(info.relocation_targets.contains(&url_address));
}

#[test]
fn do_rebase_imm_times_emits_that_many_consecutive_slots() {
    let mut ops = pointer_run_at(8);
    ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 3);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1008, 0x1010, 0x1018]);
}

#[test]
fn do_rebase_uleb_times_skipping_uleb_emits_slots_at_the_skip_stride() {
    let mut ops = pointer_run_at(0);
    ops.extend([REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB, 2, 8]);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1000, 0x1010]);
}

#[test]
fn repeat_count_larger_than_the_segment_stops_at_the_segment_boundary() {
    let mut ops = pointer_run_at(0);
    ops.push(REBASE_OPCODE_DO_REBASE_ULEB_TIMES);
    ops.extend(ULEB_MAX);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1000, 0x1008, 0x1010, 0x1018]);
}

#[test]
fn stream_truncated_inside_a_uleb_operand_keeps_the_slots_read_so_far() {
    let mut ops = pointer_run_at(0);
    ops.extend([
        REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1,
        REBASE_OPCODE_DO_REBASE_ULEB_TIMES,
        0x80,
    ]);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1000]);
}

#[test]
fn non_pointer_rebase_type_contributes_no_slots() {
    let ops = [
        REBASE_OPCODE_SET_TYPE_IMM | 2,
        REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
        0,
        REBASE_OPCODE_DO_REBASE_IMM_TIMES | 2,
    ];

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert!(slots.is_empty());
}

#[test]
fn replaying_a_full_segment_run_ends_at_the_slot_cap() {
    let mut ops = vec![REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER];
    for _ in 0..10 {
        ops.extend([REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0]);
        ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 4);
    }

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, 6);

    assert_eq!(slots.len(), 6);
}

#[test]
fn skip_that_overflows_the_address_ends_the_walk() {
    let mut ops = pointer_run_at(0);
    ops.push(REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB);
    ops.extend(ULEB_MAX);
    ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1000]);
}

#[test]
fn run_without_a_known_segment_ends_the_walk() {
    let ops = [
        REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER,
        REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 5,
        0,
        REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1,
    ];

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert!(slots.is_empty());
}

#[test]
fn macho_without_dyld_info_yields_no_targets() {
    // A bare 64-bit x86-64 Mach-O header with no load commands.
    let mut data = Vec::new();
    for word in [0xfeed_facf_u32, 0x0100_0007, 3, 2, 0, 0, 0, 0] {
        data.extend(word.to_le_bytes());
    }

    let info = MachoParser::new()
        .parse(&data)
        .expect("bare header must parse");

    assert!(info.relocation_targets.is_empty());
}

#[test]
fn fat_macho_yields_no_targets() {
    const SLICE_OFFSET: u32 = 4096;
    let thin = read_fixture("test_binary_macho");
    let slice_size = u32::try_from(thin.len()).expect("fixture fits in u32");
    // Big-endian fat header with one x86-64 slice.
    let mut data = Vec::new();
    for word in [
        0xcafe_babe_u32,
        1,
        0x0100_0007,
        3,
        SLICE_OFFSET,
        slice_size,
        12,
    ] {
        data.extend(word.to_be_bytes());
    }
    data.resize(SLICE_OFFSET as usize, 0);
    data.extend(&thin);

    let info = MachoParser::new()
        .parse(&data)
        .expect("fat fixture must parse");

    assert!(!info.sections.is_empty());
    assert!(info.relocation_targets.is_empty());
}

#[test]
fn macho_zero_fill_sections_are_not_loaded_data() {
    let data = read_fixture("test_binary_macho");

    let info = MachoParser::new().parse(&data).expect("fixture must parse");

    assert!(!has_loaded_data(&info, "__DATA,__thread_bss"));
    assert!(!has_loaded_data(&info, "__DATA,__bss"));
    assert!(has_loaded_data(&info, "__TEXT,__cstring"));
}
