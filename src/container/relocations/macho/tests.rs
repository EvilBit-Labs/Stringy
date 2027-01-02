//! Tests for the Mach-O rebase interpreter

use super::super::tests::{
    FIXTURE_URL, address_of, find_offset, has_file_data, has_loaded_data, read_fixture,
};
use super::*;
use crate::container::{ContainerParser, MachoParser};
use crate::types::ContainerInfo;

const POINTER_SIZE: u64 = 8;
const NO_CAP: usize = usize::MAX;
/// Rebased pointers in `test_binary_macho`; changes only with the fixture.
const FIXTURE_TARGET_COUNT: usize = 254;
/// One segment whose file bytes hold exactly four pointers.
const FOUR_SLOTS: [SegmentExtent; 1] = [SegmentExtent {
    fileoff: 0x1000,
    filesize: 32,
}];
/// ULEB128 encoding of `u64::MAX`.
const ULEB_MAX: [u8; 10] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];

/// The slots alone, for tests that do not care how the walk ended.
fn rebase_slot_offsets(
    ops: &[u8],
    segments: &[SegmentExtent],
    pointer_size: u64,
    max_slots: usize,
) -> Vec<u64> {
    rebase_slots(ops, segments, pointer_size, max_slots).0
}

/// Opcodes that select the pointer type and segment 0 at `offset` (< 128).
fn pointer_run_at(offset: u8) -> Vec<u8> {
    vec![
        REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER,
        REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
        offset,
    ]
}

#[test]
fn test_macho_fixture_targets_include_the_url_string_address() {
    let data = read_fixture("test_binary_macho");
    let info = MachoParser::new().parse(&data).expect("fixture must parse");

    let url_address = address_of(&info, find_offset(&data, FIXTURE_URL));

    assert!(info.relocation_targets.contains(&url_address));
}

#[test]
fn test_do_rebase_imm_times_emits_that_many_consecutive_slots() {
    let mut ops = pointer_run_at(8);
    ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 3);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1008, 0x1010, 0x1018]);
}

#[test]
fn test_do_rebase_uleb_times_skipping_uleb_emits_slots_at_the_skip_stride() {
    let mut ops = pointer_run_at(0);
    ops.extend([REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB, 2, 8]);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1000, 0x1010]);
}

#[test]
fn test_repeat_count_larger_than_the_segment_stops_at_the_segment_boundary() {
    let mut ops = pointer_run_at(0);
    ops.push(REBASE_OPCODE_DO_REBASE_ULEB_TIMES);
    ops.extend(ULEB_MAX);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1000, 0x1008, 0x1010, 0x1018]);
}

#[test]
fn test_stream_truncated_inside_a_uleb_operand_keeps_the_slots_read_so_far() {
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
fn test_non_pointer_rebase_type_contributes_no_slots() {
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
fn test_replaying_a_full_segment_run_ends_at_the_slot_cap() {
    let mut ops = vec![REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER];
    for _ in 0..10 {
        ops.extend([REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 0]);
        ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 4);
    }

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, 6);

    assert_eq!(slots.len(), 6);
}

#[test]
fn test_skip_that_overflows_the_address_ends_the_walk() {
    let mut ops = pointer_run_at(0);
    ops.push(REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB);
    ops.extend(ULEB_MAX);
    ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1000]);
}

#[test]
fn test_run_without_a_known_segment_ends_the_walk() {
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
fn test_macho_without_dyld_info_yields_no_targets() {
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
fn test_parse_fat_macho_matches_thin_with_file_relative_offsets() {
    const SLICE_OFFSET: u32 = 4096;
    // One fixture per architecture: each has its own code sweep.
    for (fixture, cputype, cpusubtype) in [
        ("test_binary_macho", 0x0100_0007_u32, 3),
        ("test_binary_macho_arm64", 0x0100_000c, 0),
    ] {
        let thin = read_fixture(fixture);
        let slice_size = u32::try_from(thin.len()).expect("fixture fits in u32");
        // Big-endian fat header with one slice.
        let mut fat = Vec::new();
        for word in [
            0xcafe_babe_u32,
            1,
            cputype,
            cpusubtype,
            SLICE_OFFSET,
            slice_size,
            12,
        ] {
            fat.extend(word.to_be_bytes());
        }
        fat.resize(SLICE_OFFSET as usize, 0);
        fat.extend(&thin);

        let parse = |data: &[u8]| MachoParser::new().parse(data).expect("fixture must parse");
        let thin_info = parse(&thin);
        let fat_info = parse(&fat);

        let sections = |info: &ContainerInfo, shift: u64| -> Vec<(String, u64, u64, Option<u64>)> {
            info.sections
                .iter()
                .map(|s| (s.name.clone(), s.offset + shift, s.size, s.rva))
                .collect()
        };
        assert_eq!(
            sections(&fat_info, 0),
            sections(&thin_info, u64::from(SLICE_OFFSET)),
            "{fixture}"
        );
        assert!(!thin_info.relocation_targets.is_empty(), "{fixture}");
        assert_eq!(fat_info.relocation_targets, thin_info.relocation_targets);
        // The x86-64 fixture has no code targets without its decoder.
        if cfg!(feature = "disasm-x86") || fixture.ends_with("arm64") {
            assert!(!thin_info.code_reference_targets.is_empty(), "{fixture}");
        }
        assert_eq!(
            fat_info.code_reference_targets,
            thin_info.code_reference_targets
        );
    }
}

#[test]
fn test_macho_zero_fill_sections_are_not_loaded_data() {
    let data = read_fixture("test_binary_macho");

    let info = MachoParser::new().parse(&data).expect("fixture must parse");

    assert!(!has_loaded_data(&info, "__DATA,__thread_bss"));
    assert!(!has_loaded_data(&info, "__DATA,__bss"));
    assert!(has_loaded_data(&info, "__TEXT,__cstring"));
    assert!(!has_file_data(&info, "__DATA,__thread_bss"));
    assert!(!has_file_data(&info, "__DATA,__bss"));
    assert!(has_file_data(&info, "__TEXT,__cstring"));
}

#[test]
fn test_do_rebase_add_addr_uleb_skips_that_many_bytes_after_its_slot() {
    let mut ops = pointer_run_at(0);
    ops.extend([REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB, 8]);
    ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);

    let slots = rebase_slot_offsets(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1000, 0x1010]);
}

#[test]
fn test_add_addr_opcodes_move_the_next_slot() {
    let mut uleb = pointer_run_at(0);
    uleb.extend([REBASE_OPCODE_ADD_ADDR_ULEB, 16]);
    uleb.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);
    let mut scaled = pointer_run_at(0);
    scaled.push(REBASE_OPCODE_ADD_ADDR_IMM_SCALED | 3);
    scaled.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);

    assert_eq!(
        rebase_slot_offsets(&uleb, &FOUR_SLOTS, POINTER_SIZE, NO_CAP),
        vec![0x1010]
    );
    assert_eq!(
        rebase_slot_offsets(&scaled, &FOUR_SLOTS, POINTER_SIZE, NO_CAP),
        vec![0x1018]
    );
}

#[test]
fn test_done_opcode_ends_the_stream_as_complete() {
    let mut ops = pointer_run_at(0);
    ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);
    ops.push(REBASE_OPCODE_DONE);
    ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);

    let (slots, is_complete) = rebase_slots(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

    assert_eq!(slots, vec![0x1000]);
    assert!(is_complete);
}

#[test]
fn test_stream_that_runs_out_without_done_is_complete() {
    let mut ops = pointer_run_at(0);
    ops.push(REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1);

    assert!(rebase_slots(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP).1);
}

#[test]
fn test_unknown_opcode_and_overlong_uleb_cut_the_walk_short() {
    let mut unknown = pointer_run_at(0);
    unknown.extend([REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1, 0x90]);
    let mut overlong = pointer_run_at(0);
    overlong.extend([
        REBASE_OPCODE_DO_REBASE_IMM_TIMES | 1,
        REBASE_OPCODE_DO_REBASE_ULEB_TIMES,
    ]);
    overlong.extend([0x80; 11]);

    for ops in [unknown, overlong] {
        let (slots, is_complete) = rebase_slots(&ops, &FOUR_SLOTS, POINTER_SIZE, NO_CAP);

        assert_eq!(slots, vec![0x1000]);
        assert!(!is_complete);
    }
}

fn parse_thin(data: &[u8]) -> MachO<'_> {
    MachO::parse(data, 0).expect("fixture must parse")
}

/// Points the fixture's dyld info at a rebase stream of `size` bytes at `offset`.
fn set_rebase_stream(data: &mut [u8], offset: u32, size: u32) {
    let command = parse_thin(data)
        .load_commands
        .iter()
        .find(|lc| {
            matches!(
                lc.command,
                CommandVariant::DyldInfo(_) | CommandVariant::DyldInfoOnly(_)
            )
        })
        .expect("fixture must have dyld info")
        .offset;
    // dyld_info_command: cmd, cmdsize, rebase_off, rebase_size.
    data[command + 8..command + 12].copy_from_slice(&offset.to_le_bytes());
    data[command + 12..command + 16].copy_from_slice(&size.to_le_bytes());
}

fn uleb(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            bytes.push(byte);
            return bytes;
        }
        bytes.push(byte | 0x80);
    }
}

#[test]
fn test_macho_fixture_rebase_stream_is_read_to_its_end() {
    let data = read_fixture("test_binary_macho");

    let (targets, fault) = macho_walk(&parse_thin(&data), &data);
    let is_complete = fault.is_none();

    assert!(is_complete);
    assert_eq!(targets.len(), FIXTURE_TARGET_COUNT);
}

#[test]
fn test_macho_rebase_stream_outside_the_file_yields_no_targets_and_is_incomplete() {
    let mut data = read_fixture("test_binary_macho");
    set_rebase_stream(&mut data, u32::MAX, 16);

    let (targets, fault) = macho_walk(&parse_thin(&data), &data);
    let is_complete = fault.is_none();

    assert!(targets.is_empty());
    assert!(!is_complete);
}

#[test]
fn test_macho_empty_rebase_stream_is_complete_wherever_it_points() {
    let mut data = read_fixture("test_binary_macho");
    set_rebase_stream(&mut data, u32::MAX, 0);

    let (targets, fault) = macho_walk(&parse_thin(&data), &data);
    let is_complete = fault.is_none();

    assert!(targets.is_empty());
    assert!(is_complete);
}

#[test]
fn test_macho_instruction_section_is_executable_whatever_its_name() {
    let mut data = read_fixture("test_binary_macho");
    let name = find_offset(&data, b"__stub_helper\0") as usize;
    data[name..name + 13].copy_from_slice(b"__not_helpers");

    let info = MachoParser::new().parse(&data).expect("fixture must parse");

    let renamed = info
        .sections
        .iter()
        .find(|s| s.name == "__TEXT,__not_helpers")
        .expect("the renamed section must exist");
    assert!(renamed.is_executable);
}

#[test]
fn test_macho_stream_that_replays_a_segment_stops_at_one_slot_per_pointer_of_file() {
    let mut data = read_fixture("test_binary_macho");
    let (segment_index, slots_per_pass) = parse_thin(&data)
        .segments
        .iter()
        .enumerate()
        .map(|(index, segment)| (index as u8, segment.filesize / POINTER_SIZE))
        .max_by_key(|(_, slots)| *slots)
        .expect("fixture has segments");
    let mut ops = vec![REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER];
    let passes = data.len() as u64 / POINTER_SIZE / slots_per_pass + 3;
    for _ in 0..passes {
        ops.extend([REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | segment_index, 0]);
        ops.push(REBASE_OPCODE_DO_REBASE_ULEB_TIMES);
        ops.extend(uleb(slots_per_pass));
    }
    let stream_offset = u32::try_from(data.len()).expect("fixture fits in u32");
    let stream_size = u32::try_from(ops.len()).expect("stream fits in u32");
    data.extend(&ops);
    set_rebase_stream(&mut data, stream_offset, stream_size);

    let (targets, fault) = macho_walk(&parse_thin(&data), &data);
    let is_complete = fault.is_none();

    assert!(!is_complete);
    assert!(targets.len() <= data.len() / POINTER_SIZE as usize);
}
