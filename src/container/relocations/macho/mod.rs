//! Mach-O rebase table interpreter
//!
//! `LC_DYLD_INFO` describes the pointers dyld must slide as a small opcode
//! stream. goblin exposes only where that stream is, so it is interpreted
//! here. Bind and lazy-bind streams are not read: they point at imported
//! symbols, not at anything in the image.

use goblin::mach::MachO;
use goblin::mach::load_command::CommandVariant;

use super::read_pointer;

const REBASE_OPCODE_MASK: u8 = 0xF0;
const REBASE_IMMEDIATE_MASK: u8 = 0x0F;
const REBASE_TYPE_POINTER: u8 = 1;

const REBASE_OPCODE_SET_TYPE_IMM: u8 = 0x10;
const REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB: u8 = 0x20;
const REBASE_OPCODE_ADD_ADDR_ULEB: u8 = 0x30;
const REBASE_OPCODE_ADD_ADDR_IMM_SCALED: u8 = 0x40;
const REBASE_OPCODE_DO_REBASE_IMM_TIMES: u8 = 0x50;
const REBASE_OPCODE_DO_REBASE_ULEB_TIMES: u8 = 0x60;
const REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB: u8 = 0x70;
const REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB: u8 = 0x80;

/// The part of a segment that has bytes in the file.
#[derive(Debug, Clone, Copy)]
struct SegmentExtent {
    fileoff: u64,
    filesize: u64,
}

/// Interpreter state: where the next rebased pointer is.
struct Cursor {
    is_pointer_type: bool,
    segment: Option<SegmentExtent>,
    offset: u64,
}

/// Reads one ULEB128 value, advancing `pos`. `None` if the stream ends first
/// or the value is longer than 64 bits.
fn read_uleb(ops: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *ops.get(*pos)?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Emits up to `count` slots, each `pointer_size + skip` bytes after the last.
///
/// `None` ends the whole walk: the slot left the segment's file bytes, the
/// address overflowed, or `max_slots` were visited. A repeat count costs a
/// few bytes to claim, and a stream can rewind and replay a segment, so
/// neither the count nor the segment alone bounds the work.
fn emit_run(
    cursor: &mut Cursor,
    (count, skip): (u64, u64),
    pointer_size: u64,
    budget: &mut usize,
    slots: &mut Vec<u64>,
) -> Option<()> {
    let segment = cursor.segment?;
    for _ in 0..count {
        *budget = budget.checked_sub(1)?;
        let end = cursor.offset.checked_add(pointer_size)?;
        if end > segment.filesize {
            return None;
        }
        if cursor.is_pointer_type {
            slots.push(segment.fileoff.checked_add(cursor.offset)?);
        }
        cursor.offset = end.checked_add(skip)?;
    }
    Some(())
}

/// Runs the opcode stream until it ends or [`emit_run`] stops it.
fn walk(
    ops: &[u8],
    segments: &[SegmentExtent],
    pointer_size: u64,
    mut budget: usize,
    slots: &mut Vec<u64>,
) -> Option<()> {
    let mut cursor = Cursor {
        is_pointer_type: false,
        segment: None,
        offset: 0,
    };
    let mut pos = 0;
    while let Some(&byte) = ops.get(pos) {
        pos += 1;
        let immediate = byte & REBASE_IMMEDIATE_MASK;
        let run = match byte & REBASE_OPCODE_MASK {
            REBASE_OPCODE_SET_TYPE_IMM => {
                cursor.is_pointer_type = immediate == REBASE_TYPE_POINTER;
                continue;
            }
            REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB => {
                cursor.offset = read_uleb(ops, &mut pos)?;
                cursor.segment = segments.get(usize::from(immediate)).copied();
                continue;
            }
            REBASE_OPCODE_ADD_ADDR_ULEB => {
                cursor.offset = cursor.offset.checked_add(read_uleb(ops, &mut pos)?)?;
                continue;
            }
            REBASE_OPCODE_ADD_ADDR_IMM_SCALED => {
                let delta = u64::from(immediate).checked_mul(pointer_size)?;
                cursor.offset = cursor.offset.checked_add(delta)?;
                continue;
            }
            REBASE_OPCODE_DO_REBASE_IMM_TIMES => (u64::from(immediate), 0),
            REBASE_OPCODE_DO_REBASE_ULEB_TIMES => (read_uleb(ops, &mut pos)?, 0),
            REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB => (1, read_uleb(ops, &mut pos)?),
            REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB => {
                (read_uleb(ops, &mut pos)?, read_uleb(ops, &mut pos)?)
            }
            // 0x00 is REBASE_OPCODE_DONE; anything else is an unknown opcode.
            _ => return None,
        };
        emit_run(&mut cursor, run, pointer_size, &mut budget, slots)?;
    }
    Some(())
}

/// File offsets of the pointer-type slots a rebase opcode stream names.
///
/// Visits at most `max_slots` slots, pointer-type or not, and returns what it
/// has when the stream ends, is truncated, or steps outside its segment.
fn rebase_slot_offsets(
    ops: &[u8],
    segments: &[SegmentExtent],
    pointer_size: u64,
    max_slots: usize,
) -> Vec<u64> {
    let mut slots = Vec::new();
    // Every way the walk ends is a normal end; the slots are the result.
    let _ended = walk(ops, segments, pointer_size, max_slots, &mut slots);
    slots
}

/// The rebase opcode stream of a Mach-O, if it has dyld info.
fn rebase_ops<'a>(macho: &MachO, data: &'a [u8]) -> Option<&'a [u8]> {
    let info = macho
        .load_commands
        .iter()
        .find_map(|lc| match &lc.command {
            CommandVariant::DyldInfo(info) | CommandVariant::DyldInfoOnly(info) => Some(info),
            _ => None,
        })?;
    let start = usize::try_from(info.rebase_off).ok()?;
    let size = usize::try_from(info.rebase_size).ok()?;
    data.get(start..start.checked_add(size)?)
}

/// Collects the virtual addresses that a thin Mach-O's rebased pointers hold.
///
/// `data` must be the bytes `macho` was parsed from.
pub(crate) fn macho_targets(macho: &MachO, data: &[u8]) -> Vec<u64> {
    let Some(ops) = rebase_ops(macho, data) else {
        return Vec::new();
    };
    let segments: Vec<SegmentExtent> = macho
        .segments
        .iter()
        .map(|segment| SegmentExtent {
            fileoff: segment.fileoff,
            filesize: segment.filesize,
        })
        .collect();
    let pointer_size: usize = if macho.is_64 { 8 } else { 4 };
    let max_slots = data.len() / pointer_size;
    rebase_slot_offsets(ops, &segments, pointer_size as u64, max_slots)
        .into_iter()
        .filter_map(|offset| read_pointer(data, offset, macho.is_64, macho.little_endian))
        .collect()
}

#[cfg(test)]
mod tests;
