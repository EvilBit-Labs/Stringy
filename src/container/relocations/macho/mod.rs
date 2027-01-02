//! Mach-O rebase table interpreter
//!
//! `LC_DYLD_INFO` describes the pointers dyld must slide as a small opcode
//! stream. goblin exposes only where that stream is, so it is interpreted
//! here. Bind and lazy-bind streams are not read: they point at imported
//! symbols, not at anything in the image.

use goblin::mach::MachO;
use goblin::mach::load_command::CommandVariant;

use super::{pointer_width, read_pointer, warn_cut_short};

const REBASE_OPCODE_MASK: u8 = 0xF0;
const REBASE_IMMEDIATE_MASK: u8 = 0x0F;
const REBASE_TYPE_POINTER: u8 = 1;

const REBASE_OPCODE_DONE: u8 = 0x00;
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
/// or the encoding runs past 10 bytes.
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
/// `None` ends the whole walk: no segment is set, the slot left the segment's
/// file bytes, the address overflowed, or `budget` ran out. A repeat count costs a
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

/// Runs the opcode stream.
///
/// `Some` when it reached `REBASE_OPCODE_DONE` or the end of the stream;
/// `None` when it was cut short by an unknown opcode, a truncated operand, an
/// overflow, or [`emit_run`].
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
            REBASE_OPCODE_DONE => return Some(()),
            _ => return None,
        };
        emit_run(&mut cursor, run, pointer_size, &mut budget, slots)?;
    }
    Some(())
}

/// File offsets of the pointer-type slots a rebase opcode stream names, and
/// whether the stream was read to its end.
///
/// Visits at most `max_slots` slots, pointer-type or not, and keeps what it
/// has when the stream is cut short.
fn rebase_slots(
    ops: &[u8],
    segments: &[SegmentExtent],
    pointer_size: u64,
    max_slots: usize,
) -> (Vec<u64>, bool) {
    let mut slots = Vec::new();
    let is_complete = walk(ops, segments, pointer_size, max_slots, &mut slots).is_some();
    (slots, is_complete)
}

/// The rebase opcode stream of a Mach-O: `Ok(None)` when it has none, and
/// `Err` describing the declared range when it lies outside the bytes the Mach-O was parsed from.
fn rebase_ops<'a>(macho: &MachO, data: &'a [u8]) -> Result<Option<&'a [u8]>, String> {
    let Some(info) = macho.load_commands.iter().find_map(|lc| match &lc.command {
        CommandVariant::DyldInfo(info) | CommandVariant::DyldInfoOnly(info) => Some(info),
        _ => None,
    }) else {
        return Ok(None);
    };
    if info.rebase_size == 0 {
        return Ok(None);
    }
    usize::try_from(info.rebase_off)
        .ok()
        .zip(usize::try_from(info.rebase_size).ok())
        .and_then(|(start, size)| data.get(start..start.checked_add(size)?))
        .map(Some)
        .ok_or_else(|| {
            format!(
                "LC_DYLD_INFO rebase stream at offset {:#x}, size {:#x} lies outside the {}-byte Mach-O image",
                info.rebase_off,
                info.rebase_size,
                data.len()
            )
        })
}

/// [`macho_targets`] plus, when the rebase stream could not be read to its
/// end, what stopped the walk.
fn macho_walk(macho: &MachO, data: &[u8]) -> (Vec<u64>, Option<String>) {
    let ops = match rebase_ops(macho, data) {
        Ok(Some(ops)) => ops,
        Ok(None) => return (Vec::new(), None),
        Err(detail) => return (Vec::new(), Some(detail)),
    };
    let segments: Vec<SegmentExtent> = macho
        .segments
        .iter()
        .map(|segment| SegmentExtent {
            fileoff: segment.fileoff,
            filesize: segment.filesize,
        })
        .collect();
    let pointer_size = pointer_width(macho.is_64);
    // No stream can name more distinct slots than the file has room for.
    let max_slots = data.len() / if macho.is_64 { 8 } else { 4 };
    let (slots, is_complete) = rebase_slots(ops, &segments, pointer_size, max_slots);
    let targets = slots
        .into_iter()
        .filter_map(|offset| read_pointer(data, offset, macho.is_64, macho.little_endian))
        .collect();
    let fault = (!is_complete).then(|| {
        format!(
            "LC_DYLD_INFO rebase stream of {} bytes holds an unknown opcode, \
             a truncated operand or more slots than the file can hold",
            ops.len()
        )
    });
    (targets, fault)
}

/// Collects the virtual addresses that a Mach-O's rebased pointers hold.
///
/// `data` must be the bytes `macho` was parsed from: the whole file, or one
/// architecture's slice of a fat file.
pub(crate) fn macho_targets(macho: &MachO, data: &[u8]) -> Vec<u64> {
    let (targets, fault) = macho_walk(macho, data);
    if let Some(detail) = fault {
        warn_cut_short("Mach-O", &detail);
    }
    targets
}

#[cfg(test)]
mod tests;
