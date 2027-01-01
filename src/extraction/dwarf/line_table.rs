//! The file list of a DWARF line table (`.debug_line`).
//!
//! gimli's own header parser builds the whole directory and file lists before
//! it returns, at many times their size on disk. This reader streams them and
//! charges each entry to the budget as it goes.

use gimli::{AttributeValue, DebugLineOffset, DwForm, Reader, Section};

use super::{Collector, SOURCE_PATH, Slice, StopReason, UnitStrings, Value};

/// Emits a row for every source file the line table at `offset` names.
pub(super) fn read_source_files<'a>(
    strings: &UnitStrings<'_, 'a>,
    offset: DebugLineOffset<usize>,
    out: &mut Collector,
) -> Result<(), StopReason> {
    let mut input = *strings.dwarf.debug_line.reader();
    input.skip(offset.0)?;
    let (length, format) = input.read_initial_length()?;
    let mut input = input.split(length)?;
    let version = input.read_u16()?;
    if !(2..=5).contains(&version) {
        return Err(StopReason::Damage);
    }
    if version >= 5 {
        input.skip(2)?; // address size, segment selector size
    }
    let header_length = input.read_length(format)?;
    let mut input = input.split(header_length)?;
    // Minimum instruction length, maximum operations (from version 4),
    // default is_stmt, line base, line range.
    input.skip(if version >= 4 { 5 } else { 4 })?;
    let opcode_base = input.read_u8()?;
    input.skip(usize::from(opcode_base.saturating_sub(1)))?;

    let mut directories: Vec<Value<'a>> = Vec::new();
    if version <= 4 {
        // Index 0 is the build directory, which this list does not hold.
        directories.push(AttributeValue::Udata(0));
        loop {
            let directory = input.read_null_terminated_slice()?;
            if directory.is_empty() {
                break;
            }
            out.charge(size_of::<Value<'_>>())?;
            directories.push(AttributeValue::String(directory));
        }
        loop {
            let name = input.read_null_terminated_slice()?;
            if name.is_empty() {
                return Ok(());
            }
            let directory = input.read_uleb128()?;
            input.read_uleb128()?; // modification time
            input.read_uleb128()?; // length
            emit_path(
                strings,
                out,
                &directories,
                directory,
                AttributeValue::String(name),
            )?;
        }
    }
    let formats = read_entry_formats(&mut input)?;
    for _ in 0..input.read_uleb128()? {
        out.charge(size_of::<Value<'_>>())?;
        directories.push(read_entry(&mut input, format, &formats)?.0);
    }
    let formats = read_entry_formats(&mut input)?;
    for _ in 0..input.read_uleb128()? {
        // An entry can take no bytes, so the count alone must not set the work.
        out.charge(1)?;
        let (name, directory) = read_entry(&mut input, format, &formats)?;
        emit_path(strings, out, &directories, directory, name)?;
    }
    Ok(())
}

fn emit_path<'a>(
    strings: &UnitStrings<'_, 'a>,
    out: &mut Collector,
    directories: &[Value<'a>],
    directory: u64,
    name: Value<'a>,
) -> Result<(), StopReason> {
    let Some(name) = strings.text(out, name)? else {
        return Ok(());
    };
    // Directory 0 is the build directory. It has its own row and is not
    // prepended, so paths read as the compiler was given them.
    let directory = usize::try_from(directory)
        .ok()
        .filter(|index| *index != 0 && !name.starts_with(b"/"))
        .and_then(|index| directories.get(index));
    match directory
        .map(|directory| strings.text(out, *directory))
        .transpose()?
    {
        Some(Some(directory)) => out.emit(SOURCE_PATH, &[directory, b"/", name].concat()),
        _ => out.emit(SOURCE_PATH, name),
    }
    Ok(())
}

/// The (content type, form) pairs that describe each entry of a version 5 list.
fn read_entry_formats(input: &mut Slice<'_>) -> Result<Vec<(u64, DwForm)>, StopReason> {
    let count = input.read_u8()?;
    let mut formats = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        formats.push((input.read_uleb128()?, DwForm(input.read_uleb128_u16()?)));
    }
    Ok(formats)
}

/// Reads one version 5 entry: its path and its directory index.
fn read_entry<'a>(
    input: &mut Slice<'a>,
    format: gimli::Format,
    formats: &[(u64, DwForm)],
) -> Result<(Value<'a>, u64), StopReason> {
    let (mut path, mut directory) = (AttributeValue::Udata(0), 0);
    for (content, form) in formats {
        let value = read_form(input, format, *form)?;
        if *content == u64::from(gimli::DW_LNCT_path.0) {
            path = value;
        } else if *content == u64::from(gimli::DW_LNCT_directory_index.0) {
            directory = value.udata_value().unwrap_or(0);
        }
    }
    Ok((path, directory))
}

fn read_form<'a>(
    input: &mut Slice<'a>,
    format: gimli::Format,
    form: DwForm,
) -> Result<Value<'a>, StopReason> {
    Ok(match form {
        gimli::DW_FORM_string => AttributeValue::String(input.read_null_terminated_slice()?),
        gimli::DW_FORM_line_strp => {
            AttributeValue::DebugLineStrRef(gimli::DebugLineStrOffset(input.read_offset(format)?))
        }
        gimli::DW_FORM_strp => {
            AttributeValue::DebugStrRef(gimli::DebugStrOffset(input.read_offset(format)?))
        }
        gimli::DW_FORM_strx => AttributeValue::DebugStrOffsetsIndex(gimli::DebugStrOffsetsIndex(
            usize::try_from(input.read_uleb128()?).map_err(|_| StopReason::Damage)?,
        )),
        gimli::DW_FORM_udata => AttributeValue::Udata(input.read_uleb128()?),
        gimli::DW_FORM_data1 => AttributeValue::Udata(u64::from(input.read_u8()?)),
        gimli::DW_FORM_data2 => AttributeValue::Udata(u64::from(input.read_u16()?)),
        gimli::DW_FORM_data4 => AttributeValue::Udata(u64::from(input.read_u32()?)),
        gimli::DW_FORM_data8 => AttributeValue::Udata(input.read_u64()?),
        gimli::DW_FORM_data16 => {
            input.skip(16)?; // an MD5 sum
            AttributeValue::Udata(0)
        }
        gimli::DW_FORM_block => {
            let length = input.read_uleb128()?;
            input.skip(usize::try_from(length).map_err(|_| StopReason::Damage)?)?;
            AttributeValue::Udata(0)
        }
        _ => return Err(StopReason::Damage),
    })
}
