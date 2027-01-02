//! The file list of a DWARF line table (`.debug_line`).
//!
//! gimli's own header parser builds the whole directory and file lists before
//! it returns, at many times their size on disk. This reader keeps only the
//! directory list, streams the files, and charges the header, each directory,
//! each version 5 file entry and every string it resolves.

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
    // Every string scan below stays inside the header, so this covers a
    // long or unterminated inline string that no entry charge would.
    out.charge(header_length)?;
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
    let index = usize::try_from(directory)
        .ok()
        .filter(|index| *index != 0 && !is_absolute(name));
    let directory = index.and_then(|index| directories.get(index));
    // An index past the list is damage; the name is still worth a row.
    out.is_damaged |= index.is_some() && directory.is_none();
    match directory
        .map(|directory| strings.text(out, *directory))
        .transpose()?
    {
        Some(Some(directory)) => out.emit(SOURCE_PATH, &[directory, b"/", name].concat()),
        _ => out.emit(SOURCE_PATH, name),
    }
}

/// Whether `name` is a POSIX, UNC or drive-letter absolute path.
fn is_absolute(name: &[u8]) -> bool {
    matches!(
        name,
        [b'/' | b'\\', ..] | [b'A'..=b'Z' | b'a'..=b'z', b':', b'/' | b'\\', ..]
    )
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
            directory = value.udata_value().ok_or(StopReason::Damage)?;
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
        gimli::DW_FORM_strp_sup | gimli::DW_FORM_GNU_strp_alt => {
            AttributeValue::DebugStrRefSup(gimli::DebugStrOffset(input.read_offset(format)?))
        }
        gimli::DW_FORM_strx => string_index(input.read_uleb128()?)?,
        gimli::DW_FORM_strx1 => string_index(input.read_uint(1)?)?,
        gimli::DW_FORM_strx2 => string_index(input.read_uint(2)?)?,
        gimli::DW_FORM_strx3 => string_index(input.read_uint(3)?)?,
        gimli::DW_FORM_strx4 => string_index(input.read_uint(4)?)?,
        gimli::DW_FORM_udata => AttributeValue::Udata(input.read_uleb128()?),
        gimli::DW_FORM_data1 => AttributeValue::Udata(u64::from(input.read_u8()?)),
        gimli::DW_FORM_data2 => AttributeValue::Udata(u64::from(input.read_u16()?)),
        gimli::DW_FORM_data4 => AttributeValue::Udata(u64::from(input.read_u32()?)),
        gimli::DW_FORM_data8 => AttributeValue::Udata(input.read_u64()?),
        gimli::DW_FORM_data16 => {
            input.skip(16)?; // an MD5 sum
            AttributeValue::Udata(0)
        }
        // The rest can only describe a field this reader has no use for, such
        // as a vendor's; each is read so the fields after it stay aligned.
        gimli::DW_FORM_flag => AttributeValue::Udata(input.read_uint(1)?),
        gimli::DW_FORM_sdata => AttributeValue::Sdata(input.read_sleb128()?),
        gimli::DW_FORM_sec_offset => AttributeValue::Udata(input.read_offset(format)? as u64),
        gimli::DW_FORM_block => skip_block(input, None)?,
        gimli::DW_FORM_block1 => skip_block(input, Some(1))?,
        gimli::DW_FORM_block2 => skip_block(input, Some(2))?,
        gimli::DW_FORM_block4 => skip_block(input, Some(4))?,
        _ => return Err(StopReason::Damage),
    })
}

fn string_index<'a>(index: u64) -> Result<Value<'a>, StopReason> {
    let index = usize::try_from(index).map_err(|_| StopReason::Damage)?;
    Ok(AttributeValue::DebugStrOffsetsIndex(
        gimli::DebugStrOffsetsIndex(index),
    ))
}

/// Skips a block whose length is a fixed-width integer, or a ULEB128.
fn skip_block<'a>(input: &mut Slice<'a>, width: Option<usize>) -> Result<Value<'a>, StopReason> {
    let length = match width {
        Some(width) => input.read_uint(width)?,
        None => input.read_uleb128()?,
    };
    input.skip(usize::try_from(length).map_err(|_| StopReason::Damage)?)?;
    Ok(AttributeValue::Udata(0))
}
