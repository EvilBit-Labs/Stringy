//! Bounded reading of the Mach-O symbol table.
//!
//! goblin's symbol iterator trusts the entry count in `LC_SYMTAB`, yields one
//! error for every entry past the end of the file, and reads each name up to
//! the next NUL or the end of the file whatever the string table's size. This
//! reader takes the same entries with work and memory tied to the file size.

use goblin::mach::MachO;
use goblin::mach::load_command::CommandVariant;
use goblin::mach::symbols::{N_ABS, N_INDR, N_PBUD, N_SECT, N_UNDF, Nlist};

const NLIST_SIZE_32: usize = 12;
const NLIST_SIZE_64: usize = 16;

/// Where the symbol table and its string table sit, from `LC_SYMTAB`.
#[derive(Debug, Clone, Copy)]
pub(super) struct SymtabLayout {
    pub symoff: usize,
    pub nsyms: usize,
    pub stroff: usize,
    pub strsize: usize,
    pub is_64: bool,
    pub little_endian: bool,
}

/// What a read of the symbol table had to leave out.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct SymtabDamage {
    /// Entries the header counts that lie past the end of the file.
    pub past_end: usize,
    /// Entries whose name is outside the string table, unterminated in it, or
    /// not UTF-8.
    pub bad_name: usize,
    /// Entries whose type is not one Mach-O defines, or that claim a section
    /// without naming one (section ordinals start at 1).
    pub invalid_type: usize,
    /// The string table claims bytes past the end of the file.
    pub strtab_cut_short: bool,
    /// Entries read before the name budget ran out, when it did.
    pub stopped_after: Option<usize>,
}

/// Reads the named, non-debug symbols of `macho`, which was parsed from `data`.
///
/// Damage is reported with one `Warning:` line per kind on stderr, so a damaged
/// or tampered table does not look like a shorter, clean one.
pub(super) fn read_symbols<'a>(macho: &MachO, data: &'a [u8]) -> Vec<(&'a str, Nlist)> {
    let Some(symtab) = macho.load_commands.iter().find_map(|lc| match &lc.command {
        CommandVariant::Symtab(symtab) => Some(symtab),
        _ => None,
    }) else {
        return Vec::new();
    };
    let layout = SymtabLayout {
        symoff: symtab.symoff as usize,
        nsyms: symtab.nsyms as usize,
        stroff: symtab.stroff as usize,
        strsize: symtab.strsize as usize,
        is_64: macho.is_64,
        little_endian: macho.little_endian,
    };

    let (symbols, damage) = read_table(data, layout);
    let unreadable = damage.past_end + damage.bad_name + damage.invalid_type;
    if unreadable > 0 {
        eprintln!(
            "Warning: {unreadable} Mach-O symbol table entries could not be read \
             ({} past the end of the file, {} with an unreadable name, {} with an invalid type or section); \
             some import, export and local symbol names may be missing",
            damage.past_end, damage.bad_name, damage.invalid_type
        );
    }
    if damage.strtab_cut_short {
        eprintln!(
            "Warning: the Mach-O string table claims bytes past the end of the file; \
             symbol names were read from the part the file holds"
        );
    }
    if let Some(count) = damage.stopped_after {
        eprintln!(
            "Warning: Mach-O symbol names add up to more than the file holds; \
             symbol table entries after the first {count} were not read"
        );
    }
    if let Some(indexed) = indexed_symbol_count(macho).filter(|indexed| *indexed > layout.nsyms) {
        eprintln!(
            "Warning: the Mach-O symbol table holds {} entries but LC_DYSYMTAB indexes {indexed}; \
             some import, export and local symbol names may be missing",
            layout.nsyms
        );
    }
    symbols
}

/// The number of symbol table entries `LC_DYSYMTAB` refers to, if it is there.
fn indexed_symbol_count(macho: &MachO) -> Option<usize> {
    macho.load_commands.iter().find_map(|lc| match &lc.command {
        CommandVariant::Dysymtab(index) => [
            (index.ilocalsym, index.nlocalsym),
            (index.iextdefsym, index.nextdefsym),
            (index.iundefsym, index.nundefsym),
        ]
        .iter()
        .map(|(start, count)| (*start as usize).saturating_add(*count as usize))
        .max(),
        _ => None,
    })
}

/// Reads the table `layout` describes out of `data`.
///
/// Debug entries (stabs) are dropped before their name is read, and so are
/// entries with an empty name. The name bytes examined add up to at most
/// `data.len()`, whether or not the name could be kept: entries can share one
/// name, so without that limit a small file could ask for any amount of name
/// text, or for the same unreadable name to be scanned once per entry.
pub(super) fn read_table(data: &[u8], layout: SymtabLayout) -> (Vec<(&str, Nlist)>, SymtabDamage) {
    let entry_size = if layout.is_64 {
        NLIST_SIZE_64
    } else {
        NLIST_SIZE_32
    };
    let table = data.get(layout.symoff..).unwrap_or_default();
    let strtab = data.get(layout.stroff..).unwrap_or_default();
    let strtab = strtab.get(..layout.strsize).unwrap_or(strtab);

    let mut damage = SymtabDamage {
        past_end: layout.nsyms.saturating_sub(table.len() / entry_size),
        strtab_cut_short: layout.strsize > strtab.len(),
        ..SymtabDamage::default()
    };
    let mut symbols = Vec::new();
    let mut name_budget = data.len();

    for (index, entry) in table
        .chunks_exact(entry_size)
        .take(layout.nsyms)
        .enumerate()
    {
        let Some(nlist) = parse_nlist(entry, layout) else {
            damage.past_end += 1;
            continue;
        };
        if nlist.is_stab() {
            continue;
        }
        let kind = nlist.get_type();
        if ![N_UNDF, N_ABS, N_SECT, N_PBUD, N_INDR].contains(&kind)
            || (kind == N_SECT && nlist.n_sect == 0)
        {
            damage.invalid_type += 1;
            continue;
        }

        let Some(tail) = strtab.get(nlist.n_strx..) else {
            damage.bad_name += 1;
            continue;
        };
        // Look no further than the budget allows, so a name is never scanned
        // before it can be charged.
        let window = tail.get(..=name_budget).unwrap_or(tail);
        let Some(length) = window.iter().position(|byte| *byte == 0) else {
            if window.len() < tail.len() {
                damage.stopped_after = Some(index);
                break;
            }
            name_budget = name_budget.saturating_sub(window.len());
            damage.bad_name += 1;
            continue;
        };
        // A name that cannot be kept is charged too, or entries sharing one
        // long bad name would each scan it for free.
        name_budget -= length;
        match window.get(..length).map(std::str::from_utf8) {
            Some(Ok("")) => {}
            Some(Ok(name)) => symbols.push((name, nlist)),
            _ => damage.bad_name += 1,
        }
    }
    (symbols, damage)
}

/// Decodes one `nlist` or `nlist_64` entry.
fn parse_nlist(entry: &[u8], layout: SymtabLayout) -> Option<Nlist> {
    let le = layout.little_endian;
    let n_strx = read_u32(entry, 0, le)?;
    let n_type = *entry.get(4)?;
    let n_sect = *entry.get(5)?;
    let desc: [u8; 2] = entry.get(6..8)?.try_into().ok()?;
    let n_value = if layout.is_64 {
        let value: [u8; 8] = entry.get(8..16)?.try_into().ok()?;
        if le {
            u64::from_le_bytes(value)
        } else {
            u64::from_be_bytes(value)
        }
    } else {
        u64::from(read_u32(entry, 8, le)?)
    };
    Some(Nlist {
        n_strx: n_strx as usize,
        n_type,
        n_sect: usize::from(n_sect),
        n_desc: if le {
            u16::from_le_bytes(desc)
        } else {
            u16::from_be_bytes(desc)
        },
        n_value,
    })
}

fn read_u32(bytes: &[u8], at: usize, little_endian: bool) -> Option<u32> {
    let value: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(if little_endian {
        u32::from_le_bytes(value)
    } else {
        u32::from_be_bytes(value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXTERNAL_SECT: u8 = 0x0f;

    fn entry(n_strx: u32, n_type: u8, n_value: u64) -> Vec<u8> {
        let mut bytes = n_strx.to_le_bytes().to_vec();
        bytes.extend([n_type, 1, 0, 0]);
        bytes.extend(n_value.to_le_bytes());
        bytes
    }

    /// A file that is a symbol table followed by its string table.
    fn file(entries: &[Vec<u8>], strtab: &[u8]) -> (Vec<u8>, SymtabLayout) {
        let mut data = entries.concat();
        let layout = SymtabLayout {
            symoff: 0,
            nsyms: entries.len(),
            stroff: data.len(),
            strsize: strtab.len(),
            is_64: true,
            little_endian: true,
        };
        data.extend_from_slice(strtab);
        (data, layout)
    }

    #[test]
    fn test_read_table_keeps_named_symbols_and_drops_stabs_and_nameless() {
        let (data, layout) = file(
            &[
                entry(1, EXTERNAL_SECT, 0x1000),
                entry(1, 0x24, 0x1000),
                entry(0, EXTERNAL_SECT, 0x2000),
            ],
            b"\0_main\0",
        );

        let (symbols, damage) = read_table(&data, layout);

        assert_eq!(symbols.len(), 1);
        assert_eq!(symbols[0].0, "_main");
        assert_eq!(symbols[0].1.n_value, 0x1000);
        assert_eq!(damage, SymtabDamage::default());
    }

    #[test]
    fn test_read_table_oversized_count_is_counted_not_read() {
        let (data, layout) = file(&[entry(1, EXTERNAL_SECT, 0)], b"\0_a\0");
        let layout = SymtabLayout {
            nsyms: u32::MAX as usize,
            ..layout
        };

        let (symbols, damage) = read_table(&data, layout);

        // The string table's bytes also decode as zero or more whole entries,
        // so only the count past the end of the file is exact.
        assert_eq!(symbols[0].0, "_a");
        assert_eq!(
            damage.past_end,
            u32::MAX as usize - data.len() / NLIST_SIZE_64
        );
    }

    #[test]
    fn test_read_table_name_outside_or_unterminated_is_a_bad_name() {
        let (data, layout) = file(
            &[
                entry(100, EXTERNAL_SECT, 0),
                entry(1, EXTERNAL_SECT, 0),
                entry(4, EXTERNAL_SECT, 0),
            ],
            b"\0_a\0_b",
        );

        let (symbols, damage) = read_table(&data, layout);

        assert_eq!(symbols.len(), 1);
        assert_eq!(damage.bad_name, 2);
    }

    #[test]
    fn test_read_table_name_is_not_read_past_the_string_table() {
        // The string table claims 3 bytes; the NUL that ends "_ab" is past it.
        let (data, layout) = file(&[entry(0, EXTERNAL_SECT, 0)], b"_ab\0");
        let layout = SymtabLayout {
            strsize: 3,
            ..layout
        };

        let (symbols, damage) = read_table(&data, layout);

        assert!(symbols.is_empty());
        assert_eq!(damage.bad_name, 1);
    }

    #[test]
    fn test_read_table_non_utf8_name_and_unknown_type_are_counted() {
        let (data, layout) = file(
            &[entry(1, EXTERNAL_SECT, 0), entry(1, 0x05, 0)],
            b"\0\xff\xfe\0",
        );

        let (symbols, damage) = read_table(&data, layout);

        assert!(symbols.is_empty());
        assert_eq!(damage.bad_name, 1);
        assert_eq!(damage.invalid_type, 1);
    }

    #[test]
    fn test_read_table_section_symbol_without_a_section_is_invalid() {
        // `entry` gives every symbol section 1; clear it on this one.
        let mut no_section = entry(1, EXTERNAL_SECT, 0x1000);
        no_section[5] = 0;
        let (data, layout) = file(&[no_section], b"\0_a\0");

        let (symbols, damage) = read_table(&data, layout);

        assert!(symbols.is_empty());
        assert_eq!(damage.invalid_type, 1);
    }

    #[test]
    fn test_read_table_string_table_past_the_end_of_the_file_is_reported() {
        let (data, layout) = file(&[entry(1, EXTERNAL_SECT, 0)], b"\0_a\0");
        let layout = SymtabLayout {
            strsize: layout.strsize + 1,
            ..layout
        };

        let (symbols, damage) = read_table(&data, layout);

        assert_eq!(symbols[0].0, "_a");
        assert!(damage.strtab_cut_short);
    }

    #[test]
    fn test_read_table_shared_unreadable_name_is_charged() {
        // Every entry names the same 100 byte string that is not UTF-8. Each
        // scan is charged, so the read stops instead of scanning it 64 times.
        let mut strtab = vec![0xff; 100];
        strtab.push(0);
        let entries: Vec<_> = (0..64).map(|_| entry(0, EXTERNAL_SECT, 0)).collect();
        let (data, layout) = file(&entries, &strtab);

        let (symbols, damage) = read_table(&data, layout);

        assert!(symbols.is_empty());
        assert!(damage.bad_name * 100 <= data.len());
        assert_eq!(damage.stopped_after, Some(damage.bad_name));
    }

    #[test]
    fn test_read_table_shared_long_name_stops_at_the_file_size() {
        // 64 entries all name the same 100 byte string: 6,400 bytes of names
        // from a file of about 1,100 bytes.
        let mut strtab = vec![b'a'; 100];
        strtab.push(0);
        let entries: Vec<_> = (0..64).map(|_| entry(0, EXTERNAL_SECT, 0)).collect();
        let (data, layout) = file(&entries, &strtab);

        let (symbols, damage) = read_table(&data, layout);

        let kept: usize = symbols.iter().map(|(name, _)| name.len()).sum();
        assert!(kept <= data.len());
        assert_eq!(damage.stopped_after, Some(symbols.len()));
    }

    #[test]
    fn test_read_table_reads_32_bit_big_endian_entries() {
        let mut data = 1u32.to_be_bytes().to_vec();
        data.extend([EXTERNAL_SECT, 1, 0, 0]);
        data.extend(0x4000u32.to_be_bytes());
        let layout = SymtabLayout {
            symoff: 0,
            nsyms: 1,
            stroff: data.len(),
            strsize: 4,
            is_64: false,
            little_endian: false,
        };
        data.extend_from_slice(b"\0_a\0");

        let (symbols, _) = read_table(&data, layout);

        assert_eq!(symbols[0].0, "_a");
        assert_eq!(symbols[0].1.n_value, 0x4000);
    }
}
