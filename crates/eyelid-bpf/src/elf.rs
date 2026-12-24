//! ELF parser and relocation logic for BPF bytecode objects.

#[derive(Debug)]
pub(crate) struct Program {
    pub section: String,
    pub insns: Vec<u8>,
    pub map_relocs: Vec<(usize, String)>,
}

#[derive(Debug)]
pub(crate) struct Object {
    pub programs: Vec<Program>,
    pub license: Vec<u8>,
}

/// ELF section header type: relocation entries without explicit addends (SHT_REL).
pub(crate) const SHT_REL: u32 = 9;
/// ELF BPF relocation type: 64-bit relocation against symbol address (R_BPF_64_64).
pub(crate) const R_BPF_64_64: u32 = 1;
/// BPF opcode: 64-bit immediate load instruction (BPF_LD_IMM64).
pub(crate) const BPF_LD_IMM64: u8 = 0x18;
/// Size of an ELF64 symbol table entry in bytes.
pub(crate) const ELF64_SYM_SIZE: usize = 24;
/// Size of an ELF64 Rel relocation entry in bytes.
pub(crate) const ELF64_REL_SIZE: usize = 16;

pub(crate) fn read_cstr<'a>(
    table: &'a [u8],
    offset: usize,
    what: &str,
) -> std::io::Result<&'a str> {
    if offset >= table.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{what} string offset out of bounds"),
        ));
    }
    let rest = &table[offset..];
    let len = rest.iter().position(|&b| b == 0).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("non-terminated string in {what}"),
        )
    })?;
    std::str::from_utf8(&rest[..len]).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid utf8 in {what}: {e}"),
        )
    })
}

struct SecHdr {
    name_off: usize,
    sh_type: u32,
    offset: usize,
    size: usize,
    link: usize,
    info: usize,
}

pub(crate) fn parse_object(bytes: &[u8]) -> std::io::Result<Object> {
    if bytes.len() < 64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ELF header truncated",
        ));
    }
    if bytes[0..4] != [0x7f, b'E', b'L', b'F'] || bytes[4] != 2 || bytes[5] != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid ELF64 LE header",
        ));
    }

    let e_shoff = u64::from_le_bytes(bytes[0x28..0x30].try_into().unwrap()) as usize;
    let e_shentsize = u16::from_le_bytes(bytes[0x3A..0x3C].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(bytes[0x3C..0x3E].try_into().unwrap()) as usize;
    let e_shstrndx = u16::from_le_bytes(bytes[0x3E..0x40].try_into().unwrap()) as usize;

    if e_shentsize < 64 || e_shstrndx >= e_shnum {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid section header parameters",
        ));
    }

    let total_sh_size = e_shnum.checked_mul(e_shentsize).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "overflow in section headers",
        )
    })?;
    let sh_end = e_shoff.checked_add(total_sh_size).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "overflow in sh_end")
    })?;
    if sh_end > bytes.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "section headers table truncated",
        ));
    }

    let mut sections = Vec::with_capacity(e_shnum);
    for i in 0..e_shnum {
        let base = e_shoff + i * e_shentsize;
        let name_off = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap()) as usize;
        let sh_type = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap());
        let offset = u64::from_le_bytes(bytes[base + 24..base + 32].try_into().unwrap()) as usize;
        let size = u64::from_le_bytes(bytes[base + 32..base + 40].try_into().unwrap()) as usize;
        let link = u32::from_le_bytes(bytes[base + 40..base + 44].try_into().unwrap()) as usize;
        let info = u32::from_le_bytes(bytes[base + 44..base + 48].try_into().unwrap()) as usize;

        let end = offset.checked_add(size).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "section offset overflow")
        })?;
        if end > bytes.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "section data truncated",
            ));
        }

        sections.push(SecHdr {
            name_off,
            sh_type,
            offset,
            size,
            link,
            info,
        });
    }

    let shstrtab = &sections[e_shstrndx];
    let shstrtab_data = &bytes[shstrtab.offset..shstrtab.offset + shstrtab.size];

    let mut sec_names = Vec::with_capacity(e_shnum);
    for sec in &sections {
        sec_names.push(read_cstr(shstrtab_data, sec.name_off, "strtab")?);
    }
    let mut license = Vec::new();
    let mut programs = Vec::new();
    let mut prog_indices = Vec::new();

    for (idx, (sec, &name)) in sections.iter().zip(sec_names.iter()).enumerate() {
        if name == "license" {
            license = bytes[sec.offset..sec.offset + sec.size].to_vec();
        } else if name.starts_with("tracepoint/") {
            prog_indices.push(idx);
            programs.push(Program {
                section: name.to_string(),
                insns: bytes[sec.offset..sec.offset + sec.size].to_vec(),
                map_relocs: Vec::new(),
            });
        }
    }

    if license.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "missing license section",
        ));
    }

    // Process SHT_REL (9) sections
    for sec in &sections {
        if sec.sh_type == SHT_REL {
            if let Some(prog_pos) = prog_indices.iter().position(|&pi| pi == sec.info) {
                if sec.link >= sections.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid symbol table link in rel section",
                    ));
                }
                let symtab_sec = &sections[sec.link];
                if symtab_sec.link >= sections.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid string table link in symtab section",
                    ));
                }
                let symstrtab_sec = &sections[symtab_sec.link];
                let symstrtab_data =
                    &bytes[symstrtab_sec.offset..symstrtab_sec.offset + symstrtab_sec.size];
                let symtab_data = &bytes[symtab_sec.offset..symtab_sec.offset + symtab_sec.size];

                if sec.size % ELF64_REL_SIZE != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "relocation section size not multiple of 16",
                    ));
                }

                let rel_count = sec.size / ELF64_REL_SIZE;
                for r in 0..rel_count {
                    let r_base = sec.offset + r * ELF64_REL_SIZE;
                    let r_offset =
                        u64::from_le_bytes(bytes[r_base..r_base + 8].try_into().unwrap()) as usize;
                    let r_info =
                        u64::from_le_bytes(bytes[r_base + 8..r_base + 16].try_into().unwrap());
                    let sym_idx = (r_info >> 32) as usize;
                    let rel_type = (r_info & 0xffffffff) as u32;

                    if rel_type != R_BPF_64_64 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unsupported relocation type: {rel_type}"),
                        ));
                    }

                    let sym_base = sym_idx * ELF64_SYM_SIZE;
                    if sym_base + ELF64_SYM_SIZE > symtab_data.len() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "symbol table index out of bounds",
                        ));
                    }
                    let st_name =
                        u32::from_le_bytes(symtab_data[sym_base..sym_base + 4].try_into().unwrap())
                            as usize;
                    let sym_name = read_cstr(symstrtab_data, st_name, "strtab")?;

                    programs[prog_pos]
                        .map_relocs
                        .push((r_offset, sym_name.to_string()));
                }
            }
        }
    }

    Ok(Object { programs, license })
}

pub(crate) fn patch_map_reloc(
    insns: &mut [u8],
    byte_off: usize,
    map_fd: i32,
) -> std::io::Result<()> {
    if byte_off.checked_add(16).is_none_or(|end| end > insns.len()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "relocation offset overruns instruction buffer",
        ));
    }
    if insns[byte_off] != BPF_LD_IMM64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "expected BPF_LD_IMM64 opcode 0x18, got {:#04x}",
                insns[byte_off]
            ),
        ));
    }
    insns[byte_off + 1] = (insns[byte_off + 1] & 0x0f) | (1 << 4); // BPF_PSEUDO_MAP_FD
    insns[byte_off + 4..byte_off + 8].copy_from_slice(&map_fd.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests;
