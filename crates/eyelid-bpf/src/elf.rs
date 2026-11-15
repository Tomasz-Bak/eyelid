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

pub(crate) fn read_cstr<'a>(table: &'a [u8], offset: usize, what: &str) -> std::io::Result<&'a str> {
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
    if &bytes[0..4] != [0x7f, b'E', b'L', b'F'] || bytes[4] != 2 || bytes[5] != 1 {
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
        std::io::Error::new(std::io::ErrorKind::InvalidData, "overflow in section headers")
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
                let symstrtab_data = &bytes[symstrtab_sec.offset..symstrtab_sec.offset + symstrtab_sec.size];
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
                    let r_offset = u64::from_le_bytes(bytes[r_base..r_base + 8].try_into().unwrap()) as usize;
                    let r_info = u64::from_le_bytes(bytes[r_base + 8..r_base + 16].try_into().unwrap());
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
                    let st_name = u32::from_le_bytes(symtab_data[sym_base..sym_base + 4].try_into().unwrap()) as usize;
                    let sym_name = read_cstr(symstrtab_data, st_name, "strtab")?;

                    programs[prog_pos].map_relocs.push((r_offset, sym_name.to_string()));
                }
            }
        }
    }

    Ok(Object { programs, license })
}

pub(crate) fn patch_map_reloc(insns: &mut [u8], byte_off: usize, map_fd: i32) -> std::io::Result<()> {
    if byte_off + 16 > insns.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "relocation offset overruns instruction buffer",
        ));
    }
    if insns[byte_off] != BPF_LD_IMM64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("expected BPF_LD_IMM64 opcode 0x18, got {:#04x}", insns[byte_off]),
        ));
    }
    insns[byte_off + 1] = (insns[byte_off + 1] & 0x0f) | (1 << 4); // BPF_PSEUDO_MAP_FD
    insns[byte_off + 4..byte_off + 8].copy_from_slice(&map_fd.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_parse_process_object_programs_and_relocs() {
        let obj = parse_object(crate::PROCESS_BPF_ELF).unwrap();
        let sections: HashSet<&str> = obj.programs.iter().map(|p| p.section.as_str()).collect();
        let expected_sections: HashSet<&str> = [
            "tracepoint/sched/sched_process_exec",
            "tracepoint/sched/sched_process_exit",
        ]
        .into_iter()
        .collect();
        assert_eq!(sections, expected_sections);

        let mut all_reloc_syms = HashSet::new();
        for p in &obj.programs {
            assert!(p.insns.len() > 0);
            assert_eq!(p.insns.len() % 8, 0);
            for &(off, ref sym) in &p.map_relocs {
                assert_eq!(p.insns[off], 0x18);
                all_reloc_syms.insert(sym.as_str());
            }
        }
        let expected_syms: HashSet<&str> = ["ringbuf", "task_offsets"].into_iter().collect();
        assert_eq!(all_reloc_syms, expected_syms);
        assert_eq!(obj.license, b"Dual MIT/GPL\0");
    }

    #[test]
    fn test_parse_socket_object_programs_and_relocs() {
        let obj = parse_object(crate::SOCKET_BPF_ELF).unwrap();
        assert_eq!(obj.programs.len(), 3);
        let sections: HashSet<&str> = obj.programs.iter().map(|p| p.section.as_str()).collect();
        let expected_sections: HashSet<&str> = [
            "tracepoint/sock/inet_sock_set_state",
            "tracepoint/fib/fib_table_lookup",
            "tracepoint/fib6/fib6_table_lookup",
        ]
        .into_iter()
        .collect();
        assert_eq!(sections, expected_sections);
        for p in &obj.programs {
            assert!(!p.insns.is_empty());
            assert_eq!(p.insns.len() % 8, 0);
            for &(off, _) in &p.map_relocs {
                assert_eq!(p.insns[off], 0x18);
            }
        }
    }
    #[test]
    fn test_parse_rejects_truncated_elf() {
        let err = parse_object(&crate::PROCESS_BPF_ELF[..100]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_patch_map_reloc_sets_pseudo_fd_and_imm() {
        let mut insns = vec![0x18, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        patch_map_reloc(&mut insns, 0, 7).unwrap();
        assert_eq!(insns[0], 0x18);
        assert_eq!(insns[1], 0x11);
        assert_eq!(&insns[2..4], &[0, 0]);
        assert_eq!(&insns[4..8], &7i32.to_le_bytes());
        assert_eq!(&insns[8..16], &[0; 8]);
    }

    #[test]
    fn test_patch_map_reloc_rejects_bad_target() {
        let mut bad_opcode = vec![0x85, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let err1 = patch_map_reloc(&mut bad_opcode, 0, 7).unwrap_err();
        assert_eq!(err1.kind(), std::io::ErrorKind::InvalidData);

        let mut short_buf = vec![0; 16];
        short_buf[8] = 0x18;
        let err2 = patch_map_reloc(&mut short_buf, 8, 7).unwrap_err();
        assert_eq!(err2.kind(), std::io::ErrorKind::InvalidData);
    }

    fn sections(bytes: &[u8]) -> Vec<(usize, u32, u32, u64)> {
        let e_shoff = u64::from_le_bytes(bytes[0x28..0x30].try_into().unwrap()) as usize;
        let e_shentsize = u16::from_le_bytes(bytes[0x3A..0x3C].try_into().unwrap()) as usize;
        let e_shnum = u16::from_le_bytes(bytes[0x3C..0x3E].try_into().unwrap()) as usize;
        let mut secs = Vec::with_capacity(e_shnum);
        for i in 0..e_shnum {
            let base = e_shoff + i * e_shentsize;
            let sh_name = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap());
            let sh_type = u32::from_le_bytes(bytes[base + 4..base + 8].try_into().unwrap());
            let sh_offset = u64::from_le_bytes(bytes[base + 0x18..base + 0x20].try_into().unwrap());
            secs.push((base, sh_name, sh_type, sh_offset));
        }
        secs
    }

    #[test]
    fn test_read_cstr_errors() {
        let err1 = read_cstr(b"abc", 0, "t").unwrap_err();
        assert_eq!(err1.kind(), std::io::ErrorKind::InvalidData);
        assert!(err1.to_string().contains("non-terminated string in t"));

        let err2 = read_cstr(b"a\0", 10, "t").unwrap_err();
        assert_eq!(err2.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_parse_object_missing_license() {
        let mut elf_copy = crate::PROCESS_BPF_ELF.to_vec();
        let e_shstrndx = u16::from_le_bytes(elf_copy[0x3E..0x40].try_into().unwrap()) as usize;
        let secs = sections(&elf_copy);
        let shstrtab_offset = secs[e_shstrndx].3 as usize;

        let mut found = false;
        for &(_hdr_off, sh_name, _sh_type, _sh_offset) in &secs {
            let name_offset = shstrtab_offset + sh_name as usize;
            if let Ok(name) = read_cstr(&elf_copy, name_offset, "shstrtab") {
                if name == "license" {
                    elf_copy[name_offset] = b'x';
                    found = true;
                    break;
                }
            }
        }
        assert!(found, "license section must be found in PROCESS_BPF_ELF");

        let err = parse_object(&elf_copy).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("missing license section"));
    }

    #[test]
    fn test_parse_object_invalid_rel_link() {
        let mut elf_copy = crate::PROCESS_BPF_ELF.to_vec();
        let secs = sections(&elf_copy);
        let rel_sec = secs
            .iter()
            .find(|s| s.2 == SHT_REL)
            .expect("must have SHT_REL section");
        let base = rel_sec.0;
        elf_copy[base + 0x28..base + 0x2C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        let err = parse_object(&elf_copy).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("invalid symbol table link in rel section"));
    }

    #[test]
    fn test_parse_object_header_boundary_64_bytes() {
        let err63 = parse_object(&vec![0u8; 63]).unwrap_err();
        assert_eq!(err63.kind(), std::io::ErrorKind::InvalidData);
        assert!(err63.to_string().contains("ELF header truncated"));

        let mut hdr64 = vec![0u8; 64];
        hdr64[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        hdr64[4] = 2; // ELFCLASS64
        hdr64[5] = 1; // ELFDATA2LSB
        let err64 = parse_object(&hdr64).unwrap_err();
        assert_ne!(err64.to_string(), "ELF header truncated");
    }

    #[test]
    fn test_parse_object_rejects_invalid_class_or_endianness() {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2;
        bytes[5] = 1;

        let mut bad_magic = bytes.clone();
        bad_magic[0] = 0;
        let err = parse_object(&bad_magic).unwrap_err();
        assert_eq!(err.to_string(), "invalid ELF64 LE header");

        let mut bad_class = bytes.clone();
        bad_class[4] = 1; // 32-bit ELF
        let err = parse_object(&bad_class).unwrap_err();
        assert_eq!(err.to_string(), "invalid ELF64 LE header");

        let mut bad_endian = bytes.clone();
        bad_endian[5] = 2; // big-endian
        let err = parse_object(&bad_endian).unwrap_err();
        assert_eq!(err.to_string(), "invalid ELF64 LE header");
    }

    #[test]
    fn test_parse_object_rejects_invalid_shentsize_or_shstrndx() {
        let mut bytes = vec![0u8; 128];
        bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // ELFDATA2LSB
        bytes[0x3A..0x3C].copy_from_slice(&32u16.to_le_bytes()); // e_shentsize < 64
        bytes[0x3C..0x3E].copy_from_slice(&2u16.to_le_bytes());  // e_shnum = 2
        bytes[0x3E..0x40].copy_from_slice(&0u16.to_le_bytes());  // e_shstrndx = 0 (< 2)
        let err = parse_object(&bytes).unwrap_err();
        assert_eq!(err.to_string(), "invalid section header parameters");

        bytes[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize = 64
        bytes[0x3E..0x40].copy_from_slice(&2u16.to_le_bytes());  // e_shstrndx = 2 (>= 2)
        let err2 = parse_object(&bytes).unwrap_err();
        assert_eq!(err2.to_string(), "invalid section header parameters");
    }

    #[test]
    fn test_parse_object_section_at_exact_file_end() {
        let mut elf_copy = crate::PROCESS_BPF_ELF.to_vec();
        let secs = sections(&elf_copy);
        let e_shstrndx = u16::from_le_bytes(elf_copy[0x3E..0x40].try_into().unwrap()) as usize;
        let shstrtab_offset = secs[e_shstrndx].3 as usize;
        let (lic_base, lic_offset) = secs
            .iter()
            .find_map(|&(base, sh_name, _, sh_offset)| {
                let name_offset = shstrtab_offset + sh_name as usize;
                if read_cstr(&elf_copy, name_offset, "shstrtab").ok()? == "license" {
                    Some((base, sh_offset as usize))
                } else {
                    None
                }
            })
            .expect("must find license section");

        let exact_size = (elf_copy.len() - lic_offset) as u64;
        elf_copy[lic_base + 32..lic_base + 40].copy_from_slice(&exact_size.to_le_bytes());
        assert!(parse_object(&elf_copy).is_ok(), "section at exact file end must succeed");

        let overrun_size = exact_size + 1;
        elf_copy[lic_base + 32..lic_base + 40].copy_from_slice(&overrun_size.to_le_bytes());
        let err = parse_object(&elf_copy).unwrap_err();
        assert_eq!(err.to_string(), "section data truncated");
    }

    #[test]
    fn test_parse_object_last_symbol_in_symtab() {
        let mut elf_copy = crate::PROCESS_BPF_ELF.to_vec();
        let secs = sections(&elf_copy);
        let rel_sec = secs
            .iter()
            .find(|s| s.2 == SHT_REL)
            .expect("must have SHT_REL section");
        let symtab_idx = u32::from_le_bytes(elf_copy[rel_sec.0 + 40..rel_sec.0 + 44].try_into().unwrap()) as usize;
        let symtab_sec = &secs[symtab_idx];
        let symtab_size = u64::from_le_bytes(elf_copy[symtab_sec.0 + 32..symtab_sec.0 + 40].try_into().unwrap()) as usize;
        let sym_count = symtab_size / ELF64_SYM_SIZE;

        let r_base = rel_sec.3 as usize;
        let rel_type = u64::from_le_bytes(elf_copy[r_base + 8..r_base + 16].try_into().unwrap()) & 0xffffffff;

        let r_info_last = (((sym_count - 1) as u64) << 32) | rel_type;
        elf_copy[r_base + 8..r_base + 16].copy_from_slice(&r_info_last.to_le_bytes());
        assert!(parse_object(&elf_copy).is_ok(), "last symbol in symtab must be accepted");

        let r_info_oob = ((sym_count as u64) << 32) | rel_type;
        elf_copy[r_base + 8..r_base + 16].copy_from_slice(&r_info_oob.to_le_bytes());
        let err = parse_object(&elf_copy).unwrap_err();
        assert_eq!(err.to_string(), "symbol table index out of bounds");
    }

    #[test]
    fn test_patch_map_reloc_empty_insns() {
        let mut empty = [];
        let err = patch_map_reloc(&mut empty, 0, 1).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "relocation offset overruns instruction buffer");
    }
}
