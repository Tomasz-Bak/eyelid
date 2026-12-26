use super::*;
use crate::{PROCESS_BPF_ELF, SOCKET_BPF_ELF};
use std::io::ErrorKind;

/// One section of a synthetic ELF image.
struct Sec {
    name: &'static str,
    ty: u32,
    data: Vec<u8>,
    link: u32,
    info: u32,
}

fn sec(name: &'static str, ty: u32, data: Vec<u8>, link: u32, info: u32) -> Sec {
    Sec {
        name,
        ty,
        data,
        link,
        info,
    }
}

fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// Builds an ELF64 LE image: null section, `secs` (indices 1..), then `.shstrtab`.
fn build_elf(secs: &[Sec]) -> Vec<u8> {
    let mut shstr = vec![0u8];
    let mut name_offs = vec![0u32];
    for s in secs {
        name_offs.push(shstr.len() as u32);
        shstr.extend_from_slice(s.name.as_bytes());
        shstr.push(0);
    }
    let shstr_name = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");

    let mut img = vec![0u8; 64];
    let mut offs = vec![0u64];
    for s in secs {
        offs.push(img.len() as u64);
        img.extend_from_slice(&s.data);
    }
    let shstr_off = img.len() as u64;
    img.extend_from_slice(&shstr);
    let shoff = img.len();
    let shnum = secs.len() + 2;

    img[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    img[4] = 2;
    img[5] = 1;
    put_u64(&mut img, 0x28, shoff as u64);
    img[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
    img[0x3C..0x3E].copy_from_slice(&(shnum as u16).to_le_bytes());
    img[0x3E..0x40].copy_from_slice(&((shnum - 1) as u16).to_le_bytes());

    img.extend_from_slice(&[0u8; 64]); // null section header
    for (i, s) in secs.iter().enumerate() {
        let mut h = [0u8; 64];
        put_u32(&mut h, 0, name_offs[i + 1]);
        put_u32(&mut h, 4, s.ty);
        put_u64(&mut h, 24, offs[i + 1]);
        put_u64(&mut h, 32, s.data.len() as u64);
        put_u32(&mut h, 40, s.link);
        put_u32(&mut h, 44, s.info);
        img.extend_from_slice(&h);
    }
    let mut h = [0u8; 64];
    put_u32(&mut h, 0, shstr_name);
    put_u32(&mut h, 4, 3);
    put_u64(&mut h, 24, shstr_off);
    put_u64(&mut h, 32, shstr.len() as u64);
    img.extend_from_slice(&h);
    img
}

/// Offset of section header `idx` in an image produced by `build_elf`.
fn sh_base(img: &[u8], idx: usize) -> usize {
    u64::from_le_bytes(img[0x28..0x30].try_into().unwrap()) as usize + idx * 64
}

fn sym(name_off: u32) -> Vec<u8> {
    let mut s = vec![0u8; ELF64_SYM_SIZE];
    put_u32(&mut s, 0, name_off);
    s
}

fn rel(offset: u64, sym_idx: u64, ty: u32) -> Vec<u8> {
    let mut r = vec![0u8; ELF64_REL_SIZE];
    put_u64(&mut r, 0, offset);
    put_u64(&mut r, 8, (sym_idx << 32) | ty as u64);
    r
}

fn ld_imm64() -> Vec<u8> {
    let mut i = vec![0u8; 16];
    i[0] = BPF_LD_IMM64;
    i
}

/// Image with one tracepoint program (index 1), strtab (2), symtab (3, two symbols
/// "" and "my_map"), license (4) and a REL section (5) built from `rels`.
fn image_with_rels(rels: Vec<u8>) -> Vec<u8> {
    let mut insns = ld_imm64();
    insns.extend_from_slice(&[0x95, 0, 0, 0, 0, 0, 0, 0]);
    let mut symtab = sym(0);
    symtab.extend(sym(1));
    build_elf(&[
        sec("tracepoint/sched/x", 1, insns, 0, 0),
        sec(".strtab", 3, b"\0my_map\0".to_vec(), 0, 0),
        sec(".symtab", 2, symtab, 2, 0),
        sec("license", 1, b"GPL\0".to_vec(), 0, 0),
        sec(".reltracepoint/sched/x", SHT_REL, rels, 3, 1),
    ])
}

fn err_kind(r: std::io::Result<Object>) -> (ErrorKind, String) {
    let e = r.unwrap_err();
    (e.kind(), e.to_string())
}

#[test]
fn real_process_object_programs_license_and_relocs() {
    let obj = parse_object(PROCESS_BPF_ELF).unwrap();
    assert_eq!(obj.license, b"Dual MIT/GPL\0");
    let mut names: Vec<&str> = obj.programs.iter().map(|p| p.section.as_str()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "tracepoint/sched/sched_process_exec",
            "tracepoint/sched/sched_process_exit"
        ]
    );
    for p in &obj.programs {
        assert!(
            !p.insns.is_empty() && p.insns.len() % 8 == 0,
            "{}",
            p.section
        );
        assert!(!p.map_relocs.is_empty(), "{} has map references", p.section);
        for (off, name) in &p.map_relocs {
            assert!(
                ["ringbuf", "drops", "task_offsets"].contains(&name.as_str()),
                "{name}"
            );
            assert_eq!(off % 8, 0);
            assert_eq!(p.insns[*off], BPF_LD_IMM64, "reloc {name} at {off}");
        }
    }
}

#[test]
fn real_socket_object_has_three_tracepoints_and_known_maps() {
    let obj = parse_object(SOCKET_BPF_ELF).unwrap();
    assert_eq!(obj.license, b"Dual MIT/GPL\0");
    let mut names: Vec<&str> = obj.programs.iter().map(|p| p.section.as_str()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "tracepoint/fib/fib_table_lookup",
            "tracepoint/fib6/fib6_table_lookup",
            "tracepoint/sock/inet_sock_set_state",
        ]
    );
    for p in &obj.programs {
        for (off, name) in &p.map_relocs {
            assert!(
                ["ringbuf", "drops", "sk_pids", "listen_pids", "seed_pids"]
                    .contains(&name.as_str()),
                "{name}"
            );
            assert_eq!(p.insns[*off], BPF_LD_IMM64);
        }
    }
    assert!(obj
        .programs
        .iter()
        .any(|p| p.map_relocs.iter().any(|(_, n)| n == "sk_pids")));
}

/// Corrupts one field of every section header of the real object (the header table sits at
/// EOF, so plain truncation never reaches section parsing) and expects a clean error.
#[test]
fn corrupt_section_header_fields_of_real_object_are_rejected() {
    let shoff = u64::from_le_bytes(PROCESS_BPF_ELF[0x28..0x30].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(PROCESS_BPF_ELF[0x3C..0x3E].try_into().unwrap()) as usize;
    assert!(parse_object(PROCESS_BPF_ELF).is_ok());
    let u32_at = |at: usize| u32::from_le_bytes(PROCESS_BPF_ELF[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_le_bytes(PROCESS_BPF_ELF[at..at + 8].try_into().unwrap());
    let strndx = u16::from_le_bytes(PROCESS_BPF_ELF[0x3E..0x40].try_into().unwrap()) as usize;
    let names = &PROCESS_BPF_ELF[u64_at(shoff + strndx * 64 + 24) as usize..];
    let name_of = |i: usize| {
        let n = u32_at(shoff + i * 64) as usize;
        &names[n..n + names[n..].iter().position(|&b| b == 0).unwrap()]
    };
    let mut linked = 0;
    for i in 0..shnum {
        let h = shoff + i * 64;
        let ty = u32::from_le_bytes(PROCESS_BPF_ELF[h + 4..h + 8].try_into().unwrap());
        let mutate = |at: usize, bytes: &[u8]| {
            let mut m = PROCESS_BPF_ELF.to_vec();
            m[h + at..h + at + bytes.len()].copy_from_slice(bytes);
            parse_object(&m)
        };
        let len = PROCESS_BPF_ELF.len() as u64;
        // sh_offset past EOF, sh_size past EOF, sh_size overflowing offset + size.
        assert!(
            mutate(24, &(len + 1).to_le_bytes()).is_err(),
            "sh_offset {i}"
        );
        assert!(mutate(32, &(len + 1).to_le_bytes()).is_err(), "sh_size {i}");
        assert!(
            mutate(32, &u64::MAX.to_le_bytes()).is_err(),
            "sh_size max {i}"
        );
        // sh_name beyond the section-name string table.
        assert!(mutate(0, &u32::MAX.to_le_bytes()).is_err(), "sh_name {i}");
        // Dangling sh_link on the relocation sections of programs (the only ones whose
        // links are followed) and on the symbol table they reference.
        let info = u32_at(h + 44) as usize;
        let reloc_of_program = ty == SHT_REL && name_of(info).starts_with(b"tracepoint/");
        if reloc_of_program || ty == 2 {
            linked += 1;
            assert!(mutate(40, &0xffffu32.to_le_bytes()).is_err(), "sh_link {i}");
        }
    }
    assert!(
        linked >= 3,
        "object must carry program relocations and a symtab: {linked}"
    );
}

#[test]
fn rejects_short_header_and_bad_ident() {
    let img = image_with_rels(Vec::new());
    let (k, m) = err_kind(parse_object(&img[..63]));
    assert_eq!(
        (k, m.as_str()),
        (ErrorKind::InvalidData, "ELF header truncated")
    );

    for (idx, val) in [(0usize, 0x7e), (1, b'X'), (4, 1), (5, 2)] {
        let mut bad = img.clone();
        bad[idx] = val;
        let (k, m) = err_kind(parse_object(&bad));
        assert_eq!(k, ErrorKind::InvalidData);
        assert!(m.contains("invalid ELF64 LE header"), "idx {idx}: {m}");
    }
}

#[test]
fn rejects_bad_section_header_parameters() {
    let img = image_with_rels(Vec::new());
    let mut small_ent = img.clone();
    small_ent[0x3A..0x3C].copy_from_slice(&63u16.to_le_bytes());
    assert!(err_kind(parse_object(&small_ent))
        .1
        .contains("invalid section header parameters"));

    let mut bad_idx = img.clone();
    let shnum = u16::from_le_bytes(img[0x3C..0x3E].try_into().unwrap());
    bad_idx[0x3E..0x40].copy_from_slice(&shnum.to_le_bytes());
    assert!(err_kind(parse_object(&bad_idx))
        .1
        .contains("invalid section header parameters"));
}

#[test]
fn rejects_section_header_table_overflow_and_overrun() {
    let img = image_with_rels(Vec::new());
    let mut huge_off = img.clone();
    put_u64(&mut huge_off, 0x28, u64::MAX - 10);
    assert!(err_kind(parse_object(&huge_off))
        .1
        .contains("overflow in sh_end"));

    let mut past_end = img.clone();
    put_u64(&mut past_end, 0x28, img.len() as u64 - 64);
    assert!(err_kind(parse_object(&past_end))
        .1
        .contains("section headers table truncated"));
}

#[test]
fn rejects_section_data_past_end_or_overflowing() {
    let img = image_with_rels(Vec::new());
    let base = sh_base(&img, 1);

    let mut past = img.clone();
    put_u64(&mut past, base + 32, img.len() as u64);
    assert!(err_kind(parse_object(&past))
        .1
        .contains("section data truncated"));

    let mut wrap = img.clone();
    put_u64(&mut wrap, base + 24, 16);
    put_u64(&mut wrap, base + 32, u64::MAX);
    assert!(err_kind(parse_object(&wrap))
        .1
        .contains("section offset overflow"));
}

#[test]
fn rejects_bad_section_name_offsets() {
    let img = image_with_rels(Vec::new());
    let mut bad = img.clone();
    put_u32(&mut bad, sh_base(&img, 1), 0xffff);
    assert!(err_kind(parse_object(&bad))
        .1
        .contains("string offset out of bounds"));
}

#[test]
fn missing_license_is_rejected() {
    let img = build_elf(&[sec("tracepoint/sched/x", 1, ld_imm64(), 0, 0)]);
    assert!(err_kind(parse_object(&img)).1.contains("missing license"));
    // An empty license section counts as missing too.
    let img = build_elf(&[sec("license", 1, Vec::new(), 0, 0)]);
    assert!(err_kind(parse_object(&img)).1.contains("missing license"));
}

#[test]
fn only_tracepoint_sections_become_programs() {
    let img = build_elf(&[
        sec("kprobe/x", 1, ld_imm64(), 0, 0),
        sec("tracepoint", 1, ld_imm64(), 0, 0),
        sec("tracepoint/a/b", 1, ld_imm64(), 0, 0),
        sec("license", 1, b"GPL\0".to_vec(), 0, 0),
    ]);
    let obj = parse_object(&img).unwrap();
    assert_eq!(obj.programs.len(), 1);
    assert_eq!(obj.programs[0].section, "tracepoint/a/b");
    assert_eq!(obj.license, b"GPL\0");
}

#[test]
fn synthetic_relocation_resolves_symbol_name() {
    let obj = parse_object(&image_with_rels(rel(0, 1, R_BPF_64_64))).unwrap();
    assert_eq!(
        obj.programs[0].map_relocs,
        vec![(0usize, "my_map".to_string())]
    );
    assert_eq!(obj.programs[0].insns.len(), 24);
}

#[test]
fn relocation_sections_for_non_program_sections_are_ignored() {
    let mut insns = ld_imm64();
    insns.extend_from_slice(&[0; 8]);
    let img = build_elf(&[
        sec("tracepoint/a/b", 1, insns, 0, 0),
        sec("license", 1, b"GPL\0".to_vec(), 0, 0),
        // info points at the license section; link would be invalid but is not consulted.
        sec(".rellicense", SHT_REL, rel(0, 5, 99), 77, 2),
    ]);
    assert!(parse_object(&img).unwrap().programs[0]
        .map_relocs
        .is_empty());
}

#[test]
fn relocation_error_paths() {
    let (k, m) = err_kind(parse_object(&image_with_rels(rel(0, 1, 2))));
    assert_eq!(k, ErrorKind::InvalidData);
    assert!(m.contains("unsupported relocation type: 2"), "{m}");

    // Symbol index past the 2-entry symbol table.
    assert!(
        err_kind(parse_object(&image_with_rels(rel(0, 2, R_BPF_64_64))))
            .1
            .contains("symbol table index out of bounds")
    );
    assert!(err_kind(parse_object(&image_with_rels(rel(
        0,
        u32::MAX as u64,
        R_BPF_64_64
    ))))
    .1
    .contains("symbol table index out of bounds"));

    // Size not a multiple of 16.
    let mut ragged = rel(0, 1, R_BPF_64_64);
    ragged.push(0);
    assert!(err_kind(parse_object(&image_with_rels(ragged)))
        .1
        .contains("not multiple of 16"));
}

#[test]
fn relocation_link_fields_are_bounds_checked() {
    let img = image_with_rels(rel(0, 1, R_BPF_64_64));
    // REL section is index 5; its link is at header +40.
    let mut bad_link = img.clone();
    put_u32(&mut bad_link, sh_base(&img, 5) + 40, 100);
    assert!(err_kind(parse_object(&bad_link))
        .1
        .contains("invalid symbol table link"));

    // Symtab (index 3) link to a nonexistent string table.
    let mut bad_str = img.clone();
    put_u32(&mut bad_str, sh_base(&img, 3) + 40, 100);
    assert!(err_kind(parse_object(&bad_str))
        .1
        .contains("invalid string table link"));
}

#[test]
fn symbol_name_offset_out_of_strtab_is_error() {
    let mut symtab = sym(0);
    symtab.extend(sym(500));
    let img = build_elf(&[
        sec("tracepoint/a/b", 1, ld_imm64(), 0, 0),
        sec(".strtab", 3, b"\0x\0".to_vec(), 0, 0),
        sec(".symtab", 2, symtab, 2, 0),
        sec("license", 1, b"GPL\0".to_vec(), 0, 0),
        sec(".rel", SHT_REL, rel(0, 1, R_BPF_64_64), 3, 1),
    ]);
    assert!(err_kind(parse_object(&img))
        .1
        .contains("string offset out of bounds"));
}

#[test]
fn read_cstr_cases() {
    assert_eq!(read_cstr(b"\0abc\0", 1, "t").unwrap(), "abc");
    assert_eq!(read_cstr(b"abc\0", 3, "t").unwrap(), "");
    assert_eq!(
        read_cstr(b"abc\0", 4, "t").unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(
        read_cstr(b"", 0, "t").unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    let e = read_cstr(b"abc", 0, "mytab").unwrap_err();
    assert_eq!(e.to_string(), "non-terminated string in mytab");
    let e = read_cstr(b"\xff\xfe\0", 0, "mytab").unwrap_err();
    assert!(e.to_string().starts_with("invalid utf8 in mytab"), "{e}");
}

#[test]
fn patch_map_reloc_sets_pseudo_map_fd_and_preserves_other_fields() {
    let mut insns = vec![0u8; 32];
    insns[16] = BPF_LD_IMM64;
    insns[17] = 0x03; // dst=r3, src=0
    insns[18] = 0xaa; // offset field untouched
    insns[20..24].copy_from_slice(&[9, 9, 9, 9]);
    insns[28..32].copy_from_slice(&[7, 7, 7, 7]); // second imm half untouched
    patch_map_reloc(&mut insns, 16, 0x0102_0304).unwrap();
    assert_eq!(insns[16], BPF_LD_IMM64);
    assert_eq!(
        insns[17], 0x13,
        "src_reg = BPF_PSEUDO_MAP_FD (1), dst preserved"
    );
    assert_eq!(insns[18], 0xaa);
    assert_eq!(&insns[20..24], &[4, 3, 2, 1]);
    assert_eq!(&insns[28..32], &[7, 7, 7, 7]);
    assert!(insns[..16].iter().all(|&b| b == 0));

    // A stale src_reg nibble is replaced, not OR-ed.
    insns[17] = 0xf3;
    patch_map_reloc(&mut insns, 16, -1).unwrap();
    assert_eq!(insns[17], 0x13);
    assert_eq!(&insns[20..24], &[0xff; 4]);
}

#[test]
fn patch_map_reloc_rejects_bad_offsets_and_opcodes() {
    // Two instruction slots: offset 1 is in bounds but holds a zero opcode byte.
    let mut insns = vec![0u8; 32];
    insns[0] = BPF_LD_IMM64;
    let e = patch_map_reloc(&mut insns, 1, 3).unwrap_err();
    assert!(
        e.to_string().contains("got 0x00"),
        "wrong opcode at offset 1: {e}"
    );
    insns[0] = 0xb7;
    let e = patch_map_reloc(&mut insns, 0, 3).unwrap_err();
    assert!(e.to_string().contains("got 0xb7"), "{e}");
    insns[0] = BPF_LD_IMM64;
    // The 16-byte instruction must fit entirely.
    for off in [17, 24, 32] {
        let e = patch_map_reloc(&mut insns, off, 3).unwrap_err();
        assert!(
            e.to_string().contains("overruns instruction buffer"),
            "offset {off}: {e}"
        );
    }
    let e = patch_map_reloc(&mut [], 0, 3).unwrap_err();
    assert!(e.to_string().contains("overruns instruction buffer"), "{e}");
    patch_map_reloc(&mut insns, 0, 3).unwrap();
}

/// A hostile relocation offset near `usize::MAX` must not overflow the bounds check.
#[test]
fn patch_map_reloc_huge_offset_errors_instead_of_panicking() {
    let mut insns = ld_imm64();
    let e = patch_map_reloc(&mut insns, usize::MAX - 7, 3).unwrap_err();
    assert!(e.to_string().contains("overruns instruction buffer"), "{e}");
}
