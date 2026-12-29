use super::*;
use crate::PROCESS_BPF_ELF;
use std::io::ErrorKind;

/// Incrementally builds a BTF blob (24-byte header, type section, string section).
struct Builder {
    types: Vec<u8>,
    strings: Vec<u8>,
}

fn u32s(vals: &[u32]) -> Vec<u8> {
    vals.iter().flat_map(|v| v.to_le_bytes()).collect()
}

impl Builder {
    fn new() -> Self {
        Builder {
            types: Vec::new(),
            strings: vec![0],
        }
    }

    fn s(&mut self, text: &str) -> u32 {
        let off = self.strings.len() as u32;
        self.strings.extend_from_slice(text.as_bytes());
        self.strings.push(0);
        off
    }

    /// Appends a raw type record; returns its 1-based type id.
    fn raw(&mut self, name: u32, info: u32, size_or_type: u32, extra: &[u8]) -> u32 {
        self.types.extend(u32s(&[name, info, size_or_type]));
        self.types.extend_from_slice(extra);
        let mut id = 0;
        let mut cur = 0;
        while cur < self.types.len() {
            id += 1;
            let info = u32::from_le_bytes(self.types[cur + 4..cur + 8].try_into().unwrap());
            let kind = (info >> 24) & 0x1f;
            let vlen = (info & 0xffff) as usize;
            cur += 12
                + match kind {
                    1 | 14 | 17 => 4,
                    3 => 12,
                    4 | 5 | 15 | 19 => 12 * vlen,
                    6 | 13 => 8 * vlen,
                    _ => 0,
                };
        }
        id
    }

    fn int(&mut self, name: &str) -> u32 {
        let n = self.s(name);
        self.raw(n, 1 << 24, 4, &u32s(&[32]))
    }

    /// Struct/union with `(name, type, offset_field)` members.
    fn agg(&mut self, kind: u32, name: &str, kind_flag: bool, members: &[(&str, u32, u32)]) -> u32 {
        let n = if name.is_empty() { 0 } else { self.s(name) };
        let mut extra = Vec::new();
        for &(mn, ty, off) in members {
            let mo = if mn.is_empty() { 0 } else { self.s(mn) };
            extra.extend(u32s(&[mo, ty, off]));
        }
        let info = (kind << 24) | ((kind_flag as u32) << 31) | members.len() as u32;
        self.raw(n, info, 0, &extra)
    }

    fn build(&self) -> Vec<u8> {
        let mut b = u32s(&[
            0,
            24,
            0,
            self.types.len() as u32,
            self.types.len() as u32,
            self.strings.len() as u32,
        ]);
        b[0..2].copy_from_slice(&BTF_MAGIC.to_le_bytes());
        b[2] = 1; // version
        b.extend_from_slice(&self.types);
        b.extend_from_slice(&self.strings);
        b
    }
}

fn member_byte_offset(btf: &[u8], struct_name: &str, path: &str) -> std::io::Result<u32> {
    Btf::parse(btf)?.offset(struct_name, path)
}

fn err(r: std::io::Result<u32>) -> (ErrorKind, String) {
    let e = r.unwrap_err();
    (e.kind(), e.to_string())
}

/// Returns the data of the named section of an ELF64 image.
fn elf_section<'a>(elf: &'a [u8], want: &str) -> &'a [u8] {
    let u64_at = |at: usize| u64::from_le_bytes(elf[at..at + 8].try_into().unwrap()) as usize;
    let u32_at = |at: usize| u32::from_le_bytes(elf[at..at + 4].try_into().unwrap()) as usize;
    let shoff = u64_at(0x28);
    let shnum = u16::from_le_bytes(elf[0x3C..0x3E].try_into().unwrap()) as usize;
    let shstrndx = u16::from_le_bytes(elf[0x3E..0x40].try_into().unwrap()) as usize;
    let strtab = shoff + shstrndx * 64;
    let str_data = &elf[u64_at(strtab + 24)..][..u64_at(strtab + 32)];
    for i in 0..shnum {
        let h = shoff + i * 64;
        let name = crate::elf::read_cstr(str_data, u32_at(h), "t").unwrap();
        if name == want {
            return &elf[u64_at(h + 24)..][..u64_at(h + 32)];
        }
    }
    panic!("section {want} not found");
}

#[test]
fn real_object_btf_resolves_kernel_struct_offsets() {
    let btf = elf_section(PROCESS_BPF_ELF, ".BTF");
    let off = |s: &str, m: &str| member_byte_offset(btf, s, m).unwrap();
    assert_eq!(off("task_offsets_t", "real_parent"), 0);
    assert_eq!(off("task_offsets_t", "tgid"), 4);
    assert_eq!(off("task_offsets_t", "exit_code"), 8);
    assert_eq!(off("task_offsets_t", "exe_check"), 12);
    assert_eq!(off("task_offsets_t", "mm"), 16);
    assert_eq!(off("task_offsets_t", "dentry_name"), 36);
    assert_eq!(off("trace_event_raw_sched_process_exec", "filename_loc"), 8);
    assert_eq!(off("trace_event_raw_sched_process_exec", "pid"), 12);
    assert_eq!(off("trace_event_raw_sched_process_exec", "old_pid"), 16);
    assert_eq!(off("trace_event_raw_sched_process_exit", "comm"), 8);
    assert_eq!(off("trace_event_raw_sched_process_exit", "pid"), 24);
    assert_eq!(off("trace_event_raw_sched_process_exit", "prio"), 28);
}

#[test]
fn real_object_btf_missing_names_are_not_found() {
    let btf = elf_section(PROCESS_BPF_ELF, ".BTF");
    assert_eq!(
        err(member_byte_offset(btf, "task_offsets_t", "nope")).0,
        ErrorKind::NotFound
    );
    let (k, m) = err(member_byte_offset(btf, "no_such_struct", "pid"));
    assert_eq!(
        (k, m.as_str()),
        (ErrorKind::NotFound, "BTF: no_such_struct.pid not found")
    );
}

/// Cuts the real BTF inside its type section (shrinking `type_len` to the cut) so the
/// walker really sees partial records. `no_such` forces a full walk; every cut is either
/// an exact record boundary (clean `NotFound`) or a parse error.
#[test]
fn type_section_cut_inside_records_is_rejected_by_the_walker() {
    let btf = elf_section(PROCESS_BPF_ELF, ".BTF");
    let type_len = u32::from_le_bytes(btf[12..16].try_into().unwrap()) as usize;
    let (mut invalid, mut not_found) = (0, 0);
    for cut in 0..type_len {
        let mut b = btf.to_vec();
        b[12..16].copy_from_slice(&(cut as u32).to_le_bytes());
        let (k, m) = err(member_byte_offset(&b, "no_such", "x"));
        match k {
            ErrorKind::InvalidData => {
                invalid += 1;
                assert!(
                    m == "truncated BTF type header"
                        || m == "BTF types section not aligned with type sizes",
                    "cut {cut}: {m}"
                );
            }
            ErrorKind::NotFound => not_found += 1,
            other => panic!("cut {cut}: {other:?} {m}"),
        }
    }
    // A cut one byte into the first record can never be a boundary.
    let mut b = btf.to_vec();
    b[12..16].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        err(member_byte_offset(&b, "no_such", "x")),
        (ErrorKind::InvalidData, "truncated BTF type header".into())
    );
    // Record boundaries are rare (records are >= 12 bytes) compared to mid-record cuts.
    assert!(invalid > not_found * 4, "{invalid} vs {not_found}");
    assert!(not_found >= 1, "cut 0 is a clean empty section");
}

/// Cuts the real BTF inside its string section (shrinking `str_len`). Once the cut is past
/// the last struct name the lookup degrades to a clean `NotFound`; before that, reading a
/// struct name must fail with `InvalidData`.
#[test]
fn string_section_cut_inside_names_is_rejected() {
    let btf = elf_section(PROCESS_BPF_ELF, ".BTF");
    let str_len = u32::from_le_bytes(btf[20..24].try_into().unwrap()) as usize;
    let kind_at = |cut: usize| {
        let mut b = btf.to_vec();
        b[20..24].copy_from_slice(&(cut as u32).to_le_bytes());
        err(member_byte_offset(&b, "no_such", "x")).0
    };
    assert_eq!(kind_at(0), ErrorKind::InvalidData);
    assert_eq!(kind_at(str_len), ErrorKind::NotFound);
    let first_ok = (0..=str_len)
        .find(|&c| kind_at(c) == ErrorKind::NotFound)
        .unwrap();
    for cut in 0..first_ok {
        assert_eq!(kind_at(cut), ErrorKind::InvalidData, "cut {cut}");
    }
    for cut in first_ok..=str_len {
        assert_eq!(kind_at(cut), ErrorKind::NotFound, "cut {cut}");
    }
    assert!(first_ok > 0);
}

#[test]
fn finds_plain_member_byte_offsets() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.agg(
        BTF_KIND_STRUCT,
        "task",
        false,
        &[("a", int, 0), ("b", int, 64), ("c", int, 160)],
    );
    let btf = b.build();
    assert_eq!(member_byte_offset(&btf, "task", "a").unwrap(), 0);
    assert_eq!(member_byte_offset(&btf, "task", "b").unwrap(), 8);
    assert_eq!(member_byte_offset(&btf, "task", "c").unwrap(), 20);
    assert_eq!(
        err(member_byte_offset(&btf, "task", "d")).0,
        ErrorKind::NotFound
    );
}

#[test]
fn skips_non_struct_types_and_unions_as_roots() {
    let mut b = Builder::new();
    let int = b.int("task"); // an INT named like the struct is not a match
    b.agg(BTF_KIND_UNION, "task", false, &[("x", int, 0)]);
    b.agg(BTF_KIND_STRUCT, "task", false, &[("x", int, 64)]);
    let btf = b.build();
    // Root lookup only accepts STRUCT kinds: the INT and the UNION are both skipped and
    // the later STRUCT (x at bit 64) is the root.
    assert_eq!(member_byte_offset(&btf, "task", "x").unwrap(), 8);
}

#[test]
fn first_struct_with_name_wins() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.agg(BTF_KIND_STRUCT, "dup", false, &[("a", int, 8)]);
    b.agg(
        BTF_KIND_STRUCT,
        "dup",
        false,
        &[("a", int, 16), ("z", int, 24)],
    );
    let btf = b.build();
    assert_eq!(member_byte_offset(&btf, "dup", "a").unwrap(), 1);
    assert_eq!(
        err(member_byte_offset(&btf, "dup", "z")).0,
        ErrorKind::NotFound
    );
}

#[test]
fn kind_flag_masks_bitfield_size_from_member_offset() {
    let mut b = Builder::new();
    let int = b.int("int");
    // kind_flag set: top 8 bits hold the bitfield size, low 24 the bit offset.
    b.agg(BTF_KIND_STRUCT, "bf", true, &[("f", int, (3 << 24) | 64)]);
    let btf = b.build();
    assert_eq!(member_byte_offset(&btf, "bf", "f").unwrap(), 8);
}

#[test]
fn unaligned_bitfield_member_is_rejected() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.agg(BTF_KIND_STRUCT, "bf", true, &[("f", int, (1 << 24) | 3)]);
    let btf = b.build();
    let (k, m) = err(member_byte_offset(&btf, "bf", "f"));
    assert_eq!(k, ErrorKind::InvalidData);
    assert!(m.contains("bitfield not byte-aligned: 3 bits"), "{m}");
}

#[test]
fn anonymous_members_are_searched_recursively_with_offsets_added() {
    let mut b = Builder::new();
    let int = b.int("int");
    let inner = b.agg(BTF_KIND_STRUCT, "", false, &[("deep", int, 32)]);
    let outer = b.agg(
        BTF_KIND_UNION,
        "",
        false,
        &[("", inner, 64), ("other", int, 0)],
    );
    b.agg(
        BTF_KIND_STRUCT,
        "root",
        false,
        &[("first", int, 0), ("", outer, 128)],
    );
    let btf = b.build();
    // 128/8 + 64/8 + 32/8
    assert_eq!(
        member_byte_offset(&btf, "root", "deep").unwrap(),
        16 + 8 + 4
    );
    assert_eq!(member_byte_offset(&btf, "root", "other").unwrap(), 16);
    assert_eq!(
        err(member_byte_offset(&btf, "root", "absent")).0,
        ErrorKind::NotFound
    );
}

#[test]
fn anonymous_non_aggregate_member_is_ignored() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.agg(
        BTF_KIND_STRUCT,
        "root",
        false,
        &[("", int, 0), ("x", int, 32)],
    );
    let btf = b.build();
    assert_eq!(member_byte_offset(&btf, "root", "x").unwrap(), 4);
    assert_eq!(
        err(member_byte_offset(&btf, "root", "y")).0,
        ErrorKind::NotFound
    );
}

#[test]
fn anonymous_member_with_out_of_range_type_is_ignored() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.agg(
        BTF_KIND_STRUCT,
        "root",
        false,
        &[("", 99, 0), ("", 0, 0), ("x", int, 32)],
    );
    let btf = b.build();
    assert_eq!(member_byte_offset(&btf, "root", "x").unwrap(), 4);
    assert_eq!(
        err(member_byte_offset(&btf, "root", "y")).0,
        ErrorKind::NotFound
    );
}

#[test]
fn anonymous_container_with_unaligned_offset_is_rejected() {
    let mut b = Builder::new();
    let int = b.int("int");
    let inner = b.agg(BTF_KIND_STRUCT, "", false, &[("deep", int, 0)]);
    b.agg(BTF_KIND_STRUCT, "root", false, &[("", inner, 4)]);
    let btf = b.build();
    let (k, m) = err(member_byte_offset(&btf, "root", "deep"));
    assert_eq!(k, ErrorKind::InvalidData);
    assert!(
        m.contains("anonymous container bit offset not byte-aligned"),
        "{m}"
    );
}

#[test]
fn self_referential_anonymous_member_hits_recursion_limit() {
    let mut b = Builder::new();
    let int = b.int("int");
    // Type id 2 is the anonymous struct containing itself.
    let id = b.agg(BTF_KIND_STRUCT, "", false, &[("", 2, 0)]);
    assert_eq!(id, 2);
    b.agg(BTF_KIND_STRUCT, "root", false, &[("", 2, 0), ("x", int, 0)]);
    let btf = b.build();
    let (k, m) = err(member_byte_offset(&btf, "root", "missing"));
    assert_eq!(k, ErrorKind::InvalidData);
    assert!(m.contains("recursion limit"), "{m}");
}

#[test]
fn member_name_offset_outside_string_table_is_error() {
    let mut b = Builder::new();
    let int = b.int("int");
    let sname = b.s("root");
    let info = (BTF_KIND_STRUCT << 24) | 1;
    b.raw(sname, info, 0, &u32s(&[9999, int, 0]));
    let btf = b.build();
    let (k, m) = err(member_byte_offset(&btf, "root", "x"));
    assert_eq!(k, ErrorKind::InvalidData);
    assert!(m.contains("string offset out of bounds"), "{m}");
}

#[test]
fn all_supported_kinds_are_walked_with_correct_sizes() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.raw(0, 2 << 24, int, &[]); // PTR
    b.raw(0, 3 << 24, 0, &u32s(&[int, int, 4])); // ARRAY
    b.raw(0, (6 << 24) | 2, 4, &u32s(&[0, 1, 0, 2])); // ENUM, 2 values
    b.raw(0, 7 << 24, 0, &[]); // FWD
    b.raw(0, 8 << 24, int, &[]); // TYPEDEF
    b.raw(0, 9 << 24, int, &[]); // VOLATILE
    b.raw(0, 10 << 24, int, &[]); // CONST
    b.raw(0, 11 << 24, int, &[]); // RESTRICT
    b.raw(0, 12 << 24, int, &[]); // FUNC
    b.raw(0, (13 << 24) | 2, int, &u32s(&[0, int, 0, int])); // FUNC_PROTO, 2 params
    b.raw(0, 14 << 24, int, &u32s(&[1])); // VAR
    b.raw(0, (15 << 24) | 1, 0, &u32s(&[1, 0, 4])); // DATASEC, 1 entry
    b.raw(0, 16 << 24, 4, &[]); // FLOAT
    b.raw(0, 17 << 24, int, &u32s(&[0])); // DECL_TAG
    b.raw(0, 18 << 24, int, &[]); // TYPE_TAG
    b.raw(0, (19 << 24) | 1, 8, &u32s(&[0, 0, 0])); // ENUM64, 1 value
    b.agg(BTF_KIND_STRUCT, "target", false, &[("m", int, 40)]);
    let btf = b.build();
    assert_eq!(member_byte_offset(&btf, "target", "m").unwrap(), 5);
}

#[test]
fn unsupported_type_kind_is_rejected() {
    for kind in [0u32, 20, 31] {
        let mut b = Builder::new();
        b.raw(0, kind << 24, 0, &[]);
        let btf = b.build();
        let (k, m) = err(member_byte_offset(&btf, "x", "y"));
        assert_eq!(k, ErrorKind::InvalidData, "kind {kind}");
        assert!(
            m.contains(&format!("unsupported BTF type kind: {kind}")),
            "{m}"
        );
    }
}

#[test]
fn rejects_malformed_headers() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.agg(BTF_KIND_STRUCT, "s", false, &[("m", int, 0)]);
    let good = b.build();
    assert!(member_byte_offset(&good, "s", "m").is_ok());

    // Shorter than the header.
    assert!(err(member_byte_offset(&good[..23], "s", "m"))
        .1
        .contains("shorter than header"));
    assert!(err(member_byte_offset(&[], "s", "m"))
        .1
        .contains("shorter than header"));

    let mut bad = good.clone();
    bad[0] = 0;
    assert!(err(member_byte_offset(&bad, "s", "m"))
        .1
        .contains("invalid BTF magic: 0xeb00"));

    for hdr_len in [0u32, 23, good.len() as u32 + 1] {
        let mut bad = good.clone();
        bad[4..8].copy_from_slice(&hdr_len.to_le_bytes());
        assert!(
            err(member_byte_offset(&bad, "s", "m"))
                .1
                .contains("invalid BTF hdr_len"),
            "{hdr_len}"
        );
    }

    // Overflowing section offsets/lengths.
    for (field, name) in [
        (8usize, "type_start"),
        (12, "type_end"),
        (16, "str_start"),
        (20, "str_end"),
    ] {
        let mut bad = good.clone();
        bad[field..field + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        // On 64-bit `hdr_len + u32::MAX` cannot wrap `usize`, so the `checked_add`
        // overflow errors are unreachable here; the bounds check rejects the section.
        assert_eq!(
            err(member_byte_offset(&bad, "s", "m")),
            (ErrorKind::InvalidData, "BTF sections out of bounds".into()),
            "{name} at {field}"
        );
    }
}

#[test]
fn custom_header_length_shifts_sections() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.agg(BTF_KIND_STRUCT, "s", false, &[("m", int, 24)]);
    let good = b.build();
    // Insert 8 bytes of header padding and declare hdr_len = 32.
    let mut padded = good[..24].to_vec();
    padded.extend_from_slice(&[0xee; 8]);
    padded.extend_from_slice(&good[24..]);
    padded[4..8].copy_from_slice(&32u32.to_le_bytes());
    assert_eq!(member_byte_offset(&padded, "s", "m").unwrap(), 3);
}

#[test]
fn type_section_must_be_whole_records() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.agg(BTF_KIND_STRUCT, "s", false, &[("m", int, 0)]);
    let good = b.build();

    // Type section cut mid-record (header sizes adjusted to stay in bounds).
    let cut = |trim: usize| {
        let mut bad = good.clone();
        let type_len = u32::from_le_bytes(good[12..16].try_into().unwrap()) as usize;
        bad.drain(24 + type_len - trim..24 + type_len);
        bad[12..16].copy_from_slice(&((type_len - trim) as u32).to_le_bytes());
        bad[16..20].copy_from_slice(&((type_len - trim) as u32).to_le_bytes());
        bad
    };
    // 4 bytes short: struct record claims one member but only 8 member bytes remain.
    assert!(err(member_byte_offset(&cut(4), "s", "m"))
        .1
        .contains("not aligned with type sizes"));
    // Leaves a partial 12-byte type header.
    let hdr_only = {
        let mut bad = good.clone();
        let type_len = u32::from_le_bytes(good[12..16].try_into().unwrap()) as usize;
        let keep = type_len - 12 - 12 + 5;
        bad.drain(24 + keep..24 + type_len);
        bad[12..16].copy_from_slice(&(keep as u32).to_le_bytes());
        bad[16..20].copy_from_slice(&(keep as u32).to_le_bytes());
        bad
    };
    assert!(err(member_byte_offset(&hdr_only, "s", "m"))
        .1
        .contains("truncated BTF type header"));
}

#[test]
fn sections_extending_past_buffer_are_rejected() {
    let mut b = Builder::new();
    let int = b.int("int");
    b.agg(BTF_KIND_STRUCT, "s", false, &[("m", int, 0)]);
    let good = b.build();
    let mut bad = good.clone();
    let str_len = u32::from_le_bytes(good[20..24].try_into().unwrap());
    bad[20..24].copy_from_slice(&(str_len + 1).to_le_bytes());
    assert!(err(member_byte_offset(&bad, "s", "m"))
        .1
        .contains("sections out of bounds"));
    assert!(err(member_byte_offset(&good[..good.len() - 1], "s", "m"))
        .1
        .contains("sections out of bounds"));
}

#[test]
fn struct_name_offset_outside_strings_is_error() {
    let mut b = Builder::new();
    b.int("int");
    b.raw(7777, BTF_KIND_STRUCT << 24, 0, &[]);
    let btf = b.build();
    assert!(err(member_byte_offset(&btf, "s", "m"))
        .1
        .contains("string offset out of bounds"));
}

#[test]
fn nested_paths_cross_struct_members_typedefs_and_anonymous_unions() {
    let mut b = Builder::new();
    let int = b.int("int");
    let ptr = b.raw(0, 2 << 24, int, &[]);
    // struct path { int mnt; int *dentry @ 8 bytes }
    let path = b.agg(
        BTF_KIND_STRUCT,
        "path",
        false,
        &[("mnt", int, 0), ("dentry", ptr, 64)],
    );
    // typedef const struct path cpath;
    let cnst = b.raw(0, 10 << 24, path, &[]);
    let cpath = b.raw(0, 8 << 24, cnst, &[]);
    // struct file { union { int a; struct path f_path @ 16 bytes; } }
    let anon = b.agg(
        BTF_KIND_UNION,
        "",
        false,
        &[("a", int, 0), ("f_path", cpath, 128)],
    );
    b.agg(
        BTF_KIND_STRUCT,
        "file",
        false,
        &[("first", int, 0), ("", anon, 64)],
    );
    let btf = b.build();
    let parsed = Btf::parse(&btf).unwrap();
    // 8 (anon union) + 16 (f_path) + 8 (dentry)
    assert_eq!(parsed.offset("file", "f_path.dentry").unwrap(), 32);
    assert_eq!(parsed.offset("file", "f_path").unwrap(), 24);
    assert_eq!(parsed.offset("file", "a").unwrap(), 8);
    // The same parse serves every later lookup.
    assert_eq!(parsed.offset("path", "dentry").unwrap(), 8);
}

#[test]
fn nested_path_with_a_missing_or_non_aggregate_step_is_not_found() {
    let mut b = Builder::new();
    let int = b.int("int");
    let ptr = b.raw(0, 2 << 24, int, &[]);
    let inner = b.agg(BTF_KIND_STRUCT, "inner", false, &[("x", int, 0)]);
    b.agg(
        BTF_KIND_STRUCT,
        "outer",
        false,
        &[("n", int, 0), ("p", ptr, 32), ("i", inner, 64)],
    );
    let btf = b.build();
    let parsed = Btf::parse(&btf).unwrap();
    assert_eq!(parsed.offset("outer", "i.x").unwrap(), 8);
    for path in ["i.nope", "n.x", "p.x", "nope.x"] {
        let e = parsed.offset("outer", path).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{path}");
        assert_eq!(e.to_string(), format!("BTF: outer.{path} not found"));
    }
}
