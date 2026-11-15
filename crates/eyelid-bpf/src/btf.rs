//! BTF (BPF Type Format) parser for kernel struct member offset resolution.

/// Magic number identifying a BTF header (0xEB9F).
pub(crate) const BTF_MAGIC: u16 = 0xEB9F;
/// BTF type kind: struct (BTF_KIND_STRUCT).
pub(crate) const BTF_KIND_STRUCT: u32 = 4;
/// BTF type kind: union (BTF_KIND_UNION).
pub(crate) const BTF_KIND_UNION: u32 = 5;

fn find_member(
    types: &[u8],
    strings: &[u8],
    type_offsets: &[usize],
    type_id: usize,
    member: &str,
    depth: usize,
) -> std::io::Result<Option<u32>> {
    if depth > 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "BTF recursion limit exceeded",
        ));
    }
    if type_id == 0 || type_id > type_offsets.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid BTF type id",
        ));
    }
    let off = type_offsets[type_id - 1];
    let info = u32::from_le_bytes(types[off + 4..off + 8].try_into().unwrap());
    let kind = (info >> 24) & 0x1f;
    let vlen = (info & 0xffff) as usize;
    let kind_flag = info >> 31;

    if kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION {
        return Ok(None);
    }

    let members_start = off + 12;
    for i in 0..vlen {
        let m_off = members_start + i * 12;
        let m_name_off = u32::from_le_bytes(types[m_off..m_off + 4].try_into().unwrap()) as usize;
        let m_type = u32::from_le_bytes(types[m_off + 4..m_off + 8].try_into().unwrap()) as usize;
        let m_offset = u32::from_le_bytes(types[m_off + 8..m_off + 12].try_into().unwrap());

        let bit_off = if kind_flag != 0 {
            m_offset & 0xffffff
        } else {
            m_offset
        };

        if m_name_off != 0 {
            let name = crate::elf::read_cstr(strings, m_name_off, "BTF strtab")?;
            if name == member {
                if bit_off % 8 != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("member {member} is bitfield not byte-aligned: {bit_off} bits"),
                    ));
                }
                return Ok(Some(bit_off / 8));
            }
        } else {
            // Anonymous member
            if m_type > 0 && m_type <= type_offsets.len() {
                let anon_off = type_offsets[m_type - 1];
                let anon_info = u32::from_le_bytes(types[anon_off + 4..anon_off + 8].try_into().unwrap());
                let anon_kind = (anon_info >> 24) & 0x1f;
                if anon_kind == BTF_KIND_STRUCT || anon_kind == BTF_KIND_UNION {
                    if let Some(sub_off) = find_member(types, strings, type_offsets, m_type, member, depth + 1)? {
                        if bit_off % 8 != 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "anonymous container bit offset not byte-aligned",
                            ));
                        }
                        return Ok(Some((bit_off / 8) + sub_off));
                    }
                }
            }
        }
    }

    Ok(None)
}

pub(crate) fn member_byte_offset(btf: &[u8], struct_name: &str, member: &str) -> std::io::Result<u32> {
    if btf.len() < 24 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "BTF data shorter than header",
        ));
    }
    let magic = u16::from_le_bytes(btf[0..2].try_into().unwrap());
    if magic != BTF_MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid BTF magic: {magic:#06x}"),
        ));
    }
    let hdr_len = u32::from_le_bytes(btf[4..8].try_into().unwrap()) as usize;
    let type_off = u32::from_le_bytes(btf[8..12].try_into().unwrap()) as usize;
    let type_len = u32::from_le_bytes(btf[12..16].try_into().unwrap()) as usize;
    let str_off = u32::from_le_bytes(btf[16..20].try_into().unwrap()) as usize;
    let str_len = u32::from_le_bytes(btf[20..24].try_into().unwrap()) as usize;

    if hdr_len < 24 || hdr_len > btf.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid BTF hdr_len",
        ));
    }
    let type_start = hdr_len.checked_add(type_off).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "type_start overflow")
    })?;
    let type_end = type_start.checked_add(type_len).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "type_end overflow")
    })?;
    let str_start = hdr_len.checked_add(str_off).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "str_start overflow")
    })?;
    let str_end = str_start.checked_add(str_len).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "str_end overflow")
    })?;

    if type_end > btf.len() || str_end > btf.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "BTF sections out of bounds",
        ));
    }

    let types_slice = &btf[type_start..type_end];
    let strings_slice = &btf[str_start..str_end];

    let mut type_offsets = Vec::new();
    let mut curr = 0;
    while curr < types_slice.len() {
        type_offsets.push(curr);
        if curr + 12 > types_slice.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "truncated BTF type header",
            ));
        }
        let info = u32::from_le_bytes(types_slice[curr + 4..curr + 8].try_into().unwrap());
        let kind = (info >> 24) & 0x1f;
        let vlen = (info & 0xffff) as usize;

        let extra = match kind {
            1 => 4,                      // INT
            2 => 0,                      // PTR
            3 => 12,                     // ARRAY
            BTF_KIND_STRUCT => 12 * vlen, // STRUCT
            BTF_KIND_UNION => 12 * vlen,  // UNION
            6 => 8 * vlen,               // ENUM
            7 => 0,                      // FWD
            8..=12 => 0,                 // TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC
            13 => 8 * vlen,              // FUNC_PROTO
            14 => 4,                     // VAR
            15 => 12 * vlen,             // DATASEC
            16 => 0,                     // FLOAT
            17 => 4,                     // DECL_TAG
            18 => 0,                     // TYPE_TAG
            19 => 12 * vlen,             // ENUM64
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unsupported BTF type kind: {kind}"),
                ));
            }
        };

        curr = curr.checked_add(12 + extra).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "overflow advancing BTF type")
        })?;
    }
    if curr != types_slice.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "BTF types section not aligned with type sizes",
        ));
    }

    let mut target_struct_id = None;
    for (idx, &off) in type_offsets.iter().enumerate() {
        let name_off = u32::from_le_bytes(types_slice[off..off + 4].try_into().unwrap()) as usize;
        let info = u32::from_le_bytes(types_slice[off + 4..off + 8].try_into().unwrap());
        let kind = (info >> 24) & 0x1f;
        if kind == BTF_KIND_STRUCT {
            if name_off != 0 {
                let name = crate::elf::read_cstr(strings_slice, name_off, "BTF strtab")?;
                if name == struct_name {
                    target_struct_id = Some(idx + 1);
                    break;
                }
            }
        }
    }

    let root_id = match target_struct_id {
        Some(id) => id,
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("BTF: {struct_name}.{member} not found"),
            ));
        }
    };

    match find_member(types_slice, strings_slice, &type_offsets, root_id, member, 0)? {
        Some(byte_off) => Ok(byte_off),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("BTF: {struct_name}.{member} not found"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_btf(types: &[u8], strings: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + types.len() + strings.len());
        out.extend_from_slice(&BTF_MAGIC.to_le_bytes()); // magic
        out.push(1); // version
        out.push(0); // flags
        out.extend_from_slice(&24u32.to_le_bytes()); // hdr_len
        out.extend_from_slice(&0u32.to_le_bytes()); // type_off
        out.extend_from_slice(&(types.len() as u32).to_le_bytes()); // type_len
        out.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes()); // str_len
        out.extend_from_slice(types);
        out.extend_from_slice(strings);
        out
    }

    fn str_offset(strings: &[u8], name: &str) -> u32 {
        let needle = format!("\0{name}\0");
        let pos = strings
            .windows(needle.len())
            .position(|w| w == needle.as_bytes())
            .expect("name not found in strings");
        (pos + 1) as u32
    }

    const STRINGS: &[u8] = b"\0int\0task_struct\0a\0pad\0x\0tgid\0flags\0";

    fn fixture_a() -> Vec<u8> {
        let mut types = Vec::new();

        // Type 1: INT `int` (size 4, 32 bits)
        types.extend_from_slice(&str_offset(STRINGS, "int").to_le_bytes()); // name_off
        types.extend_from_slice(&((1u32 << 24) | 0).to_le_bytes()); // info (kind 1 INT, vlen 0)
        types.extend_from_slice(&4u32.to_le_bytes()); // size 4
        types.extend_from_slice(&32u32.to_le_bytes()); // extra: 32 bits

        // Type 2: Anonymous STRUCT (size 8, 2 members)
        types.extend_from_slice(&0u32.to_le_bytes()); // name_off 0
        types.extend_from_slice(&((4u32 << 24) | 2).to_le_bytes()); // info (kind 4 STRUCT, vlen 2)
        types.extend_from_slice(&8u32.to_le_bytes()); // size 8
        // member x (type 1 @0 bits)
        types.extend_from_slice(&str_offset(STRINGS, "x").to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes()); // type 1
        types.extend_from_slice(&0u32.to_le_bytes()); // offset 0
        // member tgid (type 1 @32 bits)
        types.extend_from_slice(&str_offset(STRINGS, "tgid").to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes()); // type 1
        types.extend_from_slice(&32u32.to_le_bytes()); // offset 32

        // Type 3: Anonymous UNION (size 8, 2 members)
        types.extend_from_slice(&0u32.to_le_bytes()); // name_off 0
        types.extend_from_slice(&((5u32 << 24) | 2).to_le_bytes()); // info (kind 5 UNION, vlen 2)
        types.extend_from_slice(&8u32.to_le_bytes()); // size 8
        // member pad (type 1 @0 bits)
        types.extend_from_slice(&str_offset(STRINGS, "pad").to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes()); // type 1
        types.extend_from_slice(&0u32.to_le_bytes()); // offset 0
        // member anonymous (type 2 @0 bits)
        types.extend_from_slice(&0u32.to_le_bytes()); // name_off 0
        types.extend_from_slice(&2u32.to_le_bytes()); // type 2
        types.extend_from_slice(&0u32.to_le_bytes()); // offset 0

        // Type 4: STRUCT `task_struct` (size 16, 2 members)
        types.extend_from_slice(&str_offset(STRINGS, "task_struct").to_le_bytes()); // name_off
        types.extend_from_slice(&((4u32 << 24) | 2).to_le_bytes()); // info (kind 4 STRUCT, vlen 2)
        types.extend_from_slice(&16u32.to_le_bytes()); // size 16
        // member a (type 1 @0 bits)
        types.extend_from_slice(&str_offset(STRINGS, "a").to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes()); // type 1
        types.extend_from_slice(&0u32.to_le_bytes()); // offset 0
        // member anonymous (type 3 @32 bits)
        types.extend_from_slice(&0u32.to_le_bytes()); // name_off 0
        types.extend_from_slice(&3u32.to_le_bytes()); // type 3
        types.extend_from_slice(&32u32.to_le_bytes()); // offset 32

        build_btf(&types, STRINGS)
    }

    fn fixture_b() -> Vec<u8> {
        let mut types = Vec::new();

        // Type 1: INT `int` (size 4, 32 bits)
        types.extend_from_slice(&str_offset(STRINGS, "int").to_le_bytes());
        types.extend_from_slice(&((1u32 << 24) | 0).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        types.extend_from_slice(&32u32.to_le_bytes());

        // Type 2: STRUCT `task_struct` with kind_flag=1 (size 16, 2 members)
        types.extend_from_slice(&str_offset(STRINGS, "task_struct").to_le_bytes());
        types.extend_from_slice(&((1u32 << 31) | (4u32 << 24) | 2).to_le_bytes());
        types.extend_from_slice(&16u32.to_le_bytes());
        // member a (type 1), offset word (0 << 24) | 0
        types.extend_from_slice(&str_offset(STRINGS, "a").to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        types.extend_from_slice(&((0u32 << 24) | 0).to_le_bytes());
        // member flags (type 1), offset word (8 << 24) | 64
        types.extend_from_slice(&str_offset(STRINGS, "flags").to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        types.extend_from_slice(&((8u32 << 24) | 64).to_le_bytes());

        build_btf(&types, STRINGS)
    }

    #[test]
    fn test_member_offset_direct() {
        let btf = fixture_a();
        let off = member_byte_offset(&btf, "task_struct", "a").unwrap();
        assert_eq!(off, 0);
    }

    #[test]
    fn test_member_offset_through_anonymous_union() {
        let btf = fixture_a();
        let off = member_byte_offset(&btf, "task_struct", "tgid").unwrap();
        assert_eq!(off, 8);
    }

    #[test]
    fn test_member_offset_kind_flag_bitfield_encoding() {
        let btf = fixture_b();
        let off = member_byte_offset(&btf, "task_struct", "flags").unwrap();
        assert_eq!(off, 8);
    }

    #[test]
    fn test_member_offset_not_found() {
        let btf = fixture_a();
        let err = member_byte_offset(&btf, "task_struct", "exit_code").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert!(
            err.to_string().contains("task_struct.exit_code"),
            "error message must contain task_struct.exit_code: {err}"
        );
    }

    #[test]
    fn test_rejects_bad_magic() {
        let mut btf = fixture_a();
        btf[0] ^= 0xff;
        let err = member_byte_offset(&btf, "task_struct", "a").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_find_member_recursion_limit() {
        let err = find_member(&[], &[], &[], 1, "a", 33).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("BTF recursion limit exceeded"));
    }

    #[test]
    fn test_member_offset_unaligned_bitfield_rejected() {
        let mut btf = fixture_b();
        let old_word = ((8u32 << 24) | 64).to_le_bytes();
        let new_word = ((8u32 << 24) | 3).to_le_bytes();
        let pos = btf
            .windows(4)
            .position(|w| w == old_word)
            .expect("flags offset word in fixture_b");
        btf[pos..pos + 4].copy_from_slice(&new_word);
        let err = member_byte_offset(&btf, "task_struct", "flags").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("bitfield not byte-aligned"));
    }

    #[test]
    fn test_member_byte_offset_rejects_bad_headers() {
        let err1 = member_byte_offset(&[0u8; 20], "task_struct", "a").unwrap_err();
        assert_eq!(err1.kind(), std::io::ErrorKind::InvalidData);
        assert!(err1.to_string().contains("BTF data shorter than header"));

        let mut btf2 = fixture_a();
        btf2[4..8].copy_from_slice(&16u32.to_le_bytes());
        let err2 = member_byte_offset(&btf2, "task_struct", "a").unwrap_err();
        assert_eq!(err2.kind(), std::io::ErrorKind::InvalidData);
        assert!(err2.to_string().contains("invalid BTF hdr_len"));

        let btf3 = &fixture_a()[..34];
        let err3 = member_byte_offset(btf3, "task_struct", "a").unwrap_err();
        assert_eq!(err3.kind(), std::io::ErrorKind::InvalidData);
        assert!(err3.to_string().contains("BTF sections out of bounds"));
    }

    #[test]
    fn test_member_offset_unsupported_kind() {
        let mut types = Vec::new();
        types.extend_from_slice(&str_offset(STRINGS, "int").to_le_bytes());
        types.extend_from_slice(&((31u32 << 24) | 0).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        let btf = build_btf(&types, STRINGS);
        let err = member_byte_offset(&btf, "task_struct", "a").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("unsupported BTF type kind: 31"));
    }

    #[test]
    fn test_find_member_depth_32_allowed() {
        let btf = fixture_a();
        let types = &btf[24..24 + 124];
        let type_offsets = vec![0, 16, 52, 88];
        let res = find_member(types, STRINGS, &type_offsets, 4, "a", 32);
        assert!(res.is_ok(), "depth 32 must be allowed");
        assert_eq!(res.unwrap(), Some(0));
    }

    #[test]
    fn test_find_member_invalid_type_id_zero() {
        let btf = fixture_a();
        let types = &btf[24..24 + 124];
        let type_offsets = vec![0, 16, 52, 88];
        let err = find_member(types, STRINGS, &type_offsets, 0, "a", 0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "invalid BTF type id");
    }

    #[test]
    fn test_find_member_anonymous_zero_type() {
        let mut types = Vec::new();
        types.extend_from_slice(&str_offset(STRINGS, "task_struct").to_le_bytes());
        types.extend_from_slice(&((4u32 << 24) | 1).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());

        let type_offsets = vec![0];
        let res = find_member(&types, STRINGS, &type_offsets, 1, "nonexistent", 0);
        assert_eq!(res.unwrap(), None);
    }

    #[test]
    fn test_find_member_anon_type_boundary() {
        let mut types = Vec::new();
        // Type 1: Anonymous STRUCT with member "tgid" at offset 0
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&((4u32 << 24) | 1).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        types.extend_from_slice(&str_offset(STRINGS, "tgid").to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());

        // Type 2: STRUCT `task_struct` with anonymous member pointing to Type 1
        types.extend_from_slice(&str_offset(STRINGS, "task_struct").to_le_bytes());
        types.extend_from_slice(&((4u32 << 24) | 1).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());

        let btf = build_btf(&types, STRINGS);
        let off = member_byte_offset(&btf, "task_struct", "tgid").unwrap();
        assert_eq!(off, 0);
    }

    #[test]
    fn test_find_member_depth_increments_on_recursion() {
        let mut types = Vec::new();
        types.extend_from_slice(&str_offset(STRINGS, "task_struct").to_le_bytes());
        types.extend_from_slice(&((4u32 << 24) | 1).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());

        let btf = build_btf(&types, STRINGS);
        let err = member_byte_offset(&btf, "task_struct", "nonexistent").unwrap_err();
        assert_eq!(err.to_string(), "BTF recursion limit exceeded");
    }

    #[test]
    fn test_member_byte_offset_header_exact_24_bytes() {
        let mut btf24 = vec![0u8; 24];
        btf24[0..2].copy_from_slice(&BTF_MAGIC.to_le_bytes());
        btf24[4..8].copy_from_slice(&24u32.to_le_bytes());
        let err = member_byte_offset(&btf24, "task_struct", "a").unwrap_err();
        assert_ne!(err.to_string(), "BTF data shorter than header");
    }

    #[test]
    fn test_member_byte_offset_hdr_len_equal_btf_len() {
        let mut btf24 = vec![0u8; 24];
        btf24[0..2].copy_from_slice(&BTF_MAGIC.to_le_bytes());
        btf24[4..8].copy_from_slice(&24u32.to_le_bytes());
        let err = member_byte_offset(&btf24, "task_struct", "a").unwrap_err();
        assert_ne!(err.to_string(), "invalid BTF hdr_len");

        let mut btf_over = vec![0u8; 24];
        btf_over[0..2].copy_from_slice(&BTF_MAGIC.to_le_bytes());
        btf_over[4..8].copy_from_slice(&30u32.to_le_bytes());
        let err2 = member_byte_offset(&btf_over, "task_struct", "a").unwrap_err();
        assert_eq!(err2.to_string(), "invalid BTF hdr_len");
    }

    #[test]
    fn test_member_byte_offset_sections_at_exact_file_end() {
        let btf_normal = fixture_a();
        let mut btf_types_to_end = btf_normal.clone();
        let type_end = 24 + u32::from_le_bytes(btf_normal[12..16].try_into().unwrap()) as usize;
        btf_types_to_end[20..24].copy_from_slice(&0u32.to_le_bytes());
        btf_types_to_end.truncate(type_end);
        let err1 = member_byte_offset(&btf_types_to_end, "task_struct", "a").unwrap_err();
        assert_ne!(err1.to_string(), "BTF sections out of bounds");

        let mut btf_bad_type = btf_normal.clone();
        let bad_type_len = u32::from_le_bytes(btf_normal[12..16].try_into().unwrap()) + 100;
        btf_bad_type[12..16].copy_from_slice(&bad_type_len.to_le_bytes());
        let err2 = member_byte_offset(&btf_bad_type, "task_struct", "a").unwrap_err();
        assert_eq!(err2.to_string(), "BTF sections out of bounds");

        let mut btf_padded = btf_normal.clone();
        btf_padded.push(0);
        let off = member_byte_offset(&btf_padded, "task_struct", "a").unwrap();
        assert_eq!(off, 0);
    }

    #[test]
    fn test_member_byte_offset_supports_all_btf_kinds() {
        let mut types = Vec::new();

        let mut push_type = |kind: u32, vlen: u32, extra_bytes: usize| {
            types.extend_from_slice(&0u32.to_le_bytes());
            types.extend_from_slice(&((kind << 24) | (vlen & 0xffff)).to_le_bytes());
            types.extend_from_slice(&4u32.to_le_bytes());
            types.extend_from_slice(&vec![0u8; extra_bytes]);
        };

        push_type(2, 0, 0);
        push_type(3, 0, 12);
        push_type(6, 2, 16);
        push_type(7, 0, 0);
        push_type(8, 0, 0);
        push_type(9, 0, 0);
        push_type(10, 0, 0);
        push_type(11, 0, 0);
        push_type(12, 0, 0);
        push_type(13, 2, 16);
        push_type(14, 0, 4);
        push_type(15, 2, 24);
        push_type(16, 0, 0);
        push_type(17, 0, 4);
        push_type(18, 0, 0);
        push_type(19, 2, 24);

        types.extend_from_slice(&str_offset(STRINGS, "task_struct").to_le_bytes());
        types.extend_from_slice(&((4u32 << 24) | 1).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        types.extend_from_slice(&str_offset(STRINGS, "a").to_le_bytes());
        types.extend_from_slice(&1u32.to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());

        let btf = build_btf(&types, STRINGS);
        let off = member_byte_offset(&btf, "task_struct", "a").unwrap();
        assert_eq!(off, 0);
    }
}
