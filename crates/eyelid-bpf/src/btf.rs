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
) -> std::io::Result<Option<(u32, usize)>> {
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
                return Ok(Some((bit_off / 8, m_type)));
            }
        } else {
            // Anonymous member
            if m_type > 0 && m_type <= type_offsets.len() {
                let anon_off = type_offsets[m_type - 1];
                let anon_info =
                    u32::from_le_bytes(types[anon_off + 4..anon_off + 8].try_into().unwrap());
                let anon_kind = (anon_info >> 24) & 0x1f;
                if anon_kind == BTF_KIND_STRUCT || anon_kind == BTF_KIND_UNION {
                    if let Some((sub_off, sub_type)) =
                        find_member(types, strings, type_offsets, m_type, member, depth + 1)?
                    {
                        if bit_off % 8 != 0 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "anonymous container bit offset not byte-aligned",
                            ));
                        }
                        return Ok(Some(((bit_off / 8) + sub_off, sub_type)));
                    }
                }
            }
        }
    }

    Ok(None)
}

/// A BTF blob with its type records indexed; parsed once, queried many times.
pub(crate) struct Btf<'a> {
    types: &'a [u8],
    strings: &'a [u8],
    /// Byte offset of each type record in `types`; type id `n` is entry `n - 1`.
    type_offsets: Vec<usize>,
}

impl<'a> Btf<'a> {
    pub(crate) fn parse(btf: &'a [u8]) -> std::io::Result<Self> {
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
        let overflow = |what: &str| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{what} overflow"))
        };
        let type_start = hdr_len
            .checked_add(type_off)
            .ok_or_else(|| overflow("type_start"))?;
        let type_end = type_start
            .checked_add(type_len)
            .ok_or_else(|| overflow("type_end"))?;
        let str_start = hdr_len
            .checked_add(str_off)
            .ok_or_else(|| overflow("str_start"))?;
        let str_end = str_start
            .checked_add(str_len)
            .ok_or_else(|| overflow("str_end"))?;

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
                1 => 4,                       // INT
                2 => 0,                       // PTR
                3 => 12,                      // ARRAY
                BTF_KIND_STRUCT => 12 * vlen, // STRUCT
                BTF_KIND_UNION => 12 * vlen,  // UNION
                6 => 8 * vlen,                // ENUM
                7 => 0,                       // FWD
                8..=12 => 0,                  // TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC
                13 => 8 * vlen,               // FUNC_PROTO
                14 => 4,                      // VAR
                15 => 12 * vlen,              // DATASEC
                16 => 0,                      // FLOAT
                17 => 4,                      // DECL_TAG
                18 => 0,                      // TYPE_TAG
                19 => 12 * vlen,              // ENUM64
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("unsupported BTF type kind: {kind}"),
                    ));
                }
            };

            curr = curr.checked_add(12 + extra).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "overflow advancing BTF type",
                )
            })?;
        }
        if curr != types_slice.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "BTF types section not aligned with type sizes",
            ));
        }

        Ok(Btf {
            types: types_slice,
            strings: strings_slice,
            type_offsets,
        })
    }

    /// Byte offset of `path` (dot-separated members, each possibly inside an anonymous
    /// struct/union) from the start of struct `struct_name`.
    pub(crate) fn offset(&self, struct_name: &str, path: &str) -> std::io::Result<u32> {
        let not_found = || {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("BTF: {struct_name}.{path} not found"),
            )
        };
        let mut container = self.struct_id(struct_name)?.ok_or_else(not_found)?;
        let mut total = 0u32;
        let mut parts = path.split('.').peekable();
        while let Some(member) = parts.next() {
            let (off, ty) = find_member(
                self.types,
                self.strings,
                &self.type_offsets,
                container,
                member,
                0,
            )?
            .ok_or_else(not_found)?;
            total = total.checked_add(off).ok_or_else(not_found)?;
            if parts.peek().is_some() {
                container = self.strip_modifiers(ty)?.ok_or_else(not_found)?;
            }
        }
        Ok(total)
    }

    /// Id of the first struct called `name`.
    fn struct_id(&self, name: &str) -> std::io::Result<Option<usize>> {
        for (idx, &off) in self.type_offsets.iter().enumerate() {
            let name_off =
                u32::from_le_bytes(self.types[off..off + 4].try_into().unwrap()) as usize;
            let info = u32::from_le_bytes(self.types[off + 4..off + 8].try_into().unwrap());
            let kind = (info >> 24) & 0x1f;
            if kind == BTF_KIND_STRUCT
                && name_off != 0
                && crate::elf::read_cstr(self.strings, name_off, "BTF strtab")? == name
            {
                return Ok(Some(idx + 1));
            }
        }
        Ok(None)
    }

    /// Follows typedefs and cv/type-tag qualifiers from `type_id`; the struct or union they end
    /// at, or `None` for any other type.
    fn strip_modifiers(&self, mut type_id: usize) -> std::io::Result<Option<usize>> {
        for _ in 0..32 {
            if type_id == 0 || type_id > self.type_offsets.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid BTF type id",
                ));
            }
            let off = self.type_offsets[type_id - 1];
            let info = u32::from_le_bytes(self.types[off + 4..off + 8].try_into().unwrap());
            match (info >> 24) & 0x1f {
                BTF_KIND_STRUCT | BTF_KIND_UNION => return Ok(Some(type_id)),
                // TYPEDEF, VOLATILE, CONST, RESTRICT, TYPE_TAG
                8..=11 | 18 => {
                    type_id = u32::from_le_bytes(self.types[off + 8..off + 12].try_into().unwrap())
                        as usize;
                }
                _ => return Ok(None),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "BTF recursion limit exceeded",
        ))
    }
}

#[cfg(test)]
mod tests;
