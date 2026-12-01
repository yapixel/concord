use std::io;

use super::assets::BpfObject;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELF_CLASS64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const SHT_SYMTAB: u32 = 2;
const STT_OBJECT: u8 = 1;
const ELF64_HEADER_LEN: usize = 64;
const ELF64_SHDR_MIN: usize = 64;
const ELF64_SYM_LEN: usize = 24;
const BPF_MAP_DEF_LEN: usize = 20;

const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
const BPF_MAP_TYPE_SK_STORAGE: u32 = 24;
const BPF_F_NO_PREALLOC: u32 = 1;

const CAP_HOST_ADDR: u32 = 4096;
const CAP_SOURCE_CIDR: u32 = 4096;
const CAP_SOURCE_MAC: u32 = 1024;
const CAP_BYPASS_PORT: u32 = 4096;
const CAP_DEST_CIDR: u32 = 65536;
const CAP_FORCE_CIDR: u32 = 4096;
const CAP_UID_POLICY: u32 = 4096;
const CAP_CGROUP_FLOW: u32 = 16384;
const CAP_CGROUP_UDP_FLOW: u32 = 32768;
const CAP_CGROUP_RECOVERY: u32 = 4096;
const CAP_SHARED_FLOW: u32 = 16384;
const CAP_SHARED_STATS: u32 = 4;

const CGROUP_SECTION_PREFIXES: &[&str] = &[
    "cgroup/connect4_",
    "cgroup/connect6_",
    "cgroup/sendmsg4_",
    "cgroup/sendmsg6_",
    "cgroup/recvmsg6_",
    "cgroup/getpeername6_",
    "cgroup/sock_release_",
];

#[derive(Clone, Copy)]
struct MapPatch {
    map_type: u32,
    key_size: Option<u32>,
    max_entries: Option<u32>,
    map_flags: u32,
}

impl MapPatch {
    const fn new(map_type: u32, max_entries: Option<u32>, map_flags: u32) -> Self {
        Self {
            map_type,
            key_size: None,
            max_entries,
            map_flags,
        }
    }

    const fn with_key_size(mut self, key_size: u32) -> Self {
        self.key_size = Some(key_size);
        self
    }
}

pub(crate) fn patch_bpf_object(obj: BpfObject, elf: &mut [u8]) -> io::Result<()> {
    let hdr = parse_elf64_header(elf)?;
    if matches!(obj, BpfObject::Cgroup { .. }) {
        normalize_cgroup_sections(elf, &hdr)?;
    }
    patch_maps_section(obj, elf, &hdr)
}

struct Elf64Header {
    shoff: usize,
    shentsize: usize,
    shnum: usize,
    shstrndx: usize,
}

fn parse_elf64_header(elf: &[u8]) -> io::Result<Elf64Header> {
    if elf.len() < ELF64_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ELF buffer too short",
        ));
    }
    if elf.get(0..4) != Some(&ELF_MAGIC)
        || elf.get(4).copied() != Some(ELF_CLASS64)
        || elf.get(5).copied() != Some(ELF_DATA_LSB)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported BPF ELF class or endianness",
        ));
    }
    let shoff = read_u64(elf, 40)? as usize;
    let shentsize = read_u16(elf, 58)? as usize;
    let shnum = read_u16(elf, 60)? as usize;
    let shstrndx = read_u16(elf, 62)? as usize;
    if shentsize < ELF64_SHDR_MIN || shstrndx >= shnum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid BPF ELF section header table",
        ));
    }
    let table_end = shnum
        .checked_mul(shentsize)
        .and_then(|n| shoff.checked_add(n))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ELF section overflow"))?;
    if table_end > elf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated BPF ELF section headers",
        ));
    }
    Ok(Elf64Header {
        shoff,
        shentsize,
        shnum,
        shstrndx,
    })
}

fn section_bounds(
    elf: &[u8],
    hdr: &Elf64Header,
    idx: usize,
) -> io::Result<(u32, u32, usize, usize, u32)> {
    if idx >= hdr.shnum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "section index out of range",
        ));
    }
    let base = hdr.shoff + idx * hdr.shentsize;
    let sh_name = read_u32(elf, base)?;
    let sh_type = read_u32(elf, base + 4)?;
    let sh_offset = read_u64(elf, base + 24)? as usize;
    let sh_size = read_u64(elf, base + 32)? as usize;
    let sh_link = read_u32(elf, base + 40)?;
    let end = sh_offset
        .checked_add(sh_size)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "section range overflow"))?;
    if end > elf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated BPF ELF section data",
        ));
    }
    Ok((sh_name, sh_type, sh_offset, sh_size, sh_link))
}

fn read_cstr(table: &[u8], off: usize) -> Option<&str> {
    let tail = table.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(tail.get(..nul)?).ok()
}

fn normalize_cgroup_sections(elf: &mut [u8], hdr: &Elf64Header) -> io::Result<()> {
    let (_, _, str_off, str_size, _) = section_bounds(elf, hdr, hdr.shstrndx)?;
    for idx in 0..hdr.shnum {
        let (sh_name, _, _, _, _) = section_bounds(elf, hdr, idx)?;
        let name_off = str_off + sh_name as usize;
        let table_end = str_off + str_size;
        let Some(slice) = elf.get(name_off..table_end) else {
            continue;
        };
        let Some(nul) = slice.iter().position(|&b| b == 0) else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(slice.get(..nul).unwrap_or(&[])) else {
            continue;
        };
        let Some(prefix) = CGROUP_SECTION_PREFIXES
            .iter()
            .find(|p| name.starts_with(*p))
        else {
            continue;
        };
        let replace_at = name_off + prefix.len() - 1;
        if let Some(byte) = elf.get_mut(replace_at) {
            *byte = b'/';
        }
    }
    Ok(())
}

fn patch_maps_section(obj: BpfObject, elf: &mut [u8], hdr: &Elf64Header) -> io::Result<()> {
    let (_, _, shstr_off, shstr_size, _) = section_bounds(elf, hdr, hdr.shstrndx)?;
    let mut maps_info: Option<(u16, usize, usize)> = None;
    let mut symtab_info: Option<(usize, usize, usize, usize)> = None;

    for idx in 0..hdr.shnum {
        let (sh_name, sh_type, sh_off, sh_size, sh_link) = section_bounds(elf, hdr, idx)?;
        let shstr = elf.get(shstr_off..shstr_off + shstr_size).unwrap_or(&[]);
        if read_cstr(shstr, sh_name as usize) == Some("maps") {
            maps_info = u16::try_from(idx).ok().map(|i| (i, sh_off, sh_size));
        }
        if sh_type == SHT_SYMTAB {
            let (_, _, str_off, str_size, _) = section_bounds(elf, hdr, sh_link as usize)?;
            symtab_info = Some((sh_off, sh_size, str_off, str_size));
        }
    }

    let (Some((maps_idx, maps_off, maps_size)), Some((sym_off, sym_size, str_off, str_size))) =
        (maps_info, symtab_info)
    else {
        return Ok(());
    };

    let count = sym_size / ELF64_SYM_LEN;
    for i in 0..count {
        let entry = sym_off + i * ELF64_SYM_LEN;
        let st_name = read_u32(elf, entry)?;
        let st_info = elf.get(entry + 4).copied().unwrap_or(0);
        let st_shndx = read_u16(elf, entry + 6)?;
        let st_value = read_u64(elf, entry + 8)? as usize;
        let st_size = read_u64(elf, entry + 16)? as usize;
        if (st_info & 0x0f) != STT_OBJECT || st_shndx != maps_idx || st_size < BPF_MAP_DEF_LEN {
            continue;
        }
        let name = {
            let strtab = elf.get(str_off..str_off + str_size).unwrap_or(&[]);
            read_cstr(strtab, st_name as usize).map(str::to_owned)
        };
        let Some(name) = name else {
            continue;
        };
        let Some(patch) = map_patch_for(obj, &name) else {
            continue;
        };
        if st_value + BPF_MAP_DEF_LEN > maps_size {
            continue;
        }
        let def_off = maps_off + st_value;
        write_u32(elf, def_off, patch.map_type)?;
        if let Some(ks) = patch.key_size {
            write_u32(elf, def_off + 4, ks)?;
        }
        if let Some(me) = patch.max_entries {
            write_u32(elf, def_off + 12, me)?;
        }
        write_u32(elf, def_off + 16, patch.map_flags)?;
    }
    Ok(())
}

fn map_patch_for(obj: BpfObject, name: &str) -> Option<MapPatch> {
    match obj {
        BpfObject::Tc | BpfObject::TcStorage => tc_map_patch(name),
        BpfObject::Cgroup { .. } => cgroup_map_patch(name),
        BpfObject::SharedNetwork => shared_map_patch(name),
        BpfObject::IcmpEchoReply => icmp_map_patch(name),
    }
}

fn tc_map_patch(name: &str) -> Option<MapPatch> {
    match name {
        "tc_uid_policy" => Some(MapPatch::new(
            BPF_MAP_TYPE_LPM_TRIE,
            Some(CAP_UID_POLICY),
            BPF_F_NO_PREALLOC,
        )),
        "tc_local_bypass_ipv4"
        | "tc_local_bypass_ipv6"
        | "tc_shared_bypass_ipv4"
        | "tc_shared_bypass_ipv6"
        | "tc_endpoint_ipv4"
        | "tc_endpoint_ipv6" => Some(MapPatch::new(
            BPF_MAP_TYPE_LPM_TRIE,
            Some(CAP_DEST_CIDR),
            BPF_F_NO_PREALLOC,
        )),
        "tc_include_source_ipv4"
        | "tc_include_source_ipv6"
        | "tc_exclude_source_ipv4"
        | "tc_exclude_source_ipv6" => Some(MapPatch::new(
            BPF_MAP_TYPE_LPM_TRIE,
            Some(CAP_SOURCE_CIDR),
            BPF_F_NO_PREALLOC,
        )),
        "tc_local_force4" | "tc_local_force6" | "tc_shared_force4" | "tc_shared_force6" => {
            Some(MapPatch::new(
                BPF_MAP_TYPE_LPM_TRIE,
                Some(CAP_FORCE_CIDR),
                BPF_F_NO_PREALLOC,
            ))
        }
        "tc_host_ipv4"
        | "tc_host_ipv6"
        | "tc_local_bypass_port"
        | "tc_shared_bypass_port"
        | "tc_endpoint_port" => Some(MapPatch::new(
            BPF_MAP_TYPE_HASH,
            Some(CAP_HOST_ADDR),
            BPF_F_NO_PREALLOC,
        )),
        "tc_assignment" | "tc_assignment_claim" | "tc_self_sockets" | "tc_return" => {
            Some(MapPatch::new(BPF_MAP_TYPE_HASH, None, BPF_F_NO_PREALLOC))
        }
        "tc_self_storage" => Some(
            MapPatch::new(BPF_MAP_TYPE_SK_STORAGE, Some(0), BPF_F_NO_PREALLOC).with_key_size(4),
        ),
        _ => None,
    }
}

fn cgroup_map_patch(name: &str) -> Option<MapPatch> {
    match name {
        "cgroup_control" => Some(MapPatch::new(BPF_MAP_TYPE_ARRAY, Some(1), 0)),
        "cgroup_tcp_redirect" | "cgroup_tcp_peer" => Some(MapPatch::new(
            BPF_MAP_TYPE_LRU_HASH,
            Some(CAP_CGROUP_FLOW),
            0,
        )),
        "cgroup_udp_recovery" => Some(MapPatch::new(
            BPF_MAP_TYPE_LRU_HASH,
            Some(CAP_CGROUP_RECOVERY),
            0,
        )),
        "cgroup_udp_flow" => Some(MapPatch::new(
            BPF_MAP_TYPE_LRU_HASH,
            Some(CAP_CGROUP_UDP_FLOW),
            0,
        )),
        "cgroup_udp_redirect"
        | "cgroup_udp_token"
        | "cgroup_udp_token_reverse"
        | "cgroup_udp_peer"
        | "cgroup_socket_bypass"
        | "cgroup_udp_release_watch" => Some(MapPatch::new(
            BPF_MAP_TYPE_HASH,
            Some(CAP_CGROUP_FLOW),
            BPF_F_NO_PREALLOC,
        )),
        "cgroup_socket_peer_storage" => Some(
            MapPatch::new(BPF_MAP_TYPE_SK_STORAGE, Some(0), BPF_F_NO_PREALLOC).with_key_size(4),
        ),
        "cgroup_uid_policy" | "cgroup_force4" | "cgroup_force6" => Some(MapPatch::new(
            BPF_MAP_TYPE_LPM_TRIE,
            Some(CAP_UID_POLICY),
            BPF_F_NO_PREALLOC,
        )),
        "cgroup_bypass_ipv4" | "cgroup_bypass_ipv6" => Some(MapPatch::new(
            BPF_MAP_TYPE_LPM_TRIE,
            Some(CAP_DEST_CIDR),
            BPF_F_NO_PREALLOC,
        )),
        "cgroup_host_ipv4" | "cgroup_host_ipv6" | "cgroup_bypass_port" => Some(MapPatch::new(
            BPF_MAP_TYPE_HASH,
            Some(CAP_BYPASS_PORT),
            BPF_F_NO_PREALLOC,
        )),
        _ => None,
    }
}

fn shared_map_patch(name: &str) -> Option<MapPatch> {
    match name {
        "shared_control" => Some(MapPatch::new(BPF_MAP_TYPE_ARRAY, Some(1), 0)),
        "shared_stats" => Some(MapPatch::new(
            BPF_MAP_TYPE_PERCPU_ARRAY,
            Some(CAP_SHARED_STATS),
            0,
        )),
        "shared_scratch" => Some(MapPatch::new(BPF_MAP_TYPE_PERCPU_ARRAY, Some(1), 0)),
        "shared_flow_by_original" | "shared_flow_by_token" => Some(MapPatch::new(
            BPF_MAP_TYPE_HASH,
            Some(CAP_SHARED_FLOW),
            BPF_F_NO_PREALLOC,
        )),
        "shared_bypass_flow" => Some(MapPatch::new(
            BPF_MAP_TYPE_LRU_HASH,
            Some(CAP_SHARED_FLOW),
            0,
        )),
        "shared_host_ipv4" | "shared_host_ipv6" | "shared_bypass_port" => Some(MapPatch::new(
            BPF_MAP_TYPE_HASH,
            Some(CAP_HOST_ADDR),
            BPF_F_NO_PREALLOC,
        )),
        "shared_include_source_ipv4"
        | "shared_include_source_ipv6"
        | "shared_exclude_source_ipv4"
        | "shared_exclude_source_ipv6"
        | "shared_force4"
        | "shared_force6" => Some(MapPatch::new(
            BPF_MAP_TYPE_LPM_TRIE,
            Some(CAP_SOURCE_CIDR),
            BPF_F_NO_PREALLOC,
        )),
        "shared_include_source_mac" | "shared_exclude_source_mac" => {
            Some(MapPatch::new(BPF_MAP_TYPE_HASH, Some(CAP_SOURCE_MAC), 0))
        }
        "shared_bypass_ipv4" | "shared_bypass_ipv6" => Some(MapPatch::new(
            BPF_MAP_TYPE_LPM_TRIE,
            Some(CAP_DEST_CIDR),
            BPF_F_NO_PREALLOC,
        )),
        _ => None,
    }
}

fn icmp_map_patch(name: &str) -> Option<MapPatch> {
    match name {
        "icmp_local_force4" | "icmp_local_force6" | "icmp_shared_force4" | "icmp_shared_force6" => {
            Some(MapPatch::new(
                BPF_MAP_TYPE_LPM_TRIE,
                Some(CAP_FORCE_CIDR),
                BPF_F_NO_PREALLOC,
            ))
        }
        _ => None,
    }
}

fn read_u16(buf: &[u8], off: usize) -> io::Result<u16> {
    let bytes: [u8; 2] = buf
        .get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ELF u16"))?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32(buf: &[u8], off: usize) -> io::Result<u32> {
    let bytes: [u8; 4] = buf
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ELF u32"))?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(buf: &[u8], off: usize) -> io::Result<u64> {
    let bytes: [u8; 8] = buf
        .get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated ELF u64"))?;
    Ok(u64::from_le_bytes(bytes))
}

fn write_u32(buf: &mut [u8], off: usize, value: u32) -> io::Result<()> {
    let slot = buf
        .get_mut(off..off + 4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ELF write out of range"))?;
    slot.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::assets::load_bpf_bytes;

    #[test]
    fn patched_cgroup_sections_normalize_for_aya() {
        for tgid in [false, true] {
            for storage in [false, true] {
                for coarse in [false, true] {
                    let elf = load_bpf_bytes(BpfObject::Cgroup {
                        tgid,
                        storage,
                        coarse,
                    })
                    .expect("load patched cgroup");
                    let hdr = parse_elf64_header(&elf).expect("hdr");
                    let (_, _, shstr_off, shstr_size, _) =
                        section_bounds(&elf, &hdr, hdr.shstrndx).expect("shstrtab");
                    let shstr = &elf[shstr_off..shstr_off + shstr_size];
                    for idx in 0..hdr.shnum {
                        let (sh_name, _, _, _, _) = section_bounds(&elf, &hdr, idx).expect("sec");
                        let name = read_cstr(shstr, sh_name as usize).unwrap_or("");
                        if name.starts_with("cgroup/") {
                            assert!(
                                CGROUP_SECTION_PREFIXES.iter().all(|p| !name.starts_with(p)),
                                "unnormalized cgroup section: {name}"
                            );
                        }
                    }
                }
            }
        }
    }
}
