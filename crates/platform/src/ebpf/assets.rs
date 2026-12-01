use std::io::{self, Read};

use flate2::read::GzDecoder;

#[cfg(target_endian = "little")]
const TC_BPF_GZ: &[u8] = include_bytes!("../../assets/ebpf/tc_bpfel.o.gz");
#[cfg(target_endian = "little")]
const TC_STORAGE_BPF_GZ: &[u8] = include_bytes!("../../assets/ebpf/tc_storage_bpfel.o.gz");
#[cfg(target_endian = "little")]
const ICMP_ECHO_REPLY_BPF_GZ: &[u8] =
    include_bytes!("../../assets/ebpf/icmp_echo_reply_bpfel.o.gz");
#[cfg(target_endian = "little")]
const SHARED_NETWORK_BPF_GZ: &[u8] = include_bytes!("../../assets/ebpf/shared_network_bpfel.o.gz");
#[cfg(target_endian = "little")]
const CGROUP_BPF_GZ: &[u8] = include_bytes!("../../assets/ebpf/cgroup_bpfel.o.gz");
#[cfg(target_endian = "little")]
const CGROUP_COARSE_BPF_GZ: &[u8] = include_bytes!("../../assets/ebpf/cgroup_coarse_bpfel.o.gz");
#[cfg(target_endian = "little")]
const CGROUP_STORAGE_BPF_GZ: &[u8] = include_bytes!("../../assets/ebpf/cgroup_storage_bpfel.o.gz");
#[cfg(target_endian = "little")]
const CGROUP_STORAGE_COARSE_BPF_GZ: &[u8] =
    include_bytes!("../../assets/ebpf/cgroup_storage_coarse_bpfel.o.gz");
#[cfg(target_endian = "little")]
const CGROUP_TGID_BPF_GZ: &[u8] = include_bytes!("../../assets/ebpf/cgroup_tgid_bpfel.o.gz");
#[cfg(target_endian = "little")]
const CGROUP_TGID_COARSE_BPF_GZ: &[u8] =
    include_bytes!("../../assets/ebpf/cgroup_tgid_coarse_bpfel.o.gz");
#[cfg(target_endian = "little")]
const CGROUP_TGID_STORAGE_BPF_GZ: &[u8] =
    include_bytes!("../../assets/ebpf/cgroup_tgid_storage_bpfel.o.gz");
#[cfg(target_endian = "little")]
const CGROUP_TGID_STORAGE_COARSE_BPF_GZ: &[u8] =
    include_bytes!("../../assets/ebpf/cgroup_tgid_storage_coarse_bpfel.o.gz");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BpfObject {
    Tc,
    TcStorage,
    IcmpEchoReply,
    SharedNetwork,
    Cgroup {
        tgid: bool,
        storage: bool,
        coarse: bool,
    },
}

pub(crate) fn load_bpf_bytes(obj: BpfObject) -> io::Result<Vec<u8>> {
    #[cfg(target_endian = "little")]
    let compressed: &[u8] = match obj {
        BpfObject::Tc => TC_BPF_GZ,
        BpfObject::TcStorage => TC_STORAGE_BPF_GZ,
        BpfObject::IcmpEchoReply => ICMP_ECHO_REPLY_BPF_GZ,
        BpfObject::SharedNetwork => SHARED_NETWORK_BPF_GZ,
        BpfObject::Cgroup {
            tgid: false,
            storage: false,
            coarse: false,
        } => CGROUP_BPF_GZ,
        BpfObject::Cgroup {
            tgid: false,
            storage: false,
            coarse: true,
        } => CGROUP_COARSE_BPF_GZ,
        BpfObject::Cgroup {
            tgid: false,
            storage: true,
            coarse: false,
        } => CGROUP_STORAGE_BPF_GZ,
        BpfObject::Cgroup {
            tgid: false,
            storage: true,
            coarse: true,
        } => CGROUP_STORAGE_COARSE_BPF_GZ,
        BpfObject::Cgroup {
            tgid: true,
            storage: false,
            coarse: false,
        } => CGROUP_TGID_BPF_GZ,
        BpfObject::Cgroup {
            tgid: true,
            storage: false,
            coarse: true,
        } => CGROUP_TGID_COARSE_BPF_GZ,
        BpfObject::Cgroup {
            tgid: true,
            storage: true,
            coarse: false,
        } => CGROUP_TGID_STORAGE_BPF_GZ,
        BpfObject::Cgroup {
            tgid: true,
            storage: true,
            coarse: true,
        } => CGROUP_TGID_STORAGE_COARSE_BPF_GZ,
    };
    #[cfg(not(target_endian = "little"))]
    return Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("unsupported endianness for {obj:?}"),
    ));

    #[cfg(target_endian = "little")]
    {
        crate::limits::raise_memlock_limit();
        let mut decoder = GzDecoder::new(compressed);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        super::elf_patch::patch_bpf_object(obj, &mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_compressed_bpf_assets_decompress_to_elf() {
        let mut variants = vec![
            BpfObject::Tc,
            BpfObject::TcStorage,
            BpfObject::IcmpEchoReply,
            BpfObject::SharedNetwork,
        ];
        for tgid in [false, true] {
            for storage in [false, true] {
                for coarse in [false, true] {
                    variants.push(BpfObject::Cgroup {
                        tgid,
                        storage,
                        coarse,
                    });
                }
            }
        }
        for obj in variants {
            let bytes = load_bpf_bytes(obj).expect("decompress asset");
            assert!(bytes.starts_with(b"\x7fELF"), "{obj:?} missing ELF magic");
        }
    }
}
