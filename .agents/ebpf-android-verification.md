# Android GKI eBPF Runtime Verification & Aya Compatibility

Reference notes from isolated `unshare -n` (`veth`) and scoped cgroup2 verification on a rooted Android `aarch64` GKI 6.1 device (`cgroup2` at `/sys/fs/cgroup`, Toybox + KernelSU root, compressed `*.o.gz` objects loaded via `aya`).

## 1. Verified Kernel & Runtime Baseline

- **Kernel options present**: `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT=y`, `CONFIG_CGROUP_BPF=y`, `CONFIG_NET_SCH_INGRESS=y`, `CONFIG_NET_CLS_BPF=y`, `CONFIG_NET_CLS_ACT=y`, `CONFIG_NET_ACT_BPF=y`, `CONFIG_NET_NS=y`, `CONFIG_VETH=y`.
- **Android cgroup2 process layout**: root processes report per-process paths such as `0::/system/uid_0/pid_<N>` in `/proc/self/cgroup`, while `cgroup2` is mounted at `/sys/fs/cgroup`. Default `cgroup_path` resolution therefore detects the `cgroup2` mount root (`/sys/fs/cgroup`) before falling back to `/proc/self/cgroup`, reserving subpaths (such as `/sys/fs/cgroup/concord_test`) for explicit configuration or isolated tests.
- **Android `RLIMIT_MEMLOCK`**: shell/service defaults are `65536` bytes (`64 KiB`).
- **Profile sandboxing**: `file` `rule-providers` must reside inside the `-d <home>` runtime directory using relative paths.
- **Binary size budgets**: with all 12 `*_bpfel.o.gz` objects (`gzip -9 -n`, `204 KB` total), Android `aarch64` release builds measure ~`26 MB` (`concord`, budget `34 MB`) and ~`30 MB` (`libconcord.so`, budget `36 MB`).

## 2. Three Runtime Findings Fixed by Loader Patching

Unit tests and cross-compilation checks pass without executing kernel BPF map creation or `aya-obj` section parsing. Live Android GKI verification caught three loader incompatibilities when embedding upstream `sing-ebpf` `.o` objects directly with `aya`:

### 2.1 `RLIMIT_MEMLOCK` (64 KiB) + Missing `BPF_F_NO_PREALLOC`
- **Observed failure**: `tc_storage` failed at `tc_shared_bypass_ipv4` and `tc` failed at `tc_include_source_ipv6` during map creation (`failed to create map ...`).
- **Root cause**:
  1. Android caps locked memory at `64 KiB` unless `setrlimit(RLIMIT_MEMLOCK, RLIM_INFINITY)` is raised (with `rlim_max` fallback on `EPERM`).
  2. Linux rejects `BPF_MAP_TYPE_LPM_TRIE` creation without `BPF_F_NO_PREALLOC`, and preallocated large `HASH` maps exhaust `64 KiB` immediately.
- **Fix**: `crates/platform/src/limits.rs` exposes `raise_memlock_limit()`, invoked once before BPF loading, and `crates/platform/src/ebpf/elf_patch.rs` enforces `BPF_F_NO_PREALLOC` on all `LPM_TRIE`, `SK_STORAGE`, and non-preallocated `HASH` maps.

### 2.2 Non-Standard `cgroup/*` Section Suffixes Rejected by `aya-obj`
- **Observed failure**: all 8 `cgroup` variants failed to parse with `invalid program section 'cgroup/connect4_cookie'`.
- **Root cause**: `sing-ebpf` C sources emit underscore suffixes (`cgroup/connect4_cookie`, `cgroup/connect4_cookie_tcp`, `cgroup/sendmsg4_cookie`, `cgroup/connect6_mapped_cookie`, `cgroup/sock_release_cookie`, etc.), whereas `aya-obj`'s `ProgramSection` parser splits on `'/'` and expects exact second components (`connect4`, `connect6`, `sendmsg4`, `sendmsg6`, `recvmsg6`, `getpeername6`, `sock_release`) followed optionally by `'/'` and a custom suffix.
- **Fix**: `crates/platform/src/ebpf/elf_patch.rs` replaces the delimiter `'_'` with `'/'` in-place in `.shstrtab` (preserving string length and `.symtab` function names such as `sb_ebpf_conn4_cookie`).

### 2.3 Upstream `EXTERNAL_MAP` / Placeholder `bpf_map_def` Metadata
- **Observed failure**: `shared_network` failed on load with `invalid map type 1`, `cgroup` C objects default most map capacities to `max_entries = 1`, `cgroup_socket_peer_storage` (`SkStorage`) uses `key_size = 0, map_flags = 0`, and `*_force4` / `*_force6` use `max_entries = 1`.
- **Root cause**: `sing-ebpf` compiles placeholder `BPF_MAP_TYPE_HASH` (`1`) / `max_entries = 1` entries in ELF `maps` sections and rewrites `MapSpec` in Go (`cilium/ebpf`) before creating maps. Because `aya::EbpfLoader` only overrides `max_entries` (not `map_type`, `key_size`, or `map_flags`), these must be patched before loading.
- **Fix**: `crates/platform/src/ebpf/elf_patch.rs` locates `STT_OBJECT` symbols in the `maps` section via `.symtab`/`.strtab` and rewrites `[type, key_size, max_entries, map_flags]` in each 20-byte `bpf_map_def` before handing bytes to `aya::EbpfLoader::load`.

### 2.4 `BPF_MAP_TYPE_SK_STORAGE` Without BTF & `bpf_link_create` Flags
- **Observed behavior & failure**:
  - After ELF patching, `shared_network` and `icmp_echo_reply` loaded, verified, and attached cleanly on Android GKI 6.1.
  - Both `tc_self_storage` (`tc_storage`) and `cgroup_socket_peer_storage` (`cgroup*_storage*`) failed map creation on BTF-free `.o` assets, triggering automatic fallback to the cookie-map variants (`tc` and `storage: false` `cgroup`). Linux kernel `BPF_MAP_TYPE_SK_STORAGE` requires BTF key/value type IDs.
  - `cgroup` verified `sb_ebpf_conn4_cookie`, then failed `attach` with ``bpf_link_create` failed` because `aya` uses `bpf_link_create` on Linux >= 5.7 and passing `CgroupAttachMode::AllowMultiple` supplies `BPF_F_ALLOW_MULTI`, which `bpf_cgroup_link_attach` rejects (`flags` must be `0`, i.e., `CgroupAttachMode::Single`).
  - `socket_assign` passed map creation and verifier, then hit a Tokio panic in `crates/platform/src/ebpf/netns.rs` (`run_netlink` built a `current_thread` runtime directly inside an async `EbpfListener::reconcile` worker thread).
### 2.5 Android `netd` Legacy Hooks Blocking `BPF_LINK_CREATE` on Descendant Cgroups
- **Observed behavior**: On Android GKI 6.1, `/sys/fs/bpf/netd_shared` contains `prog_netd_connect4_inet4_connect`, `prog_netd_connect6_inet6_connect`, `prog_netd_sendmsg4_udp4_sendmsg`, `prog_netd_recvmsg4_udp4_recvmsg`, and `prog_netd_cgroupsockrelease_inet_release` attached by Android `netd` via legacy `BPF_PROG_ATTACH` on the cgroup2 root. Because the kernel forbids `BPF_LINK_CREATE` on hooks/subtrees governed by legacy non-multi owners, `aya`'s `KernelVersion::at_least(5, 7, 0)` branch always fails `bpf_link_create` without falling back to `BPF_PROG_ATTACH`.
- **Verified planes**: After isolating `run_netlink` via `std::thread::scope`, both `socket_assign` (`tc` fallback + isolated delivery `veth` + `AndroidEgressGuard` + `vpn-server-bypass`) and `shared.packet_rewrite` + `icmp_echo_reply` attached and ran cleanly with zero errors on Android GKI 6.1.
- **Fix**: `crates/platform/src/ebpf/cgroup.rs` falls back from `bpf_link_create` to legacy `BPF_PROG_ATTACH` (`BPF_F_ALLOW_MULTI`, then unflagged only if `BPF_PROG_QUERY` confirms zero direct programs on the target cgroup) and detaches via `BPF_PROG_DETACH` on drop.

## 3. Safe Non-Destructive Device Test Protocol

To test eBPF planes on a rooted Android device without disturbing host networking, root cgroups, or active system services:

1. Isolate `tc`, `veth`, policy routing, and `AndroidEgressGuard` iptables inside `unshare -n` (`ip link add veth0 type veth peer name veth1`).
2. Scope `local.cgroup-path` explicitly to an isolated cgroup2 child directory (such as `/sys/fs/cgroup/concord_test`) and place only test client shells into its `cgroup.procs`.
3. Scope `shared.interfaces: [veth0]` with `shared.default-interface: false`, and run `concord run -c ... -d <tmp_home>` strictly under `/data/local/tmp/concord_test/`.
4. Tear down by removing `/data/local/tmp/concord_test` and `rmdir` on the test cgroup after the `unshare -n` process exits.
