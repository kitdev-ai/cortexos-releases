# Compatibility

CortexOS runs as a root daemon that talks to the kernel directly. It loads eBPF programs, mounts a FUSE
filesystem and creates OverlayFS workspaces. What works therefore depends on the kernel and the init
system, not only on the distribution name. At startup, `cortexd` probes every feature below. The probes
are harmless syscalls and file reads, and none of them writes to disk. `cortexd` then switches on what the
host supports and reports the result in `cortex doctor`.

## Support tiers

| Tier | Meaning | Rule (as `cortex doctor` computes it) |
|---|---|---|
| **1: full** | every eBPF program at full fidelity, reversible workspaces, systemd integration | all of tier 2, plus kernel ≥ 6.11, workspaces available and systemd |
| **2: eBPF on, partial** | eBPF lineage and activity tracking. Individual programs the kernel rejects are switched off and listed. Workspaces when the kernel is ≥ 6.8 | eBPF floor met (below) |
| **3: fallback** | `/proc` + pidfd + inotify attribution. The full `/cortex` filesystem, CLI, MCP and dashboard work | hard floors met, eBPF floor not met, or a non-systemd init |
| **4: unsupported** | CortexOS cannot run safely | any hard floor fails |

**Hard floors** (tier 4 if any fails): `x86_64` or `aarch64`; `openat2(2)` available (kernel 5.6+);
cgroup v2 unified hierarchy; systemd ≥ 245 when systemd is the init.

**eBPF floor:** kernel ≥ **5.17** on `x86_64`, ≥ **6.4** on `aarch64` (which also needs
`CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, standard in distribution kernels from 6.4); `/sys/kernel/btf/vmlinux`
present; lockdown is not `confidentiality`; the daemon runs as root (or holds `CAP_BPF` + `CAP_PERFMON` +
`CAP_SYS_ADMIN`).

**Workspace floor:** the new mount API (`fsopen`) and kernel ≥ 6.8 (OverlayFS `lowerdir+`), as root.

Kernels **6.8 to 6.10** therefore run every feature, workspaces included, with kernel-version fallbacks in
the eBPF programs, and report **tier 2**. Tier 1 starts at 6.11.

> **Testing status.** CortexOS is tested end to end on Linux 6.14 (`x86_64`). The tier rules for older
> kernels are derived from the kernel features listed here, and the eBPF programs carry CO-RE fallbacks for
> them, but not every distribution kernel below has been run yet. `cortex doctor` on your machine is the
> authoritative answer. Please report any mismatch.

## Kernel feature matrix

| Feature | Minimum | Used for | When missing |
|---|---|---|---|
| `openat2(2)` (`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`) | 5.6 | path jails for every host path CortexOS opens | **unsupported** (no safe fallback) |
| cgroup v2 unified hierarchy (`cpu`, `io`, `memory`, `pids`) | 4.15+ (distribution default varies) | workspace resource limits, the daemon's own cgroup | **unsupported** (sandboxes fail closed) |
| `pidfd_open(2)` | 5.3 | race-free process identity | identity checks degrade; `kernel_features` reports it |
| `statx` mount id | 5.8 | mount-boundary checks | `kernel_features` reports it |
| `SO_PEERPIDFD` | 6.5 | kernel-verified identity on the local sockets | falls back to `SO_PEERCRED`; confirmations are refused on that path |
| BTF (`/sys/kernel/btf/vmlinux`) | 5.4+ with `CONFIG_DEBUG_INFO_BTF=y` | eBPF CO-RE | eBPF off (tier 3) |
| eBPF core set (lineage, exec/exit, network, OOM) | 5.17 `x86_64` / 6.4 `aarch64` | process lineage and agent session attribution | eBPF off; `/proc` + pidfd fallback |
| eBPF file and output programs | 5.17 / 6.4 (full fidelity from 6.11) | file activity, command output tails | the affected program is switched off and listed in `cortex doctor` |
| `security_path_*` LSM hooks | `CONFIG_SECURITY_PATH=y` | rename/unlink/truncate tracking | the affected program is switched off |
| FUSE (`/dev/fuse`) | any | the `/cortex` filesystem | the installer stops; load the `fuse` module |
| New mount API + OverlayFS `lowerdir+` | 6.8 | reversible workspaces | workspaces are refused with a clear error |
| Landlock | 5.13 (ABI 1) | write allowlist inside strict-mode workspaces | `kernel_features` shows `landlock_abi=0` |
| Lockdown `none` / `integrity` | — | — | fine (integrity is the Secure Boot default) |
| Lockdown `confidentiality` | — | — | **eBPF off** (kernel memory reads are blocked) |

## Security modules

| LSM | Status |
|---|---|
| **AppArmor** (Ubuntu, Debian, SUSE) | No profile needed. `cortexd` mounts `/cortex` with `mount(2)` directly, not through `fusermount3`, and uses no user namespaces, so `apparmor_restrict_unprivileged_userns` does not apply. Snap-confined applications may be denied `/cortex` or `/run/cortexos/*.sock` by their *own* snap profile. |
| **SELinux** (Fedora, RHEL family) | Enforcing mode is supported with the targeted policy. `cortexd` runs as a normal system service, and the packages restore default file contexts. No CortexOS policy module ships. Please report any AVC denials. |
| **Lockdown** | See above: `confidentiality` turns eBPF off. |
| **Yama, Landlock, BPF LSM** | No conflicts known. |

## Init systems

| Init | Status |
|---|---|
| **systemd ≥ 254** | Fully supported. The unit uses `Delegate=yes` and `DelegateSubgroup=supervisor`. |
| **systemd 245 – 253** | Supported. `cortexd` moves itself into the `supervisor` sub-cgroup at startup, and the installer warns. |
| **systemd < 245** | Unsupported. |
| **OpenRC** | Preview service file in the tarball (`share/cortexos/openrc/cortexd`). Not supported by the installer; tier 3 at best. |
| **runit** | Preview service directory in the tarball (`share/cortexos/runit/cortexd/`). Not supported by the installer; tier 3 at best. |

The daemon binaries need glibc 2.28+. On musl distributions (Alpine, Void musl) only the static CLI
(`cortex`, `cortex-hook-emit`) is published.

## Distributions

Expected tiers for each distribution's **stock** kernel:

| Distribution | Kernel | systemd | Expected tier | Notes |
|---|---|---|---|---|
| Ubuntu 25.04 / 25.10 | 6.14 / 6.17 | 257 | 1 | reference platform |
| Ubuntu 24.04 HWE | 6.11+ | 255 | 1 | |
| Ubuntu 24.04 GA | 6.8 | 255 | 2 | every feature available |
| Ubuntu 22.04 HWE | 6.8 | 249 | 2 | every feature available |
| Ubuntu 22.04 GA | 5.15 | 249 | 3 | install the HWE kernel for eBPF |
| Debian 13 | 6.12 | 257 | 1 | |
| Debian 12 | 6.1 | 252 | 2 | workspaces need a 6.8+ backports kernel |
| Fedora 41 / 42 / 43 | 6.11+ | 256+ | 1 | |
| RHEL / Rocky / Alma 10 | 6.12 | 257 | 1 | |
| RHEL / Rocky / Alma 9 | 5.14 | 252 | 3 | eBPF floor is judged by kernel version |
| RHEL / Rocky / Alma 8 | 4.18 | 239 | 4 | no `openat2`, cgroup v1 by default |
| Arch Linux, openSUSE Tumbleweed | current | current | 1 | |
| openSUSE Leap 15.6 | 6.4 | 254 | 2 | check that cgroup v2 is enabled |
| Amazon Linux 2023 | 6.1 / 6.12 | 252 | 2 / 1 | |
| NixOS | selectable | current | 1 with `linuxPackages_latest` | through the Nix module |
| WSL2 (`systemd=true`) | 6.6 | distribution's | 2 | workspaces need 6.8+ |
| Alpine, Void | any | OpenRC / runit | CLI only | static musl `cortex` + `cortex-hook-emit` |
| Unprivileged containers (Docker, Podman, LXC) | host | — | CLI only | no `CAP_BPF`/`CAP_SYS_ADMIN`; run `cortexd` on the host |

Not supported: 32-bit and big-endian CPUs, kernels without `openat2` (< 5.6), cgroup v1-only hosts, and
SteamOS. Immutable distributions (Fedora Silverblue / Kinoite) have not been tested yet, because creating `/cortex` on a read-only
root needs extra steps.

## Measurements

Measured on the reference machine (Ubuntu 25.04, Linux 6.14, 32 cores, December 2026):

| Measurement | Result |
|---|---|
| Disk writes from an idle daemon over 300 s | **0 bytes** |
| In-RAM telemetry buffer | fixed cap, **RAM / 256** clamped to **16 – 128 MiB** (128 MiB on the 64 GB reference machine, 5.2 MiB in use) |
| eBPF CPU overhead | **0.005 – 0.007 %** |
| Event ingest into the RAM buffer | **1.58 M events/s** |
| Repeated count over one `live_*` table | reported as **0 ms**, that is under 1 ms, for all six tables. A first query after a pause takes longer |

## `cortex doctor --json` reference

`cortex doctor --json` prints one JSON object:

```json
{
  "overall": "ok",
  "daemon_running": true,
  "host": { "...": "kernel, arch, distribution" },
  "checks": [
    { "name": "support_tier", "ok": true, "status": "tier_1",
      "detail": "kernel 6.14.0 (x86_64) on Ubuntu 25.04; init systemd 257; ebpf_expected=true workspaces_expected=true; failed_floors=[]" }
  ]
}
```

When the daemon is running, live facts (`ebpf_v3`, `fuse`, `overlay`, `db`, `api`, `cognition`) are included
too. Each entry in `checks` has `name`, `ok`, `status` and `detail`. The compatibility-related checks:

| `name` | `status` values | What it tells you |
|---|---|---|
| `support_tier` | `tier_1` … `tier_4` | the tier above; `detail` lists every `failed_floors` entry that kept the host from a higher tier |
| `ebpf_prereqs` | `met`, `unmet` | BTF, lockdown, capabilities, and the kernel floor for this architecture |
| `ebpf` | live program state | programs attached and expected, any individually rejected programs with the kernel's reason |
| `kernel_features` | `ok`, `missing: …` | `openat2`, `pidfd_open`, `pidfd_thread`, `so_peerpidfd`, `statx_mnt_id`, `new_mount_api`, `overlay_lowerdir_plus`, `landlock_abi`, `/dev/fuse` |
| `cgroup_delegation` | `supervisor_subgroup`, `unit_cgroup`, `cgroup_v1` | how the daemon's cgroup is delegated |
| `lsm` | lockdown mode | lockdown, active LSMs, container and WSL2 detection |
| `kernel`, `openat2`, `pidfd`, `cgroup_v2`, `overlayfs`, `cortexfs` | `ok` / `degraded` / `error` | individual host and daemon health checks |

Useful one-liners (with `jq`):

```bash
cortex doctor --json | jq -r '.checks[] | select(.name == "support_tier") | .status, .detail'
cortex doctor --json | jq -r '.checks[] | select(.ok | not) | "\(.name): \(.status) \(.detail)"'
```

`cortex daemon status --wait-healthy=60` exits non-zero if the daemon is not healthy within 60 seconds,
which makes it usable in provisioning scripts.
