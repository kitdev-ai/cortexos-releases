# CortexOS

**A local intelligence and reversible-execution layer for Linux machines and the AI coding agents that run
on them.**

CortexOS is a root-native Linux daemon (`cortexd`), a CLI (`cortex`) and an optional, unprivileged agent
(`cortex-agent`). It watches what processes and
coding agents actually do on your machine, keeps the conclusions in a small local SQLite memory, and gives
every agent and every human the same view through one place: a self-updating **`/cortex` knowledge
filesystem**.

- **`/cortex` knowledge filesystem.** A live, per-user POSIX tree: machine state, processes, projects, agent
  sessions and handoff notes, a compiled project wiki (`/cortex/knowledge/`), a timeline, and a read-only SQL
  view of the memory. Any tool that can `cat` a file can use it, with no SDK or plugin.
- **eBPF process and lineage awareness.** BTF/CO-RE eBPF programs record which process tree belongs to
  which agent or shell session, what it executed, which files it touched and how it exited. When eBPF is not
  available, CortexOS falls back to `/proc`, pidfd and inotify, and says so.
- **SQLite causal memory.** Raw events stay in a bounded RAM buffer and never touch disk. Only settled
  conclusions (sessions, episodes, failures, links, documents) are written, and an idle machine causes zero
  disk writes.
- **Reversible OverlayFS workspaces.** Let an agent work in a copy-on-write workspace on top of your
  repository, then snapshot, diff, roll back, or promote the result. Promotion to your real files needs a human.
- **Local read-only web dashboard** on `http://127.0.0.1:9470` (loopback only, `GET`/`HEAD` only), plus a
  stdio MCP server (`cortex mcp`) and a `--json` CLI. All of them read the same data.
- **An optional agent that asks first.** `cortex-agent` answers questions about the machine and proposes
  repairs, using the model you name. It has no rights of its own: `cortexd` checks every action against
  policy, by default tests it and waits for a human's approval, and can roll it back. Off until you start it.
- **Local by default.** No cloud service, no account, no telemetry. Nothing leaves the machine unless you
  configure a remote model or a notification channel yourself.

It works alongside the agents you already use (Claude Code, Codex, OpenCode, Aider, Antigravity and others),
without wrapping or orchestrating them. CortexOS observes and remembers; it never drives an agent.

> **Status: preview release (v4.0.0).** This repository holds the signed binary releases, installer,
> packaging files, documentation, and the open-source eBPF kernel program. The userspace source is not
> public. See [Licensing](#security-privacy-and-licensing).

---

## Install

### One line, with verification

The installer is a single POSIX `sh` script. Read it before running it as root:

```bash
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh -o install.sh
less install.sh
sudo sh install.sh --dry-run     # prints every check, URL and command; changes nothing
sudo sh install.sh
```

Or, if you have already read it:

```bash
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh | sudo sh
```

What the installer does before it changes anything:

1. It checks the host (architecture, glibc, kernel, BTF, cgroup v2, FUSE, systemd, lockdown) and stops with a
   reason if a hard requirement is missing.
2. It downloads `SHA256SUMS` and its detached signatures, then verifies them against the release public key
   embedded in the script. It uses the first verifier it finds: `minisign`, `sqv`, `gpgv`, or
   `ssh-keygen -Y verify` (OpenSSH 8.1 or later). A bad signature stops the install. No verifier also stops it,
   unless you pass `--insecure`, which is not recommended.
3. It checks the tarball's SHA-256 against the signed `SHA256SUMS` and rejects archives with absolute paths,
   `..`, links or device nodes.
4. It installs into `/opt/cortexos/versions/<version>`, smoke-tests the binaries, switches the `current`
   symlink atomically, starts `cortexd`, and waits up to 60 s for it to become healthy. If the new version
   does not come up healthy, it switches back.

To check a release by hand (no root needed), see [docs/verify-release.md](docs/verify-release.md):

```bash
sh install.sh --verify-only --offline ./cortexos-4.0.0-linux-x86_64.tar.zst
```

### Native packages

Every [release](https://github.com/kitdev-ai/cortexos-releases/releases) ships:

| Package | For | Install |
|---|---|---|
| `cortexos_<v>_amd64.deb`, `cortexos_<v>_arm64.deb` | Ubuntu, Debian | `sudo apt install ./cortexos_4.0.0_amd64.deb` |
| `cortexos-<v>-1.x86_64.rpm`, `cortexos-<v>-1.aarch64.rpm` | Fedora, RHEL, Rocky, Alma | `sudo dnf install ./cortexos-4.0.0-1.x86_64.rpm` |
| `cortexos-<v>-linux-x86_64.tar.zst`, `…-aarch64.tar.zst` | any Linux with glibc 2.28 or later | `sudo sh install.sh --offline <tarball>` |
| `cortexos-cli-<v>-linux-<arch>-musl.tar.zst` | Alpine, containers (static `cortex` + `cortex-hook-emit` only) | extract and copy `bin/*` into your `PATH` |
| AUR `cortexos-bin` | Arch Linux | PKGBUILD template in [`packaging/aur/cortexos-bin`](packaging/aur/cortexos-bin) |
| Nix flake | NixOS | flake template and NixOS module in [`packaging/nix`](packaging/nix) |

Packages install the service but **do not start it**. Run `sudo systemctl enable --now cortexd` when you
are ready. Step-by-step instructions for each distribution: [docs/install.md](docs/install.md).

---

## Linux compatibility

CortexOS is a kernel-facing daemon, so it does not claim to run on every Linux system. On each host it probes
what the kernel offers, enables what works, and reports the result as a **support tier** in `cortex doctor`.

| Tier | What you get | Requirements |
|---|---|---|
| **1: full** | All eBPF programs at full fidelity, reversible workspaces, systemd integration | `x86_64` or `arm64`, kernel **6.11+**, BTF, cgroup v2, systemd 245+ |
| **2: eBPF on, partial** | eBPF lineage and activity tracking. Programs the kernel cannot load are switched off individually. Workspaces from kernel 6.8 | eBPF: `x86_64` kernel **5.17+**, `arm64` kernel **6.4+**, plus BTF. Workspaces: kernel **6.8+** |
| **3: fallback** | `/proc` + pidfd + inotify attribution, the full `/cortex` FUSE filesystem, the dashboard and the CLI | kernel 5.6+, cgroup v2, FUSE |
| **4: unsupported** | not supported (`cortex doctor` reports tier 4; the installer stops on the checks it can make) | kernel **< 5.6** (no `openat2`), 32-bit or big-endian CPUs, no cgroup v2, systemd < 245 |

On kernels **6.8 to 6.10**, every feature, workspaces included, is available through kernel-version
fallbacks, and `cortex doctor` reports tier 2. eBPF also turns off (tier 3) when the kernel has **no BTF**
(`/sys/kernel/btf/vmlinux`) or runs with **`lockdown=confidentiality`**. Integrity lockdown, the Secure Boot
default, is fine.

| Distribution | Typical kernel | Expected tier |
|---|---|---|
| Ubuntu 25.04 / 25.10, Ubuntu 24.04 HWE | 6.11 – 6.17 | 1 |
| Ubuntu 24.04 GA | 6.8 | 2 (all features) |
| Ubuntu 22.04 HWE / GA | 6.8 / 5.15 | 2 / 3 |
| Debian 13 / Debian 12 | 6.12 / 6.1 | 1 / 2 |
| Fedora 41+ | 6.11+ | 1 |
| RHEL, Rocky, Alma 10 / 9 | 6.12 / 5.14 | 1 / 3 |
| Arch Linux, openSUSE Tumbleweed | current | 1 |
| WSL2 (with `systemd=true`) | 6.6 | 2 |
| Alpine, Void, containers | any | static CLI and hook only |

The tier rules come from the kernel feature checks CortexOS runs at startup. CortexOS is tested end to end on
Linux 6.14. The distribution column is the expected result for each distribution's stock kernel and has not
yet been confirmed on every one of them. Run `cortex doctor` to see what your machine actually supports.
Details: [docs/compatibility.md](docs/compatibility.md).

---

## 60-second quickstart

```bash
cortex status                          # daemon, agents, incidents, memory and telemetry summary
cortex doctor                          # host capabilities, support tier, health checks (--json for scripts)
ls /cortex                             # the knowledge filesystem
cat /cortex/knowledge/INDEX.md         # the compiled project and machine wiki
cat /cortex/agents/self/handoff.md     # inside an agent session: what the last agent left for you
```

Let your user talk to the daemon without `sudo` (the `cortex` group grants access to the local socket):

```bash
sudo usermod -aG cortex "$USER" && newgrp cortex
```

Open the dashboard:

```bash
sudo cortex daemon token               # prints where the read-only API token lives and how to use it
xdg-open http://127.0.0.1:9470/        # remote machine: ssh -L 9470:127.0.0.1:9470 <host>
```

Try a reversible workspace:

```bash
cortex workspace create try-it --lower ./my-repo
cortex exec --workspace <ws-id> -- make test     # direct execve inside the workspace, never `sh -c`
cortex workspace diff <ws-id>
cortex workspace discard <ws-id>                 # or: promote (a dry run; applying needs you, not an agent)
```

Roll back or remove:

```bash
sudo sh install.sh --rollback          # switch back to the previous installed version
sudo sh install.sh --uninstall         # remove binaries and units; keep /etc/cortexos and /var/lib/cortexos
sudo sh install.sh --purge             # remove everything, including configuration, memory and logs
```

---

## Security, privacy and licensing

- **Local only.** The HTTP API and dashboard bind to `127.0.0.1:9470` and accept only `GET` and `HEAD`. Every
  other method gets `405`. Tenant data needs a bearer token that only root can read. There is no remote
  service and no telemetry.
- **Per-user isolation.** Every read through `/cortex`, the CLI, MCP and HTTP is scoped to the caller's
  kernel-verified uid. A user sees their own sessions, workspaces and processes, never another user's.
- **No agent self-approval.** Applying a workspace promotion or an undo needs a human at a real terminal.
  Agents, MCP and HTTP clients cannot confirm anything.
- **Redaction.** Secrets (API keys, tokens, private keys) are redacted before anything is stored or served.
- **Bounded by design.** The daemon never observes itself, raw events stay in RAM, and write budgets and a
  disk-space floor put it into a read-only safe mode instead of filling your disk.

Licensing:

- The **userspace binaries** (`cortexd`, `cortex`, `cortex-hook-emit`, `cortex-agent`, the embedded dashboard) are proprietary
  and distributed under the evaluation and binary distribution license in [`LICENSE`](LICENSE).
- The **kernel eBPF program** embedded in `cortexd` is open source under `GPL-2.0-only OR BSD-2-Clause` (it
  declares the BPF license `Dual BSD/GPL`). Its complete source is in [`bpf/`](bpf); see
  [`BPF-SOURCE-NOTICE.md`](BPF-SOURCE-NOTICE.md).
- Third-party components: [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

Found a vulnerability? Please report it privately, as described in [SECURITY.md](SECURITY.md).

## Documentation

- [Installation, upgrades, rollback and uninstall](docs/install.md)
- [Verifying a release](docs/verify-release.md)
- [Compatibility and kernel features](docs/compatibility.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Measured, not promised

Measured on the reference machine (Ubuntu 25.04, Linux 6.14, 32 cores, December 2026):

| Measurement | Result |
|---|---|
| Disk writes from an idle daemon over 300 s | **0 bytes** |
| In-RAM telemetry buffer | fixed cap, **RAM / 256** clamped to **16 – 128 MiB** (128 MiB on the 64 GB reference machine, 5.2 MiB in use) |
| eBPF CPU overhead | **0.005 – 0.007 %** |
| Event ingest into the RAM buffer | **1.58 M events/s** |

## Getting help

Open an [issue](https://github.com/kitdev-ai/cortexos-releases/issues/new/choose). The bug form asks for
`cortex doctor --json`, `uname -r` and your distribution, which is usually enough to reproduce a problem.
