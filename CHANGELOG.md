# Changelog

User-facing changes in each CortexOS release. Verification steps: docs/verify-release.md.

## CortexOS 3.2.1 (preview)

The first public binary release of CortexOS: a local intelligence and reversible-execution layer for Linux
machines and the AI coding agents that run on them. It ships signed, multi-architecture packages for
`x86_64` and `arm64`.

This is a **preview release** under the evaluation and binary distribution license in `LICENSE`. The kernel
eBPF program is open source (`GPL-2.0-only OR BSD-2-Clause`); its source is in `bpf/`.

### Highlights

- **A living knowledge wiki in `/cortex/knowledge/`.** CortexOS compiles what it observes into plain Markdown
  pages, and keeps them up to date: a machine overview, services, and per-project pages (structure, runbook,
  changelog, features, lessons and failures). Start at `cat /cortex/knowledge/INDEX.md`. The same pages are
  served byte for byte by the CLI (`cortex knowledge <path>`), the read-only HTTP API (`/api/v1/docs/...`), the
  MCP server and the dashboard.
- **Agent sessions and handoffs.** Agent sessions are recognised from kernel process lineage, with no SDK or
  wrapper. Each session gets a notebook and a compiled `handoff.md`, so the next agent can pick up where the
  last one stopped: `cat /cortex/agents/self/handoff.md`.
- **Reversible workspaces.** Copy-on-write OverlayFS workspaces with snapshots, diffs, rollback and
  human-confirmed promotion back to your files.
- **Richer machine view.** One-hour and 24-hour series for CPU, memory, pressure, disks and GPUs, plus
  listening ports, services and file locks, all under `/cortex/machine/`. Raw telemetry stays in RAM.
- **Dashboard.** The local read-only dashboard on `http://127.0.0.1:9470/` is embedded in `cortexd` and
  gains a documents drawer and charts.
- **Hybrid search.** Full-text search over episodes, documents and notes, with optional CPU-only local
  embeddings when a local Ollama server is present. Without one, search falls back to full-text instantly.
- **Optional local language models.** When a local OpenAI-compatible server runs on `127.0.0.1:8000`,
  CortexOS can add clearly labelled summaries next to its observed facts. This is off by default. Nothing
  leaves the machine, and every feature works without it.

### Packaging and installation

- Portable binaries for **`x86_64` and `aarch64`**, built against **glibc 2.28** and stripped, with no
  library dependencies beyond the C library.
- Static **musl** builds of `cortex` and `cortex-hook-emit` for Alpine and containers.
- **`.deb`** (Ubuntu, Debian) and **`.rpm`** (Fedora, RHEL, Rocky, Alma) packages for both architectures,
  plus AUR and Nix templates.
- A POSIX **`install.sh`** that checks the host before downloading, verifies the release signature
  (`minisign`, `sqv`, `gpgv` or `ssh-keygen -Y verify`), installs side by side into `/opt/cortexos/versions/`,
  health-checks the new version and rolls back automatically on failure. It also has a new
  `--verify-only` mode that checks a downloaded release without root.

```bash
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh -o install.sh
less install.sh
sudo sh install.sh
```

```bash
sudo apt install ./cortexos_3.2.1_amd64.deb              # Ubuntu / Debian
sudo dnf install ./cortexos-3.2.1-1.x86_64.rpm           # Fedora / RHEL / Rocky / Alma
sudo systemctl enable --now cortexd.service              # packages never start the service on their own
```

### Compatibility

| Tier | Kernel | What you get |
|---|---|---|
| 1 | 6.11+ | everything at full fidelity |
| 2 | eBPF from 5.17 (`x86_64`) / 6.4 (`arm64`); workspaces from 6.8 | eBPF on; programs the kernel rejects are switched off individually |
| 3 | 5.6+ | `/proc` fallback plus the full `/cortex` filesystem, CLI and dashboard |

Requirements: cgroup v2, `/dev/fuse`, systemd 245+, glibc 2.28+. eBPF needs BTF and is off under
`lockdown=confidentiality`. Run `cortex doctor` to see your machine's tier. Full matrix:
`docs/compatibility.md`.

### Known limitations

- The daemon requires systemd. OpenRC and runit service files are included as unsupported previews.
- On musl distributions only the static CLI is available.
- End-to-end testing so far has been on Linux 6.14 (`x86_64`). The tiers for older kernels follow from
  CortexOS's startup feature checks and have not yet been confirmed on every distribution. Please report
  what `cortex doctor` shows on yours.
- Restarting `cortexd` (including during an upgrade) stops processes still running inside workspaces.

### Verifying this release

`SHA256SUMS` covers every asset and is signed three ways: `SHA256SUMS.minisig`, `SHA256SUMS.sshsig` and
`SHA256SUMS.asc`. Verify before installing:

```bash
sh install.sh --verify-only --offline ./cortexos-3.2.1-linux-x86_64.tar.zst
```

Manual steps for `minisign`, `ssh-keygen` and `gpg` are in `docs/verify-release.md`. The checksums for this
release are in the attached `SHA256SUMS`.

Release signing key fingerprints (compare with `SECURITY.md` and `packaging/keys/`):

- minisign key id `F8FE1163C12A7037` (public key `RWQ3cCrBYxH++GSoveZ3a1Fi5KWOEMtECwhodCSepfxtu3buQ+X8Ac6f`)
- OpenSSH `SHA256:FYW4Rxh+byLbtWfObP+nt/V1erJkoMOdPDysG1upD5Q` (ED25519)
- OpenPGP `493A D60F 098D D22C 1DE9  ADF5 A991 F93E 0649 709E`
