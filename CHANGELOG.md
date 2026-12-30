# Changelog

User-facing changes in each CortexOS release. Verification steps: docs/verify-release.md.

## CortexOS 4.0.0 (preview)

CortexOS 4.0.0 adds an optional agent that can look into problems on a Linux machine and propose repairs,
and the parts that keep it under control: a policy check, a test in a sandbox, a human's approval, a rollback
and a kill switch. Everything from 3.2 stays, and `cortexd` works the same without the agent.

This is a **preview release** under the evaluation and binary distribution license in `LICENSE`. The kernel
eBPF program is open source (`GPL-2.0-only OR BSD-2-Clause`); its source is in `bpf/`.

### Highlights

- **`cortex-agent`, an unprivileged agent.** It is a separate process with its own system user and no rights
  on the host. It reaches the machine only through a fixed set of tools that `cortexd` offers and checks. You
  name the model, local or remote. It is installed, but **off until you start it**.
- **Approve, then act.** By default the agent tests a change in a copy-on-write sandbox, shows the result and
  waits. A human approves with `cortex approve` at a real terminal. `cortex agent mode` sets how much the
  agent may do alone, from `observe` to `full_auto`.
- **Rollback.** Changes to files, services and packages are recorded with what is needed to undo them. A
  service that does not come back after a change is rolled back automatically. `cortex rollback` undoes a
  change later.
- **Kill switch.** `cortex agent stop` ends every action of the agent at once.
- **Ask and chat.** `cortex ask` and `cortex chat` answer questions about this machine from what CortexOS
  has observed, with references to the evidence.
- **Fourteen skills.** The agent's instructions are plain Markdown files in `/usr/share/cortexos/skills`.
  Your own go to `/etc/cortexos/agent/skills` and are picked up without a restart.
- **Alerts.** Grouped, rate-limited alerts, including forecasts for disks, memory and certificates that are
  about to run out. They can go to Telegram, Slack or ntfy. All channels are off by default.
- **Live system tables.** `cortex sql` can now query processes, ports, services, mounts and installed
  packages as they are at that moment.
- **Dashboard boards.** Live boards next to the nine existing pages. The dashboard loads nothing from the
  internet, and stays read-only unless you allow control from the web in `config.toml`.
- **Delegation.** `cortex agent delegate` hands a coding task to a coding agent that you have installed, as
  you, inside a workspace.

### Packaging and installation

- Four binaries instead of three: `cortexd`, `cortex`, `cortex-hook-emit` and now `cortex-agent`, for
  **`x86_64` and `aarch64`**, built against **glibc 2.28** with no library dependencies beyond the C library.
- New system users `cortex-agent` and `cortex-probe`, and a group `cortex-agent-ipc`, created on installation.
- New files: `/etc/cortexos/agent/agent.toml` (model provider and key, readable by root and the agent only)
  and `/etc/cortexos/alerts.toml` (notification tokens, readable by root only). Both ship without values.
- Static **musl** builds of `cortex` and `cortex-hook-emit` for Alpine and containers.

```bash
sudo sh install.sh --upgrade                             # installed with install.sh
sudo apt install ./cortexos_4.0.0_amd64.deb              # Ubuntu / Debian
sudo dnf install ./cortexos-4.0.0-1.x86_64.rpm           # Fedora / RHEL / Rocky / Alma
```

To try the agent, see "The optional agent" in `docs/install.md`.

### Upgrading from 3.2

- The database gains new tables on the first start, and 3.2 cannot read it after that. The installer makes a
  backup first and checks it; if that fails, it stops and nothing is changed, also with `--yes`.
- `--rollback` goes back to 3.2 together with that backup. **What CortexOS recorded since the upgrade is then
  missing**, so it asks first (`--yes` agrees). The newer database is kept next to the restored one, as
  `cortex-v3.db.replaced-<time>`. Without a usable backup, `--rollback` refuses and changes nothing.
- With packages, make a copy of `/var/lib/cortexos` yourself while `cortexd` is stopped if you may want to
  go back.
- Your `config.toml` and `policy.toml` are kept. New settings use their defaults until you add them.
- To use the agent, add `owner_uid = <your uid>` under `[agent]` in `config.toml`. Its commands and file reads
  run as that user. Until it is set, every tool that touches the host is refused. A new installation with
  `sudo sh install.sh` sets it for you.
- Restarting `cortexd` stops processes still running inside workspaces.

### Known limitations

- The agent and the daemon need glibc and systemd. On musl distributions only the static CLI is available;
  OpenRC and runit service files are unsupported previews.
- Webhook and Apprise notifications are not implemented yet; setting them up only logs a warning.
- A remote model sees what the agent sends it. Secrets are redacted first, but use a local model if nothing
  may leave the machine.
- End-to-end testing so far has been on Linux 6.14 (`x86_64`). `aarch64` binaries are checked statically but
  have not been run on hardware. Please report what `cortex doctor` shows on yours.

### Verifying this release

`SHA256SUMS` covers every asset and is signed three ways: `SHA256SUMS.minisig`, `SHA256SUMS.sshsig` and
`SHA256SUMS.asc`. Verify before installing:

```bash
sh install.sh --verify-only --offline ./cortexos-4.0.0-linux-x86_64.tar.zst
```

Manual steps for `minisign`, `ssh-keygen` and `gpg` are in `docs/verify-release.md`. The checksums for this
release are in the attached `SHA256SUMS`.

Release signing key fingerprints (compare with `SECURITY.md` and `packaging/keys/`):

- minisign key id `F8FE1163C12A7037` (public key `RWQ3cCrBYxH++GSoveZ3a1Fi5KWOEMtECwhodCSepfxtu3buQ+X8Ac6f`)
- OpenSSH `SHA256:FYW4Rxh+byLbtWfObP+nt/V1erJkoMOdPDysG1upD5Q` (ED25519)
- OpenPGP `493A D60F 098D D22C 1DE9  ADF5 A991 F93E 0649 709E`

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
