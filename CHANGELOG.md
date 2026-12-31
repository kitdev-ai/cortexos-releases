# Changelog

User-facing changes in each CortexOS release. Verification steps: docs/verify-release.md.

## CortexOS 4.0.2 (preview)

**Ask your machine a question and get a useful answer, even while the assistant is busy in the background.** CortexOS 4.0.2 is the release
that makes everyday use smooth: commands and dashboard pages show what is really going on, the assistant has far more room to work, and
going back to an earlier version is safe.

Upgrading takes one command and needs no database migration. These notes cover everything since 4.0.0, including the changes of 4.0.1.

This is a **preview release** under the evaluation and binary distribution license in `LICENSE`. The kernel
eBPF program is open source (`GPL-2.0-only OR BSD-2-Clause`); its source is in `bpf/`.

### Highlights

- **Larger token budgets, with your own share.** On a local model, background work can no longer use up the budget of `cortex ask`
  and `cortex chat`.
- **All 14 skills read live data that exists**, and each has its own limit for one run.
- **`cortex agents list` works again**, and every command that reads has a readable view.
- **A calmer dashboard:** one sign-in card instead of red errors, and `—` instead of a false `0`.
- **Better redaction:** fewer false alarms, and more real secrets hidden.
- **Check a release in one line:** `sh install.sh --verify-only --version 4.0.2`, without root.
- **A rollback restores the matching skills**, so the agent also works after going back.

**If you use a paid model provider, read [the budget section](#live-agent-14-skills-and-token-budgets) before you upgrade.**

### CLI and first run

- `cortex agents list` and `agents show` list the sessions again; 4.0.0 said there were none.
- Readable output for every command that reads, also at 80 columns and in a pipe. `cortex ... | head -1` ends quietly.
- New: `cortex dashboard url`, `status` and `open`; `cortex sql --tables` and `cortex sql --schema <name>`.
- `cortex agent status` shows the last runs, what they cost and why they stopped. Without access it exits with 4 and names the group
  to join.
- A refusal with `HUMAN_REQUIRED` now says why: the terminal was started by an agent. The rule has not changed.
- Three subcommands of `cortex companion` that did nothing and reported success are gone. `cortex companion` itself stays.

### Live agent, 14 skills and token budgets

| Default limits | 4.0.0 | 4.0.2 |
|---|---|---|
| Local model, your questions | shared: 200,000 per hour, 2,000,000 per day | **own pool: 2,500,000 per hour, 15,000,000 per day** |
| Local model, background work | from the same total | **own pool: 2,500,000 per hour, 30,000,000 per day** |
| Paid provider, everything together | 200,000 per hour, 2,000,000 per day | **2,000,000 per hour, 20,000,000 per day**, a hard limit |

- **With a paid provider, the default ceiling is ten times higher, also after an upgrade.** The unchanged budget values of 4.0.0 in your
  `config.toml` count as the new defaults. To set your own hard limit, write other numbers for `hourly_tokens` and `daily_tokens` under
  `[agent.budget]`, for example `300000` and `3000000`. A budget you already changed stays as it is.
- A real `api_key` in `agent.toml` counts as paid, also when the address is on your own machine.
- Every shipped skill has a limit for one run (`max_run_tokens`), and the agent enforces it. A run that is stopped or times out is
  charged for what it used.
- `cortex ask --offline` and `cortex explain --offline` answer from live values without a model.
- Onboarding tries again if it failed with the old skills. Wiki pages that changed while the agent was writing are saved when everything
  they cite is unchanged.
- A short spike of memory pressure is a warning and starts no agent run. Pressure that lasts is an incident.

### `/cortex`, redaction and machine intelligence

- `ls -l` shows sizes for live files, so `[ -s /cortex/agents/self/handoff.md ]` works.
- Names in the dependency map (`topology.json`) and session ids in `session.json` are readable. They were hidden
  by mistake. Values that look like secrets stay hidden there too.
- Fewer false redactions: `find . -user root`, `journalctl -u ssh` and CortexOS's own ids stay readable. `curl -u name:password`,
  `Authorization` headers and other secrets stay hidden, also behind `sudo`, `env` or `sh -c`.
- The public machine pages `environment.md` and `active-incidents.md` no longer name any user's projects, sessions, commands or tests. The
  old text is removed on the first start.
- Stopped containers are listed as stopped, and deleted ones disappear. `schema.sql` covers every migration and the live tables.
- Tables that only an operator may read are not listed for other users.

### Web dashboard and Liquid UI on `:9470`

- One sign-in card. A signed-out tab no longer asks for data it may not see. It sees the id, name, image, state and published ports of a
  container, and nothing else about it.
- Ports show their address, containers their image and ports, and safeguards the state of all six layers.
- Machine shows cores, swap, disk, one-minute pressure, and the memory and start time of services.
- Pages fit a window of 900×800, and all times say that they are UTC.

### Installer, verification and rollback

- `--verify-only --version <v>` downloads a release, checks its signatures and checksums, and deletes it again.
- An installer without release keys stops before its first download.
- Running the installer of the version you already have restores shipped skills that are missing or were changed. Your own skills in
  `/etc/cortexos/agent/skills` are never touched.
- **No database migration** from 4.0.0 or 4.0.1.
- **To go back to 4.0.0, use the installer of 4.0.2:** `sudo sh install.sh --rollback`. It also puts the skills of 4.0.0 back. The
  installer of 4.0.0 leaves the newer skills in place, and the 4.0.0 agent refuses them, so `cortex ask` and `cortex chat` would not work.

### Upgrading

```bash
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh -o install.sh
sudo sh install.sh --upgrade                             # installed with install.sh
sudo apt install ./cortexos_4.0.2_amd64.deb              # Ubuntu / Debian
sudo dnf install ./cortexos-4.0.2-1.x86_64.rpm           # Fedora / RHEL / Rocky / Alma
```

- After a package upgrade, restart the services: `sudo systemctl restart cortexd`, and `cortex-agent` if you use it. This stops
  processes that still run inside workspaces.
- Your `config.toml` is kept. `cortex agent status` shows the token limits in force.
- **Scripts that read `--json`:** no key was removed or renamed. One number changed its meaning: `active_failures` of a project now counts
  only failures that are unresolved. The old number is `failed_signatures_total`.

### Known limitations

- The agent and the daemon need glibc and systemd. On musl distributions only the static CLI is available.
- End-to-end testing so far has been on Linux 6.14 (`x86_64`). The `aarch64` binaries are checked statically but have not been run on
  hardware.
- **A gateway on your own machine that holds a paid key itself** and asks the agent for none looks like a free local model and gets the
  limits of one. Set `hourly_tokens` or `daily_tokens` yourself in that case.
- Some secrets in recorded commands are not recognized: `mysql -pSECRET`, `curl --proxy-user name:password`, `http -a name:password`, and
  a password given alone after `-u` or `-H` to a program that CortexOS does not know. Pass them through the environment or a file.
- A remote model sees what the agent sends it. Secrets are redacted first, but use a local model if nothing may leave the machine.
- Webhook and Apprise notifications are not implemented yet.

### Verifying this release

`SHA256SUMS` covers every asset and is signed with `minisign`, OpenSSH and OpenPGP. The manual steps are in
`docs/verify-release.md`. The release keys have not changed since 4.0.0:

- minisign key id `F8FE1163C12A7037` (public key `RWQ3cCrBYxH++GSoveZ3a1Fi5KWOEMtECwhodCSepfxtu3buQ+X8Ac6f`)
- OpenSSH `SHA256:FYW4Rxh+byLbtWfObP+nt/V1erJkoMOdPDysG1upD5Q` (ED25519)
- OpenPGP `493A D60F 098D D22C 1DE9  ADF5 A991 F93E 0649 709E`

## CortexOS 4.0.1 (preview)

CortexOS 4.0.1 makes 4.0.0 easier to use. It repairs commands and pages that showed the wrong thing or nothing, keeps
the agent answering while background work runs, and hides secrets more precisely. There is no database change and no new
setting you have to make.

This is a **preview release** under the evaluation and binary distribution license in `LICENSE`. The kernel
eBPF program is open source (`GPL-2.0-only OR BSD-2-Clause`); its source is in `bpf/`.

### Command line

- `cortex agents list` and `agents show` list the sessions again; 4.0.0 said there were none.
- Every command that reads has a readable view, also at 80 columns and in a pipe. `cortex ... | head -1` ends quietly.
- New: `cortex dashboard url`, `dashboard status` and `dashboard open`, `cortex sql --tables` and `cortex sql --schema <name>`.
- `cortex companion start`, `stop` and `status` are gone. They did nothing and reported success. `cortex companion` stays.
- `cortex agent status` shows the last runs and why they stopped. Without access it exits with 4 and names the group to join.
- A refusal with `HUMAN_REQUIRED` now says why: the terminal was started by an agent. The rule itself has not changed.

### Agent

- With a model on your own machine, background work can no longer use up the budget of `cortex ask` and `cortex chat`. With
  a paid provider, your hourly and daily limits stay hard limits over everything. A real `api_key` in `agent.toml` counts as
  paid, also when the address is on your own machine.
- A run that is stopped or times out is charged for what it used and is listed with its cost.
- All 14 skills read live data that exists. Onboarding tries again if it failed with the old skills.
- `cortex ask --offline` and `cortex explain --offline` answer from live values without a model.
- Wiki pages that changed while the agent was writing are saved when everything they cite is unchanged.
- A short spike of memory pressure is a warning and starts no agent run. Pressure that lasts is an incident.

### Dashboard

- One calm sign-in card instead of red errors, and `—` instead of a false `0`. A signed-out tab no longer asks for data it may not see.
- Ports show their address, containers their image and ports, and safeguards the state of all six layers.
- Machine shows cores, swap, disk, one-minute pressure, and the memory and start time of services.
- Pages fit a window of 900×800, and all times say that they are UTC.

### Privacy

- The public machine pages `environment.md` and `active-incidents.md` no longer name any user's projects, sessions, commands or
  tests. The old text is removed on the first start.
- Fewer false redactions: `find . -user root`, `journalctl -u ssh` and CortexOS's own ids stay readable. `curl -u name:password`,
  `Authorization` headers and other secrets stay hidden, also behind `sudo`, `env` or `sh -c`.
- A signed-out reader of the dashboard sees the id, name, image, state and published ports of a container and nothing else.
- Tables that only an operator may read are not listed for other users.

### `/cortex`

- `ls -l` shows sizes for live files, so `[ -s /cortex/agents/self/handoff.md ]` works.
- Stopped containers are listed as stopped, and deleted ones disappear.
- `schema.sql` covers every migration and the live tables.

### For scripts that read `--json`

No key was removed or renamed. New keys were added, for example `address`, `port` and `owner` of a port, `cpu_cores` and
`disk_free_bytes` of the machine, and `layers` of the safeguards.

**One number changed its meaning.** `active_failures` of a project counts failures that are still unresolved, the same number as in
the project's `BRIEF.md` and in `/cortex`. The old number, all failures ever seen, is now `failed_signatures_total`.

### Installation

```bash
sudo sh install.sh --upgrade                             # installed with install.sh
sudo apt install ./cortexos_4.0.1_amd64.deb              # Ubuntu / Debian
sudo dnf install ./cortexos-4.0.1-1.x86_64.rpm           # Fedora / RHEL / Rocky / Alma
```

`sh install.sh --verify-only --version 4.0.1` downloads the release, checks its signatures and removes it again. It needs no root.

### Going back to 4.0.0

**Use the installer of 4.0.1:** `sudo sh install.sh --rollback`. It also puts the skills of 4.0.0 back. The installer of 4.0.0 leaves the
new skills in place, and the agent of 4.0.0 refuses them, so `cortex ask` and `cortex chat` would not work. The database can stay
as it is.

### Known limitations

- Those of 4.0.0 still apply: see its release notes.
- **A gateway on your own machine that holds the key of a paid provider** and asks the agent for none looks like a free local model.
  Chat then gets its own limit on top of the background one: up to 300,000 tokens per hour and 3,000,000 per day with the default
  values. Change `hourly_tokens` or `daily_tokens` in `[agent.budget]` to make both hard limits over everything.
- A password or token given alone after `-u` or `-H` (`sometool -u Summer2024!`) stays readable for programs that CortexOS does not
  know, unless it looks random. `name:password` is hidden for every program, and everything after `-u` for `curl`, `wget` and similar.
- `mysql -pSECRET`, `curl --proxy-user name:password` and `http -a name:password` are not recognized as secrets in recorded
  commands. Pass such values through the environment or a file.

### Verifying this release

`SHA256SUMS` covers every asset and is signed with `minisign`, OpenSSH and OpenPGP. The manual steps and the fingerprints of the
release keys, which have not changed since 4.0.0, are in `docs/verify-release.md`.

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
