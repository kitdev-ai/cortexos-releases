# Security policy

CortexOS runs as root and talks to the kernel, so we take security reports seriously and handle them
privately.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub's private vulnerability reporting:
<https://github.com/kitdev-ai/cortexos-releases/security/advisories/new>

Please include:

- the CortexOS version (`cortex --version`) and how you installed it (installer script, `.deb`, `.rpm`, AUR,
  Nix);
- `uname -r`, your distribution, and `cortex doctor --json` (check it for anything you consider private
  first);
- what an attacker needs (local user, agent process inside a workspace, network access to loopback, …) and
  what they gain;
- steps to reproduce, or a proof of concept.

What to expect:

| Step | Target |
|---|---|
| Acknowledgement | within 3 working days |
| First assessment (severity, affected versions) | within 10 working days |
| Fix or mitigation for critical / high issues | as fast as possible, normally within 30 days |
| Public advisory | after a fixed release is available, crediting you unless you prefer otherwise |

We ask that you give us a reasonable chance to ship a fix before disclosing publicly. We will not take legal
action against good-faith research that follows this policy, avoids privacy violations and data destruction,
and only tests systems you own or are authorized to test.

## Supported versions

During the preview, only the **latest release** receives security fixes. Upgrade with
`sudo sh install.sh --upgrade` or your package manager.

## In scope

- privilege escalation from a local user or an agent process to root, or to another user's data, through
  `cortexd`, `/cortex`, the local sockets, the HTTP API, the MCP server or the CLI;
- escapes from a CortexOS workspace, or writes to host files that bypass the human-confirmed promotion;
- an agent confirming its own privileged action (a promotion or undo applied without a human at a terminal);
- secrets that survive redaction into the database, `/cortex`, API responses or logs;
- cross-user (tenant) data leaks on a multi-user machine;
- signature-verification bypasses in `install.sh` or the release process;
- denial of service that makes `cortexd` write unbounded data to disk or exhaust memory.

Out of scope: issues that require root (or `CAP_SYS_ADMIN`) to begin with; attacks by the local
administrator; vulnerabilities in third-party software you configured CortexOS to talk to (for example a
local language-model server); missing hardening that has no demonstrated impact.

## Security architecture overview

- **Local only.** The HTTP API and dashboard listen on `127.0.0.1:9470` and by default accept only `GET`
  and `HEAD` (any other method gets HTTP 405). Tenant routes need a bearer token stored in a root-only file, or a
  browser session that a person opened with `cortex dashboard login`. Control and chat from the browser are two
  settings, both off by default. There is no remote service, no account and no telemetry.
- **Kernel-verified identity.** Every caller is identified by the kernel: socket peer credentials and pidfds
  for the local sockets, the FUSE request for `/cortex`, the token for HTTP. Identity is never taken from
  parameters, environment variables or claimed roles.
- **Tenant isolation.** A non-root user sees only their own sessions, processes, workspaces and query
  results, on every interface, `/cortex` included. SQL queries run read-only over per-user views.
- **Default-deny policy.** Every action is evaluated against a default-deny policy. A missing or corrupt
  policy denies everything.
- **No agent self-confirmation.** Applying a workspace promotion or an undo requires a human at a real
  terminal who types a one-time nonce. A process the kernel identifies as an agent or its descendant
  cannot confirm, even when running as root; it gets `HUMAN_REQUIRED`. MCP clients and bearer tokens can never confirm.
  If you allow control from the web, a signed-in person can approve low-risk and medium-risk repairs there; high-risk ones need
  a terminal.
- **The optional agent is confined.** `cortex-agent` runs as its own system user and has no rights on the host. It
  can only ask `cortexd` for a fixed set of actions. Each is checked against policy and the autonomy mode (`ask` by
  default), runs in its own mount namespace and cgroup with reduced capabilities, seccomp and Landlock, and is recorded
  with what is needed to undo it. The configuration, database and programs of CortexOS are out of its reach in
  every mode. `cortex agent stop` ends everything it runs.
- **Limits of that confinement.** In mode `full_auto`, and for high-risk commands a person approved, a command can change
  almost anything outside CortexOS itself and could take over the machine indirectly. Use `full_auto` only where you accept that.
- **Safe execution.** Commands run with a direct `execve` (never through `sh -c`), in a cleared environment,
  with paths resolved under `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`. Changes are written to user files
  by a helper that drops to the file owner's uid with no capabilities.
- **Redaction.** A value-aware secret redactor scrubs API keys, tokens and private keys when data is
  collected, and again before anything is stored or served.
- **Tamper-evident audit.** Privileged actions are recorded in a hash-chained, append-only audit log
  before they happen. If the audit write fails, the action fails. `cortex daemon audit --verify` checks the
  chain.
- **Bounded resource use.** The daemon never observes itself, raw events stay in a fixed-size RAM buffer (16 to 128 MiB, sized from installed memory),
  and write budgets plus a disk-space floor switch it to a read-only safe mode rather than filling your disk.
- **No language model on any critical path.** `cortexd` calls no chat model. Text written by the agent is stored
  in separate, clearly labelled sections. Everything except the agent itself works with it switched off.
- **A remote model sees what the agent sends it.** Secrets are redacted first, but use a local model if nothing may
  leave the machine.

## Release signing

Releases are signed with the CortexOS release signing keys in three formats (minisign, OpenSSH,
OpenPGP); every release carries all three signatures over `SHA256SUMS`. The public keys are in [`packaging/keys/`](packaging/keys) and embedded in `install.sh`. How to verify:
[docs/verify-release.md](docs/verify-release.md).

| Key | Fingerprint |
|---|---|
| minisign key id | `F8FE1163C12A7037` (public key `RWQ3cCrBYxH++GSoveZ3a1Fi5KWOEMtECwhodCSepfxtu3buQ+X8Ac6f`) |
| OpenSSH (`SHA256:`) | `SHA256:FYW4Rxh+byLbtWfObP+nt/V1erJkoMOdPDysG1upD5Q` (ED25519) |
| OpenPGP fingerprint | `493A D60F 098D D22C 1DE9  ADF5 A991 F93E 0649 709E` (Ed25519, `Kitdev AI Release Signing <kitdev-ai@users.noreply.github.com>`) |

If any of these ever changes outside a documented rotation, do not install. Report it as described above.
