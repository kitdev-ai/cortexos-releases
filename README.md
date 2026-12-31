<p align="center">
  <img src="assets/cortexos-hero.png" alt="CortexOS: always-on intelligence and safety for Linux" width="100%">
</p>

<p align="center">
  <a href="docs/compatibility.md"><img src="https://img.shields.io/badge/Linux-x86__64%20%7C%20arm64-38bdf8?style=flat-square&labelColor=0f172a" alt="Linux x86_64 and arm64"></a>
  <a href="#private-by-default"><img src="https://img.shields.io/badge/Local--First-no%20account%2C%20no%20telemetry-10b981?style=flat-square&labelColor=0f172a" alt="Local-first: no account, no telemetry"></a>
  <a href="docs/verify-release.md"><img src="https://img.shields.io/badge/Releases-triple--signed-38bdf8?style=flat-square&labelColor=0f172a" alt="Triple-signed releases"></a>
  <a href="docs/agent.md#how-much-it-may-do-alone"><img src="https://img.shields.io/badge/Human--in--the--Loop-by%20default-f59e0b?style=flat-square&labelColor=0f172a" alt="Human in the loop by default"></a>
</p>

# CortexOS

**Always-on AI awareness, live dashboards, and safe rollback for Linux.** Install once, understand everything on your
machine, and stay in control.

[**Install**](#install-in-one-command) · [See it in action](#see-it-in-action) · [What's new in 4.0.2](CHANGELOG.md) ·
[Get help](docs/troubleshooting.md)

## See It in Action

**Ask anything in plain English, see live ports and services, and test fixes safely.**

<p align="center">
  <img src="assets/cortexos-cli-demo.gif" alt="Terminal demo: asking why nginx restarted, listing open ports, and testing a change in an isolated sandbox" width="100%">
</p>

**A live dashboard on your own machine. By default, nothing changes until you approve it.**

<p align="center">
  <img src="assets/cortexos-dashboard-demo.gif" alt="Dashboard demo: live system load, containers and services, and a proposed fix waiting for approval" width="100%">
</p>

<sub>Illustrations with sample data; the real screens differ in layout. You approve in the terminal, or in the browser once you
[allow it](docs/dashboard.md#signing-in).</sub>

## Why Install CortexOS

- **Stop digging through logs.** Something broke overnight? Ask what happened and get an answer that points to the evidence.
- **Give your coding agents a shared memory.** Claude Code, Codex, OpenCode and others can read one folder, `/cortex`, to learn
  what your machine is running and what the last session left behind.
- **Get an assistant that can't run wild.** It looks into problems and suggests fixes. By default it tests what it can in a
  sandbox and waits for your yes.
- **Undo a change that went wrong.** The assistant's changes to files, services and packages are recorded so that you can roll them back.
- **Keep it on your own hardware.** Use a local model, or bring your own API key. It is your choice.

## What You Get Out of the Box

<p align="center">
  <img src="assets/cortexos-capabilities.png" alt="Ask your machine, a live adaptive dashboard, shared context for AI tools, and changes you try first and approve" width="100%">
</p>

The dashboard, the shared folder and the history work right after installation, without any AI model. The assistant starts when you
[connect a model](docs/agent.md#start-it).

## How It Works for You

<p align="center">
  <img src="assets/cortexos-loop.gif" alt="Your machine, a quiet background brain, ask and browse, then test, approve and undo" width="100%">
</p>

CortexOS runs quietly in the background and remembers what matters. You, and the tools you already use, ask it questions. When
something needs fixing, you decide.

## Install in One Command

```bash
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh | sudo sh
```

**Want to check first?** This verifies the signatures of 4.0.2 without root and installs nothing:

```bash
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh -o install.sh
sh install.sh --verify-only --version 4.0.2
```

Prefer a package? Every [release](https://github.com/kitdev-ai/cortexos-releases/releases) also has `.deb`, `.rpm` and a static CLI for
Alpine and containers: [all options](docs/install.md).

**Then try:**

```bash
sudo usermod -aG cortex "$USER" && newgrp cortex   # use it without sudo
cortex status                                      # how is my machine doing?
cortex ask --offline "which services failed?"      # works without an AI model
cortex dashboard open                              # the live dashboard
```

Changed your mind? With the downloaded `install.sh`, `sudo sh install.sh --uninstall` removes it and keeps your data; `--purge` removes everything.

It works best on a recent Linux, such as Ubuntu 24.04, Debian 13, Fedora 41 or newer. Older systems get fewer features, and
`cortex doctor` tells you what yours supports. See [compatibility](docs/compatibility.md).

## Private by Default

- No account, no cloud service, no telemetry. The dashboard is reachable only from your own machine.
- Nothing leaves your machine unless you connect a remote AI model or a notification channel. Known kinds of secrets are removed
  first; with a local model, your questions stay at home too.
- Each user sees only their own sessions and projects. No AI agent can approve its own changes.

More in the [security policy](SECURITY.md). Found a vulnerability? Please report it privately, as described there.

## Go Deeper

| | |
|---|---|
| [Install, upgrade, roll back](docs/install.md) | [Command line, SQL and `/cortex`](docs/cli.md) |
| [The dashboard](docs/dashboard.md) | [The assistant: models, skills, budgets](docs/agent.md) |
| [Verify a release](docs/verify-release.md) | [Compatibility and measurements](docs/compatibility.md) |
| [Troubleshooting](docs/troubleshooting.md) | [Security policy](SECURITY.md) |

Something not working? Open an [issue](https://github.com/kitdev-ai/cortexos-releases/issues/new/choose).

## License

CortexOS 4.0.2 is a **preview release**. The programs are proprietary and come under the evaluation and binary distribution license in
[`LICENSE`](LICENSE); their source is not public. The part that runs inside the Linux kernel is open source
(`GPL-2.0-only OR BSD-2-Clause`), with its complete source in [`bpf/`](bpf) and a [notice](BPF-SOURCE-NOTICE.md). Third-party components:
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
