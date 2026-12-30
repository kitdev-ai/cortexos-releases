# Installing CortexOS

This guide covers every supported way to install, upgrade, roll back and remove CortexOS. Each release
ships the same binaries in several formats. Pick the one that suits your distribution.

- [Before you start](#before-you-start)
- [Option A: the installer script (any systemd distribution)](#option-a-the-installer-script)
- [Option B: native packages](#option-b-native-packages): Ubuntu, Debian, Fedora, RHEL, Rocky, Alma
- [Option C: Arch Linux (AUR)](#option-c-arch-linux-aur)
- [Option D: NixOS](#option-d-nixos)
- [Option E: Alpine, Void and containers (static CLI)](#option-e-alpine-void-and-containers)
- [WSL2](#wsl2)
- [After installing](#after-installing)
- [Upgrading](#upgrading) · [Rolling back](#rolling-back) · [Uninstalling](#uninstalling)

Replace `4.0.0` with the version you are installing. Release assets are listed at
<https://github.com/kitdev-ai/cortexos-releases/releases>.

## Before you start

CortexOS needs:

| Requirement | Why |
|---|---|
| `x86_64` or `arm64` (`aarch64`), 64-bit little-endian | the eBPF ABI and binaries are built for these two |
| Linux **5.6** or later; **6.8+** for workspaces; **6.11+** for tier 1 | `openat2` path jails (5.6), OverlayFS `lowerdir+` (6.8), full eBPF fidelity (6.11) |
| cgroup v2 (unified hierarchy) with `cpu`, `io`, `memory`, `pids` | resource limits for workspaces, and a fail-closed sandbox |
| `/dev/fuse` | the `/cortex` filesystem |
| systemd **245** or later | the `cortexd.service` unit (254+ recommended) |
| glibc **2.28** or later | the daemon binaries (the static musl CLI has no glibc requirement) |
| BTF (`/sys/kernel/btf/vmlinux`) | eBPF. Without it CortexOS runs in `/proc` fallback mode |

See [compatibility.md](compatibility.md) for the full feature matrix. To check a machine first, run the
installer's dry run. It needs no root and changes nothing:

```bash
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh -o install.sh
sh install.sh --dry-run
```

## Option A: the installer script

Works on any x86_64 or arm64 distribution that runs systemd 245+ and glibc 2.28+.

```bash
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh -o install.sh
less install.sh                        # read what you are about to run as root
sudo sh install.sh                     # latest stable release
sudo sh install.sh --version 4.0.0     # or a specific release
```

The installer verifies the signature on `SHA256SUMS` with the first available verifier (`minisign`, `sqv`,
`gpgv`, or `ssh-keygen -Y verify` from OpenSSH 8.1+). If none is installed it stops. Install one first:

| Distribution | Command |
|---|---|
| Ubuntu, Debian | `sudo apt install minisign` (or rely on `ssh-keygen`, which is usually present) |
| Fedora, RHEL, Rocky, Alma | `sudo dnf install minisign` (EPEL on RHEL-likes) or `openssh` |
| Arch | `sudo pacman -S minisign` |

`minisign` is preferred: its signature also binds the release version and channel, so an old signed
release cannot be replayed as the latest one.

**Air-gapped install.** Copy the tarball, `SHA256SUMS` and its `.minisig`/`.sshsig`/`.asc` files to the
machine, then:

```bash
sudo sh install.sh --offline ./cortexos-4.0.0-linux-x86_64.tar.zst
```

**Layout.** Binaries live in `/opt/cortexos/versions/<version>/bin`, with `/opt/cortexos/current` and
`/opt/cortexos/previous` symlinks and links in `/usr/local/bin`. Configuration is in `/etc/cortexos`, state in
`/var/lib/cortexos`, and the service in `/etc/systemd/system/cortexd.service`. CortexFS is mounted at `/cortex`.
The optional agent adds `/etc/systemd/system/cortex-agent.service` (not enabled), its skills in
`/usr/share/cortexos/skills` and the system users `cortex-agent` and `cortex-probe`.

Useful flags: `--dry-run`, `--yes` (non-interactive), `--upgrade`, `--rollback`, `--uninstall`, `--purge`,
`--offline <tarball>`, `--verify-only`, `--live-llm` (enable CPU embeddings for search if Ollama
already runs on `127.0.0.1:11434`). Run `sh install.sh --help` for the full list.

## Option B: native packages

Download the package and the signed checksums, verify them ([verify-release.md](verify-release.md)), then
install with your package manager. Packages install the service but never start it.

### Ubuntu 22.04 / 24.04 / 25.04, Debian 12 / 13

```bash
v=4.0.0; arch=$(dpkg --print-architecture)          # amd64 or arm64
base=https://github.com/kitdev-ai/cortexos-releases/releases/download/v$v
curl -fLO "$base/cortexos_${v}_${arch}.deb"
for s in SHA256SUMS SHA256SUMS.minisig SHA256SUMS.sshsig SHA256SUMS.asc; do curl -fLO "$base/$s"; done
sh install.sh --verify-only --offline "./cortexos_${v}_${arch}.deb"
sudo apt install "./cortexos_${v}_${arch}.deb"
sudo systemctl enable --now cortexd.service
```

Notes:

- **Ubuntu 22.04** ships kernel 5.15 (tier 3: `/proc` fallback). Install the HWE kernel
  (`sudo apt install linux-generic-hwe-22.04`, kernel 6.8) for eBPF and workspaces.
- **Ubuntu 24.04** GA kernel 6.8 has every feature (tier 2). The HWE kernel (6.11+) reaches tier 1.
- **Debian 12** (kernel 6.1, systemd 252) runs eBPF (tier 2). Workspaces need kernel 6.8+, for example from
  `bookworm-backports`.
- **Debian 13** (kernel 6.12) is tier 1.
- AppArmor needs no changes: `cortexd` mounts `/cortex` directly and does not use `fusermount3`. Snap-confined
  applications may be blocked from `/cortex` by their own snap profile.

### Fedora 41+, RHEL / Rocky / Alma 9 and 10

```bash
v=4.0.0; arch=$(uname -m)                             # x86_64 or aarch64
base=https://github.com/kitdev-ai/cortexos-releases/releases/download/v$v
curl -fLO "$base/cortexos-${v}-1.${arch}.rpm"
for s in SHA256SUMS SHA256SUMS.minisig SHA256SUMS.sshsig SHA256SUMS.asc; do curl -fLO "$base/$s"; done
sh install.sh --verify-only --offline "./cortexos-${v}-1.${arch}.rpm"
sudo dnf install "./cortexos-${v}-1.${arch}.rpm"
sudo systemctl enable --now cortexd.service
```

Notes:

- The package ships a `disable` systemd preset, as Fedora policy requires, so it is never started
  automatically.
- **SELinux** stays enforcing. The package restores default file contexts, and `cortexd` runs as a normal
  system service. If you see AVC denials, please open an issue with `ausearch -m avc -ts recent` output.
- **RHEL / Rocky / Alma 9** (kernel 5.14) run in `/proc` fallback mode (tier 3). Version 10 (kernel 6.12) is
  tier 1.

## Option C: Arch Linux (AUR)

The `cortexos-bin` PKGBUILD installs the signed release tarball with pinned SHA-256 sums. Until it is published
to the AUR, build it from the template in this repository:

```bash
git clone https://github.com/kitdev-ai/cortexos-releases.git
cd cortexos-releases/packaging/aur/cortexos-bin
v=4.0.0
sed -e "s/@VERSION@/$v/" PKGBUILD.in > PKGBUILD
# fill the two sha256sums from the release's signed SHA256SUMS:
grep -E "cortexos-$v-linux-(x86_64|aarch64)\.tar\.zst" ../../../SHA256SUMS
$EDITOR PKGBUILD
makepkg -si
sudo systemctl enable --now cortexd.service
```

## Option D: NixOS

`packaging/nix/flake.nix.in` is a flake template with a `packages.cortexos` derivation (the release tarball
plus `autoPatchelfHook`) and a `nixosModules.cortexos` module (service, FUSE, group). Render it with the
release version and sha256 values, add it to your system flake, then:

```nix
{
  imports = [ cortexos.nixosModules.cortexos ];
  services.cortexos.enable = true;
  boot.kernelPackages = pkgs.linuxPackages_latest;   # 6.11+ for tier 1
}
```

The package is marked `unfree`. Allow it with `nixpkgs.config.allowUnfree = true;` or with an
`allowUnfreePredicate` for `cortexos`.

## Option E: Alpine, Void and containers

The daemon needs glibc and systemd today. On musl systems, and inside containers, use the static CLI. It
talks to a `cortexd` on the host (through a bind-mounted `/run/cortexos`) and provides `cortex-hook-emit` for
shell integration:

```bash
v=4.0.0; arch=$(uname -m)
curl -fLO "https://github.com/kitdev-ai/cortexos-releases/releases/download/v$v/cortexos-cli-${v}-linux-${arch}-musl.tar.zst"
# verify it first (verify-release.md), then:
zstd -dc "cortexos-cli-${v}-linux-${arch}-musl.tar.zst" | tar -xf -
sudo install -m 0755 "cortexos-cli-${v}-linux-${arch}-musl/bin/cortex" \
    "cortexos-cli-${v}-linux-${arch}-musl/bin/cortex-hook-emit" /usr/local/bin/
cortex --version
```

The release tarball also contains preview OpenRC (`share/cortexos/openrc/cortexd`) and runit
(`share/cortexos/runit/cortexd/`) service files for the glibc daemon. They are unsupported for now.

## WSL2

1. Enable systemd in `/etc/wsl.conf`:

   ```ini
   [boot]
   systemd=true
   ```

2. Run `wsl --shutdown` from Windows, then start the distribution again.
3. Install with Option A or B. The current WSL2 kernel (6.6) runs eBPF (tier 2). Workspaces need 6.8+.

## After installing

```bash
cortex doctor                          # every check should be ok; note your support tier
sudo usermod -aG cortex "$USER"        # CLI access without sudo, then log in again (or: newgrp cortex)
cortex status
cat /cortex/README.md
```

Dashboard: `http://127.0.0.1:9470/`. `sudo cortex daemon token` shows where the read-only API token is and how
to use it. From another machine, use `ssh -L 9470:127.0.0.1:9470 <host>`.

## The optional agent

`cortex-agent` is installed but not started. It needs a language model that you choose, on this machine or
elsewhere:

```bash
sudoedit /etc/cortexos/agent/agent.toml                 # name the model; readable by root and cortex-agent only
sudo usermod -aG cortex-agent-ipc "$USER"               # lets you use `cortex ask` and `cortex chat`
sudo systemctl enable --now cortex-agent.service
```

The agent works for one user, `owner_uid` under `[agent]` in `/etc/cortexos/config.toml`: its commands and file
reads run as that user. A new installation with `sudo sh install.sh` sets it to you. After an upgrade from 3.2,
or with a package, add it yourself (`id -u` shows your uid) and restart `cortexd`. Until it is set, every tool
that touches the host is refused.

Notifications (Telegram, Slack, ntfy) are configured in `/etc/cortexos/alerts.toml`, which only
root can read. Your own skills go to `/etc/cortexos/agent/skills/`. To switch the agent off again:
`sudo systemctl disable --now cortex-agent.service`; `cortexd` works the same without it.

## Upgrading

| Installed with | Upgrade |
|---|---|
| installer script | `sudo sh install.sh --upgrade` (or `--upgrade --version <v>`) |
| `.deb` | `sudo apt install ./cortexos_<new>_<arch>.deb` |
| `.rpm` | `sudo dnf upgrade ./cortexos-<new>-1.<arch>.rpm` |
| AUR | rebuild the PKGBUILD for the new version |

Before switching versions, the installer backs up the database to `/var/lib/cortexos/backups/` and checks the
copy. If that fails, the upgrade stops and nothing is changed, also with `--yes`. Restarting
`cortexd` stops processes still running inside CortexOS workspaces, so the installer warns you first. Package
upgrades never restart a running daemon. Restart it when convenient: `sudo systemctl restart cortexd`.

Configuration in `/etc/cortexos/` is preserved across upgrades. Pristine defaults are kept next to it in
`/usr/share/cortexos/` (packages) or in the version directory (installer).

Database migrations only move forward: 3.2 cannot read the database of 4.0. To go back, use `--rollback`.

## Rolling back

```bash
sudo sh install.sh --rollback                     # back to the previous installed version
sudo sh install.sh --version 4.0.0 --yes          # or install an explicit older release that reads the same database
```

If the older version cannot read the current database, `--rollback` also restores the backup from before the
upgrade. What CortexOS recorded since then is missing afterwards, so the installer asks first (`--yes` agrees),
and it keeps the newer database next to the restored one as `cortex-v3.db.replaced-<time>`. Without a usable
backup it refuses and changes nothing.

With packages, install the older package file explicitly (`apt install ./<old>.deb`, `dnf downgrade ./<old>.rpm`).

## Uninstalling

| Installed with | Remove, keep data | Remove everything |
|---|---|---|
| installer script | `sudo sh install.sh --uninstall` | `sudo sh install.sh --purge` |
| `.deb` | `sudo apt remove cortexos` | `sudo apt purge cortexos` (also removes `/etc/cortexos`, `/var/lib/cortexos`, `/var/log/cortexos`) |
| `.rpm` | `sudo dnf remove cortexos` | `sudo dnf remove cortexos`, then `sudo rm -rf /etc/cortexos /var/lib/cortexos /var/log/cortexos` |
| AUR | `sudo pacman -R cortexos-bin` | `sudo pacman -Rn cortexos-bin`, then remove `/var/lib/cortexos` |

`--uninstall` stops `cortexd`, unmounts `/cortex`, removes the eBPF pins under `/sys/fs/bpf/cortexos`, the
units, the links and `/opt/cortexos`, and keeps `/etc/cortexos` and `/var/lib/cortexos`. `--purge` also removes
configuration, the memory database, logs and the `cortex` group.

To confirm nothing is left behind:

```bash
grep -c cortexfs /proc/self/mountinfo     # 0
ls /sys/fs/bpf/cortexos 2>/dev/null       # nothing
pgrep -a cortexd                          # nothing
```
