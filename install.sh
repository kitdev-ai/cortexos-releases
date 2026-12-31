#!/bin/sh
# CortexOS standalone installer (the "curl | sh" path).
#
#   curl --proto '=https' --tlsv1.2 -sSfL \
#     https://github.com/kitdev-ai/cortexos-releases/releases/latest/download/install.sh -o install.sh
#   less install.sh                 # read it first
#   sudo sh install.sh              # or: sudo sh install.sh --dry-run
#
#   The same script is published at the root of the public repository:
#     https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh
#   Verify a downloaded release without installing anything (no root needed):
#     sh install.sh --verify-only --version <version>      # downloads to a temporary directory
#     sh install.sh --verify-only --offline ./cortexos-<version>-linux-<arch>.tar.zst
#
# What it does (systemd hosts only):
#   * detects the host's capabilities before downloading anything and fails early with a reason;
#   * downloads SHA256SUMS and its detached signatures, verifies them with the first available
#     Ed25519 verifier (minisign, sqv, gpgv, ssh-keygen -Y), then checks the release tarball
#     against SHA256SUMS;
#   * extracts the tarball into /opt/cortexos/versions/<version>, smoke-tests it and switches the
#     /opt/cortexos/current symlink atomically (the old target becomes /opt/cortexos/previous);
#   * links /usr/local/bin/{cortexd,cortex,cortex-hook-emit,cortex-agent}, installs the groups `cortex`
#     and `cortex-agent-ipc`, the users `cortex-agent` and `cortex-probe`, the state directories,
#     /etc/cortexos/{config.toml,policy.toml,alerts.toml,agent/agent.toml} (only when absent), the
#     agent's skills in /usr/share/cortexos/skills and the cortexd.service / cortex-agent.service /
#     cortexos.slice units in /etc/systemd/system (cortex-agent is never enabled or started);
#   * starts or restarts cortexd and waits up to 60 s for it to become healthy; on failure it
#     switches back to the previous version (and restores the database backup it took).
#
# Design notes:
#   * Strict POSIX sh (dash, busybox ash, bash --posix). `local` is used for function scoping; it
#     is not in POSIX but every shell this installer targets supports it.
#   * Everything below is function definitions; the only top-level command is the last line,
#     `main "$@"`, so a truncated download cannot execute a partial script.
#   * Every host mutation goes through run() (or write_file()), so --dry-run prints the plan and
#     changes nothing. A dry run never downloads: it prints the URLs it would fetch.
#   * Downloaded content is never executed or eval'ed. The only downloaded program that runs is
#     the verified cortexd/cortex binary (smoke test, backup, health check).
#   * The embedded release keys below are placeholders until the release pipeline replaces them.
#     A placeholder key never verifies anything: verification fails closed.
#   * Version resolution (stable channel, no --version): SHA256SUMS is fetched from
#     <repo>/releases/latest/download/, verified, and the version is read from the one
#     cortexos-<version>-linux-<arch>.tar.zst line it lists. The tarball is then fetched from the
#     versioned URL <repo>/releases/download/v<version>/, so a release published in between cannot
#     mix files. GitHub's "latest" never points at a pre-release, so --channel canary requires
#     --version.
#
# shellcheck disable=SC3043
# (SC3043: `local` is not POSIX; dash, busybox ash, bash, ksh and zsh all support it.)

set -eu

# ---------------------------------------------------------------------------------------------
# Constants and embedded keys
# ---------------------------------------------------------------------------------------------

init_globals() {
    REPO="https://github.com/kitdev-ai/cortexos-releases"
    PREFIX_OPT="/opt/cortexos"
    VERSIONS_DIR="/opt/cortexos/versions"
    CURRENT_LINK="/opt/cortexos/current"
    PREVIOUS_LINK="/opt/cortexos/previous"
    DEFAULT_BINDIR="/usr/local/bin"
    FALLBACK_BINDIR="/opt/cortexos/bin"
    CONFIG_DIR="/etc/cortexos"
    CONFIG_FILE="/etc/cortexos/config.toml"
    POLICY_FILE="/etc/cortexos/policy.toml"
    ALERTS_FILE="/etc/cortexos/alerts.toml"
    AGENT_CONFIG_DIR="/etc/cortexos/agent"
    AGENT_FILE="/etc/cortexos/agent/agent.toml"
    AGENT_STATE_DIR="/var/lib/cortex-agent"
    SKILLS_DIR="/usr/share/cortexos/skills"
    AGENT_USER="cortex-agent"
    AGENT_IPC_GROUP="cortex-agent-ipc"
    PROBE_USER="cortex-probe"
    UNIT_DIR="/etc/systemd/system"
    STATE_DIR="/var/lib/cortexos"
    BACKUP_DIR="/var/lib/cortexos/backups"
    DB_FILE="/var/lib/cortexos/cortex-v3.db"
    LOG_DIR="/var/log/cortexos"
    RUNTIME_DIR="/run/cortexos"
    CONTROL_SOCKET="/run/cortexos/control.sock"
    MOUNTPOINT="/cortex"
    BPF_PIN_ROOT="/sys/fs/bpf/cortexos"
    SYSUSERS_DEST="/etc/sysusers.d/cortexos.conf"
    TMPFILES_DEST="/etc/tmpfiles.d/cortexos.conf"
    CORTEX_GROUP="cortex"
    HEALTH_URL="http://127.0.0.1:9470/api/v1/health"
    BINARIES="cortexd cortex cortex-hook-emit cortex-agent"
    SIGN_NAMESPACE="cortexos-release"
    MIN_GLIBC="2.28"
    MIN_SYSTEMD=245
    # DelegateSubgroup= (systemd >= 254) starts cortexd in <unit>/supervisor; on 245-253 cortexd moves
    # itself there at startup (Delegate=yes is honoured, the unknown key is ignored).
    SUBGROUP_SYSTEMD=254
    WARN_KERNEL="6.8"
    OLD_KERNEL="5.15"

    # Release public keys. These are PLACEHOLDERS until the release pipeline embeds the offline
    # Ed25519 release key. A placeholder is detected and verification fails closed.
    # minisign public key (base64, the second line of a minisign .pub file).
    MINISIGN_PUBKEY="RWQ3cCrBYxH++GSoveZ3a1Fi5KWOEMtECwhodCSepfxtu3buQ+X8Ac6f"
    # OpenSSH public key ("ssh-ed25519 AAAA..."), used with ssh-keygen -Y verify.
    SSH_PUBKEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMXR0kHfhSSI6LyBvhgFHAAMAMzQK+cP9fh17A+BAAf"

    # Options
    DRY_RUN=0
    YES=0
    MODE="install"
    UPGRADE=0
    ROLLBACK=0
    PURGE=0
    LIVE_LLM=0
    INSECURE=0
    KEYS_DIR=""
    VERIFY_ONLY=0
    OPENPGP_KEY_FILE=""
    VERSION=""
    VERSION_EXPLICIT=0
    CHANNEL="stable"
    CHANNEL_EXPLICIT=0
    OFFLINE_TARBALL=""
    SUMS_FILE=""
    PKG_REPO=""

    # Detected state
    ARCH=""
    BINDIR="$DEFAULT_BINDIR"
    PREFLIGHT_FAILED=0
    FETCHER=""
    WORKDIR=""
    STAGING=""
    VERIFIED_BY=""
    TRUSTED_VERSION=""
    TRUSTED_CHANNEL=""
    BACKUP_TAKEN=""
    OLD_CURRENT_TARGET=""
    OLD_PREVIOUS_TARGET=""
    DB_ASIDE=""
}

# Armored OpenPGP public key for sqv / gpgv. PLACEHOLDER until the release pipeline embeds it.
# --keys-dir replaces the embedded keys entirely: its cortexos-release.asc (or nothing) is used.
openpgp_pubkey_armored() {
    if [ -n "$KEYS_DIR" ]; then
        if [ -n "$OPENPGP_KEY_FILE" ]; then
            cat -- "$OPENPGP_KEY_FILE"
        fi
        return 0
    fi
    cat <<'EOF'
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEazId9BYJKwYBBAHaRw8BAQdAL3EQdyY+A0B6xRP8aY4EUOPMI/lfnbPFOEjH
9V/rMVq0PktpdGRldiBBSSBSZWxlYXNlIFNpZ25pbmcgPGtpdGRldi1haUB1c2Vy
cy5ub3JlcGx5LmdpdGh1Yi5jb20+iJMEExYKADsWIQRJOtYPCY3SLB3prfWpkfk+
BklwngUCazId9AIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRCpkfk+
Bklwnlp+AP0URXKTQ9BR4IlAVf47XCZT3ufCrkXDVze6JGxZzM4J3wEAjhB+RQKE
kFYJ+P8WSlQ7sm5TfH97LRW7tb59xU2Ybw8=
=RF58
-----END PGP PUBLIC KEY BLOCK-----
EOF
}

# ---------------------------------------------------------------------------------------------
# Output and mutation helpers
# ---------------------------------------------------------------------------------------------

log() { printf '[cortexos-install] %s\n' "$*"; }
warn() { printf '[cortexos-install] WARNING: %s\n' "$*" >&2; }
die() {
    printf '[cortexos-install] ERROR: %s\n' "$*" >&2
    exit 1
}
section() { printf '\n[cortexos-install] === %s ===\n' "$*"; }

# Shell-quote one word for display.
shq() {
    case "$1" in
        '' | *[!A-Za-z0-9_./:=@%+,-]*)
            printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
            ;;
        *) printf '%s' "$1" ;;
    esac
}

# Every host mutation goes through run(): --dry-run prints the command instead.
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run]'
        for _a in "$@"; do
            printf ' %s' "$(shq "$_a")"
        done
        printf '\n'
        return 0
    fi
    "$@"
}

# write_file <dest> <mode>: stdin -> dest, atomically (temp file in the same dir + mv).
write_file() {
    local dest="$1" mode="$2" tmp
    if [ "$DRY_RUN" -eq 1 ]; then
        cat >/dev/null
        printf '[dry-run] write %s (mode %s, root:root)\n' "$(shq "$dest")" "$mode"
        return 0
    fi
    tmp="${dest}.cortexos-tmp.$$"
    (umask 077 && cat >"$tmp") || {
        rm -f -- "$tmp"
        die "could not write $tmp"
    }
    chmod "$mode" "$tmp"
    chown root:root "$tmp" 2>/dev/null || true
    mv -f -- "$tmp" "$dest"
}

have() { command -v "$1" >/dev/null 2>&1; }

cleanup() {
    if [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
        rm -rf -- "$WORKDIR"
    fi
    if [ -n "$STAGING" ] && [ -d "$STAGING" ]; then
        rm -rf -- "$STAGING"
    fi
}

# confirm <question>: --yes answers yes; otherwise ask on /dev/tty (never stdin: under
# `curl | sh` stdin is the script itself).
confirm() {
    local ans=""
    if [ "$YES" -eq 1 ]; then
        log "$1 -> yes (--yes)"
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] would ask on /dev/tty: %s [y/N]\n' "$1"
        return 0
    fi
    if ! (: </dev/tty) 2>/dev/null; then
        die "$1 -- no terminal to ask on; re-run with --yes to answer yes non-interactively"
    fi
    printf '%s [y/N] ' "$1" >/dev/tty
    read -r ans </dev/tty || ans=""
    case "$ans" in
        y | Y | yes | YES | Yes) return 0 ;;
        *) return 1 ;;
    esac
}

# ---------------------------------------------------------------------------------------------
# Usage and argument parsing
# ---------------------------------------------------------------------------------------------

usage() {
    cat <<EOF
CortexOS installer (systemd hosts, x86_64 / aarch64, glibc >= ${MIN_GLIBC})

Usage:
  sudo sh install.sh [OPTIONS]

Install / upgrade:
  --version <v>               Install release <v> (default: latest stable release)
  --channel stable|canary     Release channel (default: stable; canary requires --version)
  --upgrade                   Upgrade an existing installation (required when one exists)
  --offline <tarball>         Install from a local cortexos-<v>-linux-<arch>.tar.zst. SHA256SUMS
                              and its signature(s) must sit next to it, or use --sums
  --sums <file>               SHA256SUMS for --offline (signatures are read next to this file)
  --live-llm                  Enable CPU Ollama embeddings ([cognitive] enabled = true) in a fresh
                              config. Detection is a read-only GET to 127.0.0.1:11434 (2 s
                              timeout); nothing is started or pulled
  --yes                       Non-interactive: answer yes to every question
  --dry-run                   Print every check, URL and command; change nothing, download nothing

Other modes:
  --rollback                  Switch back to the previous installed version (its programs,
                              units and skills) and restart. Use the installer of the version
                              you are leaving.
                              With --version <v> --yes: install an older release explicitly
  --uninstall                 Stop cortexd, recover mounts, remove units, links and /opt/cortexos.
                              Keeps /etc/cortexos and /var/lib/cortexos
  --purge                     --uninstall, plus remove /etc/cortexos, /var/lib/cortexos,
                              /var/log/cortexos and the '${CORTEX_GROUP}' group
  --repo apt|rpm|apk          Print package-manager installation instructions instead

Verification:
  --verify-only               Download the release for this machine (--version <v>, default:
                              latest stable) to a private temporary directory, verify the
                              signatures on SHA256SUMS, the tarball's SHA-256 and its layout,
                              delete it and exit. All three signature files must be there, and
                              each one that an installed tool can check must be good.
                              With --offline <file>: verify a local release asset instead
                              (.tar.zst, .deb, .rpm), and download nothing.
                              Needs no root and installs nothing
  --keys-dir <dir>            Trust the public keys in <dir> (cortexos-release.pub,
                              cortexos-release.ssh.pub, cortexos-release.asc) instead of the
                              keys embedded in this script

Dangerous:
  --insecure-skip-signature   Skip the release signature check (SHA256SUMS is still compared,
  (alias: --insecure)         but nothing proves it came from the CortexOS release key)

  -h, --help                  Show this help

Layout: /opt/cortexos/versions/<v>, /opt/cortexos/{current,previous}, /usr/local/bin links,
/etc/cortexos, /var/lib/cortexos, /etc/systemd/system/cortexd.service, CortexFS at /cortex.
Releases: ${REPO}/releases
EOF
}

need_arg() {
    if [ "$2" -lt 2 ]; then
        die "$1 requires an argument (use --help)"
    fi
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version)
                need_arg "$1" "$#"
                VERSION="$2"
                VERSION_EXPLICIT=1
                shift 2
                ;;
            --version=*)
                VERSION="${1#--version=}"
                VERSION_EXPLICIT=1
                shift
                ;;
            --channel)
                need_arg "$1" "$#"
                CHANNEL="$2"
                CHANNEL_EXPLICIT=1
                shift 2
                ;;
            --channel=*)
                CHANNEL="${1#--channel=}"
                CHANNEL_EXPLICIT=1
                shift
                ;;
            --offline)
                need_arg "$1" "$#"
                OFFLINE_TARBALL="$2"
                shift 2
                ;;
            --offline=*)
                OFFLINE_TARBALL="${1#--offline=}"
                shift
                ;;
            --sums)
                need_arg "$1" "$#"
                SUMS_FILE="$2"
                shift 2
                ;;
            --sums=*)
                SUMS_FILE="${1#--sums=}"
                shift
                ;;
            --repo)
                need_arg "$1" "$#"
                PKG_REPO="$2"
                MODE="repo"
                shift 2
                ;;
            --repo=*)
                PKG_REPO="${1#--repo=}"
                MODE="repo"
                shift
                ;;
            --upgrade) UPGRADE=1; shift ;;
            --rollback) ROLLBACK=1; shift ;;
            --uninstall) MODE="uninstall"; shift ;;
            --purge) MODE="uninstall"; PURGE=1; shift ;;
            --live-llm) LIVE_LLM=1; shift ;;
            --insecure-skip-signature | --insecure) INSECURE=1; shift ;;
            --keys-dir)
                need_arg "$1" "$#"
                KEYS_DIR="$2"
                shift 2
                ;;
            --keys-dir=*)
                KEYS_DIR="${1#--keys-dir=}"
                [ -n "$KEYS_DIR" ] || die "--keys-dir= needs a directory"
                shift
                ;;
            --verify-only) VERIFY_ONLY=1; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            --yes | -y) YES=1; shift ;;
            -h | --help) usage; exit 0 ;;
            *) die "unknown option: $1 (use --help)" ;;
        esac
    done

    VERSION="${VERSION#v}"
    if [ -n "$VERSION" ] && ! valid_version "$VERSION"; then
        die "invalid --version '$VERSION' (expected MAJOR.MINOR.PATCH[-PRERELEASE])"
    fi
    case "$CHANNEL" in
        stable | canary) ;;
        *) die "invalid --channel '$CHANNEL' (stable or canary)" ;;
    esac
    if [ "$ROLLBACK" -eq 1 ] && [ "$MODE" = "install" ] && [ -z "$VERSION" ]; then
        MODE="rollback"
    fi
    if [ -n "$SUMS_FILE" ] && [ -z "$OFFLINE_TARBALL" ]; then
        die "--sums is only used with --offline"
    fi
    if [ "$VERIFY_ONLY" -eq 1 ]; then
        [ "$MODE" = "install" ] ||
            die "--verify-only cannot be combined with --uninstall, --purge, --rollback or --repo"
        MODE="verify"
        if [ "$CHANNEL" = "canary" ] && [ -z "$VERSION" ] && [ -z "$OFFLINE_TARBALL" ]; then
            die "--channel canary requires --version <v> (GitHub's latest-release link never points at a pre-release)"
        fi
        [ "$DRY_RUN" -eq 0 ] || die "--verify-only changes nothing already; do not combine it with --dry-run"
        if [ "$UPGRADE" -eq 1 ] || [ "$ROLLBACK" -eq 1 ]; then
            die "--verify-only cannot be combined with --upgrade or --rollback"
        fi
        # A verification that skips the signature proves nothing; never report it as a pass.
        [ "$INSECURE" -eq 0 ] || die "--verify-only cannot be combined with --insecure (it would verify nothing)"
    fi
    if [ "$MODE" = "repo" ]; then
        case "$PKG_REPO" in
            apt | rpm | apk) ;;
            *) die "invalid --repo '$PKG_REPO' (apt, rpm or apk)" ;;
        esac
    fi
}

valid_version() {
    printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$'
}

# ver_cmp <a> <b>: prints -1, 0 or 1 (semantic-versioning precedence; build metadata ignored).
ver_cmp() {
    awk -v a="$1" -v b="$2" '
        function idcmp(x, y,   xn, yn) {
            xn = (x ~ /^[0-9]+$/); yn = (y ~ /^[0-9]+$/)
            if (xn && yn) { x += 0; y += 0; return (x < y) ? -1 : ((x > y) ? 1 : 0) }
            if (xn) return -1
            if (yn) return 1
            return (x < y) ? -1 : ((x > y) ? 1 : 0)
        }
        function split_ver(v, parts,   i) {
            sub(/\+.*/, "", v)
            i = index(v, "-")
            if (i) { parts["core"] = substr(v, 1, i - 1); parts["pre"] = substr(v, i + 1) }
            else { parts["core"] = v; parts["pre"] = "" }
        }
        BEGIN {
            split_ver(a, A); split_ver(b, B)
            na = split(A["core"], X, "."); nb = split(B["core"], Y, ".")
            for (i = 1; i <= 3; i++) {
                x = (i <= na) ? X[i] + 0 : 0; y = (i <= nb) ? Y[i] + 0 : 0
                if (x < y) { print -1; exit } if (x > y) { print 1; exit }
            }
            if (A["pre"] == "" && B["pre"] == "") { print 0; exit }
            if (A["pre"] == "") { print 1; exit }
            if (B["pre"] == "") { print -1; exit }
            pa = split(A["pre"], P, "."); pb = split(B["pre"], Q, ".")
            for (i = 1; i <= pa && i <= pb; i++) {
                c = idcmp(P[i], Q[i]); if (c != 0) { print c; exit }
            }
            print (pa < pb) ? -1 : ((pa > pb) ? 1 : 0)
        }'
}

ver_lt() { [ "$(ver_cmp "$1" "$2")" = "-1" ]; }

# ---------------------------------------------------------------------------------------------
# Capability detection (no downloads, no mutations)
# ---------------------------------------------------------------------------------------------

row() {
    # row <status> <check> <detail>
    printf '  %-5s %-22s %s\n' "$1" "$2" "$3"
    if [ "$1" = "FAIL" ]; then
        PREFLIGHT_FAILED=1
    fi
}

cortexfs_mounted() {
    awk -v mp="$MOUNTPOINT" '
        $5 == mp { for (i = 6; i <= NF; i++) if ($i == "-") { if ($(i + 1) ~ /^fuse/) f = 1; break } }
        END { exit f ? 0 : 1 }' /proc/self/mountinfo 2>/dev/null
}

# True when anything is mounted at $1 or below it (never stat the path itself).
mounts_under() {
    awk -v p="$1" '$5 == p || index($5, p "/") == 1 { f = 1 } END { exit f ? 0 : 1 }' /proc/self/mountinfo 2>/dev/null
}

# rm -rf that refuses to descend into anything mounted below the target.
safe_rm_rf() {
    if mounts_under "$1"; then
        warn "something is still mounted at or below $1; not deleting it"
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        run rm -rf -- "$1"
    elif rm --help 2>&1 | grep -q -- '--one-file-system'; then
        rm -rf --one-file-system -- "$1"
    else
        rm -rf -- "$1"
    fi
}

is_mountpoint() {
    awk -v mp="$1" '$5 == mp { f = 1 } END { exit f ? 0 : 1 }' /proc/self/mountinfo 2>/dev/null
}

detect_arch() {
    local m
    m="$(uname -m)"
    case "$m" in
        x86_64 | amd64) ARCH="x86_64"; row ok arch "$m -> x86_64" ;;
        aarch64 | arm64) ARCH="aarch64"; row ok arch "$m -> aarch64" ;;
        *) ARCH="$m"; row FAIL arch "$m is not supported (x86_64 and aarch64 only)" ;;
    esac
}

detect_libc() {
    local glibc="" musl=0 f
    glibc="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{ print $2 }' || true)"
    for f in /lib/ld-musl-*; do
        [ -e "$f" ] && musl=1
    done
    if [ "$musl" -eq 0 ] && have ldd && ldd --version 2>&1 | grep -qi musl; then
        musl=1
    fi
    if [ -n "$glibc" ]; then
        if ver_lt "$glibc" "$MIN_GLIBC"; then
            row FAIL libc "glibc $glibc < $MIN_GLIBC (cortexd needs glibc >= $MIN_GLIBC)"
        else
            row ok libc "glibc $glibc >= $MIN_GLIBC"
        fi
    elif [ "$musl" -eq 1 ]; then
        row FAIL libc "musl: cortexd needs glibc >= $MIN_GLIBC. Only the CLI is published for musl (cortexos-cli-<v>-linux-$ARCH-musl.tar.zst; no daemon)"
    else
        row warn libc "could not determine the C library; the post-extract smoke test will decide"
    fi
}

detect_kernel() {
    local rel mm
    rel="$(uname -r)"
    mm="$(printf '%s\n' "$rel" | sed -n 's/^\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1.\2/p')"
    if [ -z "$mm" ]; then
        row warn kernel "$rel (unparseable version)"
    elif ver_lt "$mm" "$OLD_KERNEL"; then
        row warn kernel "$rel < $OLD_KERNEL: very old; eBPF observation and workspaces will be largely unavailable"
    elif ver_lt "$mm" "$WARN_KERNEL"; then
        row warn kernel "$rel < $WARN_KERNEL: eBPF observation and overlay workspaces run degraded"
    else
        row ok kernel "$rel >= $WARN_KERNEL"
    fi
}

detect_btf() {
    if [ -e /sys/kernel/btf/vmlinux ]; then
        row ok btf "/sys/kernel/btf/vmlinux present (BPF CO-RE)"
    else
        row warn btf "/sys/kernel/btf/vmlinux missing: eBPF observation disabled, /proc fallback only"
    fi
}

detect_cgroup() {
    local f="/sys/fs/cgroup/cgroup.controllers" have_c c missing=""
    if [ ! -r "$f" ]; then
        row FAIL cgroup "cgroup v2 (unified hierarchy) required: $f not found"
        return
    fi
    have_c=" $(cat "$f") "
    for c in io memory cpu pids; do
        case "$have_c" in
            *" $c "*) ;;
            *) missing="$missing $c" ;;
        esac
    done
    if [ -z "$missing" ]; then
        row ok cgroup "v2 with io memory cpu pids"
    else
        row FAIL cgroup "v2 controllers missing:$missing (cortexd fails closed without them)"
    fi
}

detect_fuse() {
    if [ -c /dev/fuse ]; then
        row ok fuse "/dev/fuse present (CortexFS at $MOUNTPOINT)"
    else
        row FAIL fuse "/dev/fuse missing (load the fuse module: modprobe fuse)"
    fi
}

detect_overlay() {
    if grep -qw overlay /proc/filesystems 2>/dev/null; then
        row ok overlay "overlay filesystem registered"
    elif have modinfo && modinfo overlay >/dev/null 2>&1; then
        row ok overlay "overlay module loadable"
    else
        row warn overlay "overlay filesystem not available: workspaces will not work"
    fi
}

detect_init() {
    local ver=""
    if [ -d /run/systemd/system ]; then
        if have systemctl; then
            ver="$(systemctl --version 2>/dev/null | awk 'NR == 1 { print $2 }' | sed 's/[^0-9].*//')"
        fi
        case "$ver" in
            '' | *[!0-9]*) row FAIL init "systemd running but version unknown (need >= $MIN_SYSTEMD)" ;;
            *)
                if [ "$ver" -ge "$SUBGROUP_SYSTEMD" ]; then
                    row ok init "systemd $ver >= $SUBGROUP_SYSTEMD"
                elif [ "$ver" -ge "$MIN_SYSTEMD" ]; then
                    row warn init "systemd $ver < $SUBGROUP_SYSTEMD: no DelegateSubgroup=; cortexd moves itself into <unit>/supervisor"
                else
                    row FAIL init "systemd $ver < $MIN_SYSTEMD (cortexd.service needs Delegate=yes cgroup v2 delegation)"
                fi
                ;;
        esac
        return
    fi
    if have openrc || [ -d /run/openrc ]; then
        row FAIL init "OpenRC: not supported by this installer. The release tarball ships a PREVIEW service at share/cortexos/openrc/cortexd"
    elif have runsv || [ -d /etc/runit ]; then
        row FAIL init "runit: not supported by this installer. The release tarball ships a PREVIEW service at share/cortexos/runit/cortexd/"
    else
        row FAIL init "systemd is not running (/run/systemd/system missing); only systemd is supported"
    fi
}

detect_lockdown() {
    local f="/sys/kernel/security/lockdown" mode=""
    if [ -r "$f" ]; then
        mode="$(sed -n 's/.*\[\([a-z]*\)\].*/\1/p' "$f" 2>/dev/null || true)"
    fi
    if [ "$mode" = "confidentiality" ]; then
        row warn lockdown "confidentiality: kernel memory reads are blocked, so eBPF observation is OFF (/proc fallback)"
    else
        row ok lockdown "${mode:-not reported}"
    fi
}

detect_bindir() {
    local note=""
    if [ -e /run/ostree-booted ]; then
        note="ostree host (/usr is read-only); "
    fi
    if [ -d "$DEFAULT_BINDIR" ] && [ -w "$DEFAULT_BINDIR" ]; then
        BINDIR="$DEFAULT_BINDIR"
        row ok bindir "${note}links in $DEFAULT_BINDIR"
    elif [ ! -e "$DEFAULT_BINDIR" ] && [ -w /usr/local ]; then
        BINDIR="$DEFAULT_BINDIR"
        row ok bindir "${note}links in $DEFAULT_BINDIR (will be created)"
    elif [ "$(id -u)" -ne 0 ]; then
        BINDIR="$DEFAULT_BINDIR"
        row ok bindir "${note}links in $DEFAULT_BINDIR (writability checked again as root)"
    else
        BINDIR="$FALLBACK_BINDIR"
        row warn bindir "${note}$DEFAULT_BINDIR is not writable: links go to $FALLBACK_BINDIR (add it to PATH)"
    fi
}

detect_conflicts() {
    local b t other=""
    if [ -e /usr/bin/cortexd ]; then
        row FAIL package "/usr/bin/cortexd exists: a distribution package is installed; upgrade it with the package manager"
        return
    fi
    for b in $BINARIES; do
        if [ -L "$BINDIR/$b" ]; then
            t="$(readlink -- "$BINDIR/$b" 2>/dev/null || true)"
            case "$t" in
                "$PREFIX_OPT"/*) ;;
                *) other="$other $BINDIR/$b" ;;
            esac
        elif [ -e "$BINDIR/$b" ]; then
            other="$other $BINDIR/$b"
        fi
    done
    if [ -n "$other" ]; then
        row FAIL package "not installed by this installer:$other (remove the other installation first)"
    else
        row ok package "no other CortexOS installation detected"
    fi
}

detect_tools() {
    local missing=""
    for t in tar zstd awk sed grep mktemp; do
        have "$t" || missing="$missing $t"
    done
    if ! have sha256sum && ! have shasum; then
        missing="$missing sha256sum|shasum"
    fi
    if [ -n "$missing" ]; then
        row FAIL tools "missing:$missing (install them with your package manager)"
    else
        row ok tools "tar zstd sha256 awk sed grep mktemp"
    fi
    if have curl; then
        FETCHER="curl"
    elif have wget && wget --version 2>/dev/null | grep -q 'GNU Wget'; then
        FETCHER="wget"
    fi
    if [ -n "$OFFLINE_TARBALL" ]; then
        row ok download "offline install from $OFFLINE_TARBALL"
    elif [ -n "$FETCHER" ]; then
        row ok download "$FETCHER (https only, TLS >= 1.2)"
    else
        row FAIL download "need curl or GNU wget (busybox wget cannot enforce https-only)"
    fi
}

detect_verifiers() {
    local found=""
    have minisign && found="$found minisign"
    have sqv && found="$found sqv"
    have gpgv && found="$found gpgv"
    if ssh_sig_supported; then found="$found ssh-keygen"; fi
    if [ "$INSECURE" -eq 1 ]; then
        row warn signature "--insecure-skip-signature: release signature NOT checked"
    elif [ -n "$found" ]; then
        row ok signature "verifiers:$found"
    else
        row FAIL signature "no verifier (install minisign, sqv, gpgv or OpenSSH >= 8.1)"
    fi
}

# OpenSSH >= 8.1 provides ssh-keygen -Y verify.
ssh_sig_supported() {
    local v
    have ssh-keygen || return 1
    if have ssh; then
        v="$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
        [ -n "$v" ] || return 1
        ver_lt "$v" "8.1" && return 1
        return 0
    fi
    # No ssh client to ask: an old ssh-keygen rejects -Y as an unknown option.
    if ssh-keygen -Y 2>&1 | grep -qi 'illegal option\|unknown option\|invalid option'; then
        return 1
    fi
    return 0
}

# Read-only loopback probes for --live-llm. Never starts, stops or pulls anything.
probe_loopback() {
    if have curl; then
        curl -fsS -o /dev/null --max-time 2 "$1" >/dev/null 2>&1
    elif have wget; then
        wget -q -T 2 -t 1 -O /dev/null "$1" >/dev/null 2>&1
    else
        return 1
    fi
}

detect_llm() {
    [ "$LIVE_LLM" -eq 1 ] || return 0
    if probe_loopback "http://127.0.0.1:11434/api/tags"; then
        row ok embeddings "Ollama answers on 127.0.0.1:11434"
    else
        row warn embeddings "nothing answers on 127.0.0.1:11434/api/tags (offline embedder used)"
    fi
}

run_preflight() {
    section "Host capabilities"
    printf '  %-5s %-22s %s\n' "state" "check" "detail"
    detect_arch
    detect_libc
    detect_kernel
    detect_btf
    detect_cgroup
    detect_fuse
    detect_overlay
    detect_init
    detect_lockdown
    detect_bindir
    detect_conflicts
    detect_tools
    detect_verifiers
    detect_llm
    if [ "$PREFLIGHT_FAILED" -eq 1 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            warn "preflight FAILED (see FAIL rows); a real install would stop here. Continuing the dry-run plan."
        else
            die "preflight failed (see FAIL rows above); nothing was changed"
        fi
    fi
}

# ---------------------------------------------------------------------------------------------
# Download and verification
# ---------------------------------------------------------------------------------------------

fetch() {
    # fetch <url> <dest>
    case "$1" in
        https://*) ;;
        *) die "refusing non-https URL: $1" ;;
    esac
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] would fetch %s\n' "$1"
        return 0
    fi
    case "$FETCHER" in
        curl) curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 15 -o "$2" "$1" ;;
        wget) wget --https-only --secure-protocol=TLSv1_2 -q -t 3 -T 30 -O "$2" "$1" ;;
        *) die "no downloader available" ;;
    esac
}

# Optional asset: missing signatures are fine as long as one verifier succeeds.
fetch_optional() {
    if [ "$DRY_RUN" -eq 1 ]; then
        fetch "$1" "$2"
        return 0
    fi
    if ! fetch "$1" "$2" 2>/dev/null; then
        rm -f -- "$2"
        return 0
    fi
}

sha256_of() {
    if have sha256sum; then
        sha256sum -- "$1" | awk '{ print $1 }'
    else
        shasum -a 256 -- "$1" | awk '{ print $1 }'
    fi
}

is_placeholder() {
    case "$1" in
        '' | *__REPLACE_WITH_*) return 0 ;;
        *) return 1 ;;
    esac
}

# True when openpgp_pubkey_armored yields a real armored public key (not the placeholder).
openpgp_key_usable() {
    local k
    k="$(openpgp_pubkey_armored)"
    case "$k" in
        *__REPLACE_WITH_*) return 1 ;;
        *'-----BEGIN PGP PUBLIC KEY BLOCK-----'*'-----END PGP PUBLIC KEY BLOCK-----'*) return 0 ;;
        *) return 1 ;;
    esac
}

# --keys-dir <dir>: trust the public keys in <dir> INSTEAD of the embedded ones (for example the
# packaging/keys/ directory of the public repository, checked out and reviewed separately):
#   cortexos-release.pub       minisign public key file
#   cortexos-release.ssh.pub   OpenSSH Ed25519 public key (ssh-keygen -Y verify)
#   cortexos-release.asc       armored OpenPGP public key (sqv / gpgv)
# A key file that is absent disables that verifier. A directory holding anything that looks like a
# secret key is refused.
load_keys_dir() {
    local d="$KEYS_DIR" f k any=0
    [ -d "$d" ] || die "--keys-dir: $d is not a directory"
    for f in "$d"/* "$d"/.[!.]*; do
        [ -f "$f" ] || continue
        if grep -Eqi 'PRIVATE KEY|secret key' "$f"; then
            die "--keys-dir: $f looks like a SECRET key; only public keys belong in $d"
        fi
    done
    MINISIGN_PUBKEY=""
    SSH_PUBKEY=""
    OPENPGP_KEY_FILE=""
    if [ -f "$d/cortexos-release.pub" ]; then
        k="$(grep -v '^untrusted comment:' "$d/cortexos-release.pub" | tr -d ' \t\r' | grep -v '^$' | head -n 1)"
        printf '%s\n' "$k" | grep -Eq '^[A-Za-z0-9+/]{54,58}={0,2}$' ||
            die "--keys-dir: $d/cortexos-release.pub is not a minisign public key"
        MINISIGN_PUBKEY="$k"
        any=1
    fi
    if [ -f "$d/cortexos-release.ssh.pub" ]; then
        k="$(awk 'NF >= 2 && $1 == "ssh-ed25519" { print $1 " " $2; exit }' "$d/cortexos-release.ssh.pub")"
        [ -n "$k" ] || die "--keys-dir: $d/cortexos-release.ssh.pub is not an OpenSSH Ed25519 public key"
        SSH_PUBKEY="$k"
        any=1
    fi
    if [ -f "$d/cortexos-release.asc" ]; then
        grep -q '^-----BEGIN PGP PUBLIC KEY BLOCK-----' "$d/cortexos-release.asc" ||
            die "--keys-dir: $d/cortexos-release.asc is not an armored OpenPGP public key"
        OPENPGP_KEY_FILE="$d/cortexos-release.asc"
        any=1
    fi
    [ "$any" -eq 1 ] ||
        die "--keys-dir: $d holds none of cortexos-release.pub, cortexos-release.ssh.pub, cortexos-release.asc"
    log "using release public keys from $d (embedded keys ignored)"
    if [ -z "$MINISIGN_PUBKEY" ]; then
        warn "--keys-dir has no cortexos-release.pub: without minisign the release version and channel are not signature-bound"
    fi
}

no_key_message() {
    warn "this installer build has no release key (the embedded keys are placeholders), so it cannot verify any release."
}

# require_release_key: an installer without any release key cannot verify anything, so it stops before the
# first download. verify_sums checks again: this only makes the refusal early and its reason clear.
require_release_key() {
    if [ "$INSECURE" -eq 1 ] || [ "$DRY_RUN" -eq 1 ]; then return 0; fi
    if is_placeholder "$MINISIGN_PUBKEY" && is_placeholder "$SSH_PUBKEY" && ! openpgp_key_usable; then
        no_key_message
        verification_failed "no release key embedded in this installer build; verification fails closed"
    fi
}

verification_failed() {
    cat >&2 <<EOF
[cortexos-install] ERROR: $1
[cortexos-install] Nothing was installed. Alternatives:
[cortexos-install]   * install the signed .deb / .rpm from ${REPO}/releases with your package manager
[cortexos-install]     (sh install.sh --repo apt|rpm prints the steps);
[cortexos-install]   * install minisign, sqv, gpgv or OpenSSH >= 8.1 and re-run;
[cortexos-install]   * at your own risk: --insecure-skip-signature (integrity only, NO authenticity).
EOF
    exit 1
}

# Layered Ed25519 verification of $WORKDIR/SHA256SUMS. The first verifier that has a real key,
# a signature file and its tool installed decides. A BAD signature fails immediately; it never
# falls through to the next verifier.
# Non-minisign verifiers prove authenticity, not freshness: an older, validly signed release could
# be replayed as "latest". Say so; pin --version (or install minisign) for anti-rollback.
freshness_warning() {
    warn "verified with $VERIFIED_BY: authentic, but only minisign also binds version and channel."
    warn "Install minisign, or pin --version, to protect against replay of an older signed release."
}

# One check per signature format: <SHA256SUMS> with its signature next to it.
minisign_ok() {
    minisign -V -P "$MINISIGN_PUBKEY" -m "$1" -x "$1.minisig" >/dev/null 2>&1
}

sqv_ok() {
    sqv --keyring "$WORKDIR/release-key.asc" "$1.asc" "$1" >/dev/null 2>&1
}

# Needs $WORKDIR/release-key.gpg from dearmor_key.
gpgv_ok() {
    mkdir -p "$WORKDIR/gnupg"
    chmod 700 "$WORKDIR/gnupg"
    gpgv --homedir "$WORKDIR/gnupg" --keyring "$WORKDIR/release-key.gpg" "$1.asc" "$1" >/dev/null 2>&1
}

ssh_ok() {
    printf '%s %s\n' "$SIGN_NAMESPACE" "$SSH_PUBKEY" >"$WORKDIR/allowed_signers"
    ssh-keygen -Y verify -f "$WORKDIR/allowed_signers" -I "$SIGN_NAMESPACE" \
        -n "$SIGN_NAMESPACE" -s "$1.sshsig" <"$1" >/dev/null 2>&1
}

# verify_every_signature <sums>: after verify_sums accepted one signature, no other may be bad.
# A format without its tool or its key is named, not passed over in silence.
verify_every_signature() {
    local sums="$1" good="" unchecked=""
    if ! have minisign || is_placeholder "$MINISIGN_PUBKEY"; then
        unchecked="$unchecked .minisig"
    elif minisign_ok "$sums"; then
        good="$good minisign"
    else
        verification_failed "minisign: BAD signature on SHA256SUMS"
    fi
    openpgp_pubkey_armored >"$WORKDIR/release-key.asc"
    if ! openpgp_key_usable; then
        unchecked="$unchecked .asc"
    elif have sqv; then
        sqv_ok "$sums" || verification_failed "sqv: BAD OpenPGP signature on SHA256SUMS"
        good="$good sqv"
    elif have gpgv && dearmor_key "$WORKDIR/release-key.asc" "$WORKDIR/release-key.gpg"; then
        gpgv_ok "$sums" || verification_failed "gpgv: BAD OpenPGP signature on SHA256SUMS"
        good="$good gpgv"
    else
        unchecked="$unchecked .asc"
    fi
    if ! ssh_sig_supported || is_placeholder "$SSH_PUBKEY"; then
        unchecked="$unchecked .sshsig"
    elif ssh_ok "$sums"; then
        good="$good ssh-keygen"
    else
        verification_failed "ssh-keygen: BAD signature on SHA256SUMS"
    fi
    log "good signatures:$good"
    [ -z "$unchecked" ] || log "not checked (no tool or no key for it):$unchecked"
}

verify_sums() {
    local sums="$1" dir status_lines="" any_key=0 kr
    dir="$(dirname -- "$sums")"

    if [ "$INSECURE" -eq 1 ]; then
        warn "################################################################################"
        warn "--insecure-skip-signature: the release signature is NOT verified."
        warn "Anyone who can tamper with the download can run code as root on this host."
        warn "################################################################################"
        confirm "Continue WITHOUT signature verification?" || die "aborted"
        VERIFIED_BY="none (--insecure-skip-signature)"
        return 0
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] verify SHA256SUMS with the first usable of: minisign (SHA256SUMS.minisig), sqv / gpgv (SHA256SUMS.asc), ssh-keygen -Y verify -n %s (SHA256SUMS.sshsig)\n' "$SIGN_NAMESPACE"
        if is_placeholder "$MINISIGN_PUBKEY" && is_placeholder "$SSH_PUBKEY" && ! openpgp_key_usable; then
            no_key_message
            warn "a real (non dry-run) install with this build fails closed at this step"
        fi
        return 0
    fi

    # 1. minisign
    if ! have minisign; then
        status_lines="$status_lines minisign:not-installed"
    elif is_placeholder "$MINISIGN_PUBKEY"; then
        status_lines="$status_lines minisign:no-key"
    elif [ ! -f "$dir/SHA256SUMS.minisig" ]; then
        # Only the minisign trusted comment binds version and channel (anti-rollback). With
        # minisign and a real key available, a missing .minisig is a downgrade attempt, not a
        # reason to fall back to a verifier that cannot check freshness.
        verification_failed "minisign is installed but SHA256SUMS.minisig is missing; refusing to fall back (version/channel binding)"
    else
        any_key=1
        if minisign_ok "$sums"; then
            VERIFIED_BY="minisign"
            parse_trusted_comment "$dir/SHA256SUMS.minisig"
            return 0
        fi
        verification_failed "minisign: BAD signature on SHA256SUMS"
    fi

    # 2./3. sqv, gpgv (same OpenPGP signature)
    kr="$WORKDIR/release-key.asc"
    openpgp_pubkey_armored >"$kr"
    if ! openpgp_key_usable; then
        status_lines="$status_lines openpgp:no-key"
    elif [ ! -f "$dir/SHA256SUMS.asc" ]; then
        any_key=1
        status_lines="$status_lines openpgp:no-signature-file"
    else
        any_key=1
        if have sqv; then
            if sqv_ok "$sums"; then
                VERIFIED_BY="sqv"
                freshness_warning
                return 0
            fi
            verification_failed "sqv: BAD OpenPGP signature on SHA256SUMS"
        fi
        status_lines="$status_lines sqv:not-installed"
        if have gpgv; then
            if dearmor_key "$kr" "$WORKDIR/release-key.gpg"; then
                if gpgv_ok "$sums"; then
                    VERIFIED_BY="gpgv"
                    freshness_warning
                    return 0
                fi
                verification_failed "gpgv: BAD OpenPGP signature on SHA256SUMS"
            fi
            status_lines="$status_lines gpgv:cannot-dearmor-key"
        else
            status_lines="$status_lines gpgv:not-installed"
        fi
    fi

    # 4. ssh-keygen -Y verify (OpenSSH >= 8.1)
    if ! ssh_sig_supported; then
        status_lines="$status_lines ssh-keygen:unavailable"
    elif is_placeholder "$SSH_PUBKEY"; then
        status_lines="$status_lines ssh-keygen:no-key"
    elif [ ! -f "$dir/SHA256SUMS.sshsig" ]; then
        any_key=1
        status_lines="$status_lines ssh-keygen:no-signature-file"
    else
        any_key=1
        if ssh_ok "$sums"; then
            VERIFIED_BY="ssh-keygen"
            freshness_warning
            return 0
        fi
        verification_failed "ssh-keygen: BAD signature on SHA256SUMS"
    fi

    # 5. openssl >= 3 could verify a raw Ed25519 signature, but that path has not been
    # round-trip tested against the release pipeline, so it is never used to accept a release.
    if have openssl && openssl version 2>/dev/null | grep -q '^OpenSSL [3-9]'; then
        log "note: openssl >= 3 is present, but its raw-Ed25519 path is not round-trip tested and is not used to accept a release"
    fi

    if [ "$any_key" -eq 0 ]; then
        no_key_message
        verification_failed "no release key embedded in this installer build; verification fails closed (checked:$status_lines)"
    fi
    verification_failed "no verifier could check SHA256SUMS (checked:$status_lines)"
}

# Strip OpenPGP ASCII armor (headers, blank line, CRC line) and base64-decode the body.
dearmor_key() {
    if have gpg; then
        gpg --batch --homedir "$WORKDIR/gnupg-dearmor" --dearmor <"$1" >"$2" 2>/dev/null && return 0
    fi
    have base64 || return 1
    awk '
        /^-----BEGIN PGP PUBLIC KEY BLOCK-----/ { inb = 1; hdr = 1; next }
        /^-----END PGP PUBLIC KEY BLOCK-----/ { inb = 0; next }
        inb && hdr { if ($0 == "") hdr = 0; next }
        inb && /^=/ { next }
        inb { print }' "$1" | base64 -d >"$2" 2>/dev/null
}

# minisign trusted comment: "cortexos version=<v> channel=<c> timestamp=<t>". It is covered by
# minisign's global signature, so it is read only after minisign -V succeeded.
parse_trusted_comment() {
    local tc
    tc="$(sed -n 's/^trusted comment: //p' "$1" | head -n 1)"
    TRUSTED_VERSION="$(printf '%s\n' "$tc" | sed -n 's/.*version=\([^ ]*\).*/\1/p')"
    TRUSTED_CHANNEL="$(printf '%s\n' "$tc" | sed -n 's/.*channel=\([^ ]*\).*/\1/p')"
    case "$tc" in
        "cortexos "*) ;;
        *) die "minisign trusted comment is not a CortexOS release comment: '$tc'" ;;
    esac
    if [ -z "$TRUSTED_VERSION" ] || [ -z "$TRUSTED_CHANNEL" ]; then
        die "minisign trusted comment lacks version= or channel=: '$tc'"
    fi
}

# check_sum <sums> <file> <name>: the exact <name> line must exist once and match.
check_sum() {
    local expected actual n
    n="$(awk -v f="$3" '$2 == f || $2 == "*" f' "$1" | wc -l | tr -d ' ')"
    [ "$n" = "1" ] || die "SHA256SUMS lists '$3' $n times (expected exactly once)"
    expected="$(awk -v f="$3" '$2 == f || $2 == "*" f { print tolower($1) }' "$1")"
    actual="$(sha256_of "$2" | tr 'A-F' 'a-f')"
    if [ -z "$actual" ] || [ "$expected" != "$actual" ]; then
        die "SHA256 mismatch for $3 (expected $expected, got ${actual:-nothing}); the download is corrupt or tampered with"
    fi
    log "sha256 ok: $3"
}

# Version listed in a verified SHA256SUMS for this arch.
version_from_sums() {
    awk -v arch="$ARCH" '
        {
            f = $2; sub(/^\*/, "", f)
            suffix = "-linux-" arch ".tar.zst"
            if (index(f, "cortexos-") == 1 && length(f) > length(suffix) &&
                substr(f, length(f) - length(suffix) + 1) == suffix) {
                v = substr(f, 10, length(f) - 9 - length(suffix)); print v
            }
        }' "$1"
}

# ---------------------------------------------------------------------------------------------
# Installed-state helpers
# ---------------------------------------------------------------------------------------------

link_version() {
    # Prints the version a /opt/cortexos/{current,previous} link points at (empty if none).
    local t
    [ -L "$1" ] || return 0
    t="$(readlink -- "$1" 2>/dev/null || true)"
    basename -- "$t"
}

service_active() {
    have systemctl && systemctl is-active --quiet cortexd.service 2>/dev/null
}

# swap_link <target> <link>: atomic symlink replacement (GNU mv -T), with a safe fallback.
swap_link() {
    local tmp="${2}.new.$$"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] atomically point %s -> %s\n' "$(shq "$2")" "$(shq "$1")"
        return 0
    fi
    rm -f -- "$tmp"
    ln -s -- "$1" "$tmp"
    if mv -Tf -- "$tmp" "$2" 2>/dev/null; then
        return 0
    fi
    # No `mv -T` (busybox, BSD): plain mv onto a symlink-to-directory would move the new link
    # INTO the directory, so remove the old link first (brief non-atomic window).
    if [ -L "$2" ] || [ ! -e "$2" ]; then
        rm -f -- "$2"
        mv -f -- "$tmp" "$2"
    else
        rm -f -- "$tmp"
        die "$2 exists and is not a symlink; refusing to replace it"
    fi
}

install_bin_links() {
    local b
    run mkdir -p -- "$BINDIR"
    for b in $BINARIES; do
        if [ "$DRY_RUN" -eq 0 ] && [ -e "$BINDIR/$b" ] && [ ! -L "$BINDIR/$b" ]; then
            die "$BINDIR/$b exists and is not a symlink (another CortexOS install?); remove it first"
        fi
        if [ "$DRY_RUN" -eq 1 ] || [ -e "$CURRENT_LINK/bin/$b" ]; then
            swap_link "$CURRENT_LINK/bin/$b" "$BINDIR/$b"
        elif [ -L "$BINDIR/$b" ]; then
            rm -f -- "$BINDIR/$b"    # after a switch back to a release without this binary
        fi
    done
}

render_units() {
    # render_units <version dir>
    local tpl="$1/share/cortexos/systemd/cortexd.service.in" slice="$1/share/cortexos/systemd/cortexos.slice"
    local agent="$1/share/cortexos/systemd/cortex-agent.service.in"
    run mkdir -p -- "$UNIT_DIR"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] render %s with @BINDIR@=%s -> %s\n' "$tpl" "$BINDIR" "$UNIT_DIR/cortexd.service"
        printf '[dry-run] render %s with @BINDIR@=%s -> %s\n' "$agent" "$BINDIR" "$UNIT_DIR/cortex-agent.service"
        run install -m 0644 "$slice" "$UNIT_DIR/cortexos.slice"
        return 0
    fi
    [ -f "$tpl" ] || die "release is missing $tpl"
    [ -f "$slice" ] || die "release is missing $slice"
    sed "s|@BINDIR@|$BINDIR|g" "$tpl" | write_file "$UNIT_DIR/cortexd.service" 0644
    if grep -q '@[A-Z]*@' "$UNIT_DIR/cortexd.service"; then
        die "unrendered placeholder left in $UNIT_DIR/cortexd.service"
    fi
    # Releases before 4.0.0 have no agent.
    if [ -f "$agent" ]; then
        sed "s|@BINDIR@|$BINDIR|g" "$agent" | write_file "$UNIT_DIR/cortex-agent.service" 0644
    elif [ -f "$UNIT_DIR/cortex-agent.service" ]; then
        systemctl disable --now cortex-agent.service 2>/dev/null || true
        rm -f -- "$UNIT_DIR/cortex-agent.service"
    fi
    run install -m 0644 -o root -g root "$slice" "$UNIT_DIR/cortexos.slice"
}

group_exists() {
    # group_exists [name]
    if have getent; then
        getent group "${1:-$CORTEX_GROUP}" >/dev/null 2>&1
    else
        grep -q "^${1:-$CORTEX_GROUP}:" /etc/group 2>/dev/null
    fi
}

user_exists() {
    if have getent; then
        getent passwd "$1" >/dev/null 2>&1
    else
        grep -q "^$1:" /etc/passwd 2>/dev/null
    fi
}

accounts_exist() {
    group_exists && group_exists "$AGENT_IPC_GROUP" && user_exists "$AGENT_USER" && user_exists "$PROBE_USER"
}

add_group() {
    if group_exists "$1"; then
        return 0
    elif have groupadd; then
        run groupadd --system "$1"
    elif have addgroup; then
        run addgroup -S "$1"
    else
        die "cannot create group '$1' (no systemd-sysusers, groupadd or addgroup)"
    fi
}

# add_user <name> [extra group]: no login, no home, a group of its own.
add_user() {
    local shell=/usr/sbin/nologin
    [ -x "$shell" ] || shell=/sbin/nologin
    if user_exists "$1"; then
        :
    elif have useradd; then
        run useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$shell" "$1"
    elif have adduser; then
        add_group "$1"
        run adduser -S -D -H -h /nonexistent -s "$shell" -G "$1" "$1"
    else
        die "cannot create user '$1' (no systemd-sysusers, useradd or adduser)"
    fi
    if [ -n "${2:-}" ]; then
        if have usermod; then run usermod -aG "$2" "$1"; elif have addgroup; then run addgroup "$1" "$2"; fi
    fi
}

install_group() {
    local conf="$1/share/cortexos/sysusers.d/cortexos.conf"
    section "Groups '$CORTEX_GROUP', '$AGENT_IPC_GROUP'; users '$AGENT_USER', '$PROBE_USER'"
    if [ "$DRY_RUN" -eq 1 ] || [ -f "$conf" ]; then
        run mkdir -p -- /etc/sysusers.d
        run install -m 0644 "$conf" "$SYSUSERS_DEST"
    fi
    if accounts_exist; then
        log "the groups and users already exist"
        return 0
    fi
    if have systemd-sysusers && { [ "$DRY_RUN" -eq 1 ] || [ -f "$SYSUSERS_DEST" ]; }; then
        run systemd-sysusers "$SYSUSERS_DEST"
        [ "$DRY_RUN" -eq 1 ] || accounts_exist || warn "systemd-sysusers did not create everything; creating the rest"
    fi
    if [ "$DRY_RUN" -eq 1 ] && have systemd-sysusers; then return 0; fi
    add_group "$CORTEX_GROUP"
    add_group "$AGENT_IPC_GROUP"
    add_user "$AGENT_USER" "$AGENT_IPC_GROUP"
    add_user "$PROBE_USER"
}

install_dirs() {
    local conf="$1/share/cortexos/tmpfiles.d/cortexos.conf"
    section "Directories"
    if [ "$DRY_RUN" -eq 1 ] || [ -f "$conf" ]; then
        run mkdir -p -- /etc/tmpfiles.d
        run install -m 0644 "$conf" "$TMPFILES_DEST"
    fi
    # systemd-tmpfiles would also chmod $MOUNTPOINT; never touch a mounted /cortex, so the
    # directories are created explicitly here and the tmpfiles entry only matters at boot.
    run install -d -m 0700 -o root -g root "$STATE_DIR" "$BACKUP_DIR" "$LOG_DIR"
    run install -d -m 0750 -o root -g root "$STATE_DIR/programs"
    run install -d -m 0700 -o root -g root "$STATE_DIR/rollbacks"
    run install -d -m 0750 -o "$AGENT_USER" -g "$AGENT_USER" "$AGENT_STATE_DIR"
    run install -d -m 0711 -o root -g root "$RUNTIME_DIR" "$RUNTIME_DIR/programs" "$RUNTIME_DIR/tips"
    run install -d -m 0750 -o root -g "$AGENT_IPC_GROUP" "$RUNTIME_DIR/agent"
    if cortexfs_mounted; then
        log "$MOUNTPOINT is a live CortexFS mount; leaving it untouched"
    elif is_mountpoint "$MOUNTPOINT"; then
        die "$MOUNTPOINT is already a mountpoint of something else; refusing to touch it"
    else
        run install -d -m 0755 -o root -g root "$MOUNTPOINT"
    fi
}

# The human who runs sudo, for [agent] owner_uid. Empty in a plain root login.
agent_owner() {
    case "${SUDO_UID:-}" in
        "" | 0* | *[!0-9]*) ;;
        *) printf '%s' "$SUDO_UID" ;;
    esac
}

install_config() {
    local src="$1/share/cortexos/config.default.toml" psrc="$1/share/cortexos/policy.default.toml"
    section "Configuration ($CONFIG_DIR)"
    run install -d -m 0755 -o root -g root "$CONFIG_DIR"
    if [ -e "$CONFIG_FILE" ]; then
        log "keeping existing $CONFIG_FILE (never overwritten)"
        if [ "$LIVE_LLM" -eq 1 ]; then
            warn "--live-llm only edits a fresh config; set 'enabled = true' under [cognitive] in $CONFIG_FILE yourself"
        fi
    else
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] write %s from %s (policy_path = "%s"%s)\n' "$CONFIG_FILE" "$src" "$POLICY_FILE" \
                "$([ "$LIVE_LLM" -eq 1 ] && printf ', [cognitive] enabled = true')"
        else
            [ -f "$src" ] || die "release is missing $src"
            sed "s|^policy_path *=.*|policy_path = \"$POLICY_FILE\"|" "$src" |
                awk -v live="$LIVE_LLM" -v owner="$(agent_owner)" '
                    /^\[/ { incog = ($0 == "[cognitive]") }
                    owner != "" && /^# owner_uid = / { print "owner_uid = " owner; next }
                    incog && live == "1" && /^enabled *=/ { print "enabled = true"; next }
                    { print }' |
                write_file "$CONFIG_FILE" 0644
            log "installed $CONFIG_FILE"
        fi
    fi
    if [ -e "$POLICY_FILE" ]; then
        log "keeping existing $POLICY_FILE (never overwritten)"
    else
        if [ "$DRY_RUN" -eq 0 ] && [ ! -f "$psrc" ]; then
            die "release is missing $psrc"
        fi
        run install -m 0644 -o root -g root "$psrc" "$POLICY_FILE"
    fi
    install_agent_config "$1"
}

# install_secret_file <src> <dest> <mode> <group>: a template without values. An existing file keeps its
# text; owner and mode are set again, because it may hold keys by now.
install_secret_file() {
    if [ -L "$2" ]; then
        die "$2 is a symlink; refusing to use it for secrets"
    elif [ -e "$2" ]; then
        log "keeping existing $2 (never overwritten)"
        run chown "root:$4" "$2"
        run chmod "$3" "$2"
    else
        run install -m "$3" -o root -g "$4" "$1" "$2"
    fi
}

install_agent_config() {
    local share="$1/share/cortexos"
    # Releases before 4.0.0 have no agent.
    if [ "$DRY_RUN" -eq 0 ] && [ ! -f "$share/agent.default.toml" ]; then return 0; fi
    run install -d -m 0750 -o root -g "$AGENT_USER" "$AGENT_CONFIG_DIR" "$AGENT_CONFIG_DIR/skills"
    install_secret_file "$share/agent.default.toml" "$AGENT_FILE" 0640 "$AGENT_USER"
    install_secret_file "$share/alerts.default.toml" "$ALERTS_FILE" 0600 root
}

# install_skills <release dir>: the shipped skills of the version that gets activated, and no others.
# The operator's own are in /etc/cortexos/agent/skills and win. Returns 1 on failure, so that a switch
# back can go on; a release before 4.0.0 has no skills and leaves none.
install_skills() {
    local share="$1/share/cortexos" f
    if [ "$DRY_RUN" -eq 1 ]; then
        run install -d -m 0755 -o root -g root "${SKILLS_DIR%/*}" "$SKILLS_DIR"
        printf '[dry-run] install -m 0644 -o root -g root %s/skills/*.md %s/\n' "$share" "$SKILLS_DIR"
        return 0
    fi
    if [ -f "$share/agent.default.toml" ]; then
        for f in "$share"/skills/*.md; do
            if [ ! -f "$f" ]; then
                warn "$1 is missing its skills"
                return 1
            fi
        done
        install -d -m 0755 -o root -g root "${SKILLS_DIR%/*}" "$SKILLS_DIR" || return 1
        for f in "$share"/skills/*.md; do
            install -m 0644 -o root -g root "$f" "$SKILLS_DIR/${f##*/}" || return 1
        done
        log "installed the skills of $(basename -- "$1") in $SKILLS_DIR"
    fi
    for f in "$SKILLS_DIR"/*.md; do
        if [ -f "$f" ] && [ ! -f "$share/skills/${f##*/}" ]; then
            rm -f -- "$f" || return 1
        fi
    done
}

fuse_enabled() {
    [ -r "$CONFIG_FILE" ] || return 0
    awk '/^\[/ { infuse = ($0 == "[fuse]") } infuse && /^enabled *= *false/ { f = 1 } END { exit f ? 1 : 0 }' "$CONFIG_FILE"
}

api_enabled() {
    [ -r "$CONFIG_FILE" ] || return 1
    awk '/^\[/ { inapi = ($0 == "[api]") } inapi && /^enabled *= *true/ { f = 1 } END { exit f ? 0 : 1 }' "$CONFIG_FILE"
}

# Healthy = CortexFS mounted at /cortex, `cortex daemon status` exits 0 and (when curl exists and
# [api] is enabled) GET /api/v1/health returns 200. Up to 60 s.
healthcheck() {
    local i=0 mnt=0 st=0 api=0 code="" want_api=0
    section "Health check (up to 60 s)"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] wait <= 60 s for: %s fuse mount in /proc/self/mountinfo; %s daemon status = 0; GET %s = 200\n' \
            "$MOUNTPOINT" "$BINDIR/cortex" "$HEALTH_URL"
        return 0
    fi
    if have curl && api_enabled; then want_api=1; fi
    # A kept config may disable CortexFS ([fuse] enabled = false): then no mount is expected.
    if ! fuse_enabled; then
        log "[fuse] is disabled in $CONFIG_FILE: not waiting for a $MOUNTPOINT mount"
        mnt=1
    fi
    while [ "$i" -lt 60 ]; do
        cortexfs_mounted && mnt=1
        if "$BINDIR/cortex" --config "$CONFIG_FILE" --socket "$CONTROL_SOCKET" daemon status >/dev/null 2>&1; then
            st=1
        fi
        if [ "$want_api" -eq 1 ]; then
            code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "$HEALTH_URL" 2>/dev/null || true)"
            [ "$code" = "200" ] && api=1
        else
            api=1
        fi
        if [ "$mnt" -eq 1 ] && [ "$st" -eq 1 ] && [ "$api" -eq 1 ]; then
            log "healthy: $MOUNTPOINT mounted, daemon status ok$([ "$want_api" -eq 1 ] && printf ', API 200')"
            return 0
        fi
        i=$((i + 1))
        sleep 1
    done
    warn "not healthy after 60 s (mount=$mnt status=$st api=$api)"
    return 1
}

backup_db() {
    # backup_db <new version>
    local dest="$BACKUP_DIR/pre-$1.db"
    [ -e "$DB_FILE" ] || [ "$DRY_RUN" -eq 1 ] || return 0
    section "Database backup"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] if cortexd is running: %s --config %s --socket %s daemon backup --dest %s (cold copy of %s* when stopped)\n' \
            "$BINDIR/cortex" "$CONFIG_FILE" "$CONTROL_SOCKET" "$dest" "$DB_FILE"
        return 0
    fi
    if service_active; then
        if "$BINDIR/cortex" --config "$CONFIG_FILE" --socket "$CONTROL_SOCKET" daemon backup --dest "$dest"; then
            :
        else
            die "cortex daemon backup failed; refusing to upgrade without a backup (it answers only a human operator: run this from your own terminal; an older $dest must be moved away first)"
        fi
    else
        # Daemon stopped: a cold copy of the database family is consistent.
        rm -f -- "$dest-wal"
        cp -p -- "$DB_FILE" "$dest" || die "cannot copy $DB_FILE; refusing to upgrade without a backup"
        if [ -e "$DB_FILE-wal" ]; then
            cp -p -- "$DB_FILE-wal" "$dest-wal" || die "cannot copy $DB_FILE-wal; refusing to upgrade without a backup"
        fi
    fi
    [ -n "$(db_schema "$dest")" ] || die "the backup $dest is not a database; refusing to upgrade without a backup"
    BACKUP_TAKEN="$dest"
    log "database backup: $BACKUP_TAKEN"
}

# db_schema <file>: `PRAGMA user_version` from the SQLite header (big-endian, offset 60); empty when
# the file is not a database.
db_schema() {
    [ -f "$1" ] && [ "$(head -c 15 -- "$1" 2>/dev/null)" = "SQLite format 3" ] || return 0
    od -An -tu1 -j60 -N4 -- "$1" 2>/dev/null |
        awk 'NF == 4 { print $1 * 16777216 + $2 * 65536 + $3 * 256 + $4 }'
}

# move_db <from> <to>: the database with its WAL and shared memory.
move_db() {
    local s
    for s in "" -wal -shm; do
        if [ -e "$1$s" ]; then
            mv -f -- "$1$s" "$2$s" || return 1
        fi
    done
}

# Puts BACKUP_TAKEN in place of the database; the replaced one stays at DB_ASIDE.
restore_db() {
    [ -n "$BACKUP_TAKEN" ] && [ -f "$BACKUP_TAKEN" ] || return 0
    DB_ASIDE="$DB_FILE.replaced-$(date +%s)"
    warn "restoring database from $BACKUP_TAKEN (the current database is kept as $DB_ASIDE)"
    if service_active; then
        systemctl stop cortexd.service || die "cortexd does not stop; not touching its database"
    fi
    # Complete first, then swap: a full disk must not leave the host without a database.
    cp -p -- "$BACKUP_TAKEN" "$DB_FILE.restore" || {
        rm -f -- "$DB_FILE.restore"
        die "cannot copy $BACKUP_TAKEN; the database was not touched"
    }
    move_db "$DB_FILE" "$DB_ASIDE" || die "cannot move $DB_FILE aside"
    mv -f -- "$DB_FILE.restore" "$DB_FILE"
    if [ -e "$BACKUP_TAKEN-wal" ]; then
        cp -p -- "$BACKUP_TAKEN-wal" "$DB_FILE-wal"
    fi
}

# Undoes restore_db after a rollback that did not work. The copy of the backup is dropped, the backup
# itself is still there.
unrestore_db() {
    [ -n "$DB_ASIDE" ] && [ -e "$DB_ASIDE" ] || return 0
    systemctl stop cortexd.service 2>/dev/null || true
    rm -f -- "$DB_FILE" "$DB_FILE-wal" "$DB_FILE-shm"
    move_db "$DB_ASIDE" "$DB_FILE" || die "cannot move $DB_ASIDE back to $DB_FILE"
    DB_ASIDE=""
}

journal_hint() {
    warn "inspect the daemon log with: journalctl -u cortexd -n 50 --no-pager"
    if have journalctl; then
        journalctl -u cortexd -n 50 --no-pager 2>/dev/null || true
    fi
}

restart_warning() {
    warn "${1:-restarting} cortexd kills every process running inside CortexOS workspaces (KillMode=mixed)."
}

# ---------------------------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------------------------

require_root() {
    if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
        die "this must run as root (try: sudo sh install.sh $*), or use --dry-run to see the plan"
    fi
}

mode_repo() {
    local debarch="amd64" rpmarch="x86_64" v="${VERSION:-<version>}"
    case "$(uname -m)" in
        aarch64 | arm64) debarch="arm64"; rpmarch="aarch64" ;;
    esac
    case "$PKG_REPO" in
        apt)
            cat <<EOF
No apt repository is published yet. Install the signed .deb from a release instead:

  cd "\$(mktemp -d)"
  curl --proto '=https' --tlsv1.2 -fLO ${REPO}/releases/download/v${v}/cortexos_${v}_${debarch}.deb
  curl --proto '=https' --tlsv1.2 -fLO ${REPO}/releases/download/v${v}/SHA256SUMS
  curl --proto '=https' --tlsv1.2 -fLO ${REPO}/releases/download/v${v}/SHA256SUMS.minisig
  minisign -V -P '<release public key>' -m SHA256SUMS   # key as published with the release
  sha256sum -c --ignore-missing SHA256SUMS
  sudo apt install ./cortexos_${v}_${debarch}.deb
EOF
            ;;
        rpm)
            cat <<EOF
No rpm repository is published yet. Install the signed .rpm from a release instead:

  cd "\$(mktemp -d)"
  curl --proto '=https' --tlsv1.2 -fLO ${REPO}/releases/download/v${v}/cortexos-${v}-1.${rpmarch}.rpm
  curl --proto '=https' --tlsv1.2 -fLO ${REPO}/releases/download/v${v}/SHA256SUMS
  curl --proto '=https' --tlsv1.2 -fLO ${REPO}/releases/download/v${v}/SHA256SUMS.minisig
  minisign -V -P '<release public key>' -m SHA256SUMS   # key as published with the release
  sha256sum -c --ignore-missing SHA256SUMS
  sudo dnf install ./cortexos-${v}-1.${rpmarch}.rpm     # or: sudo zypper install ./...
EOF
            ;;
        apk)
            echo "apk (Alpine): not yet available. cortexd needs glibc >= ${MIN_GLIBC}; only the CLI is published"
            echo "for musl (cortexos-cli-<version>-linux-<arch>-musl.tar.zst on ${REPO}/releases)."
            ;;
    esac
}

mode_uninstall() {
    local cur_bin="$CURRENT_LINK/bin/cortexd" b d bd
    require_root
    # A distribution package owns /usr/bin/cortexd, the unit, /etc/cortexos and /var/lib/cortexos:
    # this installer must not disable or purge it.
    if [ -e /usr/bin/cortexd ]; then
        die "/usr/bin/cortexd belongs to a distribution package: remove it with the package manager (apt remove cortexos / dnf remove cortexos / pacman -R cortexos-bin), not with this script"
    fi
    section "Uninstall$([ "$PURGE" -eq 1 ] && printf ' (purge)')"
    restart_warning stopping
    if [ "$PURGE" -eq 1 ]; then
        warn "--purge deletes $CONFIG_DIR, $STATE_DIR (the CortexOS database and backups) and $LOG_DIR."
    fi
    confirm "Uninstall CortexOS$([ "$PURGE" -eq 1 ] && printf ' and delete all of its data')?" || die "aborted"

    if have systemctl; then
        # Agent programs are units of their own and would outlive cortexd.
        for d in "$UNIT_DIR"/cortex-prog-*.timer "$UNIT_DIR"/cortex-prog-*.service; do
            [ -f "$d" ] || continue
            run systemctl disable --now "${d##*/}" || true
            [ "$PURGE" -eq 0 ] || run rm -f -- "$d"
        done
        if [ "$DRY_RUN" -eq 1 ] || [ -f "$UNIT_DIR/cortex-agent.service" ]; then
            run systemctl disable --now cortex-agent.service || true
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            run systemctl disable --now cortexd.service
        else
            systemctl disable --now cortexd.service 2>/dev/null || warn "systemctl disable --now cortexd.service failed (unit not loaded?)"
        fi
    fi
    if [ "$DRY_RUN" -eq 1 ] || [ -x "$cur_bin" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            run "$cur_bin" recover-mounts --mountpoint "$MOUNTPOINT" --workspaces=detach
        else
            "$cur_bin" recover-mounts --mountpoint "$MOUNTPOINT" --workspaces=detach || warn "cortexd recover-mounts failed"
        fi
    fi
    # BPF pins live only while cortexd runs; remove leftovers once it is stopped.
    if [ "$DRY_RUN" -eq 1 ]; then
        run rm -rf -- "$BPF_PIN_ROOT"
    elif [ -d "$BPF_PIN_ROOT" ]; then
        if have pgrep && pgrep -x cortexd >/dev/null 2>&1; then
            warn "cortexd is still running; not removing $BPF_PIN_ROOT"
        else
            rm -rf -- "$BPF_PIN_ROOT" || warn "could not remove $BPF_PIN_ROOT"
        fi
    fi

    for d in "$UNIT_DIR/cortexd.service" "$UNIT_DIR/cortex-agent.service" "$UNIT_DIR/cortexos.slice" "$TMPFILES_DEST"; do
        if [ "$DRY_RUN" -eq 1 ] || [ -e "$d" ]; then
            run rm -f -- "$d"
        fi
    done
    if have systemctl; then
        run systemctl daemon-reload
    fi
    # Only remove links that point into /opt/cortexos (never a distribution's binaries).
    for bd in "$DEFAULT_BINDIR" "$FALLBACK_BINDIR"; do
        for b in $BINARIES; do
            if [ -L "$bd/$b" ]; then
                case "$(readlink -- "$bd/$b" 2>/dev/null || true)" in
                    "$PREFIX_OPT"/*) run rm -f -- "$bd/$b" ;;
                esac
            elif [ "$DRY_RUN" -eq 1 ] && [ "$bd" = "$DEFAULT_BINDIR" ]; then
                printf '[dry-run] rm -f %s (only if it is a symlink into %s)\n' "$bd/$b" "$PREFIX_OPT"
            fi
        done
    done
    if [ "$DRY_RUN" -eq 1 ] || [ -e "$PREFIX_OPT" ]; then
        safe_rm_rf "$PREFIX_OPT"
    fi
    if [ "$DRY_RUN" -eq 1 ] || [ -d "$SKILLS_DIR" ]; then
        safe_rm_rf "$SKILLS_DIR"
        [ "$DRY_RUN" -eq 1 ] || rmdir -- /usr/share/cortexos 2>/dev/null || true
    fi
    # Never stat a mounted /cortex: check mountinfo first.
    if cortexfs_mounted || is_mountpoint "$MOUNTPOINT"; then
        warn "$MOUNTPOINT is still mounted; not removing it"
    elif [ "$DRY_RUN" -eq 1 ]; then
        run rmdir -- "$MOUNTPOINT"
    elif [ -d "$MOUNTPOINT" ]; then
        rmdir -- "$MOUNTPOINT" 2>/dev/null || warn "$MOUNTPOINT is not empty; left in place"
    fi

    if [ "$PURGE" -eq 1 ]; then
        for d in "$CONFIG_DIR" "$STATE_DIR" "$AGENT_STATE_DIR" "$LOG_DIR" "$RUNTIME_DIR" "$SYSUSERS_DEST"; do
            if [ "$DRY_RUN" -eq 1 ] || [ -e "$d" ]; then
                safe_rm_rf "$d"
            fi
        done
        for d in "$AGENT_USER" "$PROBE_USER"; do
            if [ "$DRY_RUN" -eq 1 ] || user_exists "$d"; then
                if have userdel; then run userdel "$d"; elif have deluser; then run deluser "$d"; else warn "cannot delete user '$d'"; fi
            fi
        done
        for d in "$CORTEX_GROUP" "$AGENT_IPC_GROUP" "$AGENT_USER" "$PROBE_USER"; do
            # userdel removes the group of the same name as well, where the distribution says so.
            if { [ "$DRY_RUN" -eq 1 ] && [ "$d" != "$AGENT_USER" ] && [ "$d" != "$PROBE_USER" ]; } ||
                { [ "$DRY_RUN" -eq 0 ] && group_exists "$d"; }; then
                if have groupdel; then
                    run groupdel "$d"
                elif have delgroup; then
                    run delgroup "$d"
                else
                    warn "cannot delete group '$d' (no groupdel/delgroup)"
                fi
            fi
        done
        log "CortexOS removed, including configuration and data."
    else
        log "CortexOS removed. Kept $CONFIG_DIR and $STATE_DIR (use --purge to delete them and the '$CORTEX_GROUP' group)."
    fi
}

# Schema 6 came with 4.0.0; every release before it refuses such a database.
# schema_fits <version> <schema>
schema_fits() {
    [ -z "$2" ] || [ "$2" -le 5 ] || ! ver_lt "$1" "4.0.0"
}

# An older version that cannot read the database would not start.
require_readable_db() {
    [ "$DRY_RUN" -eq 0 ] || return 0
    schema_fits "$1" "$(db_schema "$DB_FILE")" ||
        die "$1 cannot read the current database; use --rollback, which also restores the backup from before the upgrade. Nothing was changed"
}

mode_rollback() {
    local cur prev cur_t prev_t pre have_s pre_s agent_on=0 agent_up=0
    require_root
    section "Rollback"
    cur="$(link_version "$CURRENT_LINK")"
    prev="$(link_version "$PREVIOUS_LINK")"
    if [ -z "$prev" ] || { [ "$DRY_RUN" -eq 0 ] && [ ! -d "$VERSIONS_DIR/$prev" ]; }; then
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '[dry-run] no previous version recorded at %s; a real rollback would stop here\n' "$PREVIOUS_LINK"
            return 0
        fi
        die "no previous version to roll back to ($PREVIOUS_LINK missing)"
    fi
    detect_bindir >/dev/null
    log "current: ${cur:-none}, rolling back to: $prev"
    # A database that $prev cannot read is replaced by the backup of the upgrade, or nothing happens.
    pre="$BACKUP_DIR/pre-$cur.db"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] when %s cannot read the schema of %s: stop cortexd and restore %s (refuse without it)\n' "$prev" "$DB_FILE" "$pre"
    else
        have_s="$(db_schema "$DB_FILE")"
        pre_s="$(db_schema "$pre")"
        if [ -n "$pre_s" ] && [ "$pre_s" != "$have_s" ] && schema_fits "$prev" "$pre_s"; then
            BACKUP_TAKEN="$pre"
        elif ! schema_fits "$prev" "$have_s"; then
            die "$prev cannot read the current database (schema $have_s), and there is no usable backup from before the upgrade at $pre; nothing was changed"
        fi
    fi
    if [ -n "$BACKUP_TAKEN" ]; then
        warn "$prev needs the database from before the upgrade (schema $pre_s instead of ${have_s:-none}): $pre"
        warn "everything CortexOS recorded since then will be missing (the current database is kept next to it)"
        confirm "Go back to $prev AND to the database from before the upgrade?" || die "aborted"
    fi
    restart_warning
    confirm "Switch cortexd from ${cur:-none} to $prev and restart it?" || die "aborted"
    if [ "$DRY_RUN" -eq 0 ]; then
        if systemctl is-enabled --quiet cortex-agent.service 2>/dev/null; then agent_on=1; fi
        if systemctl is-active --quiet cortex-agent.service 2>/dev/null; then agent_up=1; fi
    fi
    restore_db
    cur_t="$VERSIONS_DIR/$cur"
    prev_t="$VERSIONS_DIR/$prev"
    swap_link "$prev_t" "$CURRENT_LINK"
    [ -n "$cur" ] && swap_link "$cur_t" "$PREVIOUS_LINK"
    install_bin_links
    render_units "$prev_t"
    install_skills "$prev_t" || warn "the skills in $SKILLS_DIR may not match $prev"
    run systemctl daemon-reload
    run systemctl restart cortexd.service
    restart_agent
    if healthcheck; then
        log "rolled back to $prev"
        return 0
    fi
    warn "rollback target $prev is not healthy; switching back to ${cur:-none}"
    if [ -n "$cur" ]; then
        unrestore_db
        swap_link "$cur_t" "$CURRENT_LINK"
        swap_link "$prev_t" "$PREVIOUS_LINK"
        install_bin_links
        render_units "$cur_t"
        install_skills "$cur_t" || warn "the skills in $SKILLS_DIR may not match $cur"
        run systemctl daemon-reload
        run systemctl restart cortexd.service || true
        # Going to a release without the agent removed its unit.
        if [ "$agent_on" -eq 1 ]; then run systemctl enable cortex-agent.service || true; fi
        if [ "$agent_up" -eq 1 ]; then run systemctl restart cortex-agent.service || true; fi
    fi
    journal_hint
    exit 1
}

# Validate the archive listing: one top directory, no absolute paths, no `..`, regular files and
# directories only (no symlinks, hard links or device nodes).
check_listing() {
    local tb="$1" top="$2"
    zstd -dc -- "$tb" | tar -tf - >"$WORKDIR/list" || die "cannot list $tb"
    [ -s "$WORKDIR/list" ] || die "$tb is empty"
    if ! awk -v top="$top" '
        {
            n = $0
            if (n ~ /^\//) { print "absolute path: " n; bad = 1; next }
            if (n ~ /(^|\/)\.\.(\/|$)/) { print "parent reference: " n; bad = 1; next }
            if (!(n == top || n == top "/" || index(n, top "/") == 1)) { print "outside " top "/: " n; bad = 1 }
        }
        END { exit bad ? 1 : 0 }' "$WORKDIR/list" >&2; then
        die "unsafe archive layout in $tb (see above)"
    fi
    zstd -dc -- "$tb" | tar -tvf - >"$WORKDIR/listv" || die "cannot list $tb"
    if ! awk '{ c = substr($0, 1, 1); if (c != "-" && c != "d") { print "not a file or directory: " $0; bad = 1 } }
        END { exit bad ? 1 : 0 }' "$WORKDIR/listv" >&2; then
        die "archive contains links or special files (see above)"
    fi
}

# asset_info <basename>: sets ASSET_VERSION and ASSET_TOP (the tarball's top-level directory, empty
# for packages) for the release asset names install.sh knows; returns 1 for any other name.
asset_info() {
    local b="$1" rest a
    ASSET_VERSION=""
    ASSET_TOP=""
    case "$b" in
        cortexos-cli-*-linux-*-musl.tar.zst)
            rest="${b#cortexos-cli-}"
            rest="${rest%-musl.tar.zst}"
            a="${rest##*-linux-}"
            ASSET_VERSION="${rest%-linux-*}"
            ASSET_TOP="${b%.tar.zst}"
            ;;
        cortexos-*-linux-*.tar.zst)
            rest="${b#cortexos-}"
            rest="${rest%.tar.zst}"
            a="${rest##*-linux-}"
            ASSET_VERSION="${rest%-linux-*}"
            ASSET_TOP="${b%.tar.zst}"
            ;;
        cortexos_*_*.deb)
            rest="${b#cortexos_}"
            rest="${rest%.deb}"
            a="${rest##*_}"
            ASSET_VERSION="${rest%_*}"
            case "$a" in amd64) a="x86_64" ;; arm64) a="aarch64" ;; esac
            ;;
        cortexos-*-1.*.rpm)
            rest="${b#cortexos-}"
            rest="${rest%.rpm}"
            a="${rest##*-1.}"
            ASSET_VERSION="${rest%-1.*}"
            ;;
        *) return 1 ;;
    esac
    case "$a" in
        x86_64 | aarch64) ;;
        *) return 1 ;;
    esac
    # deb/rpm spell a pre-release "3.2.1~rc.1" (sorts before 3.2.1); the release version is "3.2.1-rc.1".
    ASSET_VERSION="$(printf '%s' "$ASSET_VERSION" | tr '~' '-')"
    valid_version "$ASSET_VERSION" || return 1
    return 0
}

# copy_offline_sums <sums file>: SHA256SUMS and the signatures next to it -> $WORKDIR/sums.
copy_offline_sums() {
    local sums="$1" sums_dir s
    sums_dir="$(dirname -- "$sums")"
    mkdir "$WORKDIR/sums"
    cp -- "$sums" "$WORKDIR/sums/SHA256SUMS"
    for s in minisig asc sshsig; do
        if [ -f "$sums_dir/SHA256SUMS.$s" ]; then
            cp -- "$sums_dir/SHA256SUMS.$s" "$WORKDIR/sums/SHA256SUMS.$s"
        fi
    done
}

# minisign binds version and channel into the signed trusted comment; check them.
check_trusted_metadata() {
    [ "$VERIFIED_BY" = "minisign" ] || return 0
    # Without an explicit --channel, a pre-release version (anything with "-", e.g. 3.3.0-rc.1)
    # belongs to the canary channel, exactly as the release pipeline signs it.
    if [ "$CHANNEL_EXPLICIT" -eq 0 ]; then
        case "$VERSION" in *-*) CHANNEL="canary" ;; *) CHANNEL="stable" ;; esac
    fi
    [ "$TRUSTED_VERSION" = "$VERSION" ] ||
        die "signed release metadata says version $TRUSTED_VERSION, but the release is $VERSION (possible replay)"
    [ "$TRUSTED_CHANNEL" = "$CHANNEL" ] ||
        die "signed release metadata says channel $TRUSTED_CHANNEL, but --channel is $CHANNEL"
    log "signed metadata: version=$TRUSTED_VERSION channel=$TRUSTED_CHANNEL"
}

# --verify-only without --offline: download the release for this machine into a private directory that
# the EXIT trap removes, and check it. No root, nothing installed.
mode_verify_download() {
    local base s tb
    require_release_key
    section "Tools"
    detect_arch
    detect_tools
    [ "$PREFLIGHT_FAILED" -eq 0 ] || die "cannot verify a release here (see FAIL rows above)"

    section "Download"
    WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/cortexos-verify.XXXXXX")"
    chmod 700 "$WORKDIR"
    mkdir "$WORKDIR/sums" "$WORKDIR/dl"
    if [ -n "$VERSION" ]; then
        base="$REPO/releases/download/v$VERSION"
    else
        base="$REPO/releases/latest/download"
    fi
    log "from $base"
    fetch "$base/SHA256SUMS" "$WORKDIR/sums/SHA256SUMS" || die "could not download $base/SHA256SUMS"
    for s in minisig asc sshsig; do
        fetch "$base/SHA256SUMS.$s" "$WORKDIR/sums/SHA256SUMS.$s" ||
            die "could not download $base/SHA256SUMS.$s; every release has all three signatures, so this one is not verified"
    done

    section "Verify"
    verify_sums "$WORKDIR/sums/SHA256SUMS"
    verify_every_signature "$WORKDIR/sums/SHA256SUMS"
    if [ -z "$VERSION" ]; then resolve_latest_version; fi
    check_trusted_metadata
    tb="cortexos-$VERSION-linux-$ARCH.tar.zst"
    fetch "$REPO/releases/download/v$VERSION/$tb" "$WORKDIR/dl/$tb" || die "could not download $tb"
    check_sum "$WORKDIR/sums/SHA256SUMS" "$WORKDIR/dl/$tb" "$tb"
    check_listing "$WORKDIR/dl/$tb" "${tb%.tar.zst}"
    log "OK: $tb (version $VERSION) is an authentic, unmodified CortexOS release asset (verified by $VERIFIED_BY)"
    log "the download was only checked and is deleted now; nothing was installed"
}

# The version that a verified SHA256SUMS of the latest release lists for this machine.
resolve_latest_version() {
    local listed
    listed="$(version_from_sums "$WORKDIR/sums/SHA256SUMS")"
    [ "$(printf '%s\n' "$listed" | grep -c .)" = "1" ] ||
        die "SHA256SUMS does not list exactly one tarball for $ARCH"
    valid_version "$listed" || die "SHA256SUMS lists an invalid version '$listed'"
    VERSION="$listed"
}

# --verify-only --offline <asset>: signature + checksum + archive layout; no root, no changes.
mode_verify() {
    local asset="$OFFLINE_TARBALL" base sums
    [ -f "$asset" ] || die "--offline: $asset does not exist"
    base="$(basename -- "$asset")"
    asset_info "$base" ||
        die "--verify-only: unknown release asset name '$base' (expected cortexos-<v>-linux-<arch>.tar.zst, cortexos-cli-<v>-linux-<arch>-musl.tar.zst, cortexos_<v>_<arch>.deb or cortexos-<v>-1.<arch>.rpm)"
    if [ -n "$VERSION" ] && [ "$VERSION" != "$ASSET_VERSION" ]; then
        die "--offline: $base is version $ASSET_VERSION, not --version $VERSION"
    fi
    VERSION="$ASSET_VERSION"
    if [ -n "$ASSET_TOP" ]; then
        have zstd || die "zstd is required to inspect $base"
        have tar || die "tar is required to inspect $base"
    fi
    have sha256sum || have shasum || die "sha256sum (or shasum) is required"
    sums="${SUMS_FILE:-$(dirname -- "$asset")/SHA256SUMS}"
    [ -f "$sums" ] || die "--offline: $sums not found (put SHA256SUMS and its signature next to the file, or pass --sums)"

    section "Verify $base"
    WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/cortexos-verify.XXXXXX")"
    chmod 700 "$WORKDIR"
    copy_offline_sums "$sums"
    verify_sums "$WORKDIR/sums/SHA256SUMS"
    log "SHA256SUMS verified by: $VERIFIED_BY"
    check_trusted_metadata
    check_sum "$WORKDIR/sums/SHA256SUMS" "$asset" "$base"
    if [ -n "$ASSET_TOP" ]; then
        check_listing "$asset" "$ASSET_TOP"
        log "archive layout ok: everything under $ASSET_TOP/, regular files and directories only"
    fi
    log "OK: $base (version $VERSION) is an authentic, unmodified CortexOS release asset (verified by $VERIFIED_BY)"
}

mode_install() {
    local cur tb top sums vdir action="install" base listed mkdir_wd units_ok
    require_root "$@"

    cur="$(link_version "$CURRENT_LINK")"
    if [ -n "$cur" ]; then
        action="upgrade"
        if [ "$UPGRADE" -eq 0 ] && [ "$ROLLBACK" -eq 0 ]; then
            die "CortexOS $cur is already installed; use --upgrade (or --rollback, --uninstall)"
        fi
    elif [ "$UPGRADE" -eq 1 ]; then
        log "--upgrade: no existing installation found; performing a fresh install"
    fi
    if [ "$CHANNEL" = "canary" ] && [ -z "$VERSION" ] && [ -z "$OFFLINE_TARBALL" ]; then
        die "--channel canary requires --version <v> (GitHub's latest-release link never points at a pre-release)"
    fi

    run_preflight

    # --- Fetch or locate SHA256SUMS + signatures ------------------------------------------
    section "Release"
    if [ "$DRY_RUN" -eq 0 ]; then
        WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/cortexos-install.XXXXXX")"
        chmod 700 "$WORKDIR"
    fi
    if [ -n "$OFFLINE_TARBALL" ]; then
        [ -f "$OFFLINE_TARBALL" ] || die "--offline: $OFFLINE_TARBALL does not exist"
        base="$(basename -- "$OFFLINE_TARBALL")"
        case "$base" in
            cortexos-*-linux-"$ARCH".tar.zst) ;;
            *) die "--offline: expected cortexos-<version>-linux-$ARCH.tar.zst, got $base" ;;
        esac
        listed="${base#cortexos-}"
        listed="${listed%-linux-"$ARCH".tar.zst}"
        valid_version "$listed" || die "--offline: cannot read a version from $base"
        if [ -n "$VERSION" ] && [ "$VERSION" != "$listed" ]; then
            die "--offline: $base is version $listed, not --version $VERSION"
        fi
        VERSION="$listed"
        sums="${SUMS_FILE:-$(dirname -- "$OFFLINE_TARBALL")/SHA256SUMS}"
        [ -f "$sums" ] || die "--offline: $sums not found (put SHA256SUMS and its signature next to the tarball, or pass --sums)"
        if [ "$DRY_RUN" -eq 0 ]; then
            copy_offline_sums "$sums"
        fi
        log "offline release $VERSION from $OFFLINE_TARBALL"
    else
        if [ -n "$VERSION" ]; then
            base="$REPO/releases/download/v$VERSION"
        else
            base="$REPO/releases/latest/download"
        fi
        require_release_key
        [ "$DRY_RUN" -eq 1 ] || mkdir "$WORKDIR/sums"
        fetch "$base/SHA256SUMS" "$WORKDIR/sums/SHA256SUMS" || die "could not download $base/SHA256SUMS"
        for s in minisig asc sshsig; do
            fetch_optional "$base/SHA256SUMS.$s" "$WORKDIR/sums/SHA256SUMS.$s"
        done
    fi

    # --- Verify the signature on SHA256SUMS -----------------------------------------------
    section "Signature"
    verify_sums "$WORKDIR/sums/SHA256SUMS"
    [ "$DRY_RUN" -eq 1 ] || log "SHA256SUMS verified by: $VERIFIED_BY"

    if [ -z "$VERSION" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            VERSION="<latest>"
        else
            resolve_latest_version
        fi
    fi
    check_trusted_metadata

    # --- Anti-rollback ----------------------------------------------------------------------
    if [ -n "$cur" ] && [ "$VERSION" != "<latest>" ]; then
        if [ "$VERSION" = "$cur" ]; then
            # The one repair: skills that are missing or changed come back from the installed release.
            install_skills "$VERSIONS_DIR/$cur" || die "could not restore the skills of $cur in $SKILLS_DIR"
            log "CortexOS $cur is already installed and current; nothing else to do"
            return 0
        fi
        if ver_lt "$VERSION" "$cur"; then
            if [ "$VERSION_EXPLICIT" -eq 1 ] && [ "$YES" -eq 1 ]; then
                warn "installing $VERSION, which is OLDER than the installed $cur (explicit --version with --yes)"
                require_readable_db "$VERSION"
            else
                die "refusing to install $VERSION over the newer $cur (downgrade needs an explicit --version <v> with --yes, or --rollback)"
            fi
        fi
    fi

    tb="cortexos-$VERSION-linux-$ARCH.tar.zst"
    top="cortexos-$VERSION-linux-$ARCH"
    vdir="$VERSIONS_DIR/$VERSION"

    # --- Download and check the tarball ------------------------------------------------------
    if [ -z "$OFFLINE_TARBALL" ]; then
        if [ "$VERSION" = "<latest>" ]; then
            printf '[dry-run] would fetch %s/releases/download/v<version from SHA256SUMS>/cortexos-<version>-linux-%s.tar.zst\n' "$REPO" "$ARCH"
        else
            mkdir_wd="$WORKDIR/dl"
            [ "$DRY_RUN" -eq 1 ] || mkdir "$mkdir_wd"
            fetch "$REPO/releases/download/v$VERSION/$tb" "$mkdir_wd/$tb" || die "could not download $tb"
            OFFLINE_TARBALL="$mkdir_wd/$tb"
        fi
    elif [ "$DRY_RUN" -eq 0 ]; then
        # Never hash one file and extract another: copy a user-supplied tarball into the private
        # 0700 work dir first, then hash, list and extract only that copy (no TOCTOU swap).
        mkdir "$WORKDIR/dl"
        cp -- "$OFFLINE_TARBALL" "$WORKDIR/dl/$tb" || die "could not copy $OFFLINE_TARBALL"
        OFFLINE_TARBALL="$WORKDIR/dl/$tb"
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] check sha256(%s) against its SHA256SUMS line; list the archive (zstd -dc | tar -tf -) and reject absolute paths, "..", links and anything outside %s/\n' "$tb" "$top"
    else
        check_sum "$WORKDIR/sums/SHA256SUMS" "$OFFLINE_TARBALL" "$tb"
        check_listing "$OFFLINE_TARBALL" "$top"
    fi

    # --- Confirm before the first mutation ---------------------------------------------------
    if [ "$action" = "upgrade" ]; then
        if service_active || [ "$DRY_RUN" -eq 1 ]; then restart_warning; fi
        confirm "Upgrade CortexOS $cur -> $VERSION and restart cortexd?" || die "aborted"
    else
        confirm "Install CortexOS $VERSION and start cortexd?" || die "aborted"
    fi

    # --- Extract into staging, move into versions/<v>, smoke test ---------------------------
    section "Extract"
    run install -d -m 0755 -o root -g root "$PREFIX_OPT" "$VERSIONS_DIR"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] mktemp -d %s/.staging.XXXXXX; zstd -dc %s | tar -xf - --no-same-owner -C <staging>\n' "$PREFIX_OPT" "$tb"
        printf '[dry-run] require bin/cortexd and bin/cortex; mv <staging>/%s %s\n' "$top" "$vdir"
        run "$vdir/bin/cortexd" --version
    else
        STAGING="$(mktemp -d "$PREFIX_OPT/.staging.XXXXXX")"
        (umask 022 && zstd -dc -- "$OFFLINE_TARBALL" | tar -xf - --no-same-owner -C "$STAGING") ||
            die "extraction failed"
        [ -x "$STAGING/$top/bin/cortexd" ] || die "release is missing bin/cortexd"
        [ -x "$STAGING/$top/bin/cortex" ] || die "release is missing bin/cortex"
        chown -R root:root "$STAGING/$top"
        find "$STAGING/$top" -type f \( -perm -4000 -o -perm -2000 \) -exec chmod ug-s {} +
        if [ -e "$vdir" ]; then
            warn "replacing existing $vdir"
            rm -rf -- "$vdir"
        fi
        mv -- "$STAGING/$top" "$vdir"
        rmdir -- "$STAGING" 2>/dev/null || true
        STAGING=""
        if ! "$vdir/bin/cortexd" --version; then
            rm -rf -- "$vdir"
            die "smoke test failed: $vdir/bin/cortexd --version (glibc too old or wrong architecture?); nothing else was changed"
        fi
        "$vdir/bin/cortex" --version >/dev/null 2>&1 || {
            rm -rf -- "$vdir"
            die "smoke test failed: $vdir/bin/cortex --version"
        }
    fi

    # --- Host setup (idempotent) ------------------------------------------------------------
    install_group "$vdir"
    install_dirs "$vdir"
    install_config "$vdir"

    # --- Backup, switch, units, restart ------------------------------------------------------
    if [ "$action" = "upgrade" ]; then
        backup_db "$VERSION"
    fi
    section "Switch to $VERSION"
    if [ -L "$CURRENT_LINK" ]; then
        OLD_CURRENT_TARGET="$(readlink -- "$CURRENT_LINK")"
    fi
    if [ -L "$PREVIOUS_LINK" ]; then
        OLD_PREVIOUS_TARGET="$(readlink -- "$PREVIOUS_LINK")"
    fi
    if [ -n "$OLD_CURRENT_TARGET" ]; then
        swap_link "$OLD_CURRENT_TARGET" "$PREVIOUS_LINK"
    fi
    swap_link "$vdir" "$CURRENT_LINK"
    units_ok=1
    if ! { install_bin_links && render_units "$vdir" && install_skills "$vdir" && run systemctl daemon-reload &&
        run systemctl enable cortexd.service; }; then
        warn "installing the links, units or skills for $VERSION failed"
        units_ok=0
    fi
    if [ "$units_ok" -eq 1 ]; then
        run systemctl restart cortexd.service || true
        restart_agent
    fi

    if [ "$units_ok" -eq 1 ] && healthcheck; then
        print_summary "$action" "$cur"
        return 0
    fi

    # --- Failure: switch back ----------------------------------------------------------------
    if [ -n "$OLD_CURRENT_TARGET" ]; then
        warn "switching back to $(basename -- "$OLD_CURRENT_TARGET")"
        swap_link "$OLD_CURRENT_TARGET" "$CURRENT_LINK"
        if [ -n "$OLD_PREVIOUS_TARGET" ]; then
            swap_link "$OLD_PREVIOUS_TARGET" "$PREVIOUS_LINK"
        else
            run rm -f -- "$PREVIOUS_LINK"
        fi
        install_bin_links
        render_units "$OLD_CURRENT_TARGET"
        install_skills "$OLD_CURRENT_TARGET" || warn "the skills in $SKILLS_DIR may not match $(basename -- "$OLD_CURRENT_TARGET")"
        run systemctl daemon-reload
        restore_db
        run systemctl restart cortexd.service || true
        restart_agent
        healthcheck || warn "the previous version is not healthy either"
    else
        warn "fresh install of $VERSION is not healthy (no previous version to switch back to)"
    fi
    journal_hint
    exit 1
}

# cortex-agent is opt-in: only one that runs already gets the new version.
restart_agent() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] systemctl try-restart cortex-agent.service (only if it runs)\n'
    elif systemctl is-active --quiet cortex-agent.service 2>/dev/null; then
        systemctl try-restart cortex-agent.service || warn "cortex-agent.service did not restart"
    fi
}

print_summary() {
    local who="${SUDO_USER:-<your-user>}"
    cat <<EOF

CortexOS $VERSION $([ "$1" = "upgrade" ] && printf 'upgrade (from %s)' "$2" || printf 'install') $([ "$DRY_RUN" -eq 1 ] && printf 'plan (dry-run: nothing was changed)' || printf 'complete').

  Binaries   $BINDIR/{cortexd,cortex,cortex-hook-emit,cortex-agent} -> $CURRENT_LINK/bin
  Config     $CONFIG_FILE, $POLICY_FILE (kept across upgrades)
  Secrets    $AGENT_FILE (model provider), $ALERTS_FILE (notifications)
  Skills     $SKILLS_DIR, your own in $AGENT_CONFIG_DIR/skills
  State      $STATE_DIR (database), backups in $BACKUP_DIR
  CortexFS   $MOUNTPOINT
  Dashboard  http://127.0.0.1:9470/  (read-only, loopback only)
             remote: ssh -L 9470:127.0.0.1:9470 <this-host>  then open http://127.0.0.1:9470/
  API token  $RUNTIME_DIR/api.token (root-only; never paste it anywhere public)

Next steps:
  sudo usermod -aG $CORTEX_GROUP $who     # lets $who use the CLI over $RUNTIME_DIR/user.sock
  newgrp $CORTEX_GROUP     # or log out and back in
  cortex doctor     # checks the installation

Optional agent (off until you start it; it works for the user in [agent] owner_uid of
$CONFIG_FILE, and its host tools are off without one):
  sudoedit $AGENT_FILE     # name your model
  sudo usermod -aG $AGENT_IPC_GROUP $who     # lets $who use cortex ask and cortex chat
  sudo systemctl enable --now cortex-agent.service
EOF
    if [ "$BINDIR" != "$DEFAULT_BINDIR" ]; then
        printf "\n  PATH: add %s to your PATH (export PATH=\"%s:\$PATH\")\n" "$BINDIR" "$BINDIR"
    fi
    printf '\n  Roll back: sudo sh install.sh --rollback    Uninstall: sudo sh install.sh --uninstall\n'
}

main() {
    init_globals
    parse_args "$@"
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if [ "$DRY_RUN" -eq 1 ]; then
        log "dry-run: no changes will be made and nothing will be downloaded"
    fi
    if [ -n "$KEYS_DIR" ]; then
        load_keys_dir
    fi
    case "$MODE" in
        repo) mode_repo ;;
        verify) if [ -n "$OFFLINE_TARBALL" ]; then mode_verify; else mode_verify_download; fi ;;
        uninstall) mode_uninstall ;;
        rollback) mode_rollback ;;
        install)
            mode_install "$@"
            if [ "$DRY_RUN" -eq 1 ] && [ "$PREFLIGHT_FAILED" -eq 1 ]; then
                die "dry-run finished, but preflight FAILED: a real install would stop at the capability check"
            fi
            ;;
    esac
}

main "$@"
