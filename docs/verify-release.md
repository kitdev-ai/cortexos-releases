# Verifying a CortexOS release

Every release publishes one checksum file, `SHA256SUMS`, covering every asset (tarballs, packages and
`install.sh`). That file carries three detached signatures, one per signature format, made with the
CortexOS release signing keys:

| File | Format | Verify with |
|---|---|---|
| `SHA256SUMS.minisig` | minisign | `minisign` (preferred: also signs the version and channel) |
| `SHA256SUMS.sshsig` | OpenSSH signature, namespace `cortexos-release` | `ssh-keygen -Y verify` (OpenSSH 8.1+) |
| `SHA256SUMS.asc` | OpenPGP detached signature | `gpg` / `gpgv` / `sqv` |

Verification always takes two steps:

1. Check that `SHA256SUMS` was signed by the release key.
2. Check that your downloaded file matches its line in `SHA256SUMS`.

## The release public keys

Compare the public keys from more than one place before trusting them:

1. the `packaging/keys/` directory of this repository:
   - `cortexos-release.pub` (minisign)
   - `cortexos-release.ssh.pub` (OpenSSH)
   - `cortexos-release.asc` (OpenPGP)
2. embedded in `install.sh` (the `MINISIGN_PUBKEY` and `SSH_PUBKEY` variables and the OpenPGP block);
3. the fingerprints listed in [SECURITY.md](../SECURITY.md) and in the release notes:

| Key | Fingerprint |
|---|---|
| minisign key id | `F8FE1163C12A7037` (public key `RWQ3cCrBYxH++GSoveZ3a1Fi5KWOEMtECwhodCSepfxtu3buQ+X8Ac6f`) |
| OpenSSH | `SHA256:FYW4Rxh+byLbtWfObP+nt/V1erJkoMOdPDysG1upD5Q` (ED25519) |
| OpenPGP | `493A D60F 098D D22C 1DE9  ADF5 A991 F93E 0649 709E` |

The first two come from the same repository, so a third, out-of-band source (the published fingerprints)
is what protects you if this repository itself were compromised.

## Download

```bash
v=4.0.2
base=https://github.com/kitdev-ai/cortexos-releases/releases/download/v$v
for f in "cortexos-$v-linux-x86_64.tar.zst" SHA256SUMS SHA256SUMS.minisig SHA256SUMS.sshsig SHA256SUMS.asc; do
    curl -fLO "$base/$f"
done
curl -fLO https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/packaging/keys/cortexos-release.pub
curl -fLO https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/packaging/keys/cortexos-release.ssh.pub
curl -fLO https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/packaging/keys/cortexos-release.asc
```

## The easy way: `install.sh --verify-only`

The installer performs both steps and also inspects the tarball layout. It needs no root and installs nothing.

It can fetch the release itself (use the installer of 4.0.2 or later):

```bash
curl -fsSL https://raw.githubusercontent.com/kitdev-ai/cortexos-releases/main/install.sh -o install.sh
sh install.sh --verify-only --version 4.0.2      # without --version: the latest stable release
```

This downloads `SHA256SUMS`, its three signatures and the tarball for this machine to a private temporary
directory, checks them and deletes them again. All three signature files must be there, and each one that an
installed tool can check must be good. The output names the signatures it could not check. One good signature
is needed; with none, it fails.

To check a file you already downloaded, with nothing fetched:

```bash
sh install.sh --verify-only --offline "./cortexos-$v-linux-x86_64.tar.zst"
# or verify against the key files you downloaded instead of the keys embedded in install.sh:
mkdir -p keys && cp cortexos-release.pub cortexos-release.ssh.pub cortexos-release.asc keys/
sh install.sh --verify-only --keys-dir ./keys --offline "./cortexos-$v-linux-x86_64.tar.zst"
```

**What this trusts.** `--verify-only` trusts the public keys embedded in the `install.sh` you run. It proves that
the release matches that script, so it cannot tell you that the script itself is genuine: a forged installer
would carry forged keys. Compare the embedded keys with the fingerprints above, or pass `--keys-dir` with keys
you checked yourself. `--insecure-skip-signature` is refused together with `--verify-only`.

With `--offline` it accepts any release asset name (`.tar.zst`, `.deb`, `.rpm`). It exits non-zero on a bad signature, a
checksum mismatch, a `SHA256SUMS` that lists the file more than once, or an archive that contains links,
absolute paths or `..`.

## Step 1, option A: minisign

```bash
minisign -Vm SHA256SUMS -p cortexos-release.pub
```

Expected output:

```text
Signature and comment signature verified
Trusted comment: cortexos version=4.0.2 channel=stable timestamp=...
```

Check that the trusted comment names the version you meant to download. The comment is covered by the
signature, so an older release cannot be passed off as a newer one.

## Step 1, option B: ssh-keygen

```bash
printf 'cortexos-release %s\n' "$(cut -d' ' -f1,2 cortexos-release.ssh.pub)" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I cortexos-release -n cortexos-release \
    -s SHA256SUMS.sshsig < SHA256SUMS
```

Expected: `Good "cortexos-release" signature for cortexos-release with ED25519 key SHA256:...`

## Step 1, option C: gpg

```bash
export GNUPGHOME="$(mktemp -d)"                  # a throwaway keyring
gpg --import cortexos-release.asc
gpg --fingerprint                                # compare with SECURITY.md
gpg --verify SHA256SUMS.asc SHA256SUMS
rm -rf "$GNUPGHOME"; unset GNUPGHOME
```

Expected: a `Good signature` line naming the CortexOS release key. gpg may add a warning that the key is not
certified with a trusted signature. That is normal for a throwaway keyring, provided the fingerprint matches.

Or use `gpgv` with a binary keyring:

```bash
gpg --dearmor < cortexos-release.asc > cortexos-release.gpg
gpgv --keyring ./cortexos-release.gpg SHA256SUMS.asc SHA256SUMS
```

## Step 2: check the file against SHA256SUMS

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

Expected: `cortexos-4.0.2-linux-x86_64.tar.zst: OK` for each file you downloaded. Any `FAILED` line means the
file is corrupt or has been tampered with. Do not install it.

## Inspecting the tarball

```bash
zstd -dc "cortexos-$v-linux-x86_64.tar.zst" | tar -tvf -
```

A release tarball contains a single top directory with `bin/{cortexd,cortex,cortex-hook-emit,cortex-agent}`,
`share/cortexos/` (service files, default configuration, the agent's skills), `LICENSE`, `BPF-SOURCE-NOTICE.md` and `THIRD_PARTY_NOTICES.md`. It
contains no symlinks, device nodes or source code.

Check the binaries' library needs:

```bash
zstd -dc "cortexos-$v-linux-x86_64.tar.zst" | tar -xf -
readelf -d "cortexos-$v-linux-x86_64/bin/cortexd" | grep NEEDED
```

The daemon only needs the C library (`libc.so.6`, `libm.so.6`, `libgcc_s.so.1` and the dynamic loader), built
against glibc 2.28. The musl CLI tarball is fully static.

## Inspecting the embedded eBPF program and its source

`cortexd` embeds exactly one kernel eBPF object, licensed `GPL-2.0-only OR BSD-2-Clause` (the object declares
the license string `Dual BSD/GPL`). Its complete source is in the [`bpf/`](../bpf) directory of this repository
at the matching release tag:

| File | Contents |
|---|---|
| `bpf/cortex_v3.bpf.c` | the eBPF programs and maps |
| `bpf/cortex_abi.h` | the record layouts shared with userspace |
| `bpf/cortex_vmlinux_min.h` | minimal kernel type declarations for CO-RE relocation |

Check the license marker inside the shipped daemon:

```bash
grep -c 'Dual BSD/GPL' "cortexos-$v-linux-x86_64/bin/cortexd"     # 1
```

Rebuild the object from source (needs clang with the BPF target, and the libbpf headers from
`libbpf-dev` / `libbpf-devel`):

```bash
git clone --branch "v$v" https://github.com/kitdev-ai/cortexos-releases.git
cd cortexos-releases/bpf
clang -target bpfel -mcpu=v3 -O2 -g -D__TARGET_ARCH_x86 -c cortex_v3.bpf.c -o cortex_v3.bpf.o
llvm-strip -g cortex_v3.bpf.o                     # keeps .BTF and .BTF.ext for CO-RE
llvm-objdump -h cortex_v3.bpf.o | grep -E 'fentry|fexit|tp|raw_tp|license'
```

Use `-D__TARGET_ARCH_arm64` for `aarch64`. While `cortexd` runs, the loaded programs are visible with
`sudo bpftool prog show`. Their maps and links are pinned under `/sys/fs/bpf/cortexos/`.

## Verifying the installer itself

`install.sh` is listed in `SHA256SUMS` like every other asset. To check a copy you downloaded from the
repository, compare it with the signed release copy:

```bash
curl -fLO "$base/install.sh"
sha256sum --check --ignore-missing SHA256SUMS     # install.sh: OK
```
