# CortexOS kernel eBPF object: license and source notice

> Applies to the CortexOS preview releases. The license of the eBPF object and its source is fixed by
> the SPDX identifier below and by the license string compiled into the object.

The `cortexd` daemon contains one compiled kernel eBPF object (BPF CO-RE, ELF `EM_BPF`). It is
embedded inside the `cortexd` executable and is loaded into the running kernel through the
`bpf(2)` system call. It is never installed as a separate file.

## License of the eBPF object

The object's license section holds the string:

```text
Dual BSD/GPL
```

The Linux BPF verifier only lets programs with a GPL-compatible license call the kernel helpers
the object depends on: `bpf_probe_read_kernel`, `bpf_probe_read_kernel_str`, `bpf_probe_read_user`,
`bpf_get_current_task` and `bpf_get_current_task_btf` are `gpl_only` helpers. (`bpf_d_path`, which
the object also uses, is not `gpl_only`.)

The object and its corresponding source code are licensed under:

```text
SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
```

You may use, modify and redistribute the eBPF object and its source under either license, at
your option. The proprietary license in `LICENSE` does **not** apply to this object or its source.

## Corresponding source

The complete corresponding source of the eBPF object is these three files:

| File | Contents |
|---|---|
| `cortex_v3.bpf.c` | the eBPF programs and maps |
| `cortex_abi.h` | the kernel-to-userspace record layouts (ABI version 3) |
| `cortex_vmlinux_min.h` | minimal hand-written kernel type declarations used for CO-RE relocation |

They are published, for every release, in the `bpf/` directory of the public repository:

- Repository: <https://github.com/kitdev-ai/cortexos-releases/tree/main/bpf>
- Per release: the `bpf/` directory at the matching release tag `vX.Y.Z`, and the source
  archive GitHub attaches to that tag
  (`https://github.com/kitdev-ai/cortexos-releases/archive/refs/tags/vX.Y.Z.tar.gz`).

Build: `clang -target bpfel -mcpu=v3 -O2 -g -D__TARGET_ARCH_x86` (or `-D__TARGET_ARCH_arm64`),
then `llvm-strip -g`, which keeps the `.BTF` and `.BTF.ext` sections needed for CO-RE. Besides the
three files, the build needs only libbpf's public helper headers (`bpf/bpf_helpers.h`,
`bpf/bpf_tracing.h`, `bpf/bpf_core_read.h`, `bpf/bpf_endian.h`; licensed
`LGPL-2.1 OR BSD-2-Clause`, used under BSD-2-Clause), as shipped by the `libbpf-dev` /
`libbpf-devel` packages. It does not use a full `vmlinux.h`.

If the source for a release you received is ever unavailable at the locations above, open an
issue in the public repository and the source for that release will be provided, at no charge
beyond the cost of physically performing the transfer, for at least three years after that
release.

## What the eBPF object is not

The eBPF object is a separate program that runs inside the kernel. The CortexOS userspace programs
communicate with it only through the `bpf(2)` system call and BPF maps. They do not include GPL
code: CortexOS does not link libbpf (the eBPF object uses only libbpf's header macros, under
BSD-2-Clause), and its userspace eBPF loader is a permissively licensed Rust
library. See `THIRD_PARTY_NOTICES.md` for the third-party components in the userspace binaries.

### BSD-2-Clause text (one of the two license options)

```text
Copyright (c) 2026 Kitdev AI and the CortexOS contributors.

Redistribution and use in source and binary forms, with or without modification, are permitted
provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of
   conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of
   conditions and the following disclaimer in the documentation and/or other materials provided
   with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

The GPL-2.0 text is available at <https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt>.
