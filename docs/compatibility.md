# Compatibility

## Baseline

- Linux, x86_64 or arm64, root privileges (see [Getting started](getting-started.md#requirements)).
- BTF (`CONFIG_DEBUG_INFO_BTF=y`, or `--btf`/`--btfhub`) for most Cells. Every Cell runs on Linux 5.8+; before 5.8 they read kernel memory where BPF iterators are missing (see [Kernels without BPF iterators](#kernels-without-bpf-iterators)). Tested down to 5.4.
- Cells probe for the kernel features they need, checking BTF **types** rather than version numbers so distribution backports are honoured, and report SKIPPED with a reason when something is missing. `--btf <file>` supplies external BTF for kernels without `/sys/kernel/btf/vmlinux`, and `--btfhub` downloads it (see [Kernels without BTF](#kernels-without-btf)).

## Kernels without BPF iterators

BPF iterators (`iter/task`, `iter/task_file` in 5.8, `iter/bpf_prog` in 5.9) and ring buffers (5.8) are how most Cells read the kernel's tables. Where they are missing, the Cells read the same tables from kernel memory instead (`internal/ktask`, over the `kmem` reader: a kprobe that copies kernel memory with `bpf_probe_read_kernel()`), with offsets from BTF:

| Cell | Read from memory |
|------|------------------|
| `hidden_process` | the global task list (`init_task.tasks`) and the process tree (every thread's `children`), threads from `signal->thread_head` |
| `kernel_pointers` | zygarde's own file table and the operation tables behind each file |
| `hidden_socket` (owners), `orphan_namespace` (descriptor pins) | every task's file table: `files->fdt`, the descriptors set in `open_fds`, then each file's `f_op`, `private_data` and inode |
| `netfilter_hooks`, `orphan_namespace` | every task's namespaces: `nsproxy`, `cred->user_ns`, the PID namespace of `thread_pid` |
| `hidden_ebpf_program` | the program table, `prog_idr` (an XArray, 4.20+); needs the `prog_idr` symbol, so `CONFIG_KALLSYMS_ALL` |
| `hidden_file` | not memory: the names `filldir64` produces go through a hash map instead of a ring buffer |

The results are converted to the iterators' records, so every check is the same. No kernel enumeration code runs, so a rootkit hooking `getdents`, `/proc` readdir or the PID lookup hides nothing from these views. `init_task` is found by walking up zygarde's own `real_parent` chain, so no kernel symbol is needed for the tasks; where `/proc/kallsyms` lists `init_task`, the two must agree.

They need the initial PID namespace (they read init-namespace IDs) and a kernel that allows reading its memory (not `lockdown=confidentiality`). What still needs a newer kernel: the scheduler view of `hidden_process` (BTF-typed tracepoints, 5.5+), its mount-tree check (`iter/task`, 5.8+), and the check of `bpf()` results at syscall exit in `hidden_ebpf_program` (5.5+); each is a limitation where missing. `ZYGARDE_TASK_VIEW=memory` forces the memory views on newer kernels, to compare both.

## Kernels without BTF

Kernels built without `CONFIG_DEBUG_INFO_BTF` (Ubuntu 20.04's 5.4, CentOS/RHEL 7 and 8, Debian 10, Amazon Linux 2...) give CO-RE nothing to relocate against, so the Cells that need BTF report SKIPPED. The header then says so, and whether the [BTFHub archive](https://github.com/aquasecurity/btfhub-archive) publishes this kernel's BTF. Two ways to cover them:

- `--btf <file>`: a BTF file you obtained yourself (for example from BTFHub, or generated with `pahole` from the kernel's debug symbols).
- `--btfhub`: Zygarde downloads it. Off by default, because it touches the network: the download is listed in the report's `scanner_footprint`.

`--btfhub` maps `/etc/os-release` (`ID`, `VERSION_ID`), `uname -r` and the architecture to `<distro>/<version>/<arch>/<release>.btf.tar.xz`, for the distributions BTFHub covers (`ubuntu`, `debian`, `fedora`, `centos`, `rhel`, `ol`, `amzn`, `sles`; exact IDs only, since BTF describes one kernel build). Before the BTF is used:

- **Source:** HTTPS only, on GitHub hosts only (`api.github.com`, `github.com`, `raw.githubusercontent.com` and GitHub's download hosts), checked again after every redirect, TLS 1.2 or later.
- **Integrity:** the file's size and git blob hash are read from the GitHub contents API, then recomputed over the downloaded bytes; any mismatch refuses the file. If the API cannot be reached (it allows 60 unauthenticated requests per hour per address), nothing can vouch for the file and it is not used. This guards against truncated, corrupted or substituted downloads, not against GitHub itself serving other content; the hash is git's SHA-1, the only digest BTFHub publishes.
- **Format:** the xz magic, a regular tar entry named exactly `<release>.btf`, size caps, a BTF header (magic `0xeB9F`, version 1) whose sections fit in the file, a full BTF parse, and a `task_struct` type.

The BTF goes to a private temporary directory and is removed after the scan. The report records the archive path, download URL, git blob hash, the archive's SHA-256 and `verified`, or why the fetch failed, under `host.btfhub`.

## Per-Cell kernel requirements

| Cell | Needs |
|------|-------|
| `ebpf_integrity` | `bpf()` |
| `altered_syscall_table` | x86_64; `CONFIG_KALLSYMS_ALL`; readable `/proc/kallsyms`; a kernel that still dispatches via `sys_call_table` (before 6.9, or not yet backported: 6.8.5, 6.6.26, 6.1.85, 5.15.154) |
| `hook_inventory` | dynamic ftrace, tracefs (mounted privately if needed), not lockdown |
| `inline_hook` | x86_64; Linux 5.2+ (read-only data maps); BTF |
| `kernel_pointers` | BTF. `iter/task_file` (5.8+) or [kernel memory](#kernels-without-bpf-iterators) |
| `hidden_kernel_module` | none for `/proc/modules`, `/sys/module` and module BTF; the kernel-memory views need BTF, `CONFIG_KALLSYMS_ALL`, readable `/proc/kallsyms` and not lockdown `confidentiality` (`mod_tree` also needs `CONFIG_MODULES_TREE_LOOKUP`, set with perf events or tracing) |
| `usermode_helpers` | none for the `/proc/sys` and `/sys` view; the kernel-memory comparison needs `CONFIG_KALLSYMS_ALL`, readable `/proc/kallsyms` and not lockdown `confidentiality`; the programs are examined only when zygarde shares init's root directory (not from a container) |
| `kernel_taint` | none |
| `hidden_process` | BTF. `iter/task` (5.8+) or [kernel memory](#kernels-without-bpf-iterators) (`init_task.tasks` kfunc walk needs 6.7+, else skipped as a limitation; the mount-tree walk needs global BPF functions, 5.5+, and is a limitation if the verifier rejects it) |
| `hidden_file` | BTF. Ring buffers (5.8+), or a hash map on older kernels |
| `hidden_ebpf_program` | BTF. `iter/bpf_prog` (5.9+) or [kernel memory](#kernels-without-bpf-iterators) (`prog_idr`, needs `CONFIG_KALLSYMS_ALL` and 4.20+). Checking `bpf()` results at syscall exit needs BTF-typed raw tracepoints (5.5+) |
| `hidden_socket` | none for the `/proc/net` and `sock_diag` views; BTF and Linux 5.8+ for the socket iterators; BTF for the ownership check (`iter/task_file` or [kernel memory](#kernels-without-bpf-iterators)) |
| `netfilter_hooks` | BTF; netfilter. Namespaces through `iter/task` (5.8+) or [kernel memory](#kernels-without-bpf-iterators). The canary BPF netfilter link needs 6.4+ |
| `userspace_hooks` | none; the comparison with the kernel's executable mappings needs BTF and `iter/task_vma`, Linux 5.12+ (RHEL 8's 4.18 has it). Package checks need dpkg or a SQLite rpm database |
| `orphan_namespace` | BTF. `iter/task` and `iter/task_file` (5.8+) or [kernel memory](#kernels-without-bpf-iterators). Entering a network namespace held only by a socket needs `pidfd_getfd` (5.6+), otherwise its contents are not listed |

Kernel facts behind these, verified from source and the VM matrix:

- `iter/task` and ring buffers since 5.8, `iter/bpf_prog` since 5.9; before that the [memory views](#kernels-without-bpf-iterators) stand in.
- Kernels before 5.11 charge BPF memory to `RLIMIT_MEMLOCK`; Zygarde lifts it, and reports the problem if it cannot.
- `bpf_get_ns_current_pid_tgid()` needs Linux 5.7. Without it Zygarde must be in the initial PID namespace (Ubuntu 20.04's 5.4 lacks it).
- Kernels before 5.2 cannot load programs with `.rodata` maps (4.19): `inline_hook` is SKIPPED there.
- The 5.10 verifier rejects some bounded loops, so loops are unrolled in the BPF sources.
- On 5.10, a TCP listener's `socket->file` reads NULL from `iter/tcp`; the socket inode is read through `socket_alloc.vfs_inode` instead.
- Redhat kernels backport: Rocky 8 (4.18) has the task and prog iterators and ring buffers; Rocky 9 (5.14) did not get the `x64_sys_call()` change, so the syscall table Cell runs there.
- Red Hat kernels' `/proc/kallsyms` also has a local text label named `_end` before the global `_end` that closes the image. Duplicate names resolve to the global symbol, otherwise the kernel image range looks out of order and every Cell that reads kernel memory is skipped.

## Kernel lockdown

| Mode | Effect |
|------|--------|
| `none`, `integrity` (the usual Secure Boot default) | no effect |
| `confidentiality` | BPF may not read kernel memory. Skipped: `altered_syscall_table`, `inline_hook`, `kernel_pointers`, `netfilter_hooks`, `hidden_process`, `hidden_file` (all read kernel memory), and `hook_inventory` (tracefs locked). `hidden_ebpf_program` is skipped too: it only reads user memory, which lockdown allows, but cilium/ebpf detects helper support by probing `bpf_probe_read_kernel()`, is denied, and downgrades `bpf_probe_read_user()` to the legacy `bpf_probe_read()`, which lockdown forbids. `hidden_socket` runs without its ownership check. `ebpf_integrity`, `hidden_kernel_module`, `kernel_taint` and `userspace_hooks` still run; `usermode_helpers` and `userspace_hooks` run without their kernel-memory comparison |

The report header shows the lockdown mode; Coverage lists what it excluded.

## Other environment effects

- **`kernel.kptr_restrict`** (and missing privileges): when `/proc/kallsyms` reports zero addresses, Cells that need symbols report SKIPPED (`kernel addresses hidden (kptr_restrict=2)`), and COVERAGE names them together with how to cover them. To scan such a host, lower the setting to `1` for the duration of the scan: see [Hosts with `kernel.kptr_restrict=2`](getting-started.md#hosts-with-kernelkptr_restrict2).
- **No tracefs** (containers): syscall tracing uses `tp_btf` and works; `hook_inventory` mounts tracefs privately when possible.
- **Containers**: need `--privileged` (and `--pid=host` to see the host). Cells translate PIDs, so they also work inside a PID namespace.
- **SELinux / AppArmor**: a confined profile can deny `bpf()`; that is reported (see [Architecture](architecture.md#the-cell-contract)).
- **rpm databases**: SQLite (Fedora, RHEL 9+) is supported; Berkeley DB (RHEL 8) is not. dpkg is supported.
- **arm64**: build- and VM-tested. Cells that need x86 instruction decoding (`altered_syscall_table`, `inline_hook`) do not run.

## Verified in VMs (no false positives)

- Upstream kernels: 4.19, 5.4, 5.10, 5.15, 6.1, 6.6, 6.12, 6.18, 7.2.
- Distributions: Ubuntu 20.04 to 26.04, Debian 11 to 13, Rocky 8 to 10, Fedora 44, Amazon Linux 2023, openSUSE Leap 15.6 and 16.0.
- arm64 (emulated): Debian 12 and 13, Ubuntu 22.04 and 24.04, Rocky 9, Fedora 44.
- Kernel lockdown in `integrity` and `confidentiality` modes.
- Detections firing on planted stand-ins: Debian 12, Ubuntu 24.04, Debian 13 (see [Testing](testing.md#fixtures-detections-must-fire)).

The authoritative list is `test/vm/distros.txt` and the kernel list in `test/vm/upstream.sh`.
