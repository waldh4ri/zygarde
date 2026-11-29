<div align="center">

<pre>
                                                           .o8            
                                                          "888            
  oooooooo oooo    ooo  .oooooooo  .oooo.   oooo d8b  .oooo888   .ooooo.  
 d'""7d8P   `88.  .8'  888' `88b  `P  )88b  `888""8P d88' `888  d88' `88b 
   .d8P'     `88..8'   888   888   .oP"888   888     888   888  888ooo888 
 .d8P'  .P    `888'    `88bod8P'  d8(  888   888     888   888  888    .o 
d8888888P      .8'     `8oooooo.  `Y888""8o d888b    `Y8bod88P" `Y8bod8P' 
           .o..P'      d"     YD                                          
           `Y8P'       "Y88888P'                                          
</pre>

**Linux rootkit detection using eBPF CO-RE**

</div>

Zygarde is a forensic triage tool for Linux. It compares **what the kernel actually holds**, read with eBPF, against **what userspace is shown** through the usual syscalls and files. A rootkit that hides a process, file, module, hook, socket or eBPF program leaves a gap between the two, and Zygarde reports it with the evidence, why it matters, and what innocent cause to rule out first.

- **One static binary**, no runtime dependencies, x86_64 and arm64. CO-RE and BTF relocate the same eBPF bytecode for the running kernel. Built on [cilium/ebpf](https://github.com/cilium/ebpf).
- **15 detection modules ("Cells")**: hidden processes, files, modules, sockets, eBPF programs and memory mappings; syscall, ftrace, kprobe, inline and netfilter hooks; swapped kernel function pointers; `LD_PRELOAD`-style userspace hooks; tampered kernel usermode helpers (modprobe, core dump pipe); namespaces that no process belongs to.
- **Hard to blind.** It plants canaries it knows must be visible, runs its checks in a supervised worker, and does not use libc.

```mermaid
flowchart LR
    K["Kernel structures<br/>(eBPF, CO-RE)"] --> C{{"Cell:<br/>do the views agree?"}}
    U["Userspace view<br/>ps, ls, lsmod, ss, /proc"] --> C
    C -- "yes" --> OK(["OK"])
    C -- "no, or a canary is missing" --> S(["SUSPICIOUS<br/>evidence + why + benign causes"])
```

> **Note (order of volatility):** Zygarde is experimental, aimed at exploring what eBPF can do for DFIR. Loading eBPF programs and probing kernel structures leaves live-kernel traces (BPF/PID allocations, audit events), although files and directories are opened with `O_NOATIME` and temporary mounts live in private mount namespaces. If you already suspect a specific high-value host, capture RAM first (AVML/LiME) and analyse it offline (Volatility 3). Use Zygarde first for rapid fleet-wide triage.

## Quick start

Needs root (`CAP_BPF`/`CAP_SYS_ADMIN`) and BTF: the kernel's own, or `--btf <file>` / `--btfhub` on kernels built without it. Every check runs on Linux 5.8+; older kernels (tested down to 5.4) run them by [reading kernel memory](docs/compatibility.md#kernels-without-bpf-iterators) where BPF iterators are missing.

```bash
make build                # ./zygarde (Go only, no clang)
sudo ./zygarde            # all checks, text report
sudo ./zygarde -v         # also descriptions, all evidence
sudo ./zygarde -q         # verdict, one line per finding
sudo ./zygarde --cells hidden_process,hidden_file
sudo ./zygarde -o report.json --preserve-dir ./evidence
./zygarde --list          # the checks
```

No Linux machine? `make docker-run` runs it in a privileged container on the Docker host's kernel (works from Windows and macOS).

**Exit code:** `0` nothing found, `1` a check could not complete, `2` something is SUSPICIOUS.

**Statuses:** `OK` (nothing found), `SUSPICIOUS` (evidence of tampering), `SKIPPED` (does not apply to this kernel, reason given), `ERROR` (could not complete). A clean verdict only covers what ran; the *Coverage* section of the report says what did not.

### Demo

A BPFDoor build runs as root, opens no port and passes for a system daemon; Zygarde finds the process running from a deleted copy in /dev/shm and its raw packet sniffer. More recordings (a new kernel rootkit, Diamorphine, rkhunter vs Zygarde, kernels without BTF) are in [demo/](demo/).

![Zygarde detecting BPFDoor](demo/bpfdoor.gif)

## What it checks

| Cell | Kernel view | Userspace view / rule |
|------|-------------|-----------------------|
| `ebpf_integrity` | canary program and map loaded by Zygarde | `bpf()` enumeration |
| `altered_syscall_table` | `sys_call_table` entries | `/proc/kallsyms` |
| `hook_inventory` | ftrace `enabled_functions`, kprobes | owner: kernel, module, BPF, livepatch |
| `inline_hook` | first bytes of syscall, VFS and `/proc` functions | what the kernel writes there |
| `kernel_pointers` | `file_operations`, `seq_operations`, `proc_ops` behind `/proc`, `/sys` | pointer owner |
| `hidden_kernel_module` | `/sys/module` kobjects; in kernel memory, the module list, module kobjects, `mod_tree` and section attributes; boot persistence | `/proc/modules`, `/sys/module` |
| `usermode_helpers` | `modprobe_path`, `core_pattern`, `uevent_helper`, `poweroff_cmd` in kernel memory | `/proc/sys`, `/sys`; where each program lives and who can replace it |
| `kernel_taint` | kernel taint flags | per-module taint |
| `hidden_process` | BPF task iterator, `init_task` walk, `sched_switch`, ptrace tracers | `/proc` listings, `TracerPid` |
| `hidden_file` | what the filesystem produced (`filldir64`) | what `getdents64` returned |
| `hidden_ebpf_program` | BPF program iterator, attachments, holders | `BPF_PROG_GET_NEXT_ID`, pins in every BPF filesystem |
| `hidden_socket` | BPF socket iterators, `sock_diag`, socket FDs | `/proc/net/*` |
| `netfilter_hooks` | `nf_hook_entries` of every namespace | owner of each hook |
| `userspace_hooks` | executable mappings (`iter/task_vma`) | `/proc/<pid>/maps`; `ld.so.preload`, `LD_PRELOAD`, injected and trojaned libraries, PAM/NSS modules, setuid search paths, ELF images in anonymous memory |
| `orphan_namespace` | BPF task and file iterators: namespaces with a process, sockets per network namespace | namespaces pinned by `nsfs` mounts and descriptors |

Per-Cell details, requirements and SUSPICIOUS conditions: [docs/cells.md](docs/cells.md).

## Build and test

```bash
make build         # ./zygarde for this machine
make dist          # dist/zygarde-linux-{amd64,arm64}
make test          # unit tests
make generate      # recompile eBPF programs (needs clang)
```

No Go or clang? The same targets run in the toolchain container (Docker, from Linux, Windows or macOS):

```bash
make docker-build     # ./zygarde
make docker-dist      # dist/zygarde-linux-{amd64,arm64}
make docker-test      # unit tests, as root and as a user
make docker-check     # what CI runs: fmt, tidy, vet, lint, vuln, race tests
make docker-generate  # recompile eBPF programs
make docker-run       # scan the Docker host's kernel
```

The kernel matrix runs Zygarde in QEMU/KVM (inside a privileged container):

```bash
make vm-upstream   # upstream kernels 4.19 to 7.2, about 1 minute
make vm-distro     # distribution cloud images
make vm-report     # Markdown matrix of the results
```

On a clean VM every Cell must be OK or SKIPPED with all canaries seen. Fixture targets (`*-fixtures`) plant harmless stand-ins to check that detections still fire. See [docs/testing.md](docs/testing.md).

## Validated against real samples

Besides the clean-kernel matrix and planted fixtures, Zygarde has been run against real Linux rootkit and backdoor samples on disposable VMs (Ubuntu with kernels 5.4, 6.2 and 7.0, AlmaLinux 10 with SELinux, Debian 11, and emulated arm64), each compared with a clean baseline scan of the same VM.

| Detected | Through |
|----------|---------|
| gojiberi, a kernel rootkit first seen in November 2026 (0 of 35 VirusTotal engines on 2026-11-28) | `inline_hook`, `hidden_kernel_module`, `hidden_process`, `hidden_file` |
| BPFDoor (several builds, some with 0 detections on VirusTotal when tested) | `hidden_process`, `hidden_socket` (packet-sniffer rule) |
| Prism | `hidden_socket` (raw ICMP socket) |
| HiddenWasp | `hidden_file` |
| Ebury (trojaned `libkeyutils`) | `userspace_hooks` (package checksum verification) |
| LinkPro (preload module), Auto-color, perfctl | `userspace_hooks` |
| Symbiote, Azazel, Jynx, OrBit, Facefish, libprocesshider and other process hiders | `userspace_hooks` |
| Winnti (process named `[scsi_eh]`), XMRig (`.kworker_sys`), Mirai/JoyBot-style bot (memfd, `kworker`) | `hidden_process` |
| Diamorphine | `altered_syscall_table`, `hidden_kernel_module`, `hidden_process`, `hidden_file` |

## Documentation

| Document | Contents |
|----------|----------|
| [Getting started](docs/getting-started.md) | requirements, building, first run, containers |
| [Usage and reports](docs/usage.md) | flags, exit codes, reading findings, JSON schema |
| [Cell reference](docs/cells.md) | what each check does, and when it reports SUSPICIOUS |
| [Architecture](docs/architecture.md) | process model, Cell contract, eBPF layer, tamper resistance |
| [Compatibility](docs/compatibility.md) | kernels, lockdown, distributions verified |
| [Development](docs/development.md) | layout, regenerating eBPF objects, adding a Cell |
| [Testing](docs/testing.md) | unit tests, kernel matrix, fixtures, CI |

## References

- [cilium/ebpf](https://github.com/cilium/ebpf), [BPF CO-RE](https://nakryiko.com/posts/bpf-portability-and-co-re/), [BPF iterators](https://docs.kernel.org/bpf/bpf_iterators.html)
- [x86/syscall: Don't force use of indirect calls for system calls](https://git.kernel.org/torvalds/c/1e3ad78334a6)
- [libbpf/vmlinux.h](https://github.com/libbpf/vmlinux.h) (source of `bpf/include/arm64/vmlinux.h`)
- Rootkit analyses behind the checks: Synacktiv, [LinkPro](https://www.synacktiv.com/publications/linkpro-analyse-dun-rootkit-ebpf); Sandfly Security, [Linux Scales eBPF Rootkit](https://sandflysecurity.com/blog/linux-scales-ebpf-rootkit-detection-and-analysis); ExaTrack, [Mélofée](https://exatrack.com/publications/melofee.html); Elastic Security Labs, [Linux Rootkits 2: Caught in the Act](https://www.elastic.co/security-labs/threat-command/linux-rootkits-2-caught-in-the-act)
- Malware and rootkit families the checks were designed against or tested on (see [Validated against real samples](#validated-against-real-samples)):
  - **eBPF:** LinkPro, Scales, Boopkit, TripleCross, ebpfkit
  - **Kernel modules and function hooking:** gojiberi, Reptile, Mélofée (khook), Diamorphine, adore-ng, Snapekit, VoidLink, Singularity, Syslogk, FontOnLake
  - **Backdoors waiting for a trigger packet:** BPFDoor (Red Menshen), Prism
  - **`LD_PRELOAD` and library trojans:** Azazel, Jynx, OrBit, Symbiote, Facefish, HiddenWasp, Auto-color, perfctl, Ebury, libprocesshider
  - **Disguised processes and loaders:** Winnti, XMRig miners, Mirai/JoyBot-style bots

## License

Copyright (c) 2025-2026 waldh4ri. Licensed under `GPL-2.0-only OR BSD-2-Clause` (you choose); see [LICENSE](LICENSE) and [LICENSES/](LICENSES). The eBPF programs declare `Dual BSD/GPL` to the kernel.

Third-party code (cilium/ebpf, golang.org/x/sys, the Go runtime, the vendored libbpf headers and kernel type headers) keeps its own license; see [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES), also printed by `zygarde -licenses`. Release binaries are built from the matching git tag.
