// Copyright (c) 2025-2026 waldh4ri
// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

package bpfprog

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/waldh4ri/zygarde/internal/bpfutil"
	"github.com/waldh4ri/zygarde/internal/core"
	"github.com/waldh4ri/zygarde/internal/kernel"
)

// helperRisk classifies BPF helpers that let a program act on the rest of the
// system rather than just observe it.
var helperRisk = map[string]struct {
	suspicious bool
	what       string
}{
	"bpf_probe_write_user":   {true, "writes into the memory of user processes (e.g. rewriting syscall results)"},
	"bpf_override_return":    {false, "changes the return value of kernel functions (error injection, enforcement)"},
	"bpf_send_signal":        {false, "sends signals to processes"},
	"bpf_send_signal_thread": {false, "sends signals to threads"},
}

// helperCalls resolves the helper functions a loaded program calls.
func helperCalls(prog *ebpf.Program, ks *kernel.Kallsyms, callBase uint64) ([]string, error) {
	info, err := prog.Info()
	if err != nil {
		return nil, core.WrapBPF("BPF_OBJ_GET_INFO_BY_FD", err)
	}
	insns, err := info.Instructions()
	if err != nil {
		return nil, err
	}
	return resolveHelpers(insns, ks, callBase), nil
}

func resolveHelpers(insns asm.Instructions, ks *kernel.Kallsyms, callBase uint64) []string {
	seen := map[string]bool{}
	for _, ins := range insns {
		if !ins.IsBuiltinCall() || ins.Constant == 0 {
			continue
		}
		addr := callBase + uint64(int64(int32(ins.Constant)))
		if name, ok := ks.Name(addr); ok {
			seen[name] = true
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// auditHelpers records programs that call helpers able to modify the system,
// as well as fmod_ret / LSM programs attached to sensitive rootkit hook points
// (which modify return values directly via R0 without calling a helper).
//
// selfHelpers are helpers zygarde's own program selfID calls, under the names
// the kernel may give them: finding one in that program's translated
// instructions validates the decoding.
func auditHelpers(rec *core.Recorder, env *core.Env, progs map[uint32]bpfprogProgInfo, selfID uint32, selfHelpers []string, attach map[uint32][]attachment) {
	ks, err := env.Kallsyms()
	if err != nil {
		rec.Limit("Capabilities of loaded BPF programs not audited: %v", err)
		return
	}
	callBase, ok := ks.Addr("__bpf_call_base")
	if !ok {
		rec.Limit("Capabilities of loaded BPF programs not audited: __bpf_call_base not in /proc/kallsyms")
		return
	}

	ids := make([]uint32, 0, len(progs))
	for id := range progs {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	var uninspectable []string
	for _, id := range ids {
		p := progs[id]
		var sens []string
		hasReturnModAttach := false
		for _, a := range attach[id] {
			if s := sensitive(a.Name); s != "" {
				sens = append(sens, a.Where+" ("+s+")")
				if a.AttachType == ebpf.AttachModifyReturn || ebpf.ProgramType(p.Type) == ebpf.LSM {
					hasReturnModAttach = true
				}
			}
		}

		if id != selfID && hasReturnModAttach {
			details := progBaseDetails(env, id, p)
			details["attached_to"] = wheres(attach[id])
			rec.Suspicious(core.Finding{
				Description: fmt.Sprintf("BPF program #%d (%s) can override return values on %s", id, bpfutil.Int8String(p.Name[:]), strings.Join(sens, ", ")),
				Details:     details,
				Why: "fmod_ret and BPF-LSM programs change what the hooked kernel function returns directly via R0 " +
					"(without calling bpf_override_return). On bpf(), kill(), ptrace() or getdents(), that can block scanners or protect hidden implants.",
				Benign: "An endpoint security agent enforcing policy on bpf(), ptrace() or signal delivery. Check held_by and loaded_at.",
			})
		}

		prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(id))
		if err != nil {
			uninspectable = append(uninspectable, strconv.Itoa(int(id)))
			continue
		}
		helpers, err := helperCalls(prog, ks, callBase)
		prog.Close()
		if errors.Is(err, ebpf.ErrRestrictedKernel) {
			rec.Limit("Capabilities of loaded BPF programs not audited: the kernel restricts instruction dumps (kernel.kptr_restrict)")
			return
		}
		if err != nil {
			uninspectable = append(uninspectable, strconv.Itoa(int(id)))
			continue
		}

		if id == selfID {
			found := false
			for _, h := range helpers {
				found = found || slices.Contains(selfHelpers, h)
			}
			rec.Canary(fmt.Sprintf("%s() call of program #%d", selfHelpers[0], id), "translated instructions", found)
			continue
		}

		for _, h := range helpers {
			risk, ok := helperRisk[h]
			if !ok {
				continue
			}
			name := bpfutil.Int8String(p.Name[:])
			details := progBaseDetails(env, id, p)
			details["helper"] = h
			details["capability"] = risk.what
			details["all_helpers"] = strings.Join(helpers, ", ")
			desc := fmt.Sprintf("BPF program #%d (%s) calls %s: %s", id, name, h, risk.what)
			if atts := attach[id]; len(atts) > 0 {
				details["attached_to"] = wheres(atts)
			}
			modifies := h == "bpf_probe_write_user" || h == "bpf_override_return"
			if modifies && len(sens) > 0 {
				desc += "; attached to " + strings.Join(sens, ", ")
			}
			if risk.suspicious {
				rec.Suspicious(core.Finding{
					Description: desc,
					Details:     details,
					Why: "This helper lets a BPF program change what other processes read from their own memory, " +
						"e.g. rewrite a directory listing or a file's contents as a process receives them. Monitoring " +
						"and security tools almost never need it; eBPF rootkits rely on it.",
					Benign: "Debugging or research tools that use it deliberately. Identify what loaded the program " +
						"(bpftool prog show id <id> lists its owner and load time).",
				})
			} else if modifies && len(sens) > 0 {
				rec.Suspicious(core.Finding{
					Description: desc,
					Details:     details,
					Why: "This program hooks a point rootkits use to hide (directory listings, bpf(), signals, ptrace) " +
						"and can change the value the hooked function returns, e.g. fail a lookup or cut a listing short.",
					Benign: "Security tools that enforce policy with bpf_override_return (e.g. blocking a syscall). " +
						"Identify what loaded the program (bpftool prog show id <id>).",
				})
			} else {
				rec.Observe(desc, details)
			}
		}
	}
	if len(uninspectable) > 0 {
		rec.Limit("Capabilities of %d loaded BPF program(s) not audited: they could not be opened (IDs %s)",
			len(uninspectable), strings.Join(uninspectable, ", "))
	}
}
