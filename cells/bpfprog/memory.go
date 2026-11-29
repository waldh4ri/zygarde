// Copyright (c) 2025-2026 waldh4ri
// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

package bpfprog

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf/btf"

	"github.com/waldh4ri/zygarde/internal/core"
	"github.com/waldh4ri/zygarde/internal/kmem"
	"github.com/waldh4ri/zygarde/internal/ktask"
)

// Without the BPF program iterator (before Linux 5.9), the kernel's program
// list is read from kernel memory: the program IDR (prog_idr, an XArray),
// then each program's fields, as dump_bpf_prog reads them. prog_idr is a
// data symbol, so this needs CONFIG_KALLSYMS_ALL.

// progLayout holds the offsets dump_bpf_prog reads through CO-RE.
type progLayout struct {
	xa                              kmem.XALayout
	aux, typ, attachType, len, jlen uint64 // bpf_prog
	tag                             uint64
	id, name                        uint64 // bpf_prog_aux
	loadTime, user, uid             uint64 // bpf_prog_aux.{load_time,user}, user_struct.uid.val
	hasLoadTime, hasUser            bool
}

func newProgLayout(spec *btf.Spec) (progLayout, error) {
	var l progLayout
	var errs []error
	var err error
	if l.xa, err = kmem.NewXALayout(spec); err != nil {
		errs = append(errs, err)
	}
	get := func(typ, path string, dst *uint64) {
		f, err := kmem.Lookup(spec, typ, path)
		if err != nil {
			errs = append(errs, err)
		}
		*dst = f.Offset
	}
	opt := func(typ, path string, dst *uint64) bool {
		f, err := kmem.Lookup(spec, typ, path)
		*dst = f.Offset
		return err == nil
	}
	get("bpf_prog", "aux", &l.aux)
	get("bpf_prog", "type", &l.typ)
	get("bpf_prog", "expected_attach_type", &l.attachType)
	get("bpf_prog", "len", &l.len)
	get("bpf_prog", "jited_len", &l.jlen)
	get("bpf_prog", "tag", &l.tag)
	get("bpf_prog_aux", "id", &l.id)
	get("bpf_prog_aux", "name", &l.name)
	l.hasLoadTime = opt("bpf_prog_aux", "load_time", &l.loadTime)
	l.hasUser = opt("bpf_prog_aux", "user", &l.user) && opt("user_struct", "uid.val", &l.uid)
	return l, errors.Join(errs...)
}

// memorySupported says whether the program list can be read from memory.
func memorySupported(env *core.Env) error {
	if err := env.RequireBTF(); err != nil {
		return err
	}
	if env.Lockdown == "confidentiality" {
		return core.Skip("kernel lockdown (confidentiality)")
	}
	if _, err := newProgLayout(env.BTF); err != nil {
		return core.Skip("no BPF program iterator (Linux 5.9+), and the kernel's BTF lacks what the memory view needs: %v", err)
	}
	ks, err := env.Kallsyms()
	if err != nil {
		return core.SkipSymbols(err)
	}
	if _, ok := ks.Addr("prog_idr"); !ok {
		return core.Skip("no BPF program iterator (Linux 5.9+), and prog_idr is not in /proc/kallsyms (CONFIG_KALLSYMS_ALL)")
	}
	return nil
}

// memoryProgs reads every loaded program from prog_idr.
func memoryProgs(m kmem.Memory, l progLayout, progIDR uint64) (map[uint32]bpfprogProgInfo, error) {
	progs, err := kmem.IDREntries(m, l.xa, progIDR)
	if err != nil {
		return nil, fmt.Errorf("prog_idr: %w", err)
	}
	const per = 6
	reqs := make([]kmem.Req, 0, len(progs)*per)
	for _, p := range progs {
		reqs = append(reqs,
			kmem.Req{Addr: p + l.aux, Len: 8}, kmem.Req{Addr: p + l.typ, Len: 4},
			kmem.Req{Addr: p + l.attachType, Len: 4}, kmem.Req{Addr: p + l.len, Len: 4},
			kmem.Req{Addr: p + l.jlen, Len: 4}, kmem.Req{Addr: p + l.tag, Len: 8})
	}
	got, err := m.Read(reqs)
	if err != nil {
		return nil, err
	}
	infos := make([]bpfprogProgInfo, len(progs))
	auxes := make([]uint64, len(progs))
	for i := range progs {
		b := got[i*per : (i+1)*per]
		if b[0] == nil {
			continue // freed under the walk
		}
		auxes[i] = kmem.U64(b[0])
		infos[i].Type, infos[i].ExpectedAttachType = kmem.U32(b[1]), kmem.U32(b[2])
		infos[i].XlatedBytes, infos[i].JitedLen = kmem.U32(b[3])*8, kmem.U32(b[4])
		copy(infos[i].Tag[:], b[5])
	}
	// The aux: ID, name, load time, loader.
	reqs = reqs[:0]
	for _, a := range auxes {
		reqs = append(reqs, kmem.Req{Addr: a + l.id, Len: 4}, kmem.Req{Addr: a + l.name, Len: 16})
		if l.hasLoadTime {
			reqs = append(reqs, kmem.Req{Addr: a + l.loadTime, Len: 8})
		} else {
			reqs = append(reqs, kmem.Req{})
		}
		if l.hasUser {
			reqs = append(reqs, kmem.Req{Addr: a + l.user, Len: 8})
		} else {
			reqs = append(reqs, kmem.Req{})
		}
	}
	got, err = m.Read(reqs)
	if err != nil {
		return nil, err
	}
	users := make([]uint64, len(progs))
	for i := range progs {
		b := got[i*4 : (i+1)*4]
		if auxes[i] == 0 || b[0] == nil {
			continue
		}
		infos[i].Id = kmem.U32(b[0])
		for j, c := range b[1] {
			infos[i].Name[j] = int8(c)
		}
		infos[i].LoadTime = kmem.U64(b[2])
		users[i] = kmem.U64(b[3])
	}
	if l.hasUser {
		reqs = reqs[:0]
		for _, u := range users {
			reqs = append(reqs, kmem.Req{Addr: u + l.uid, Len: 4})
		}
		if got, err = m.Read(reqs); err != nil {
			return nil, err
		}
		for i := range progs {
			if got[i] != nil {
				infos[i].Uid = kmem.U32(got[i])
			}
		}
	}
	out := make(map[uint32]bpfprogProgInfo, len(progs))
	for _, p := range infos {
		if p.Id != 0 {
			out[p.Id] = p
		}
	}
	return out, nil
}

// useMemory reports whether the program list comes from kernel memory.
func useMemory(env *core.Env) bool { return ktask.Use(env, "bpf_iter__bpf_prog") }
