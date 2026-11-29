// Copyright (c) 2025-2026 waldh4ri
// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

// Package bpfprog detects eBPF programs hidden from userspace enumeration and
// inventories BPF attachments, capabilities, tail-call maps and owners.
package bpfprog

//go:generate go tool bpf2go -target amd64,arm64 -cflags "-Wall -Werror -Wno-missing-declarations" -type prog_info -type enum_event bpfprog bpfprog.bpf.c -- -I../../bpf/include

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/waldh4ri/zygarde/internal/bpfutil"
	"github.com/waldh4ri/zygarde/internal/core"
	"github.com/waldh4ri/zygarde/internal/fdowner"
	"github.com/waldh4ri/zygarde/internal/fsutil"
	"github.com/waldh4ri/zygarde/internal/kmem"
)

// Cell compares three views of the loaded eBPF programs:
//   - kernel: the bpf_prog iterator walks the kernel's program IDR directly
//   - userspace: BPF_PROG_GET_NEXT_ID (run under comm "bpftool")
//   - pinned: programs pinned in a BPF filesystem (any mount point, any mount namespace)
type Cell struct{}

// New returns the hidden eBPF program Cell.
func New() *Cell { return &Cell{} }

func (*Cell) ID() string             { return "hidden_ebpf_program" }
func (*Cell) Name() string           { return "Hidden eBPF Program Detection" }
func (*Cell) Timeout() time.Duration { return 30 * time.Second }
func (*Cell) Description() string {
	return "Compares the kernel's BPF program list (iterator) with BPF_PROG_GET_NEXT_ID enumeration and BPF filesystem pins, and inventories where programs are attached and which processes hold them"
}

func (*Cell) Supported(env *core.Env) error {
	if useMemory(env) {
		// No program iterator (before Linux 5.9): read prog_idr from kernel memory.
		return memorySupported(env)
	}
	if err := env.RequireBTFType("bpf_iter__bpf_prog", "the BPF program iterator (Linux 5.9+)"); err != nil {
		return err
	}
	if err := env.RequireBTFType("btf_trace_sys_enter", "BTF-typed raw tracepoints"); err != nil {
		return err
	}
	return env.RequireUserMemoryReads()
}

type objects struct {
	bpfprogPrograms
	bpfprogMaps
}

func (o *objects) Close() {
	o.bpfprogPrograms.Close()
	o.bpfprogMaps.Close()
}

func progBaseDetails(env *core.Env, id uint32, p bpfprogProgInfo) map[string]string {
	d := map[string]string{
		"program_id":   strconv.Itoa(int(id)),
		"program_name": bpfutil.Int8String(p.Name[:]),
		"program_type": ebpf.ProgramType(p.Type).String(),
		"tag":          hex.EncodeToString(p.Tag[:]),
		"uid":          strconv.FormatUint(uint64(p.Uid), 10),
		"xlated_bytes": strconv.FormatUint(uint64(p.XlatedBytes), 10),
	}
	if p.JitedLen > 0 {
		d["jited_bytes"] = strconv.FormatUint(uint64(p.JitedLen), 10)
	}
	if env != nil {
		if ts := env.FormatBootOffset(p.LoadTime); ts != "" {
			d["loaded_at"] = ts
		}
	}
	return d
}

func (*Cell) Run(ctx context.Context, env *core.Env, rec *core.Recorder) error {
	spec, err := loadBpfprog()
	if err != nil {
		return err
	}
	if err := bpfutil.SetTarget(env, spec); err != nil {
		return err
	}

	// The kernel's program list: the BPF program iterator, or prog_idr read
	// from kernel memory. selfID is a program of zygarde's that both views
	// must show.
	var kernelView func() (map[uint32]bpfprogProgInfo, error)
	var selfID uint32
	selfHelpers := []string{"bpf_seq_write"} // the iterator program writes its records
	view := "BPF program iterator"
	own := map[uint32]bool{}
	var tr *tracer
	if useMemory(env) {
		l, err := newProgLayout(env.BTF)
		if err != nil {
			return err
		}
		ks, err := env.Kallsyms()
		if err != nil {
			return core.SkipSymbols(err)
		}
		idr, ok := ks.Addr("prog_idr")
		if !ok {
			return core.Skip("prog_idr is not in /proc/kallsyms")
		}
		mem, err := kmem.Open(env)
		if err != nil {
			return err
		}
		defer mem.Close()
		selfID = mem.ProgramID()
		// The memory reader reads memory; before 5.5 cilium/ebpf turns
		// bpf_probe_read_kernel() into the legacy bpf_probe_read().
		selfHelpers = []string{"bpf_probe_read_kernel", "bpf_probe_read"}
		view = "program table (prog_idr, memory)"
		kernelView = func() (map[uint32]bpfprogProgInfo, error) { return memoryProgs(mem, l, idr) }
		if core.HasBTFType(env.BTF, "btf_trace_sys_enter") && env.RequireUserMemoryReads() == nil {
			var objs struct {
				BpfEnter   *ebpf.Program `ebpf:"bpf_enter"`
				BpfExit    *ebpf.Program `ebpf:"bpf_exit"`
				EnumEvents *ebpf.Map     `ebpf:"enum_events"`
				Inflight   *ebpf.Map     `ebpf:"inflight"`
			}
			if err := bpfutil.Load(env, spec, &objs); err != nil {
				return err
			}
			defer func() {
				objs.BpfEnter.Close()
				objs.BpfExit.Close()
				objs.EnumEvents.Close()
				objs.Inflight.Close()
			}()
			if tr, err = traceEnumeration(objs.BpfEnter, objs.BpfExit, objs.EnumEvents, own, rec); err != nil {
				return err
			}
			defer tr.Close()
		} else {
			rec.Limit("bpf() results not checked at syscall exit: that needs BTF-typed raw tracepoints (Linux 5.5+)")
		}
	} else {
		var objs objects
		if err := bpfutil.Load(env, spec, &objs); err != nil {
			return err
		}
		defer objs.Close()
		if tr, err = traceEnumeration(objs.BpfEnter, objs.BpfExit, objs.EnumEvents, own, rec); err != nil {
			return err
		}
		defer tr.Close()
		if selfID, err = bpfutil.ProgramID(objs.DumpBpfProg); err != nil {
			return err
		}
		kernelView = func() (map[uint32]bpfprogProgInfo, error) { return kernelProgs(&objs) }
	}

	before, err := kernelView()
	if err != nil {
		return err
	}
	enumerated, err := fsutil.WithCommVal("bpftool", bpfutil.EnumerateProgIDs)
	// The tracepoints run on every syscall of every CPU: detach them as soon
	// as the calls they watch are done. Their events stay in the ring buffer.
	tr.detach()
	if err != nil {
		return err
	}
	after, err := kernelView()
	if err != nil {
		return err
	}

	enumSet := make(map[uint32]bool, len(enumerated))
	for _, id := range enumerated {
		enumSet[id] = true
	}

	// Canary: a program of zygarde's must show up in both views.
	name := fmt.Sprintf("program #%d", selfID)
	_, inKernel := before[selfID]
	rec.Canary(name, view, inKernel)
	rec.Canary(name, "BPF_PROG_GET_NEXT_ID enumeration", enumSet[selfID])

	// zygarde's own programs are left out of the inventory and recorded in footprint.
	own[selfID] = true
	rec.Footprint("bpf_prog_id", strconv.FormatUint(uint64(selfID), 10))

	// Present in both kernel snapshots.
	stable := make(map[uint32]bpfprogProgInfo)
	for id, p := range before {
		if _, ok := after[id]; ok {
			stable[id] = p
		}
	}
	inv := collect(env, rec, stable)
	pinned := inv.pinned
	hidden := 0
	for id, p := range stable {
		if enumSet[id] {
			continue
		}
		hidden++
		details := progBaseDetails(env, id, p)
		if path, ok := pinned[id]; ok {
			details["pinned_path"] = path
		}
		if atts := inv.attach[id]; len(atts) > 0 {
			details["attached_to"] = wheres(atts)
		}
		if h := fdowner.Describe(inv.holders(fdowner.Prog, id)); h != "" {
			details["held_by"] = h
		}
		rec.Suspicious(core.Finding{
			Description: fmt.Sprintf("BPF program #%d (%s) is loaded but hidden from BPF_PROG_GET_NEXT_ID", id, details["program_name"]),
			Details:     details,
			Why: "bpftool and other tools list programs with BPF_PROG_GET_NEXT_ID, which reports every loaded " +
				"program. One that the kernel holds but the syscall skips is being hidden, typically by a program that hooks bpf().",
			Benign: "None expected: the program was present in two kernel snapshots taken around the enumeration.",
		})
	}

	if tr != nil {
		events, err := tr.drain()
		if err != nil {
			return err
		}
		// Each GET_NEXT_ID call we made, including the final -ENOENT, must be traced.
		rec.Canary(fmt.Sprintf("zygarde's %d BPF_PROG_GET_NEXT_ID calls", len(enumerated)+1),
			"raw sys_enter/sys_exit tracepoints", len(events) >= len(enumerated)+1)
		checkEvents(rec, events, enumerated, stable)
	}

	// Audit what every program (hidden or not) is able to do.
	auditHelpers(rec, env, stable, selfID, selfHelpers, inv.attach)

	// Where each program is attached, who holds it, and what is pinned.
	inv.report(env, rec, stable, enumSet, own, selfID)

	attached := 0
	for id, atts := range inv.attach {
		if !own[id] {
			attached += len(atts)
		}
	}
	counts := fmt.Sprintf("kernel: %d, enumerated: %d, pinned: %d, attachments: %d", len(before), len(enumerated), len(pinned), attached)
	switch n := len(rec.Findings()); {
	case hidden > 0:
		rec.Message("%d BPF program(s) hidden from enumeration (%s)", hidden, counts)
	case n > 0:
		rec.Message("%d suspicious BPF program(s) or attachment(s) (%s)", n, counts)
	default:
		rec.Message("No hidden BPF programs (%d checked)", len(before))
	}
	return nil
}

// tracer records zygarde's own BPF_PROG_GET_NEXT_ID calls at syscall exit.
type tracer struct {
	links []link.Link
	rd    *ringbuf.Reader
}

// traceEnumeration attaches the raw sys_enter/sys_exit tracepoints, and
// records the programs as zygarde's own.
func traceEnumeration(enter, exit *ebpf.Program, events *ebpf.Map, own map[uint32]bool, rec *core.Recorder) (*tracer, error) {
	for _, p := range []*ebpf.Program{enter, exit} {
		if id, err := bpfutil.ProgramID(p); err == nil {
			own[id] = true
			rec.Footprint("bpf_prog_id", strconv.FormatUint(uint64(id), 10))
		}
	}
	t := &tracer{}
	for _, tp := range []struct {
		name string
		prog *ebpf.Program
	}{
		{"tp_btf/sys_enter", enter},
		{"tp_btf/sys_exit", exit},
	} {
		l, err := link.AttachTracing(link.TracingOptions{Program: tp.prog})
		if err != nil {
			t.Close()
			return nil, core.WrapBPF("attach "+tp.name, err)
		}
		t.links = append(t.links, l)
	}
	rd, err := ringbuf.NewReader(events)
	if err != nil {
		t.Close()
		return nil, core.WrapBPF("open ring buffer", err)
	}
	t.rd = rd
	return t, nil
}

// detach detaches the tracepoints. A nil tracer does nothing.
func (t *tracer) detach() {
	if t == nil {
		return
	}
	for _, l := range t.links {
		l.Close()
	}
	t.links = nil
}

// Close detaches the tracepoints and closes the reader.
func (t *tracer) Close() {
	t.detach()
	if t.rd != nil {
		t.rd.Close()
	}
}

// drain detaches the tracepoints and returns every event recorded so far.
func (t *tracer) drain() ([]bpfprogEnumEvent, error) {
	t.detach()

	var events []bpfprogEnumEvent
	t.rd.SetDeadline(time.Now())
	for {
		record, err := t.rd.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return events, nil
		}
		if err != nil {
			return events, fmt.Errorf("reading ring buffer: %w", err)
		}
		ev, err := bpfutil.Decode[bpfprogEnumEvent](record.RawSample)
		if err != nil || len(ev) != 1 {
			return events, fmt.Errorf("decoding enumeration event: %w", err)
		}
		events = append(events, ev[0])
	}
}

// checkEvents compares what the kernel returned at syscall exit with what
// zygarde received.
func checkEvents(rec *core.Recorder, events []bpfprogEnumEvent, enumerated []uint32, stable map[uint32]bpfprogProgInfo) {
	// What userspace received: start_id -> next_id.
	received := make(map[uint32]uint32, len(enumerated))
	prev := uint32(0)
	for _, id := range enumerated {
		received[prev] = id
		prev = id
	}

	for _, ev := range events {
		switch {
		case ev.Ret == -int32(unix.ENOENT):
			var remaining []string
			for id := range stable {
				if id > ev.StartId {
					remaining = append(remaining, strconv.Itoa(int(id)))
				}
			}
			if len(remaining) > 0 {
				rec.Suspicious(core.Finding{
					Description: fmt.Sprintf("bpf(BPF_PROG_GET_NEXT_ID, start_id=%d) returned -ENOENT although %d program(s) with higher IDs exist", ev.StartId, len(remaining)),
					Details: map[string]string{
						"start_id":        strconv.Itoa(int(ev.StartId)),
						"existing_higher": fmt.Sprint(remaining),
					},
					Why: "The kernel ends this enumeration with -ENOENT only after the last program. Ending it early " +
						"while higher IDs exist hides those programs from every tool that lists them.",
					Benign: "None expected: the programs were present in two kernel snapshots.",
				})
			}
		case ev.Ret == 0:
			if got, ok := received[ev.StartId]; ok && got != ev.NextId {
				rec.Suspicious(core.Finding{
					Description: fmt.Sprintf("bpf(BPF_PROG_GET_NEXT_ID, start_id=%d) returned ID %d at syscall exit but zygarde received %d", ev.StartId, ev.NextId, got),
					Details: map[string]string{
						"start_id":       strconv.Itoa(int(ev.StartId)),
						"kernel_next_id": strconv.Itoa(int(ev.NextId)),
						"received":       strconv.Itoa(int(got)),
					},
					Why: "The kernel returned one answer at syscall exit, but zygarde's memory held another: " +
						"something rewrote the result after the kernel produced it.",
					Benign: "None expected.",
				})
			}
		}
	}
}

func kernelProgs(objs *objects) (map[uint32]bpfprogProgInfo, error) {
	data, err := bpfutil.ReadIter(objs.DumpBpfProg)
	if err != nil {
		return nil, err
	}
	progs, err := bpfutil.Decode[bpfprogProgInfo](data)
	if err != nil {
		return nil, err
	}
	out := make(map[uint32]bpfprogProgInfo, len(progs))
	for _, p := range progs {
		out[p.Id] = p
	}
	return out, nil
}
