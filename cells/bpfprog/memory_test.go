// Copyright (c) 2025-2026 waldh4ri
// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

package bpfprog

import (
	"testing"

	"github.com/waldh4ri/zygarde/internal/bpfutil"
	"github.com/waldh4ri/zygarde/internal/kmem"
)

func TestMemoryProgs(t *testing.T) {
	m := kmem.NewFake()
	l := progLayout{
		aux: 0x38, typ: 0x4, attachType: 0x8, len: 0xc, jlen: 0x10, tag: 0x14,
		id: 0x0, name: 0x40, loadTime: 0x20, user: 0x28, uid: 0x4,
		hasLoadTime: true, hasUser: true,
	}
	l.xa = kmem.XALayoutAt(0x8, 0, 0x28, 0)
	base := uint64(0xffff888000100000)
	next := func() uint64 { base += 0x1000; return base }

	idr, node := next(), next()
	m.Put64(idr+0x8, node|2)
	m.Write(node, make([]byte, 0x28+64*8))
	for i, p := range []struct {
		id      uint32
		name    string
		typ     uint32
		insns   uint32
		uid     uint32
		loadTim uint64
	}{{7, "hide_pid", 2, 12, 0, 111}, {9, "sniff", 5, 40, 1000, 222}} {
		prog, aux, user := next(), next(), next()
		m.Put64(node+0x28+uint64(i)*8, prog)
		m.Put64(prog+l.aux, aux)
		m.Put32(prog+l.typ, p.typ)
		m.Put32(prog+l.attachType, 0)
		m.Put32(prog+l.len, p.insns)
		m.Put32(prog+l.jlen, p.insns*10)
		m.Write(prog+l.tag, []byte{1, 2, 3, 4, 5, 6, 7, 8})
		m.Put32(aux+l.id, p.id)
		m.Write(aux+l.name, append([]byte(p.name), make([]byte, 16-len(p.name))...))
		m.Put64(aux+l.loadTime, p.loadTim)
		m.Put64(aux+l.user, user)
		m.Put32(user+l.uid, p.uid)
	}
	got, err := memoryProgs(m, l, idr)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%d programs, want 2", len(got))
	}
	p := got[9]
	if bpfutil.Int8String(p.Name[:]) != "sniff" || p.Type != 5 || p.XlatedBytes != 320 || p.JitedLen != 400 ||
		p.Uid != 1000 || p.LoadTime != 222 || p.Tag != [8]uint8{1, 2, 3, 4, 5, 6, 7, 8} {
		t.Errorf("program 9 = %+v", p)
	}
	if p7 := got[7]; bpfutil.Int8String(p7.Name[:]) != "hide_pid" {
		t.Errorf("program 7 = %+v", got[7])
	}
}
