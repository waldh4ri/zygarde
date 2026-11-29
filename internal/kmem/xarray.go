// Copyright (c) 2025-2026 waldh4ri
// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

package kmem

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf/btf"
)

// XArray decoding (include/linux/xarray.h, Linux 4.20+, where the IDR is
// built on it: struct idr's idr_rt is a struct xarray). The head and every
// slot hold an entry: NULL, an item pointer (low bits 00), a value (low bit
// 1), or an internal entry (low bits 10). An internal entry above 4096 is a
// node, at entry-2; smaller ones are sibling, retry and zero entries.
const (
	xaChunk    = 64 // slots per node (XA_CHUNK_SHIFT 6)
	maxXANodes = 1 << 16
)

// XALayout holds the offsets to walk an XArray or an IDR, from BTF.
type XALayout struct {
	head, shift, slots uint64 // xarray.xa_head, xa_node.shift, xa_node.slots
	idrRt              uint64 // idr.idr_rt (the IDR's XArray)
}

// NewXALayout reads the offsets from BTF. It fails on kernels before 4.20,
// whose IDR is a radix tree with another layout.
func NewXALayout(spec *btf.Spec) (XALayout, error) {
	var l XALayout
	var errs []error
	for _, f := range []struct {
		typ, path string
		dst       *uint64
	}{
		{"xarray", "xa_head", &l.head}, {"xa_node", "shift", &l.shift},
		{"xa_node", "slots", &l.slots}, {"idr", "idr_rt", &l.idrRt},
	} {
		o, err := Lookup(spec, f.typ, f.path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		*f.dst = o.Offset
	}
	return l, errors.Join(errs...)
}

// IDREntries returns the item pointers stored in the IDR at addr.
func IDREntries(m Memory, l XALayout, idr uint64) ([]uint64, error) {
	return XArrayEntries(m, l, idr+l.idrRt)
}

func isNode(e uint64) bool { return e&3 == 2 && e > 4096 }

// XArrayEntries returns the item pointers stored in the XArray at addr, in
// index order. Nodes that can't be read are an error: a partial list would
// look like hidden items.
func XArrayEntries(m Memory, l XALayout, xa uint64) ([]uint64, error) {
	heads, ok, err := ReadU64s(m, []uint64{xa + l.head})
	if err != nil {
		return nil, err
	}
	if !ok[0] {
		return nil, fmt.Errorf("xarray at %#x is not readable", xa)
	}
	var items []uint64
	visited := map[uint64]bool{}
	var walk func(entry uint64, depth int) error
	walk = func(entry uint64, depth int) error {
		switch {
		case entry == 0 || entry&1 == 1: // empty, or a value entry
			return nil
		case isNode(entry):
		case entry&3 == 2: // sibling, retry or zero entry
			return nil
		default:
			items = append(items, entry)
			return nil
		}
		node := entry - 2
		if visited[node] || depth > 16 || len(visited) >= maxXANodes {
			return fmt.Errorf("xarray at %#x is corrupted or looping", xa)
		}
		visited[node] = true
		reqs := make([]Req, 0, xaChunk*8/ChunkSize)
		for off := 0; off < xaChunk*8; off += ChunkSize {
			reqs = append(reqs, Req{Addr: node + l.slots + uint64(off), Len: ChunkSize})
		}
		got, err := m.Read(reqs)
		if err != nil {
			return err
		}
		for _, b := range got {
			if b == nil {
				return fmt.Errorf("xarray node %#x is not readable", node)
			}
			for i := 0; i+8 <= len(b); i += 8 {
				if err := walk(U64(b[i:]), depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(heads[0], 0); err != nil {
		return nil, err
	}
	return items, nil
}

// XALayoutAt builds a layout from given offsets, for tests that lay out an
// XArray in fake memory.
func XALayoutAt(head, shift, slots, idrRt uint64) XALayout {
	return XALayout{head: head, shift: shift, slots: slots, idrRt: idrRt}
}
