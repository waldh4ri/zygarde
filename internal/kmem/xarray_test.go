// Copyright (c) 2025-2026 waldh4ri
// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause

package kmem

import (
	"reflect"
	"testing"
)

var testXA = XALayout{head: 0x8, shift: 0x0, slots: 0x28, idrRt: 0x0}

// An IDR with one item in the head would be index 0; with more, a root node
// whose slots hold items, a value, a sibling entry and a child node.
func TestXArrayEntries(t *testing.T) {
	m := NewFake()
	base := uint64(0xffff888000100000)
	next := func() uint64 { base += 0x1000; return base }
	idr, root, child := next(), next(), next()
	a, b, c := next(), next(), next()

	m.Put64(idr+testXA.idrRt+testXA.head, root|2)
	m.Write(root, make([]byte, 0x28+64*8)) // map the whole node
	m.Put64(root+testXA.slots+0*8, a)
	m.Put64(root+testXA.slots+1*8, 0x55)  // value entry (low bit 1)
	m.Put64(root+testXA.slots+2*8, 2+4*3) // sibling entry: internal, small
	m.Put64(root+testXA.slots+3*8, child|2)
	m.Write(child, make([]byte, 0x28+64*8))
	m.Put64(child+testXA.slots+5*8, b)
	m.Put64(root+testXA.slots+63*8, c)

	got, err := IDREntries(m, testXA, idr)
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint64{a, b, c}; !reflect.DeepEqual(got, want) {
		t.Errorf("entries = %#x, want %#x", got, want)
	}

	// A single item in the head, and an empty array.
	single, empty := next(), next()
	m.Put64(single+testXA.head, a)
	m.Put64(empty+testXA.head, 0)
	if got, err := XArrayEntries(m, testXA, single); err != nil || !reflect.DeepEqual(got, []uint64{a}) {
		t.Errorf("single = %#x, %v", got, err)
	}
	if got, err := XArrayEntries(m, testXA, empty); err != nil || len(got) != 0 {
		t.Errorf("empty = %#x, %v", got, err)
	}

	// A node pointing back at itself is an error.
	loop, ln := next(), next()
	m.Write(ln, make([]byte, 0x28+64*8))
	m.Put64(loop+testXA.head, ln|2)
	m.Put64(ln+testXA.slots, ln|2)
	if _, err := XArrayEntries(m, testXA, loop); err == nil {
		t.Error("looping xarray: no error")
	}
	// An unreadable node is an error, not a short list.
	bad := next()
	m.Put64(bad+testXA.head, 0xffff888077770000|2)
	if _, err := XArrayEntries(m, testXA, bad); err == nil {
		t.Error("unreadable node: no error")
	}
}
