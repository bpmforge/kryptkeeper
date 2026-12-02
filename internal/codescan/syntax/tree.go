// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import "sort"

// Node is one tree-sitter node in pre-order. Indexes are positions in
// Tree.Nodes; -1 means none.
type Node struct {
	// Type and Field are interned names from the grammar (kk_symbol_name,
	// kk_field_name); Field is the name this node has in its parent.
	Type, Field string
	// Start and End are byte offsets, End exclusive.
	Start, End  uint32
	Parent      int32
	FirstChild  int32
	NextSibling int32
	Named       bool
	// Error marks an ERROR node or a MISSING one the parser inserted.
	Error bool
}

// Tree is a parsed file. Nodes[0] is the root.
type Tree struct {
	Nodes    []Node
	Src      []byte
	HasError bool

	lines []uint32
}

// Text returns the source of node i.
func (t *Tree) Text(i int32) string {
	if i < 0 || int(i) >= len(t.Nodes) {
		return ""
	}
	n := &t.Nodes[i]
	return string(t.Src[n.Start:n.End])
}

// Children returns the child indexes of node i in source order.
func (t *Tree) Children(i int32) []int32 {
	var out []int32
	for c := t.Nodes[i].FirstChild; c >= 0; c = t.Nodes[c].NextSibling {
		out = append(out, c)
	}
	return out
}

// ChildByField returns the first child of i that has the field name, or -1.
func (t *Tree) ChildByField(i int32, field string) int32 {
	for c := t.Nodes[i].FirstChild; c >= 0; c = t.Nodes[c].NextSibling {
		if t.Nodes[c].Field == field {
			return c
		}
	}
	return -1
}

// Pos converts a byte offset to a 1-based line and byte column.
func (t *Tree) Pos(off uint32) (line, col int) {
	if t.lines == nil {
		t.lines = lineStarts(t.Src)
	}
	return posIn(t.lines, off)
}

func lineStarts(src []byte) []uint32 {
	starts := []uint32{0}
	for i, b := range src {
		if b == '\n' {
			starts = append(starts, uint32(i+1))
		}
	}
	return starts
}

func posIn(starts []uint32, off uint32) (line, col int) {
	i := sort.Search(len(starts), func(i int) bool { return starts[i] > off }) - 1
	if i < 0 {
		i = 0
	}
	return i + 1, int(off-starts[i]) + 1
}

// link fills FirstChild and NextSibling from Parent. The table is pre-order,
// so every child follows its parent and siblings arrive in order; no recursion.
func (t *Tree) link() {
	last := make([]int32, len(t.Nodes))
	for i := range t.Nodes {
		t.Nodes[i].FirstChild, t.Nodes[i].NextSibling, last[i] = -1, -1, -1
	}
	for i := range t.Nodes {
		p := t.Nodes[i].Parent
		if p < 0 {
			continue
		}
		if last[p] < 0 {
			t.Nodes[p].FirstChild = int32(i)
		} else {
			t.Nodes[last[p]].NextSibling = int32(i)
		}
		last[p] = int32(i)
	}
}
