// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package segreq

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"sort"

	seg "github.com/scionproto/scion/pkg/segment"
)

// CombinedPath is a path made of up to three path segments. It is only used
// while computing the paths, see SortPaths.
type CombinedPath struct {
	UpSegment   *seg.PathSegment
	CoreSegment *seg.PathSegment
	DownSegment *seg.PathSegment
}

// Length returns the number of AS entries of the path.
func (c *CombinedPath) Length() int {
	l := 0
	for _, s := range c.segments() {
		if s != nil {
			l += len(s.ASEntries)
		}
	}
	return l
}

func (c *CombinedPath) segments() [numSegTypes]*seg.PathSegment {
	return [numSegTypes]*seg.PathSegment{c.UpSegment, c.CoreSegment, c.DownSegment}
}

// Positions of the segments in a path.
const (
	posUp = iota
	posCore
	posDown
	numSegTypes
)

// segID is the ID of a path segment, see seg.PathSegment.ID.
type segID [sha256.Size]byte

// noSeg marks an absent segment in a pathRef.
const noSeg = -1

// pathRef is the compact form of a CombinedPath. It refers to the segments by
// their index in SortedPaths.ids.
type pathRef struct {
	length int32
	segs   [numSegTypes]int32 // index into SortedPaths.ids, or noSeg
}

// compare orders paths by length, then by the IDs of their up, core and down
// segments, where an absent segment comes first. Because the IDs are sorted,
// comparing the indices is the same as comparing the IDs.
func (a pathRef) compare(b pathRef) int {
	if c := cmp.Compare(a.length, b.length); c != 0 {
		return c
	}
	for i := range a.segs {
		if c := cmp.Compare(a.segs[i], b.segs[i]); c != 0 {
			return c
		}
	}
	return 0
}

// SortedPaths is a list of unique paths in pagination order. It holds only
// the IDs of the segments, not the segments. Create it with SortPaths.
type SortedPaths struct {
	// ids are the IDs of all segments, unique and ascending.
	ids []segID
	// paths are unique and ascending, see pathRef.compare.
	paths []pathRef
}

// SortPaths sorts the paths by length, then by the IDs of their segments, and
// removes duplicates, i.e., paths whose segments have the same IDs. The result
// does not depend on the order of the input.
func SortPaths(paths []CombinedPath) SortedPaths {
	// Segments are shared by many paths, compute each segment ID only once.
	byPtr := make(map[*seg.PathSegment]segID)
	for _, p := range paths {
		for _, s := range p.segments() {
			if _, ok := byPtr[s]; s != nil && !ok {
				byPtr[s] = segID(s.ID())
			}
		}
	}
	ids := make([]segID, 0, len(byPtr))
	for _, id := range byPtr {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b segID) int { return bytes.Compare(a[:], b[:]) })
	ids = slices.Clip(slices.Compact(ids))
	index := make(map[*seg.PathSegment]int32, len(byPtr))
	for s, id := range byPtr {
		i, _ := slices.BinarySearchFunc(ids, id, func(a, b segID) int {
			return bytes.Compare(a[:], b[:])
		})
		index[s] = int32(i)
	}

	refs := make([]pathRef, 0, len(paths))
	for _, p := range paths {
		ref := pathRef{length: int32(p.Length())}
		for i, s := range p.segments() {
			ref.segs[i] = noSeg
			if s != nil {
				ref.segs[i] = index[s]
			}
		}
		refs = append(refs, ref)
	}
	slices.SortFunc(refs, pathRef.compare)
	return SortedPaths{ids: ids, paths: slices.Clip(slices.Compact(refs))}
}

// Len returns the number of paths.
func (s SortedPaths) Len() int {
	return len(s.paths)
}

// id returns the ID of the segment at index i.
func (s SortedPaths) id(i int32) []byte {
	return s.ids[i][:]
}

// key returns the sort key of a path, which is used in page tokens:
// length (4 bytes, big-endian) | up | core | down, where a segment is 0x00 if
// absent, or 0x01 | segment ID. Keys order like pathRef.compare, but unlike
// indices they stay valid when the paths are recomputed. buf is reused.
func (s SortedPaths) key(buf []byte, p pathRef) []byte {
	key := binary.BigEndian.AppendUint32(buf[:0], uint32(p.length))
	for _, i := range p.segs {
		if i == noSeg {
			key = append(key, 0)
			continue
		}
		key = append(key, 1)
		key = append(key, s.id(i)...)
	}
	return key
}

// search returns the index of the first path whose key is >= key.
func (s SortedPaths) search(key []byte) int {
	var buf []byte
	return sort.Search(len(s.paths), func(i int) bool {
		buf = s.key(buf, s.paths[i])
		return bytes.Compare(buf, key) >= 0
	})
}

// truncate returns the first n paths.
func (s SortedPaths) truncate(n int) SortedPaths {
	if len(s.paths) <= n {
		return s
	}
	return SortedPaths{ids: s.ids, paths: s.paths[:n]}
}
