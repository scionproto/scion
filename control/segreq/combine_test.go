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

package segreq_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/scionproto/scion/control/segreq"
	"github.com/scionproto/scion/pkg/addr"
	seg "github.com/scionproto/scion/pkg/segment"
)

var (
	coreA = addr.MustParseIA("1-ff00:0:1")
	coreB = addr.MustParseIA("1-ff00:0:2")
	leafL = addr.MustParseIA("1-ff00:0:10")
	leafD = addr.MustParseIA("1-ff00:0:20")
	coreX = addr.MustParseIA("2-ff00:0:1")
)

// segs builds named path segments. Each segment is given in construction
// direction, i.e., from the AS that originated the beacon.
type segs struct {
	n     uint16
	names map[*seg.PathSegment]string
}

func newSegs() *segs {
	return &segs{names: make(map[*seg.PathSegment]string)}
}

func (f *segs) mk(name string, ias ...addr.IA) *seg.PathSegment {
	f.n++
	s := &seg.PathSegment{Info: seg.Info{Timestamp: time.Now()}}
	for _, ia := range ias {
		e := seg.ASEntry{Local: ia}
		// Make the segment ID unique.
		e.HopEntry.HopField.ConsIngress = f.n
		s.ASEntries = append(s.ASEntries, e)
	}
	f.names[s] = name
	return s
}

func (f *segs) describe(paths []segreq.CombinedPath) []string {
	name := func(s *seg.PathSegment) string {
		if s == nil {
			return "-"
		}
		return f.names[s]
	}
	var r []string
	for _, p := range paths {
		r = append(r, name(p.UpSegment)+"|"+name(p.CoreSegment)+"|"+name(p.DownSegment))
	}
	return r
}

func TestCombineSegments(t *testing.T) {
	type input struct {
		src, dst          addr.IA
		ups, cores, downs []*seg.PathSegment
	}
	testCases := map[string]struct {
		build    func(f *segs) input
		expected []string
	}{
		"non-core to own core, multi-core ISD": {
			// The direct up segment to A must be returned even though a
			// detour via core B exists.
			build: func(f *segs) input {
				return input{
					src: leafL, dst: coreA,
					ups: []*seg.PathSegment{
						f.mk("upA", coreA, leafL),
						f.mk("upB", coreB, leafL),
					},
					cores: []*seg.PathSegment{
						f.mk("coreA<-B", coreA, coreB), // core segment B->A
					},
				}
			},
			expected: []string{"upA|-|-", "upB|coreA<-B|-"},
		},
		"core to non-core, multi-core ISD": {
			build: func(f *segs) input {
				return input{
					src: coreB, dst: leafL,
					cores: []*seg.PathSegment{
						f.mk("coreA<-B", coreA, coreB), // core segment B->A
					},
					downs: []*seg.PathSegment{
						f.mk("downA", coreA, leafL),
						f.mk("downB", coreB, leafL),
					},
				}
			},
			expected: []string{"-|-|downB", "-|coreA<-B|downA"},
		},
		"up and down must attach to opposite ends of core": {
			build: func(f *segs) input {
				return input{
					src: leafL, dst: leafD,
					ups: []*seg.PathSegment{
						f.mk("upA", coreA, leafL),
					},
					cores: []*seg.PathSegment{
						f.mk("coreA<-B", coreA, coreB), // core segment B->A
						f.mk("coreB<-A", coreB, coreA), // core segment A->B
					},
					downs: []*seg.PathSegment{
						f.mk("downA", coreA, leafD),
						f.mk("downB", coreB, leafD),
					},
				}
			},
			// Not upA|coreA<-B|downA, not upA|coreB<-A|downA, and not
			// upA|coreA<-B|downB (core segment in the wrong direction).
			expected: []string{"upA|-|downA", "upA|coreB<-A|downB"},
		},
		"core to core": {
			build: func(f *segs) input {
				return input{
					src: coreA, dst: coreX,
					cores: []*seg.PathSegment{
						f.mk("coreX<-A", coreX, coreA), // core segment A->X
						f.mk("coreA<-X", coreA, coreX), // wrong direction
						f.mk("coreX<-B", coreX, coreB), // does not start at src
					},
				}
			},
			expected: []string{"-|coreX<-A|-"},
		},
		"non-core to core in other ISD": {
			build: func(f *segs) input {
				return input{
					src: leafL, dst: coreX,
					ups: []*seg.PathSegment{
						f.mk("upA", coreA, leafL),
						f.mk("upB", coreB, leafL),
					},
					cores: []*seg.PathSegment{
						f.mk("coreX<-A", coreX, coreA),
						f.mk("coreX<-B", coreX, coreB),
						f.mk("coreB<-A", coreB, coreA), // does not end at dst
					},
				}
			},
			expected: []string{"upA|coreX<-A|-", "upB|coreX<-B|-"},
		},
		"segments not attached to src or dst are ignored": {
			build: func(f *segs) input {
				return input{
					src: leafL, dst: leafD,
					ups: []*seg.PathSegment{
						f.mk("upA-other", coreA, coreB),
					},
					downs: []*seg.PathSegment{
						f.mk("downA-other", coreA, leafL),
						{}, // empty segment
					},
				}
			},
			expected: nil,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			f := newSegs()
			in := tc.build(f)
			paths := segreq.CombineSegments(in.src, in.dst, time.Now(),
				in.ups, in.cores, in.downs)
			assert.ElementsMatch(t, tc.expected, f.describe(paths))
		})
	}
}

func TestCombineSegmentsExpiry(t *testing.T) {
	f := newSegs()
	// Hop fields expire about 5.6 minutes after the segment timestamp, so upB
	// expires in about 40 seconds.
	upA := f.mk("upA", coreA, leafL)
	upB := f.mk("upB", coreB, leafL)
	upB.Info.Timestamp = time.Now().Add(-5 * time.Minute)
	core := f.mk("coreA<-B", coreA, coreB)
	ups := []*seg.PathSegment{upA, upB}
	cores := []*seg.PathSegment{core}

	paths := segreq.CombineSegments(leafL, coreA, time.Now().Add(time.Minute), ups, cores, nil)
	assert.ElementsMatch(t, []string{"upA|-|-"}, f.describe(paths))

	paths = segreq.CombineSegments(leafL, coreA, time.Now(), ups, cores, nil)
	assert.ElementsMatch(t, []string{"upA|-|-", "upB|coreA<-B|-"}, f.describe(paths))
}
