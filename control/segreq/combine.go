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
	"time"

	"github.com/scionproto/scion/pkg/addr"
	seg "github.com/scionproto/scion/pkg/segment"
)

// CombineSegments returns all combinations of up, core and down segments that
// form a path from src to dst. Segments that do not fit into such a path, or
// that have a hop field expiring before validUntil, are ignored.
//
// Segments are in construction direction: up and down segments start at a
// core AS, a core segment starts at the core AS on the destination side. The
// valid combinations are:
//
//	up:              up.First == dst
//	core:            core.Last == src, core.First == dst
//	down:            down.First == src
//	up+core:         up.First == core.Last, core.First == dst
//	core+down:       core.Last == src, core.First == down.First
//	up+down:         up.First == down.First
//	up+core+down:    up.First == core.Last, core.First == down.First
func CombineSegments(
	src, dst addr.IA,
	validUntil time.Time,
	ups, cores, downs []*seg.PathSegment,
) []CombinedPath {

	usable := func(s *seg.PathSegment) bool {
		return s != nil && len(s.ASEntries) > 0 && !s.MinExpiry().Before(validUntil)
	}
	// Index the up and down segments that end at src or dst by their core AS.
	upsByCore := make(map[addr.IA][]*seg.PathSegment)
	for _, s := range ups {
		if usable(s) && s.LastIA() == src {
			upsByCore[s.FirstIA()] = append(upsByCore[s.FirstIA()], s)
		}
	}
	downsByCore := make(map[addr.IA][]*seg.PathSegment)
	for _, s := range downs {
		if usable(s) && s.LastIA() == dst {
			downsByCore[s.FirstIA()] = append(downsByCore[s.FirstIA()], s)
		}
	}

	var paths []CombinedPath
	// Single segment paths.
	for _, up := range upsByCore[dst] {
		paths = append(paths, CombinedPath{UpSegment: up})
	}
	for _, down := range downsByCore[src] {
		paths = append(paths, CombinedPath{DownSegment: down})
	}
	// Paths with a core segment.
	for _, core := range cores {
		if !usable(core) {
			continue
		}
		srcSide, dstSide := core.LastIA(), core.FirstIA()
		if srcSide == dstSide {
			continue
		}
		// nil stands for no segment. That is only possible if the core segment
		// itself ends at src or starts at dst.
		upOptions := upsByCore[srcSide]
		if srcSide == src {
			upOptions = append([]*seg.PathSegment{nil}, upOptions...)
		}
		downOptions := downsByCore[dstSide]
		if dstSide == dst {
			downOptions = append([]*seg.PathSegment{nil}, downOptions...)
		}
		for _, up := range upOptions {
			for _, down := range downOptions {
				paths = append(paths, CombinedPath{
					UpSegment:   up,
					CoreSegment: core,
					DownSegment: down,
				})
			}
		}
	}
	// up+down paths joined at a common core AS. Joining at dst would need an
	// empty down segment; that path is the single up segment above.
	if src != dst {
		for coreIA, upSegs := range upsByCore {
			if coreIA == dst {
				continue
			}
			for _, up := range upSegs {
				for _, down := range downsByCore[coreIA] {
					paths = append(paths, CombinedPath{UpSegment: up, DownSegment: down})
				}
			}
		}
	}
	return paths
}
