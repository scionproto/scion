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
	"context"
	"errors"
	"fmt"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/proto/endhost"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/private/pagination"
)

// MaxSegmentsPageSize is the maximum (and default) number of segments returned per page.
const MaxSegmentsPageSize = 64

// ErrSegmentsUnavailable means that the path segments of a page could not be
// loaded. The client can retry.
var ErrSegmentsUnavailable = errors.New("path segments are not available")

// PathSource provides the paths of a request and loads their segments.
type PathSource interface {
	// Paths returns all paths for the request.
	Paths(ctx context.Context) (SortedPaths, error)
	// Segments loads the path segments with the given IDs. Segments that are
	// not available anymore are left out.
	Segments(ctx context.Context, ids [][]byte) ([]*seg.PathSegment, error)
}

// PageSegments returns one page of path segments for the given request.
//
// Every page contains at most page_size segments, and within a page all
// segments are unique. Segments may repeat over different pages.
// Every page, including the last one, contains the segments to construct at
// least one full path, if valid paths exist. Every path is fully contained in
// at least one page. Paths are processed in the order of the SortedPaths,
// i.e., shortest paths first.
//
// The page size and page token are validated before the paths are fetched.
//
// The page token is a cursor holding the sort key of the first path of the
// next page. If the paths are recomputed while a client is paginating, the
// client continues at the same path. Paths that are added in the meantime may
// or may not be included.
//
// Only the segments of the page are loaded. If one is missing, the error wraps
// ErrSegmentsUnavailable.
//
// Invalid page sizes and page tokens result in errors wrapping
// pagination.ErrInvalidPageSize and pagination.ErrInvalidPageToken. This
// includes a page size that is too small to hold the next path.
func PageSegments(
	ctx context.Context,
	req *endhost.ListSegmentsRequest,
	src PathSource,
) (*endhost.ListSegmentsResponse, error) {

	pageSize, err := pagination.PageSize(req.PageSize, MaxSegmentsPageSize)
	if err != nil {
		return nil, err
	}
	reqHash := segmentsRequestHash(req)
	cursor, err := pagination.DecodeToken(req.PageToken, reqHash)
	if err != nil {
		return nil, err
	}
	paths, err := src.Paths(ctx)
	if err != nil {
		return nil, err
	}
	start := 0
	if cursor != nil {
		start = paths.search(cursor)
	}
	page, next := getPage(paths.paths, len(paths.ids), pageSize, start)
	if next == start {
		return nil, serrors.JoinNoStack(pagination.ErrInvalidPageSize, nil,
			"reason", "page size too small to hold the next path",
			"page_size", pageSize, "path_segments", segmentCount(paths.paths[start]))
	}

	// Load the segments of the page, each once even if used at several
	// positions.
	var ids [][]byte
	queued := make(map[int32]bool)
	for _, idxs := range page {
		for _, i := range idxs {
			if !queued[i] {
				queued[i] = true
				ids = append(ids, paths.id(i))
			}
		}
	}
	segsByID := make(map[segID]*seg.PathSegment, len(ids))
	if len(ids) > 0 {
		loaded, err := src.Segments(ctx, ids)
		if err != nil {
			return nil, err
		}
		for _, s := range loaded {
			segsByID[segID(s.ID())] = s
		}
	}

	var pbs [numSegTypes][]*cppb.PathSegment
	for pos, idxs := range page {
		pbs[pos] = make([]*cppb.PathSegment, 0, len(idxs))
		for _, i := range idxs {
			s, ok := segsByID[paths.ids[i]]
			if !ok {
				return nil, serrors.JoinNoStack(ErrSegmentsUnavailable, nil,
					"segment_id", fmt.Sprintf("%x", paths.id(i)))
			}
			pbs[pos] = append(pbs[pos], seg.PathSegmentToPB(s))
		}
	}
	rep := &endhost.ListSegmentsResponse{
		UpSegments:   pbs[posUp],
		CoreSegments: pbs[posCore],
		DownSegments: pbs[posDown],
	}
	if next >= 0 {
		rep.NextPageToken = pagination.EncodeToken(reqHash, paths.key(nil, paths.paths[next]))
	}
	return rep, nil
}

// segmentsRequestHash hashes all request parameters except for the page size
// and the page token.
func segmentsRequestHash(req *endhost.ListSegmentsRequest) []byte {
	h := pagination.NewRequestHasher()
	h.Uint64(uint64(addr.IA(req.SrcIsdAs)))
	h.Uint64(uint64(addr.IA(req.DstIsdAs)))
	return h.Sum()
}

func segmentCount(p pathRef) int {
	n := 0
	for _, i := range p.segs {
		if i != noSeg {
			n++
		}
	}
	return n
}

// getPage takes the sorted paths, the number of distinct segments, the page
// size and the index of the first path of the page. It returns the segments of
// the page per position (up, core, down), as indices into SortedPaths.ids, and
// the index of the first path of the next page, or -1 if this is the last
// page. In total, the page has at most pageSize segments.
// All paths in paths[start:next] are fully contained in the page. If the page
// is not the last one and next == start, the page size is too small to hold
// paths[start].
func getPage(paths []pathRef, numSegs int, pageSize int, start int) (
	[numSegTypes][]int32, int) {

	var page [numSegTypes][]int32
	for pos := range page {
		page[pos] = []int32{}
	}
	var used [numSegTypes][]bool
	for pos := range used {
		used[pos] = make([]bool, numSegs)
	}
	total := func() int { return len(page[posUp]) + len(page[posCore]) + len(page[posDown]) }
	isNew := func(p pathRef, pos int) bool {
		return p.segs[pos] != noSeg && !used[pos][p.segs[pos]]
	}
	add := func(p pathRef, pos int) {
		if !isNew(p, pos) {
			return
		}
		used[pos][p.segs[pos]] = true
		page[pos] = append(page[pos], p.segs[pos])
	}

	target := pageSize / 3

	i := start
	for ; i < len(paths); i++ {
		p := paths[i]
		if total() >= pageSize {
			break
		}
		// Skip paths that add no new segment to a position below its target.
		score := 0
		for pos := range page {
			if isNew(p, pos) && len(page[pos]) < target {
				score++
			}
		}
		if score == 0 {
			continue
		}
		// Add only the segments of positions below their target.
		for pos := range page {
			if len(page[pos]) < target {
				add(p, pos)
			}
		}
	}
	partialPath := false
	// We have now included the path segments for at least the paths
	// paths[start : start+target]. Now fill up the page with segments of
	// additional paths.
	for i = start + target; i < len(paths); i++ {
		p := paths[i]
		if total() >= pageSize {
			break
		}
		// tryAdd adds the segment at pos if there is room. It returns false if
		// the segment is missing on the page and there is no room for it.
		tryAdd := func(pos int) bool {
			if p.segs[pos] == noSeg {
				return false
			}
			if !isNew(p, pos) {
				return true
			}
			if total() >= pageSize {
				return false
			}
			add(p, pos)
			return true
		}
		tryAdd(posUp)
		if p.segs[posCore] != noSeg && !tryAdd(posCore) {
			partialPath = true
			break
		}
		if p.segs[posDown] != noSeg && !tryAdd(posDown) {
			partialPath = true
			break
		}
	}
	if total() < pageSize || (i == len(paths) && !partialPath) {
		// we have reached the last page (i.e. together with the current page,
		// the endhost should have received all path segments)
		return page, -1
	}
	return page, i
}
