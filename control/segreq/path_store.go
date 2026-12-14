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
	"time"

	"golang.org/x/sync/singleflight"
	cache "zgo.at/zcache/v2"

	"github.com/scionproto/scion/pkg/addr"
)

const (
	// StoreTTL is how long combined paths are cached.
	StoreTTL = time.Minute
	// MinSegmentLifetime is the minimum remaining lifetime of the segments in
	// computed paths. It exceeds StoreTTL, so segments outlive the cache entry.
	MinSegmentLifetime = StoreTTL + 10*time.Second
	// MaxStoreEntries is the maximum number of destinations in the Store.
	// When it is full, new entries are not cached until old ones expire.
	MaxStoreEntries = 10_000
	// MaxCombinedPaths is the maximum number of combined paths that are kept
	// per destination. The shortest paths are kept.
	MaxCombinedPaths = 100_000
	// ComputeTimeout bounds the shared computation of the paths to one
	// destination. The computation is independent of the callers' contexts,
	// so that one caller giving up does not fail the others.
	ComputeTimeout = 10 * time.Second
)

// Store caches the SortedPaths from the local AS to destination ASes. The
// source is always the local AS, so it is not part of the key.
//
// The paths must only contain segments valid for at least MinSegmentLifetime,
// so that the segments are still in the path DB while the paths are cached.
type Store struct {
	c     *cache.Cache[addr.IA, SortedPaths]
	group singleflight.Group
}

func NewStore() *Store {
	return &Store{
		c: cache.New[addr.IA, SortedPaths](StoreTTL, StoreTTL),
	}
}

// GetOrCompute returns the cached paths to dst. If there are none, it calls
// compute, sorts the result, keeps at most MaxCombinedPaths of the shortest
// paths and caches them. Concurrent calls for the same dst share one call of
// compute. Errors are not cached.
//
// The shared call of compute does not use the context of any one caller: it
// keeps the values of the first caller's context but not its cancellation,
// and is bounded by ComputeTimeout instead. A caller whose context is done
// returns early with the context's error; the computation goes on for the
// other callers.
func (s *Store) GetOrCompute(
	ctx context.Context,
	dst addr.IA,
	compute func(ctx context.Context) ([]CombinedPath, error),
) (SortedPaths, error) {

	if paths, ok := s.c.Get(dst); ok {
		return paths, nil
	}
	computeCtx := context.WithoutCancel(ctx)
	ch := s.group.DoChan(dst.String(), func() (any, error) {
		if paths, ok := s.c.Get(dst); ok {
			return paths, nil
		}
		ctx, cancel := context.WithTimeout(computeCtx, ComputeTimeout)
		defer cancel()
		paths, err := compute(ctx)
		if err != nil {
			return nil, err
		}
		sorted := SortPaths(paths).truncate(MaxCombinedPaths)
		if s.c.ItemCount() < MaxStoreEntries {
			s.c.Set(dst, sorted)
		}
		return sorted, nil
	})
	select {
	case <-ctx.Done():
		return SortedPaths{}, ctx.Err()
	case r := <-ch:
		if r.Err != nil {
			return SortedPaths{}, r.Err
		}
		return r.Val.(SortedPaths), nil
	}
}
