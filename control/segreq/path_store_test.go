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
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/control/segreq"
	"github.com/scionproto/scion/pkg/addr"
)

// counter computes fixed paths and counts the computations per destination.
type counter struct {
	calls map[addr.IA]int
	paths []segreq.CombinedPath
}

func newCounter(paths []segreq.CombinedPath) *counter {
	return &counter{calls: make(map[addr.IA]int), paths: paths}
}

func (c *counter) get(t *testing.T, store *segreq.Store, dst addr.IA) segreq.SortedPaths {
	t.Helper()
	paths, err := store.GetOrCompute(context.Background(), dst,
		func(context.Context) ([]segreq.CombinedPath, error) {
			c.calls[dst]++
			return c.paths, nil
		})
	require.NoError(t, err)
	return paths
}

func TestStoreGetOrCompute(t *testing.T) {
	f := newSegs()
	paths := []segreq.CombinedPath{
		{UpSegment: f.mk("upA", coreA, leafL)},
		{UpSegment: f.mk("upB", coreB, leafL), CoreSegment: f.mk("coreA<-B", coreA, coreB)},
	}

	t.Run("caches results per destination", func(t *testing.T) {
		store := segreq.NewStore()
		c := newCounter(paths)
		for range 3 {
			assert.Equal(t, 2, c.get(t, store, coreA).Len())
		}
		c.get(t, store, coreB)
		assert.Equal(t, map[addr.IA]int{coreA: 1, coreB: 1}, c.calls)
	})

	t.Run("does not cache errors", func(t *testing.T) {
		store := segreq.NewStore()
		_, err := store.GetOrCompute(context.Background(), coreA,
			func(context.Context) ([]segreq.CombinedPath, error) {
				return nil, errors.New("fail")
			})
		require.Error(t, err)
		c := newCounter(paths)
		assert.Equal(t, 2, c.get(t, store, coreA).Len())
		assert.Equal(t, 1, c.calls[coreA])
	})
}
