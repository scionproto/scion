// Copyright 2026 SCION Association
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

package pathhealth_test

import (
	"encoding/json"
	"fmt"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/gateway/pathhealth"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/path"
	"github.com/scionproto/scion/private/path/pathpol"
)

const (
	deadReason     = "dead (probes are not passing through)"
	rejectedReason = "rejected by path policy"
)

var (
	via130 = transitPath(addr.MustParseIA("1-ff00:0:130"), 1)
	via140 = transitPath(addr.MustParseIA("1-ff00:0:140"), 2)
	via150 = transitPath(addr.MustParseIA("1-ff00:0:150"), 3)
)

type selectable struct {
	path  snet.Path
	alive bool
}

func (s selectable) Path() snet.Path { return s.path }

func (s selectable) State() pathhealth.State { return pathhealth.State{IsAlive: s.alive} }

func transitPath(transit addr.IA, ingress iface.ID) snet.Path {
	local := addr.MustParseIA("1-ff00:0:120")
	remote := addr.MustParseIA("1-ff00:0:111")
	return path.Path{
		Src: local,
		Dst: remote,
		Meta: snet.PathMetadata{Interfaces: []snet.PathInterface{
			{IA: local, ID: 1},
			{IA: transit, ID: 2},
			{IA: transit, ID: 3},
			{IA: remote, ID: ingress},
		}},
	}
}

func mustPolicy(t *testing.T, raw string) *pathpol.Policy {
	t.Helper()
	var pol pathpol.Policy
	require.NoError(t, json.Unmarshal([]byte(raw), &pol))
	sort.SliceStable(pol.Options, func(i, j int) bool {
		return pol.Options[i].Weight > pol.Options[j].Weight
	})
	return &pol
}

func pathInfo(p snet.Path, rejectReason string) pathhealth.PathInfoEntry {
	return pathhealth.PathInfoEntry{
		Path:         fmt.Sprint(p),
		Rejected:     rejectReason != "",
		RejectReason: rejectReason,
	}
}

func TestFilteringPathSelectorOptions(t *testing.T) {
	policy := mustPolicy(t, `{
		"acl": ["- 1-ff00:0:150", "+"],
		"options": [
			{"weight": 1, "policy": {"acl": ["- 1-ff00:0:140", "+"]}},
			{"policy": {}}
		]
	}`)
	testCases := map[string]struct {
		Selectables []pathhealth.Selectable
		Expected    pathhealth.Selection
	}{
		"the option with the highest weight": {
			Selectables: []pathhealth.Selectable{
				selectable{path: via130, alive: true},
				selectable{path: via140, alive: true},
				selectable{path: via150, alive: true},
			},
			Expected: pathhealth.Selection{
				Paths: []snet.Path{via130},
				PathInfo: pathhealth.PathInfo{
					pathInfo(via130, ""),
					pathInfo(via140, rejectedReason),
					pathInfo(via150, rejectedReason),
				},
				PathsAlive:    1,
				PathsRejected: 2,
			},
		},
		"the next option when no path of the highest weight is alive": {
			Selectables: []pathhealth.Selectable{
				selectable{path: via130, alive: false},
				selectable{path: via140, alive: true},
				selectable{path: via150, alive: true},
			},
			Expected: pathhealth.Selection{
				Paths: []snet.Path{via140},
				PathInfo: pathhealth.PathInfo{
					pathInfo(via140, ""),
					pathInfo(via130, deadReason),
					pathInfo(via150, rejectedReason),
				},
				PathsAlive:    1,
				PathsDead:     1,
				PathsRejected: 1,
			},
		},
		"a dead path is checked alone": {
			Selectables: []pathhealth.Selectable{
				selectable{path: via130, alive: false},
				selectable{path: via140, alive: false},
			},
			Expected: pathhealth.Selection{
				Paths: []snet.Path{},
				PathInfo: pathhealth.PathInfo{
					pathInfo(via130, deadReason),
					pathInfo(via140, deadReason),
				},
				PathsDead: 2,
			},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			selector := pathhealth.FilteringPathSelector{
				PathPolicy:      policy,
				RevocationStore: &pathhealth.MemoryRevocationStore{},
				PathCount:       3,
			}
			assert.Equal(t, tc.Expected, selector.Select(tc.Selectables, nil))
		})
	}
}

func TestFilteringPathSelectorWithoutOptions(t *testing.T) {
	selector := pathhealth.FilteringPathSelector{
		PathPolicy:      mustPolicy(t, `{"acl": ["- 1-ff00:0:150", "+"]}`),
		RevocationStore: &pathhealth.MemoryRevocationStore{},
		PathCount:       3,
	}
	via150Ingress4 := transitPath(addr.MustParseIA("1-ff00:0:150"), 4)
	selection := selector.Select([]pathhealth.Selectable{
		selectable{path: via150, alive: true},
		selectable{path: via130, alive: true},
		selectable{path: via150Ingress4, alive: false},
		selectable{path: via140, alive: false},
	}, nil)
	assert.Equal(t, pathhealth.Selection{
		Paths: []snet.Path{via130},
		PathInfo: pathhealth.PathInfo{
			pathInfo(via130, ""),
			pathInfo(via140, deadReason),
			pathInfo(via150, rejectedReason),
			pathInfo(via150Ingress4, rejectedReason),
		},
		PathsAlive:    1,
		PathsDead:     1,
		PathsRejected: 2,
	}, selection)
}
