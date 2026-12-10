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

package connect_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	underlayconnect "github.com/scionproto/scion/control/underlay/connect"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/proto/endhost"
	"github.com/scionproto/scion/private/topology"
)

const testTopo = "testdata/topology.json"

func server(t *testing.T, file string) underlayconnect.UnderlayServer {
	t.Helper()
	loader, err := topology.NewLoader(topology.LoaderCfg{File: file})
	require.NoError(t, err)
	return underlayconnect.UnderlayServer{Topology: loader}
}

func list(t *testing.T, s underlayconnect.UnderlayServer, isdAS *uint64) (
	*endhost.ListUnderlaysResponse, error) {

	t.Helper()
	rep, err := s.ListUnderlays(context.Background(),
		connect.NewRequest(&endhost.ListUnderlaysRequest{IsdAs: isdAS}))
	if err != nil {
		return nil, err
	}
	return rep.Msg, nil
}

func ptr(ia string) *uint64 {
	v := uint64(addr.MustParseIA(ia))
	return &v
}

func TestListUnderlays(t *testing.T) {
	s := server(t, testTopo)
	zero := uint64(0)

	for name, isdAS := range map[string]*uint64{
		"no ISD-AS": nil,
		"zero":      &zero,
		"local AS":  ptr("1-ff00:0:311"),
	} {
		t.Run(name, func(t *testing.T) {
			rep, err := list(t, s, isdAS)
			require.NoError(t, err)
			require.NotNil(t, rep.Udp)
			assert.Equal(t, []*endhost.LocalAs{
				{IsdAs: uint64(addr.MustParseIA("1-ff00:0:311")), Mtu: 1472},
			}, rep.Udp.LocalAses)
			require.Len(t, rep.Udp.Routers, 2)
			for _, r := range rep.Udp.Routers {
				assert.Equal(t, uint32(1024), r.DirectPorts.Start)
				assert.Equal(t, uint32(65535), r.DirectPorts.End)
			}
		})
	}

	t.Run("other AS", func(t *testing.T) {
		rep, err := list(t, s, ptr("1-ff00:0:312"))
		require.NoError(t, err)
		assert.Nil(t, rep.Udp)
	})

	t.Run("wildcard", func(t *testing.T) {
		_, err := list(t, s, ptr("1-0"))
		assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	})
}

func TestListUnderlaysNoDispatchedPorts(t *testing.T) {
	raw, err := os.ReadFile(testTopo)
	require.NoError(t, err)
	var topo map[string]any
	require.NoError(t, json.Unmarshal(raw, &topo))
	delete(topo, "dispatched_ports")
	raw, err = json.Marshal(topo)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "topology.json")
	require.NoError(t, os.WriteFile(file, raw, 0o600))

	rep, err := list(t, server(t, file), nil)
	require.NoError(t, err)
	require.NotEmpty(t, rep.Udp.Routers)
	for _, r := range rep.Udp.Routers {
		// An explicit empty range.
		assert.Greater(t, r.DirectPorts.Start, r.DirectPorts.End)
	}
}
