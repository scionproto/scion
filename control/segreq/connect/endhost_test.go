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
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/control/segreq"
	segreqconnect "github.com/scionproto/scion/control/segreq/connect"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/proto/endhost"
)

func TestListSegmentsValidation(t *testing.T) {
	local := addr.MustParseIA("1-ff00:0:110")
	s := segreqconnect.EndhostServer{
		LocalIA:   local,
		PathStore: segreq.NewStore(),
	}
	testCases := map[string]struct {
		src, dst addr.IA
		code     connect.Code
	}{
		"foreign src":  {src: addr.MustParseIA("1-ff00:0:111"), dst: local, code: connect.CodeInvalidArgument},
		"wildcard src": {src: addr.MustParseIA("1-0"), dst: local, code: connect.CodeInvalidArgument},
		"wildcard dst AS": {
			src: local, dst: addr.MustParseIA("1-0"), code: connect.CodeInvalidArgument,
		},
		"wildcard dst ISD": {
			src: local, dst: addr.MustParseIA("0-0"), code: connect.CodeInvalidArgument,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			_, err := s.ListSegments(context.Background(),
				connect.NewRequest(&endhost.ListSegmentsRequest{
					SrcIsdAs: uint64(tc.src),
					DstIsdAs: uint64(tc.dst),
				}))
			require.Error(t, err)
			assert.Equal(t, tc.code, connect.CodeOf(err))
		})
	}

	t.Run("local AS returns empty response", func(t *testing.T) {
		rep, err := s.ListSegments(context.Background(),
			connect.NewRequest(&endhost.ListSegmentsRequest{
				SrcIsdAs: uint64(local),
				DstIsdAs: uint64(local),
			}))
		require.NoError(t, err)
		assert.Empty(t, rep.Msg.UpSegments)
		assert.Empty(t, rep.Msg.CoreSegments)
		assert.Empty(t, rep.Msg.DownSegments)
	})
}
