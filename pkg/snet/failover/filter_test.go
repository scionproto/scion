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

package failover

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
)

func TestFilter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	local := &snet.UDPAddr{IA: ia110, Host: &net.UDPAddr{IP: net.ParseIP("10.0.0.10")}}

	// The fake routing table: 10.0.0.1 and 10.0.0.2 are reached from the
	// local address, 10.1.0.1 from another interface, 10.9.9.9 not at all.
	lookups := map[string]int{}
	resolve := func(dst net.IP) (net.IP, error) {
		lookups[dst.String()]++
		switch dst.String() {
		case "10.0.0.1", "10.0.0.2":
			return net.ParseIP("10.0.0.10"), nil
		case "10.1.0.1":
			return net.ParseIP("10.1.0.10"), nil
		default:
			return nil, errors.New("network unreachable")
		}
	}
	withNextHop := func(p snetpath.Path, nh string) snetpath.Path {
		p.NextHop = &net.UDPAddr{IP: net.ParseIP(nh), Port: 30041}
		return p
	}
	withExpiry := func(p snetpath.Path, exp time.Time) snetpath.Path {
		p.Meta.Expiry = exp
		return p
	}
	wrongSrc := p0
	wrongSrc.Src = ia111
	wrongDst := p0
	wrongDst.Dst = ia112
	noNextHop := p0
	noNextHop.NextHop = nil

	testCases := map[string]struct {
		path   snet.Path
		reason error
	}{
		"valid":                 {path: p0},
		"valid, not expired":    {path: withExpiry(p1, now.Add(time.Hour))},
		"valid, other next hop": {path: p2},
		"wrong source":          {path: wrongSrc, reason: ErrWrongSource},
		"wrong destination":     {path: wrongDst, reason: ErrWrongDestination},
		"expired":               {path: withExpiry(p1, now), reason: ErrPathExpired},
		"no next hop":           {path: noNextHop, reason: ErrNoNextHop},
		"next hop on other interface": {
			path:   withNextHop(p0, "10.1.0.1"),
			reason: ErrNextHopUnreachable,
		},
		"next hop unreachable": {
			path:   withNextHop(p0, "10.9.9.9"),
			reason: ErrNextHopUnreachable,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			ok, rejected := filter(local, ia120, []snet.Path{tc.path}, now, resolve)
			if tc.reason == nil {
				assert.Equal(t, []snet.Path{tc.path}, ok)
				assert.Empty(t, rejected)
				return
			}
			assert.Empty(t, ok)
			require.Len(t, rejected, 1)
			assert.Equal(t, tc.path, rejected[0].Path)
			assert.ErrorIs(t, rejected[0].Reason, tc.reason)
		})
	}

	t.Run("keeps order and looks up each next hop once", func(t *testing.T) {
		clear(lookups)
		paths := []snet.Path{p2, withNextHop(p0, "10.1.0.1"), p0, p1, withNextHop(p1, "10.1.0.1")}
		ok, rejected := filter(local, ia120, paths, now, resolve)
		assert.Equal(t, []snet.Path{p2, p0, p1}, ok)
		assert.Len(t, rejected, 2)
		assert.Equal(t, map[string]int{"10.0.0.1": 1, "10.0.0.2": 1, "10.1.0.1": 1}, lookups)
	})

	t.Run("path within the local AS", func(t *testing.T) {
		empty := snetpath.Path{Src: ia110, Dst: ia110}
		ok, rejected := filter(local, ia110, []snet.Path{empty}, now, resolve)
		assert.Equal(t, []snet.Path{empty}, ok)
		assert.Empty(t, rejected)
	})
}

func TestFilterLoopback(t *testing.T) {
	// Uses the real routing table: 127.0.0.1 reaches 127.0.0.2, but an IPv4
	// address never reaches an IPv6 next hop.
	local := &snet.UDPAddr{IA: ia110, Host: &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}}
	v4 := p0
	v4.NextHop = &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 30041}
	v6 := p1
	v6.NextHop = &net.UDPAddr{IP: net.ParseIP("::1"), Port: 30041}
	ok, rejected := Filter(local, ia120, []snet.Path{v4, v6})
	assert.Equal(t, []snet.Path{v4}, ok)
	require.Len(t, rejected, 1)
	assert.Equal(t, v6, rejected[0].Path)
	assert.ErrorIs(t, rejected[0].Reason, ErrNextHopUnreachable)
}
