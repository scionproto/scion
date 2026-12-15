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
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/ctrl/path_mgmt"
	"github.com/scionproto/scion/pkg/private/util"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
)

var (
	ia110 = addr.MustParseIA("1-ff00:0:110")
	ia111 = addr.MustParseIA("1-ff00:0:111")
	ia112 = addr.MustParseIA("1-ff00:0:112")
	ia120 = addr.MustParseIA("1-ff00:0:120")
)

func testPath(nextHop string, intfs ...snet.PathInterface) snetpath.Path {
	return snetpath.Path{
		Src:     intfs[0].IA,
		Dst:     intfs[len(intfs)-1].IA,
		NextHop: &net.UDPAddr{IP: net.ParseIP(nextHop), Port: 30041},
		Meta:    snet.PathMetadata{Interfaces: intfs},
	}
}

func intf(ia addr.IA, id iface.ID) snet.PathInterface {
	return snet.PathInterface{IA: ia, ID: id}
}

// Three paths 110 -> 120:
//
//	p0: 110#1 -> 111#2 , 111#3 -> 120#1   (via BR 10.0.0.1)
//	p1: 110#1 -> 111#2 , 111#4 -> 120#2   (via BR 10.0.0.1, shares link 110#1-111#2)
//	p2: 110#5 -> 112#1 , 112#2 -> 120#3   (via BR 10.0.0.2, disjoint)
var (
	p0 = testPath("10.0.0.1", intf(ia110, 1), intf(ia111, 2), intf(ia111, 3), intf(ia120, 1))
	p1 = testPath("10.0.0.1", intf(ia110, 1), intf(ia111, 2), intf(ia111, 4), intf(ia120, 2))
	p2 = testPath("10.0.0.2", intf(ia110, 5), intf(ia112, 1), intf(ia112, 2), intf(ia120, 3))
)

func newTestSelector(now *time.Time) *Selector {
	return newSelectorAt(now, p0, p1, p2)
}

// newSelectorAt creates a Selector that uses *now as the current time, also
// for the initial selection.
func newSelectorAt(now *time.Time, paths ...snet.Path) *Selector {
	s := NewSelector(nil)
	s.now = func() time.Time { return *now }
	s.SetPaths(paths)
	return s
}

func rev(now time.Time, ia addr.IA, id iface.ID, ttl uint32) *path_mgmt.RevInfo {
	return &path_mgmt.RevInfo{
		IfID:         id,
		RawIsdas:     ia,
		RawTimestamp: util.TimeToSecs(now),
		RawTTL:       ttl,
	}
}

func current(t *testing.T, s *Selector) snet.Path {
	t.Helper()
	p, err := s.Current()
	require.NoError(t, err)
	return p
}

func TestSelectorRevoke(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ctx := context.Background()

	t.Run("prefers first path", func(t *testing.T) {
		s := newTestSelector(&now)
		assert.Equal(t, p0, current(t, s))
	})
	t.Run("revocation of unrelated interface keeps path", func(t *testing.T) {
		s := newTestSelector(&now)
		require.NoError(t, s.Revoke(ctx, rev(now, ia112, 1, 10)))
		assert.Equal(t, p0, current(t, s))
	})
	t.Run("same interface ID in other AS does not match", func(t *testing.T) {
		s := newTestSelector(&now)
		require.NoError(t, s.Revoke(ctx, rev(now, ia112, 3, 10)))
		assert.Equal(t, p0, current(t, s))
	})
	t.Run("revocation unique to current path switches to next", func(t *testing.T) {
		s := newTestSelector(&now)
		require.NoError(t, s.Revoke(ctx, rev(now, ia111, 3, 10)))
		assert.Equal(t, p1, current(t, s))
	})
	t.Run("shared link skips all affected paths", func(t *testing.T) {
		s := newTestSelector(&now)
		require.NoError(t, s.Revoke(ctx, rev(now, ia110, 1, 10)))
		got := current(t, s)
		assert.Equal(t, p2, got)
		assert.Equal(t, "10.0.0.2", got.UnderlayNextHop().IP.String())
	})
	t.Run("all paths down retries all, starting with the preferred", func(t *testing.T) {
		s := newTestSelector(&now)
		require.NoError(t, s.Revoke(ctx, rev(now, ia110, 1, 10)))
		assert.Equal(t, p2, current(t, s))
		require.NoError(t, s.Revoke(ctx, rev(now, ia110, 5, 10)))
		assert.Equal(t, p0, current(t, s))
		// The earlier revocations are forgotten.
		require.NoError(t, s.Revoke(ctx, rev(now, ia111, 3, 10)))
		assert.Equal(t, p1, current(t, s))
	})
	t.Run("without RetryAfter a path stays down", func(t *testing.T) {
		start := now
		s := newTestSelector(&start)
		require.NoError(t, s.Revoke(ctx, rev(start, ia111, 3, 1)))
		start = start.Add(24 * time.Hour)
		assert.Equal(t, p1, current(t, s), "the revocation TTL is ignored")
	})
	t.Run("with RetryAfter the preferred path is retried", func(t *testing.T) {
		start := now
		s := newTestSelector(&start)
		s.RetryAfter = time.Minute
		require.NoError(t, s.Revoke(ctx, rev(start, ia111, 3, 10)))
		start = start.Add(59 * time.Second)
		assert.Equal(t, p1, current(t, s))
		start = start.Add(time.Second)
		assert.Equal(t, p0, current(t, s))
	})
	t.Run("SetPaths keeps down state of known paths", func(t *testing.T) {
		s := newTestSelector(&now)
		require.NoError(t, s.Revoke(ctx, rev(now, ia111, 3, 10)))
		s.SetPaths([]snet.Path{p0, p2})
		assert.Equal(t, p2, current(t, s))
	})
	t.Run("SetPaths with new paths starts them as up", func(t *testing.T) {
		s := newTestSelector(&now)
		require.NoError(t, s.Revoke(ctx, rev(now, ia111, 3, 10)))
		s.SetPaths([]snet.Path{p1, p2})
		assert.Equal(t, p1, current(t, s))
	})
	t.Run("SetPaths marks new paths over a revoked interface as down", func(t *testing.T) {
		s := newTestSelector(&now)
		require.NoError(t, s.Revoke(ctx, rev(now, ia111, 2, 10)))
		p3 := testPath("10.0.0.3", intf(ia110, 7), intf(ia111, 2), intf(ia111, 9), intf(ia120, 4))
		s.SetPaths([]snet.Path{p3, p2})
		assert.Equal(t, p2, current(t, s))
	})
	t.Run("SetPaths with only down paths retries all", func(t *testing.T) {
		s := newTestSelector(&now)
		require.NoError(t, s.Revoke(ctx, rev(now, ia111, 3, 10)))
		s.SetPaths([]snet.Path{p0})
		assert.Equal(t, p0, current(t, s))
	})
	t.Run("duplicate revocation does not extend RetryAfter", func(t *testing.T) {
		start := now
		s := newTestSelector(&start)
		s.RetryAfter = 10 * time.Second
		require.NoError(t, s.Revoke(ctx, rev(start, ia111, 3, 10)))
		start = start.Add(5 * time.Second)
		require.NoError(t, s.Revoke(ctx, rev(start, ia111, 3, 10)))
		start = start.Add(6 * time.Second)
		assert.Equal(t, p0, current(t, s))
	})
	t.Run("revocation after RetryAfter marks path down again", func(t *testing.T) {
		start := now
		s := newTestSelector(&start)
		s.RetryAfter = 10 * time.Second
		require.NoError(t, s.Revoke(ctx, rev(start, ia111, 3, 10)))
		start = start.Add(11 * time.Second)
		assert.Equal(t, p0, current(t, s))
		require.NoError(t, s.Revoke(ctx, rev(start, ia111, 3, 10)))
		assert.Equal(t, p1, current(t, s))
	})
	t.Run("expired path is skipped", func(t *testing.T) {
		start := now
		expiring := p0
		expiring.Meta.Expiry = start.Add(5 * time.Second)
		s := newSelectorAt(&start, expiring, p1)
		assert.Equal(t, expiring, current(t, s))
		start = start.Add(5 * time.Second)
		assert.Equal(t, p1, current(t, s))
	})
	t.Run("expired path does not come back after RetryAfter", func(t *testing.T) {
		start := now
		expiring := p0
		expiring.Meta.Expiry = start.Add(5 * time.Second)
		s := newSelectorAt(&start, expiring, p1)
		s.RetryAfter = 10 * time.Second
		require.NoError(t, s.Revoke(ctx, rev(start, ia111, 3, 10)))
		start = start.Add(11 * time.Second)
		assert.Equal(t, p1, current(t, s))
	})
	t.Run("all paths expired", func(t *testing.T) {
		expired := p0
		expired.Meta.Expiry = now
		s := newSelectorAt(&now, expired)
		_, err := s.Current()
		assert.ErrorIs(t, err, ErrNoUsablePath)
	})
	t.Run("path without metadata is never revoked", func(t *testing.T) {
		s := NewSelector([]snet.Path{snetpath.Path{Src: ia110, Dst: ia120}})
		s.now = func() time.Time { return now }
		require.NoError(t, s.Revoke(ctx, rev(now, ia110, 1, 10)))
		_, err := s.Current()
		assert.NoError(t, err)
	})
}

type recordingHandler struct {
	revs []*path_mgmt.RevInfo
	err  error
}

func (h *recordingHandler) Revoke(_ context.Context, rev *path_mgmt.RevInfo) error {
	h.revs = append(h.revs, rev)
	return h.err
}

func TestSelectorNext(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ctx := context.Background()

	t.Run("forwards revocation after marking paths down", func(t *testing.T) {
		next := &recordingHandler{}
		s := newTestSelector(&now)
		s.Next = next
		r := rev(now, ia111, 3, 10)
		require.NoError(t, s.Revoke(ctx, r))
		assert.Equal(t, []*path_mgmt.RevInfo{r}, next.revs)
		assert.Equal(t, p1, current(t, s))
	})
	t.Run("returns error of next but still fails over", func(t *testing.T) {
		next := &recordingHandler{err: errors.New("daemon unreachable")}
		s := newTestSelector(&now)
		s.Next = next
		assert.ErrorIs(t, s.Revoke(ctx, rev(now, ia111, 3, 10)), next.err)
		assert.Equal(t, p1, current(t, s))
	})
	t.Run("nil revocation is not forwarded", func(t *testing.T) {
		next := &recordingHandler{}
		s := newTestSelector(&now)
		s.Next = next
		require.NoError(t, s.Revoke(ctx, nil))
		assert.Empty(t, next.revs)
	})
}

// TestSelectorWithSCMPHandler checks the integration with the default SCMP
// handler: link-down SCMP messages trigger a failover, others do not.
func TestSelectorWithSCMPHandler(t *testing.T) {
	testCases := map[string]snet.Payload{
		"external interface down": snet.SCMPExternalInterfaceDown{
			IA:        ia111,
			Interface: 3,
		},
		"internal connectivity down": snet.SCMPInternalConnectivityDown{
			IA:      ia111,
			Ingress: 2,
			Egress:  3,
		},
	}
	for name, payload := range testCases {
		t.Run(name, func(t *testing.T) {
			s := NewSelector([]snet.Path{p0, p1, p2})
			h := snet.DefaultSCMPHandler{RevocationHandler: s}
			pkt := &snet.Packet{PacketInfo: snet.PacketInfo{Payload: payload}}
			err := h.Handle(pkt)
			var opErr *snet.OpError
			require.ErrorAs(t, err, &opErr)
			assert.Equal(t, p1, current(t, s))
		})
	}
	t.Run("other SCMP messages are ignored", func(t *testing.T) {
		s := NewSelector([]snet.Path{p0, p1, p2})
		h := snet.DefaultSCMPHandler{RevocationHandler: s}
		pkt := &snet.Packet{PacketInfo: snet.PacketInfo{
			Payload: snet.SCMPDestinationUnreachable{},
		}}
		require.NoError(t, h.Handle(pkt))
		assert.Equal(t, p0, current(t, s))
	})
}

// manyPaths returns n paths 110 -> 120 where all but the last one share the
// link 110#1.
func manyPaths(n int) []snet.Path {
	paths := make([]snet.Path, n)
	for i := range n - 1 {
		paths[i] = testPath("10.0.0.1", intf(ia110, 1), intf(ia111, 2),
			intf(ia111, iface.ID(100+i)), intf(ia120, iface.ID(100+i)))
	}
	paths[n-1] = p2
	return paths
}

func TestSelectorManyPaths(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	s := NewSelector(manyPaths(10000))
	s.now = func() time.Time { return now }
	s.RetryAfter = 10 * time.Second
	require.NoError(t, s.Revoke(context.Background(), rev(now, ia110, 1, 10)))
	assert.Equal(t, p2, current(t, s))
	now = now.Add(10 * time.Second)
	assert.NotEqual(t, p2, current(t, s))
}

func BenchmarkCurrentManyPathsDown(b *testing.B) {
	s := NewSelector(manyPaths(10000))
	require.NoError(b, s.Revoke(context.Background(), rev(time.Now(), ia110, 1, 3600)))
	b.ResetTimer()
	for b.Loop() {
		if _, err := s.Current(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRevokeDuplicate(b *testing.B) {
	s := NewSelector(manyPaths(10000))
	r := rev(time.Now(), ia110, 1, 3600)
	require.NoError(b, s.Revoke(context.Background(), r))
	b.ResetTimer()
	for b.Loop() {
		_ = s.Revoke(context.Background(), r)
	}
}

// fakeRouter is a UDP socket standing in for a border router of the local AS.
type fakeRouter struct {
	*net.UDPConn
}

func newFakeRouter(t *testing.T) fakeRouter {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	return fakeRouter{c}
}

func (r fakeRouter) addr() *net.UDPAddr { return r.LocalAddr().(*net.UDPAddr) }

// received reports whether a packet arrives within a short time.
func (r fakeRouter) received(t *testing.T) bool {
	t.Helper()
	require.NoError(t, r.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
	buf := make([]byte, 2048)
	_, _, err := r.ReadFrom(buf)
	return err == nil
}

// sendSCMP sends an SCMP message from the router to dst.
func (r fakeRouter) sendSCMP(t *testing.T, dst *snet.UDPAddr, payload snet.Payload) {
	t.Helper()
	pkt := &snet.Packet{PacketInfo: snet.PacketInfo{
		Source: snet.SCIONAddress{
			IA:   dst.IA,
			Host: addr.HostIP(netip.MustParseAddr("127.0.0.1")),
		},
		Destination: snet.SCIONAddress{
			IA:   dst.IA,
			Host: addr.HostIP(netip.MustParseAddr(dst.Host.IP.String())),
		},
		Path:    snetpath.Empty{},
		Payload: payload,
	}}
	require.NoError(t, pkt.Serialize())
	_, err := r.WriteTo(pkt.Bytes, dst.Host)
	require.NoError(t, err)
}

func viaRouter(p snetpath.Path, r fakeRouter) snetpath.Path {
	p.NextHop = r.addr()
	p.DataplanePath = snetpath.Empty{}
	return p
}

func TestAttachFailsOverOnSCMP(t *testing.T) {
	routerA, routerB := newFakeRouter(t), newFakeRouter(t)
	primary := viaRouter(p0, routerA) // 110#1 -> ...
	backup := viaRouter(p2, routerB)  // 110#5 -> ...
	wrongDst := viaRouter(p1, routerA)
	wrongDst.Dst = ia112

	var selector Selector
	network := &snet.SCIONNetwork{
		Topology: snet.Topology{
			LocalIA:   ia110,
			PortRange: snet.TopologyPortRange{Start: 31000, End: 32767},
			Interface: func(uint16) (netip.AddrPort, bool) { return netip.AddrPort{}, false },
		},
		SCMPHandler: snet.SCMPPropagationStopper{
			Handler: snet.DefaultSCMPHandler{RevocationHandler: &selector},
		},
	}
	sconn, err := network.Listen(context.Background(), "udp",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	remote := &snet.UDPAddr{IA: ia120, Host: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 20), Port: 1}}

	conn, rejected := selector.Attach(sconn, remote, []snet.Path{primary, wrongDst, backup})
	defer conn.Close()
	require.Len(t, rejected, 1)
	assert.ErrorIs(t, rejected[0].Reason, ErrWrongDestination)

	go func() {
		buf := make([]byte, 2048)
		for {
			if _, err := conn.Read(buf); errors.Is(err, net.ErrClosed) {
				return
			}
		}
	}()

	_, err = conn.Write([]byte("before"))
	require.NoError(t, err)
	assert.True(t, routerA.received(t), "first write must use the primary path")

	routerA.sendSCMP(t, conn.LocalAddr().(*snet.UDPAddr),
		snet.SCMPExternalInterfaceDown{IA: ia110, Interface: 1})
	require.Eventually(t, func() bool {
		p, err := selector.Current()
		return err == nil && p.UnderlayNextHop().String() == routerB.addr().String()
	}, time.Second, 10*time.Millisecond)

	_, err = conn.Write([]byte("after"))
	require.NoError(t, err)
	assert.True(t, routerB.received(t), "write after the SCMP must use the backup path")
	assert.False(t, routerA.received(t), "primary path must not be used anymore")

	// Later path updates are filtered for the connection too.
	rejected = selector.SetPaths([]snet.Path{wrongDst, backup})
	require.Len(t, rejected, 1)
	assert.ErrorIs(t, rejected[0].Reason, ErrWrongDestination)
}

func TestZeroSelector(t *testing.T) {
	var s Selector
	_, err := s.Current()
	assert.ErrorIs(t, err, ErrNoUsablePath, "empty selector has no path")
	// Without a selected path, revocations are ignored.
	require.NoError(t, s.Revoke(context.Background(), rev(time.Now(), ia111, 3, 10)))
	assert.Nil(t, s.SetPaths([]snet.Path{p0, p1}))
	assert.Equal(t, p0, current(t, &s))
}

func TestSelectorIgnoresRevocationsOffSelectedPath(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ctx := context.Background()
	s := newTestSelector(&now)

	// 112#1 is only on p2, which is not selected.
	require.NoError(t, s.Revoke(ctx, rev(now, ia112, 1, 10)))
	assert.Equal(t, p0, current(t, s))

	// p2 was not marked down: after the failure of p0 and p1, p2 is used.
	require.NoError(t, s.Revoke(ctx, rev(now, ia110, 1, 10)))
	assert.Equal(t, p2, current(t, s))

	// Late SCMP messages for the left path are ignored, too.
	require.NoError(t, s.Revoke(ctx, rev(now, ia111, 3, 10)))
	assert.Equal(t, p2, current(t, s))
}

func TestSelectorRetryAllBackOff(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ctx := context.Background()
	s := newSelectorAt(&now, p0, p2) // disjoint: 110#1 and 110#5
	allDown := func() {
		t.Helper()
		require.NoError(t, s.Revoke(ctx, rev(now, ia110, 1, 10)))
		require.NoError(t, s.Revoke(ctx, rev(now, ia110, 5, 10)))
	}
	noPath := func() {
		t.Helper()
		_, err := s.Current()
		assert.ErrorIs(t, err, ErrNoUsablePath)
	}

	allDown()
	assert.Equal(t, p0, current(t, s), "first round retries immediately")

	allDown()
	noPath()
	now = now.Add(time.Second)
	assert.Equal(t, p0, current(t, s), "second round after 1s")

	allDown()
	now = now.Add(time.Second)
	noPath()
	now = now.Add(time.Second)
	assert.Equal(t, p0, current(t, s), "third round after 2s")

	now = now.Add(retryAllReset + time.Second)
	allDown()
	assert.Equal(t, p0, current(t, s), "back-off resets after a quiet period")
}

func TestSelectorOnSwitch(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ctx := context.Background()
	type change struct{ from, to snet.Path }
	var changes []change
	s := newSelectorAt(&now, p0, p2)
	s.OnSwitch = func(from, to snet.Path) {
		// Must not deadlock: called without locks held.
		_, _ = s.Current()
		changes = append(changes, change{from, to})
	}

	require.NoError(t, s.Revoke(ctx, rev(now, ia110, 1, 10)))
	s.SetPaths([]snet.Path{p0, p2})                           // unchanged selection: no call
	require.NoError(t, s.Revoke(ctx, rev(now, ia110, 5, 10))) // retry all
	require.NoError(t, s.Revoke(ctx, rev(now, ia110, 1, 10)))
	require.NoError(t, s.Revoke(ctx, rev(now, ia110, 5, 10))) // backed off
	now = now.Add(time.Second)
	_, _ = s.Current()

	assert.Equal(t, []change{
		{p0, p2}, {p2, p0}, {p0, p2}, {p2, nil}, {nil, p0},
	}, changes)
}

func TestSetPathsWithoutConnDoesNotFilter(t *testing.T) {
	wrongDst := p1
	wrongDst.Dst = ia112
	s := NewSelector(nil)
	assert.Nil(t, s.SetPaths([]snet.Path{wrongDst}))
	assert.Equal(t, wrongDst, current(t, s))
}

// attachedConn opens a connection on loopback whose paths go to the given
// fake routers.
func attachedConn(t testing.TB, selector *Selector, paths ...snet.Path) *Conn {
	network := &snet.SCIONNetwork{
		Topology: snet.Topology{
			LocalIA:   ia110,
			PortRange: snet.TopologyPortRange{Start: 31000, End: 32767},
			Interface: func(uint16) (netip.AddrPort, bool) { return netip.AddrPort{}, false },
		},
		SCMPHandler: snet.DefaultSCMPHandler{RevocationHandler: selector},
	}
	sconn, err := network.Listen(context.Background(), "udp",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	remote := &snet.UDPAddr{IA: ia120, Host: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 20), Port: 1}}
	conn, rejected := selector.Attach(sconn, remote, paths)
	require.Empty(t, rejected)
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestConnRemoteAddrIsCopy(t *testing.T) {
	router := newFakeRouter(t)
	var selector Selector
	conn := attachedConn(t, &selector, viaRouter(p0, router))

	addr := conn.RemoteAddr().(*snet.UDPAddr)
	addr.IA = ia112
	addr.Host.IP = net.IPv4(10, 9, 9, 9)

	assert.Equal(t, ia120, conn.RemoteAddr().(*snet.UDPAddr).IA)
	assert.Equal(t, "10.0.0.20", conn.RemoteAddr().(*snet.UDPAddr).Host.IP.String())
	_, err := conn.Write([]byte("x"))
	require.NoError(t, err)
	assert.True(t, router.received(t))
}

func BenchmarkConnWrite(b *testing.B) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(b, err)
	defer c.Close()
	var selector Selector
	conn := attachedConn(b, &selector, viaRouter(p0, fakeRouter{c}))
	payload := make([]byte, 100)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := conn.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func TestConnWriteTo(t *testing.T) {
	routerA, routerB, routerC := newFakeRouter(t), newFakeRouter(t), newFakeRouter(t)
	var selector Selector
	conn := attachedConn(t, &selector, viaRouter(p0, routerA), viaRouter(p2, routerB))

	otherHost := &snet.UDPAddr{
		IA:   ia120,
		Host: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 99), Port: 7},
		// Ignored: the selector chooses the path to the remote AS.
		Path:    snetpath.Empty{},
		NextHop: routerC.addr(),
	}

	t.Run("host in remote AS uses current path", func(t *testing.T) {
		_, err := conn.WriteTo([]byte("x"), otherHost)
		require.NoError(t, err)
		assert.True(t, routerA.received(t))
		assert.False(t, routerC.received(t))
	})
	t.Run("host in remote AS fails over", func(t *testing.T) {
		require.NoError(t, selector.Revoke(context.Background(),
			rev(time.Now(), ia110, 1, 10)))
		_, err := conn.WriteTo([]byte("x"), otherHost)
		require.NoError(t, err)
		assert.True(t, routerB.received(t))
		assert.False(t, routerA.received(t))
	})
	t.Run("other AS uses the given path", func(t *testing.T) {
		elsewhere := &snet.UDPAddr{
			IA:      ia112,
			Host:    &net.UDPAddr{IP: net.IPv4(10, 0, 0, 30), Port: 7},
			Path:    snetpath.Empty{},
			NextHop: routerC.addr(),
		}
		_, err := conn.WriteTo([]byte("x"), elsewhere)
		require.NoError(t, err)
		assert.True(t, routerC.received(t))
		assert.False(t, routerB.received(t))
	})
	t.Run("all paths down retries the preferred path", func(t *testing.T) {
		require.NoError(t, selector.Revoke(context.Background(),
			rev(time.Now(), ia110, 5, 10)))
		_, err := conn.WriteTo([]byte("x"), otherHost)
		require.NoError(t, err)
		assert.True(t, routerA.received(t))
	})
}
