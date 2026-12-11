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

package pathprobe_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/slayers/path/scion"
	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
	"github.com/scionproto/scion/private/app/path/pathprobe"
)

var (
	localIA = addr.MustParseIA("1-ff00:0:110")
	dstIA   = addr.MustParseIA("1-ff00:0:112")
	// localIP is the Prober's LocalIP. Setting it skips the route lookup
	// towards the next hop.
	localIP = net.ParseIP("192.0.2.7")
	// assignedAddr is the address that the fake underlay assigns to the
	// socket, as a SNAP tunnel would.
	assignedAddr = &net.UDPAddr{IP: net.ParseIP("10.10.10.10"), Port: 31000}
	routerAddr   = &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 30042}
)

func TestGetStatusesWithUnderlay(t *testing.T) {
	alive := func(req *snet.Packet) snet.Payload {
		tr := req.Payload.(snet.SCMPTracerouteRequest)
		return snet.SCMPTracerouteReply{
			Identifier: tr.Identifier,
			Sequence:   tr.Sequence,
			IA:         dstIA,
			Interface:  2,
		}
	}
	ifDown := func(req *snet.Packet) snet.Payload {
		return snet.SCMPExternalInterfaceDown{IA: dstIA, Interface: 2}
	}
	drop := func(*snet.Packet) snet.Payload { return nil }

	testCases := map[string]struct {
		// local is the address that the underlay assigns.
		local   *net.UDPAddr
		respond func(*snet.Packet) snet.Payload
		// wantSrc is the expected SCION source host of the probes.
		wantSrc netip.Addr
		want    pathprobe.Status
	}{
		"alive, source is the assigned address": {
			local:   assignedAddr,
			respond: alive,
			wantSrc: netip.MustParseAddr("10.10.10.10"),
			want: pathprobe.Status{
				Status:  pathprobe.StatusAlive,
				LocalIP: netip.MustParseAddr("10.10.10.10"),
			},
		},
		"unspecified assigned address falls back to the local IP": {
			local:   &net.UDPAddr{IP: net.IPv4zero, Port: 31000},
			respond: alive,
			wantSrc: netip.MustParseAddr("192.0.2.7"),
			want: pathprobe.Status{
				Status:  pathprobe.StatusAlive,
				LocalIP: netip.MustParseAddr("192.0.2.7"),
			},
		},
		"interface down": {
			local:   assignedAddr,
			respond: ifDown,
			wantSrc: netip.MustParseAddr("10.10.10.10"),
			want: pathprobe.Status{
				Status:  pathprobe.StatusSCMP,
				LocalIP: netip.MustParseAddr("10.10.10.10"),
				AdditionalInfo: "external interface down: " +
					"isd_as=1-ff00:0:112 interface=2",
			},
		},
		"no reply times out": {
			local:   assignedAddr,
			respond: drop,
			wantSrc: netip.MustParseAddr("10.10.10.10"),
			want: pathprobe.Status{
				Status:  pathprobe.StatusTimeout,
				LocalIP: netip.MustParseAddr("10.10.10.10"),
			},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := &fakeUnderlay{local: tc.local, respond: tc.respond}
			p := newPath(t, 1)

			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			statuses, err := prober(u).GetStatuses(ctx, []snet.Path{p})
			require.NoError(t, err)

			assert.Equal(t, map[string]pathprobe.Status{pathprobe.PathKey(p): tc.want},
				statuses)
			require.Len(t, u.probes, 1)
			probe := u.probes[0]
			assert.Equal(t, tc.wantSrc, probe.src)
			assert.Equal(t, uint16(tc.local.Port), probe.id,
				"the identifier is the assigned port")
			assert.Equal(t, p.UnderlayNextHop().String(), probe.nextHop.String())
		})
	}
}

func TestGetStatusesWithUnderlayMultiplePaths(t *testing.T) {
	alive, dead := newPath(t, 1), newPath(t, 3)
	u := &fakeUnderlay{
		local: assignedAddr,
		respond: func(req *snet.Packet) snet.Payload {
			tr := req.Payload.(snet.SCMPTracerouteRequest)
			return snet.SCMPTracerouteReply{Identifier: tr.Identifier, Sequence: tr.Sequence}
		},
		dropPath: pathprobe.PathKey(dead),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	statuses, err := prober(u).GetStatuses(ctx, []snet.Path{alive, dead})
	require.NoError(t, err)

	assert.Equal(t, pathprobe.StatusAlive, statuses[pathprobe.PathKey(alive)].Status)
	assert.Equal(t, pathprobe.StatusTimeout, statuses[pathprobe.PathKey(dead)].Status)
	assert.Equal(t, 1, u.dials, "both paths are probed on one connection")
	require.Len(t, u.probes, 2)
	assert.NotEqual(t, u.probes[0].seq, u.probes[1].seq)
}

// TestGetStatusesWithUnderlayLocalIP checks that, with an underlay, the
// Prober does not look up a local IP towards the next hop: the underlay
// assigns the address.
func TestGetStatusesWithUnderlayLocalIP(t *testing.T) {
	alive := func(req *snet.Packet) snet.Payload {
		tr := req.Payload.(snet.SCMPTracerouteRequest)
		return snet.SCMPTracerouteReply{Identifier: tr.Identifier, Sequence: tr.Sequence}
	}

	t.Run("LocalIP is requested from the underlay", func(t *testing.T) {
		t.Parallel()
		u := &fakeUnderlay{local: assignedAddr, respond: alive}

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		_, err := prober(u).GetStatuses(ctx, []snet.Path{newPath(t, 1)})
		require.NoError(t, err)

		require.Len(t, u.dialed, 1)
		assert.True(t, localIP.Equal(u.dialed[0].IP), "dialed %v", u.dialed[0])
	})
	t.Run("without LocalIP and next hop, the underlay picks the address", func(t *testing.T) {
		t.Parallel()
		u := &fakeUnderlay{local: assignedAddr, respond: alive}
		pr := prober(u)
		pr.LocalIP = nil
		// No next hop: a local IP towards it cannot be resolved.
		p1, p2 := newPath(t, 1), newPath(t, 3)
		p1.NextHop, p2.NextHop = nil, nil

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		statuses, err := pr.GetStatuses(ctx, []snet.Path{p1, p2})
		require.NoError(t, err)

		want := pathprobe.Status{
			Status:  pathprobe.StatusAlive,
			LocalIP: netip.MustParseAddr("10.10.10.10"),
		}
		assert.Equal(t, map[string]pathprobe.Status{
			pathprobe.PathKey(p1): want,
			pathprobe.PathKey(p2): want,
		}, statuses)
		require.Len(t, u.dialed, 1, "all paths are probed on one connection")
		assert.True(t, u.dialed[0] == nil || u.dialed[0].IP.IsUnspecified() ||
			u.dialed[0].IP == nil, "dialed %v", u.dialed[0])
	})
	t.Run("without LocalIP, the underlay must assign an address", func(t *testing.T) {
		t.Parallel()
		u := &fakeUnderlay{
			local:   &net.UDPAddr{IP: net.IPv4zero, Port: 31000},
			respond: alive,
		}
		pr := prober(u)
		pr.LocalIP = nil

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		_, err := pr.GetStatuses(ctx, []snet.Path{newPath(t, 1)})
		assert.ErrorContains(t, err, "no local IP")
		assert.Empty(t, u.probes)
	})
}

func TestGetStatusesUnderlayDialError(t *testing.T) {
	u := &fakeUnderlay{dialErr: errors.New("tunnel refused")}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := prober(u).GetStatuses(ctx, []snet.Path{newPath(t, 1)})
	assert.ErrorContains(t, err, "tunnel refused")
}

func prober(u snet.UnderlayDialer) pathprobe.Prober {
	return pathprobe.Prober{
		DstIA:    dstIA,
		LocalIA:  localIA,
		LocalIP:  localIP,
		Underlay: u,
	}
}

// newPath returns a one-segment path to dstIA whose hop fields use
// interfaces starting at firstIf, so that paths built with different
// firstIf have different keys.
func newPath(t *testing.T, firstIf uint16) snetpath.Path {
	t.Helper()
	dec := scion.Decoded{
		Base: scion.Base{
			PathMeta: scion.MetaHdr{SegLen: [3]uint8{2, 0, 0}},
			NumINF:   1,
			NumHops:  2,
		},
		InfoFields: []path.InfoField{{ConsDir: true, SegID: 0x1234, Timestamp: 1}},
		HopFields: []path.HopField{
			{ConsEgress: firstIf, ExpTime: 63, Mac: [path.MacLen]byte{1, 2, 3, 4, 5, 6}},
			{ConsIngress: firstIf + 1, ExpTime: 63, Mac: [path.MacLen]byte{6, 5, 4, 3, 2, 1}},
		},
	}
	dp, err := snetpath.NewSCIONFromDecoded(dec)
	require.NoError(t, err)
	return snetpath.Path{
		Src:           localIA,
		Dst:           dstIA,
		DataplanePath: dp,
		NextHop:       routerAddr,
	}
}

// probe is what the fake underlay saw of a probe that was sent.
type probe struct {
	src     netip.Addr
	id, seq uint16
	nextHop net.Addr
}

// fakeUnderlay opens fakeConns. It answers each probe like the router at the
// last hop of the path: it clears the router alert flag, reverses the path
// and sends the payload returned by respond. If respond returns nil, or the
// probe is for dropPath, there is no reply.
type fakeUnderlay struct {
	local    *net.UDPAddr
	respond  func(*snet.Packet) snet.Payload
	dropPath string
	dialErr  error

	mu     sync.Mutex
	dials  int
	dialed []*net.UDPAddr
	probes []probe
}

func (u *fakeUnderlay) DialUnderlay(
	_ context.Context,
	local *net.UDPAddr,
) (snet.UnderlayConn, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.dialErr != nil {
		return nil, u.dialErr
	}
	u.dials++
	u.dialed = append(u.dialed, local)
	return &fakeConn{u: u, replies: make(chan []byte, 16)}, nil
}

func (u *fakeUnderlay) handle(b []byte, nextHop net.Addr) ([]byte, error) {
	req := snet.Packet{Bytes: append([]byte(nil), b...)}
	if err := req.Decode(); err != nil {
		return nil, err
	}
	tr, ok := req.Payload.(snet.SCMPTracerouteRequest)
	if !ok {
		return nil, errors.New("not a traceroute request")
	}
	u.mu.Lock()
	u.probes = append(u.probes, probe{
		src:     req.Source.Host.IP(),
		id:      tr.Identifier,
		seq:     tr.Sequence,
		nextHop: nextHop,
	})
	u.mu.Unlock()

	rawPath := req.Path.(snet.RawPath)
	var dec scion.Decoded
	if err := dec.DecodeFromBytes(rawPath.Raw); err != nil {
		return nil, err
	}
	for i := range dec.HopFields {
		dec.HopFields[i].IngressRouterAlert = false
		dec.HopFields[i].EgressRouterAlert = false
	}
	if pathprobe.PathKey(snetpath.Path{DataplanePath: mustSCION(dec)}) == u.dropPath {
		return nil, nil
	}
	pld := u.respond(&req)
	if pld == nil {
		return nil, nil
	}
	reversed, err := dec.Reverse()
	if err != nil {
		return nil, err
	}
	reply := snet.Packet{
		PacketInfo: snet.PacketInfo{
			Destination: req.Source,
			Source: snet.SCIONAddress{
				IA:   dstIA,
				Host: addr.HostIP(netip.MustParseAddr("192.0.2.99")),
			},
			Path:    snet.RawReplyPath{Path: reversed},
			Payload: pld,
		},
	}
	if err := reply.Serialize(); err != nil {
		return nil, err
	}
	return reply.Bytes, nil
}

func mustSCION(dec scion.Decoded) snetpath.SCION {
	p, err := snetpath.NewSCIONFromDecoded(dec)
	if err != nil {
		panic(err)
	}
	return p
}

// fakeConn is an underlay connection that hands the probes it is sent to its
// fakeUnderlay and returns the replies from ReadFrom.
type fakeConn struct {
	u       *fakeUnderlay
	replies chan []byte

	mu       sync.Mutex
	deadline time.Time
}

func (c *fakeConn) WriteTo(b []byte, nextHop net.Addr) (int, error) {
	reply, err := c.u.handle(b, nextHop)
	if err != nil {
		return 0, err
	}
	if reply != nil {
		c.replies <- reply
	}
	return len(b), nil
}

func (c *fakeConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case reply := <-c.replies:
		return copy(b, reply), routerAddr, nil
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *fakeConn) LocalAddr() net.Addr { return c.u.local }
func (c *fakeConn) Close() error        { return nil }

func (c *fakeConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *fakeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return nil
}

func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }
func (c *fakeConn) SetReadBuffer(int) error          { return nil }
func (c *fakeConn) SetWriteBuffer(int) error         { return nil }

func (c *fakeConn) SyscallConn() (syscall.RawConn, error) {
	return nil, errors.New("not a socket")
}
