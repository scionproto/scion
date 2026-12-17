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

package snet_test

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
)

var (
	underlayIA = addr.MustParseIA("1-ff00:0:110")
	remoteIA   = addr.MustParseIA("1-ff00:0:112")
	// assigned is the address that the fake underlay assigns to its sockets.
	assigned = &net.UDPAddr{IP: net.ParseIP("10.10.10.10").To4(), Port: 40000}
)

func underlayTopology() snet.Topology {
	return snet.Topology{
		LocalIA:   underlayIA,
		PortRange: snet.TopologyPortRange{Start: 31000, End: 32767},
		Interface: func(uint16) (netip.AddrPort, bool) { return netip.AddrPort{}, false },
	}
}

func TestOpenRawUnderlay(t *testing.T) {
	testCases := map[string]*net.UDPAddr{
		"nil address":         nil,
		"unspecified address": {IP: net.IPv4zero},
		// The dispatched port range does not apply: the underlay assigns
		// the port.
		"port outside the dispatched range": {IP: net.ParseIP("192.0.2.1"), Port: 50000},
	}
	for name, local := range testCases {
		t.Run(name, func(t *testing.T) {
			u := &fakeUnderlay{assigned: assigned}
			sn := &snet.SCIONNetwork{Topology: underlayTopology(), Underlay: u}

			conn, err := sn.OpenRaw(context.Background(), local)
			require.NoError(t, err)
			defer conn.Close()

			assert.Equal(t, []*net.UDPAddr{local}, u.requested(),
				"the requested address is handed to the underlay unchanged")
			assert.Equal(t, assigned, conn.LocalAddr())

			// Packets go through the underlay connection.
			nextHop := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 30042}
			pkt := &snet.Packet{PacketInfo: snet.PacketInfo{
				Destination: snet.SCIONAddress{
					IA:   remoteIA,
					Host: addr.HostIP(netip.MustParseAddr("192.0.2.50")),
				},
				Source: snet.SCIONAddress{
					IA:   underlayIA,
					Host: addr.HostIP(netip.MustParseAddr("10.10.10.10")),
				},
				Path:    newTestPath(t),
				Payload: snet.UDPPayload{SrcPort: 40000, DstPort: 5000, Payload: []byte("x")},
			}}
			require.NoError(t, conn.WriteTo(pkt, nextHop))
			got := u.conn(t).nextSent(t)
			assert.Equal(t, nextHop, got.nextHop)
			assert.Equal(t, []byte(pkt.Bytes), got.b)
		})
	}
}

func TestOpenRawUnderlayError(t *testing.T) {
	dialErr := errors.New("tunnel refused")
	sn := &snet.SCIONNetwork{
		Topology: underlayTopology(),
		Underlay: &fakeUnderlay{err: dialErr},
	}

	_, err := sn.OpenRaw(context.Background(), nil)
	assert.ErrorIs(t, err, dialErr)
	assert.ErrorContains(t, err, "opening underlay connection")
}

func TestDialUnderlay(t *testing.T) {
	u := &fakeUnderlay{assigned: assigned}
	sn := &snet.SCIONNetwork{
		Topology: underlayTopology(),
		Underlay: u,
		// STUN needs SyscallConn, which the fake underlay does not support:
		// Dial fails unless it skips STUN with an underlay.
		STUNEnabled: true,
	}
	remote := &snet.UDPAddr{
		IA:      remoteIA,
		Host:    &net.UDPAddr{IP: net.ParseIP("192.0.2.50").To4(), Port: 5000},
		Path:    newTestPath(t),
		NextHop: &net.UDPAddr{IP: net.ParseIP("192.0.2.2").To4(), Port: 30042},
	}

	conn, err := sn.Dial(context.Background(), "udp", nil, remote)
	require.NoError(t, err)
	defer conn.Close()
	assert.Equal(t, &snet.UDPAddr{IA: underlayIA, Host: assigned}, conn.LocalAddr())
	fc := u.conn(t)

	t.Run("write", func(t *testing.T) {
		_, err := conn.Write([]byte("hello"))
		require.NoError(t, err)

		got := fc.nextSent(t)
		assert.Equal(t, remote.NextHop, got.nextHop)
		pkt := snet.Packet{Bytes: got.b}
		require.NoError(t, pkt.Decode())
		assert.Equal(t, snet.SCIONAddress{
			IA:   underlayIA,
			Host: addr.HostIP(netip.MustParseAddr("10.10.10.10")),
		}, pkt.Source, "the source is the assigned address in the underlay's AS")
		assert.Equal(t, snet.SCIONAddress{
			IA:   remoteIA,
			Host: addr.HostIP(netip.MustParseAddr("192.0.2.50")),
		}, pkt.Destination)
		assert.Equal(t, snet.UDPPayload{
			SrcPort: 40000,
			DstPort: 5000,
			Payload: []byte("hello"),
		}, pkt.Payload)
	})
	t.Run("read", func(t *testing.T) {
		fc.receive(t, underlayIA, []byte("world"))

		b := make([]byte, 100)
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
		n, from, err := conn.ReadFrom(b)
		require.NoError(t, err)
		assert.Equal(t, "world", string(b[:n]))
		require.IsType(t, &snet.UDPAddr{}, from)
		assert.Equal(t, remoteIA, from.(*snet.UDPAddr).IA)
		assert.Equal(t, remote.Host.String(), from.(*snet.UDPAddr).Host.String())
	})
	t.Run("read for another AS", func(t *testing.T) {
		// The socket is an end host of the underlay's AS.
		fc.receive(t, remoteIA, []byte("not for us"))

		b := make([]byte, 100)
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
		_, _, err := conn.ReadFrom(b)
		assert.ErrorContains(t, err, "destined to a different IA")
	})
	t.Run("close", func(t *testing.T) {
		require.NoError(t, conn.Close())
		select {
		case <-fc.closed:
		default:
			t.Error("the underlay connection is not closed")
		}
	})
}

func TestListenUnderlay(t *testing.T) {
	u := &fakeUnderlay{assigned: assigned}
	sn := &snet.SCIONNetwork{Topology: underlayTopology(), Underlay: u}

	// Without an underlay, Listen does not support a nil address.
	conn, err := sn.Listen(context.Background(), "udp", nil)
	require.NoError(t, err)
	defer conn.Close()
	assert.Equal(t, &snet.UDPAddr{IA: underlayIA, Host: assigned}, conn.LocalAddr())
	assert.Equal(t, []*net.UDPAddr{nil}, u.requested())
}

// newTestPath returns a one-segment SCION path with two hop fields.
func newTestPath(t *testing.T) snetpath.SCION {
	t.Helper()
	p, err := snetpath.NewSCIONFromDecoded(scion.Decoded{
		Base: scion.Base{
			PathMeta: scion.MetaHdr{SegLen: [3]uint8{2, 0, 0}},
			NumINF:   1,
			NumHops:  2,
		},
		InfoFields: []path.InfoField{{ConsDir: true, SegID: 0x1234, Timestamp: 1}},
		HopFields: []path.HopField{
			{ConsEgress: 1, ExpTime: 63, Mac: [path.MacLen]byte{1, 2, 3, 4, 5, 6}},
			{ConsIngress: 2, ExpTime: 63, Mac: [path.MacLen]byte{6, 5, 4, 3, 2, 1}},
		},
	})
	require.NoError(t, err)
	return p
}

// fakeUnderlay opens fakeConns with the assigned address, or fails with err.
type fakeUnderlay struct {
	assigned *net.UDPAddr
	err      error

	mu    sync.Mutex
	local []*net.UDPAddr
	conns []*fakeConn
}

func (u *fakeUnderlay) DialUnderlay(
	_ context.Context,
	local *net.UDPAddr,
) (snet.UnderlayConn, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.local = append(u.local, local)
	if u.err != nil {
		return nil, u.err
	}
	c := &fakeConn{
		local:  u.assigned,
		sent:   make(chan sentPacket, 8),
		in:     make(chan []byte, 8),
		closed: make(chan struct{}),
	}
	u.conns = append(u.conns, c)
	return c, nil
}

// requested returns the local addresses that DialUnderlay was called with.
func (u *fakeUnderlay) requested() []*net.UDPAddr {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]*net.UDPAddr(nil), u.local...)
}

// conn returns the only connection that the underlay opened.
func (u *fakeUnderlay) conn(t *testing.T) *fakeConn {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	require.Len(t, u.conns, 1)
	return u.conns[0]
}

type sentPacket struct {
	b       []byte
	nextHop net.Addr
}

// fakeConn records the packets written to it and returns the packets given
// to receive from ReadFrom. It is not a socket: SyscallConn fails.
type fakeConn struct {
	local  *net.UDPAddr
	sent   chan sentPacket
	in     chan []byte
	closed chan struct{}

	mu       sync.Mutex
	deadline time.Time
	once     sync.Once
}

func (c *fakeConn) nextSent(t *testing.T) sentPacket {
	t.Helper()
	select {
	case s := <-c.sent:
		return s
	default:
		require.FailNow(t, "nothing was sent")
		return sentPacket{}
	}
}

// receive queues a UDP packet from the remote host to the assigned address
// in dstIA, which ReadFrom returns.
func (c *fakeConn) receive(t *testing.T, dstIA addr.IA, payload []byte) {
	t.Helper()
	pkt := &snet.Packet{PacketInfo: snet.PacketInfo{
		Destination: snet.SCIONAddress{
			IA:   dstIA,
			Host: addr.HostIP(netip.MustParseAddr("10.10.10.10")),
		},
		Source: snet.SCIONAddress{
			IA:   remoteIA,
			Host: addr.HostIP(netip.MustParseAddr("192.0.2.50")),
		},
		Path:    newTestPath(t),
		Payload: snet.UDPPayload{SrcPort: 5000, DstPort: 40000, Payload: payload},
	}}
	require.NoError(t, pkt.Serialize())
	c.in <- append([]byte(nil), pkt.Bytes...)
}

func (c *fakeConn) WriteTo(b []byte, nextHop net.Addr) (int, error) {
	c.sent <- sentPacket{b: append([]byte(nil), b...), nextHop: nextHop}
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
	case pkt := <-c.in:
		// The sender is a border router, not the shim dispatcher.
		return copy(b, pkt), &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 30042}, nil
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakeConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *fakeConn) LocalAddr() net.Addr { return c.local }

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
