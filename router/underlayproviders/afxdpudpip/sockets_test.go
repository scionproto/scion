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

//go:build linux && (amd64 || arm64)

package afxdpudpip

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/private/underlay/afxdp"
	"github.com/scionproto/scion/router"
	"github.com/scionproto/scion/router/underlayproviders/afxdpudpip/internal/headers"
)

// fakeOpener opens [fakeSocket]s.
type fakeOpener struct {
	t           *testing.T
	maxSockets  int    // Per UMEM.
	lockedLimit uint64 // RLIMIT_MEMLOCK.
	memory      uint64 // Available. 0 means unknown.
	hugepages   uint64 // Available, in bytes.
	failAfter   int    // Open fails after that many sockets, unless it's 0.
	umems       []*fakeUMEM
	sockets     []*fakeSocket

	bytesPerSocket uint64 // Argument of MaxSocketsPerUMEM.
}

func (o *fakeOpener) MaxSocketsPerUMEM(bytesPerSocket uint64) int {
	o.bytesPerSocket = bytesPerSocket
	return o.maxSockets
}

func (o *fakeOpener) CanLock(length uint64) bool { return length <= o.lockedLimit }

func (o *fakeOpener) AvailableMemory() (memory, hugepages uint64, err error) {
	if o.memory == 0 {
		return 0, 0, errors.New("test error")
	}
	return o.memory, o.hugepages, nil
}

func (o *fakeOpener) NewUMEM(
	numFrames, frameSize uint32, preferHugepages bool,
) (UMEM, error) {
	u := &fakeUMEM{
		fakeOpener: o,
		mem:        make([]byte, numFrames*frameSize),
		frameSize:  uint64(frameSize),
		hugepages:  preferHugepages,
		inKernel:   make([]bool, numFrames),
	}
	o.umems = append(o.umems, u)
	return u, nil
}

// fakeUMEM fails the test if a frame is in two places at once.
type fakeUMEM struct {
	*fakeOpener
	mem       []byte
	frameSize uint64
	hugepages bool

	mtx      sync.Mutex
	inKernel []bool // By frame number.
}

func (u *fakeUMEM) Bytes() []byte { return u.mem }

func (u *fakeUMEM) IsHugepages() bool { return u.hugepages }

func (u *fakeUMEM) Open(
	conf afxdp.SocketConfig, _ *afxdp.Interface, _ bool, fill []uint64,
) (Socket, error) {
	if u.failAfter > 0 && len(u.sockets) == u.failAfter {
		return nil, errors.New("test error")
	}
	s := &fakeSocket{umem: u, conf: conf, readable: make(chan struct{}, 1)}
	s.Fill(fill)
	u.sockets = append(u.sockets, s)
	return s, nil
}

// pass moves a frame to the kernel or back.
func (u *fakeUMEM) pass(addr uint64, toKernel bool) {
	u.mtx.Lock()
	defer u.mtx.Unlock()
	i := addr / u.frameSize
	assert.NotEqual(u.t, toKernel, u.inKernel[i], "frame %d is in two places", i)
	u.inKernel[i] = toKernel
}

// fakeSocket plays the kernel and the NIC. The test is the network.
type fakeSocket struct {
	umem     *fakeUMEM
	conf     afxdp.SocketConfig
	readable chan struct{}

	mtx       sync.Mutex
	fill      []uint64     // Frames to receive into.
	received  []afxdp.Desc // Waiting for Receive.
	submitted []afxdp.Desc // Not flushed yet.
	waiting   []afxdp.Desc // No room on the completion ring.
	sent      []afxdp.Desc // The NIC has them.
	completed []uint64
	perFlush  int  // Packets per FlushTx, or 0 for all.
	busy      bool // FlushTx can't send anything.
	failed    bool // The last FlushTx couldn't either.
	flushes   int
	closed    bool
}

func (s *fakeSocket) Wait(timeoutMS int) error {
	select {
	case <-s.readable:
	case <-time.After(time.Duration(timeoutMS) * time.Millisecond):
	}
	return nil
}

func (s *fakeSocket) Receive(descs []afxdp.Desc) []afxdp.Desc {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	n := copy(descs, s.received)
	s.received = s.received[n:]
	if len(s.received) > 0 {
		s.wakeReceiver()
	}
	for _, d := range descs[:n] {
		s.umem.pass(d.Addr, false)
	}
	return descs[:n]
}

func (s *fakeSocket) FillRoom() int {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	return int(s.conf.RxSize) - len(s.fill) - len(s.received)
}

func (s *fakeSocket) Fill(addrs []uint64) {
	assert.LessOrEqual(s.umem.t, len(addrs), s.FillRoom())
	s.mtx.Lock()
	defer s.mtx.Unlock()
	for _, addr := range addrs {
		s.umem.pass(addr, true)
		s.fill = append(s.fill, addr)
	}
}

func (s *fakeSocket) Submit(addr uint64, length uint32) bool {
	if s.InFlight() >= s.conf.NumFrames-s.conf.RxSize {
		return false
	}
	start := addr % s.umem.frameSize
	assert.GreaterOrEqual(s.umem.t, start, uint64(afxdp.TxMetadataLen))
	assert.LessOrEqual(s.umem.t, start+uint64(length), s.umem.frameSize)
	s.umem.pass(addr, true)
	s.mtx.Lock()
	defer s.mtx.Unlock()
	s.submitted = append(s.submitted, afxdp.Desc{Addr: addr, Len: length})
	return true
}

func (s *fakeSocket) SubmitCsumOffload(addr uint64, length uint32, _, _ uint16) bool {
	return s.Submit(addr, length)
}

func (s *fakeSocket) FlushTx() error {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	s.flushes++
	s.failed = s.busy && len(s.submitted) > 0
	if !s.busy {
		n := len(s.submitted)
		if s.perFlush > 0 {
			n = min(n, s.perFlush)
		}
		s.waiting = append(s.waiting, s.submitted[:n]...)
		s.submitted = s.submitted[n:]
		n = min(len(s.waiting), int(s.conf.CqSize)-len(s.sent)-len(s.completed))
		s.sent = append(s.sent, s.waiting[:n]...)
		s.waiting = s.waiting[n:]
	}
	return nil
}

func (s *fakeSocket) setBusy(busy bool) {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	s.busy = busy
}

// takeFlushes returns the number of FlushTx calls since the last time.
func (s *fakeSocket) takeFlushes() int {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	n := s.flushes
	s.flushes = 0
	return n
}

func (s *fakeSocket) TxPending() bool {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	return !s.failed && len(s.submitted) > 0
}

func (s *fakeSocket) TxBusy() bool {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	return s.failed
}

func (s *fakeSocket) InFlight() uint32 {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	return uint32(len(s.submitted) + len(s.waiting) + len(s.sent) + len(s.completed))
}

func (s *fakeSocket) Completed(addrs []uint64) int {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	n := copy(addrs, s.completed)
	s.completed = s.completed[n:]
	for _, addr := range addrs[:n] {
		s.umem.pass(addr, false)
	}
	return n
}

func (s *fakeSocket) IsZerocopy() bool    { return false }
func (s *fakeSocket) CopyReason() error   { return nil }
func (s *fakeSocket) IsCsumOffload() bool { return false }
func (s *fakeSocket) Stats() (afxdp.SocketStats, error) {
	return afxdp.SocketStats{}, nil
}

func (s *fakeSocket) Close() error {
	s.closed = true
	return nil
}

// deliver makes a packet arrive. It returns false if the fill ring is empty.
func (s *fakeSocket) deliver(raw []byte) bool {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	if len(s.fill) == 0 {
		return false
	}
	addr := s.fill[0]/s.umem.frameSize*s.umem.frameSize + 256
	s.fill = s.fill[1:]
	copy(s.umem.mem[addr:], raw)
	s.received = append(s.received, afxdp.Desc{Addr: addr, Len: uint32(len(raw))})
	s.wakeReceiver()
	return true
}

func (s *fakeSocket) wakeReceiver() {
	select {
	case s.readable <- struct{}{}:
	default:
	}
}

// finish completes what the NIC has and returns the addresses
// and contents of the packets.
func (s *fakeSocket) finish() (addrs []uint64, packets []string) {
	s.mtx.Lock()
	defer s.mtx.Unlock()
	for _, d := range s.sent {
		addrs = append(addrs, d.Addr)
		packets = append(packets, string(s.umem.mem[d.Addr:][:d.Len]))
	}
	s.sent = nil
	s.completed = append(s.completed, addrs...)
	return addrs, packets
}

// testConf is small enough to run out of everything.
var testConf = socketConfig{
	SocketConfig: afxdp.SocketConfig{
		NumFrames: 64, FrameSize: 2048, RxSize: 16, TxSize: 16, CqSize: 64,
	},
	preferHugepages: true,
}

const testUMEMSize = 64 * 2048 // Per connection, with testConf.

// newTestConns returns a connection for each queue.
// numQueues has the number of queues per NIC.
func newTestConns(t *testing.T, conf socketConfig, numQueues ...int) []*udpConnection {
	t.Helper()
	var conns []*udpConnection
	for i, n := range numQueues {
		for q := range n {
			intf := net.Interface{Index: i + 1, Name: fmt.Sprintf("nic%d", i+1)}
			c, err := newUdpConnection(intf, uint32(q), 64, conf, nil, newTestMetrics())
			require.NoError(t, err)
			conns = append(conns, c)
		}
	}
	return conns
}

// openTestConns opens the sockets of conns, up to maxSockets per UMEM.
func openTestConns(
	t *testing.T, pool router.PacketPool, maxSockets int, conns []*udpConnection,
) []*fakeSocket {
	t.Helper()
	opener := &fakeOpener{t: t, maxSockets: maxSockets, lockedLimit: math.MaxUint64}
	u := &underlay{
		connOpener:     opener,
		allConnections: make(map[connectionKey]*udpConnection),
	}
	for _, c := range conns {
		u.allConnections[connectionKey{ifIndex: c.ifIndex, queueID: c.queueID}] = c
	}
	require.NoError(t, u.openSockets(pool))

	sockets := make([]*fakeSocket, len(conns))
	for i, c := range conns {
		sockets[i] = c.socket.(*fakeSocket)
	}
	return sockets
}

// receivedPacket returns a packet as if c had received it.
func receivedPacket(t *testing.T, c *udpConnection, raw string) *router.Packet {
	t.Helper()
	addr := make([]uint64, 1)
	require.Equal(t, 1, c.frames.Take(addr, 0))
	addr[0] += 256
	copy(c.frames.Bytes(addr[0]), raw)
	return c.frames.Packet(addr[0], len(raw))
}

// requireNoneLost checks that every frame is free, on a fill ring,
// or one of the few that idle senders have yet to reclaim.
func requireNoneLost(t *testing.T, conns []*udpConnection) {
	t.Helper()
	free := make(map[*router.FramePool]int)
	for _, c := range conns {
		inFlight := int(c.socket.InFlight())
		require.Less(t, inFlight, int(c.conf.NumFrames-c.conf.RxSize)/4)
		free[c.frames] += int(c.conf.NumFrames-c.conf.RxSize) +
			c.socket.FillRoom() - inFlight
	}
	for frames, n := range free {
		require.Equal(t, n, frames.NumFree(), "free frames in pool %d", frames.ID())
	}
}

func TestGroupConnections(t *testing.T) {
	testCases := map[string]struct {
		numQueues   []int
		maxSockets  int
		lockedLimit uint64
		want        []int // Group sizes.
	}{
		"no connection": {
			maxSockets: 16, lockedLimit: math.MaxUint64,
			want: []int{},
		},
		"all share": {
			numQueues: []int{1, 4, 4, 4, 3}, maxSockets: 16, lockedLimit: math.MaxUint64,
			want: []int{16},
		},
		"too many to share": {
			numQueues: []int{1, 8, 8, 8, 8}, maxSockets: 16, lockedLimit: math.MaxUint64,
			want: []int{11, 11, 11},
		},
		"too large to share": {
			numQueues: []int{1, 2, 1}, maxSockets: 1, lockedLimit: math.MaxUint64,
			want: []int{1, 1, 1, 1},
		},
		"just enough locked memory": {
			numQueues: []int{1, 2, 1}, maxSockets: 16, lockedLimit: 2 * 4 * testUMEMSize,
			want: []int{4},
		},
		"too little locked memory": {
			numQueues: []int{1, 2, 1}, maxSockets: 16, lockedLimit: 2*4*testUMEMSize - 1,
			want: []int{1, 1, 1, 1},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			conns := newTestConns(t, testConf, tc.numQueues...)
			groups, err := groupConnections(conns, &fakeOpener{
				maxSockets: tc.maxSockets, lockedLimit: tc.lockedLimit,
			}, 0, 0)
			require.NoError(t, err)

			sizes := []int{}
			var grouped []*udpConnection
			for _, g := range groups {
				sizes = append(sizes, len(g))
				grouped = append(grouped, g...)

				nics := make(map[int]bool)
				for _, c := range g {
					nics[c.ifIndex] = true
				}
				for i, n := range tc.numQueues {
					if n >= len(groups) {
						assert.True(t, nics[i+1], "group has no queue of NIC %d", i+1)
					}
				}
			}
			assert.Equal(t, tc.want, sizes)
			assert.ElementsMatch(t, conns, grouped)
		})
	}
}

// TestGroupConnectionsMemory ensures that the memory limit decides about the groups.
func TestGroupConnectionsMemory(t *testing.T) {
	const (
		other    = 100e6
		numConns = 1 + 24 + 24
		// For testCases with those connections. UMEM is part of each.
		umem    = numConns * 4096 * 2048
		minimum = 563e6
		three   = 1031e6
		optimal = 2027e6
	)
	testCases := map[string]struct {
		maxMemory   uint64
		memory      uint64
		hugepages   uint64
		normalPages bool
		maxSockets  int
		want        int // Number of groups.
		wantErr     string
	}{
		"no limit": {
			memory: 64e9, want: 1,
		},
		"no limit, just enough available": {
			memory: optimal, want: 1,
		},
		"no limit, little available": {
			memory: optimal - 1e6, want: 2,
		},
		"no limit, too little available": {
			memory: minimum - 1e6, wantErr: "not enough memory available",
		},
		"available memory unknown": {
			want: 1,
		},
		"high limit": {
			maxMemory: optimal, memory: 64e9, want: 1,
		},
		"medium limit": {
			maxMemory: three, memory: 64e9, want: 3,
		},
		"lowest possible limit": {
			maxMemory: minimum, memory: 64e9, want: numConns,
		},
		"limit too low": {
			maxMemory: 300e6, memory: 64e9,
			wantErr: "memory limit too low, increase router.afxdp.max_memory " +
				"{available=64GB; limit=300MB; minimum=563MB; optimal=2027MB}",
		},
		"limit is all that's available": {
			maxMemory: 3e9, memory: 3e9, want: 1,
		},
		"limit exceeds available memory": {
			maxMemory: 5e9, memory: 3e9,
			wantErr: "router.afxdp.max_memory exceeds the available memory " +
				"{available=3GB; limit=3GB; max_memory=5GB; " +
				"minimum=563MB; optimal=2027MB}",
		},
		"limit with available memory unknown": {
			maxMemory: three, want: 3,
		},
		"hugepages": {
			memory: optimal - umem, hugepages: umem, want: 1,
		},
		"too few hugepages": {
			memory: optimal - umem, hugepages: umem - 1, want: 2,
		},
		"hugepages not wanted": {
			memory: optimal - umem, hugepages: umem, normalPages: true, want: 2,
		},
		"hugepages can't hold anything else": {
			memory: minimum - umem - 1e6, hugepages: 64e9,
			wantErr: "not enough memory available",
		},
		"too large to share": {
			memory: 64e9, maxSockets: 1, want: numConns,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			conf := socketConfig{preferHugepages: !tc.normalPages}
			conns := newTestConns(t, conf, 1, 24, 24)
			groups, err := groupConnections(conns, &fakeOpener{
				maxSockets: cmp.Or(tc.maxSockets, 512), lockedLimit: math.MaxUint64,
				memory: tc.memory, hugepages: tc.hugepages,
			}, tc.maxMemory, other)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, groups, tc.want)
		})
	}
}

func TestOpenSockets(t *testing.T) {
	t.Run("shared memory suits all connections", func(t *testing.T) {
		large := testConf
		large.NumFrames, large.FrameSize = 100, 4096
		normalPages := testConf
		normalPages.preferHugepages = false
		conns := append(newTestConns(t, testConf, 1), newTestConns(t, large, 1)...)
		conns = append(conns, newTestConns(t, normalPages, 1)...)
		for i, c := range conns {
			c.ifIndex = i + 1
		}
		sockets := openTestConns(t, makeTestPool(t, 1), 16, conns)

		umem := sockets[0].umem
		assert.Equal(t, uint64(100*4096), umem.bytesPerSocket)
		assert.Len(t, umem.mem, (64+100+64)*4096)
		assert.False(t, umem.hugepages, "one connection doesn't want them")
		for i, c := range conns {
			assert.Same(t, umem, sockets[i].umem)
			assert.Same(t, conns[0].frames, c.frames)
			assert.Zero(t, c.socket.FillRoom(),
				"socket can't receive as much as it should")
		}
		requireNoneLost(t, conns)
	})
	t.Run("groups don't share memory", func(t *testing.T) {
		conns := newTestConns(t, testConf, 1, 1, 1)
		sockets := openTestConns(t, makeTestPool(t, 1), 2, conns)
		assert.Same(t, sockets[0].umem, sockets[2].umem)
		assert.Same(t, conns[0].frames, conns[2].frames)
		assert.NotSame(t, sockets[0].umem, sockets[1].umem)
		assert.NotSame(t, conns[0].frames, conns[1].frames)
		assert.Len(t, sockets[0].umem.mem, 2*testUMEMSize)
		assert.True(t, sockets[0].umem.hugepages)
		requireNoneLost(t, conns)
	})
	t.Run("too little memory", func(t *testing.T) {
		pool := makeTestPool(t, 1)
		opener := &fakeOpener{
			t: t, maxSockets: 16, lockedLimit: math.MaxUint64, memory: 1e9,
		}
		u := &underlay{
			connOpener:     opener,
			allConnections: make(map[connectionKey]*udpConnection),
			maxMemory:      baseMemory + pool.Memory(),
		}
		for _, c := range newTestConns(t, testConf, 1) {
			u.allConnections[connectionKey{ifIndex: c.ifIndex}] = c
		}
		require.ErrorContains(t, u.openSockets(pool), "memory limit too low")
		require.Empty(t, opener.umems)
	})
	t.Run("failure closes all sockets", func(t *testing.T) {
		opener := &fakeOpener{
			t: t, maxSockets: 2, lockedLimit: math.MaxUint64, failAfter: 3,
		}
		u := &underlay{
			connOpener:     opener,
			allConnections: make(map[connectionKey]*udpConnection),
		}
		for i, c := range newTestConns(t, testConf, 2, 2) {
			u.allConnections[connectionKey{ifIndex: c.ifIndex, queueID: uint32(i)}] = c
		}
		require.Error(t, u.openSockets(makeTestPool(t, 1)))
		require.Len(t, opener.sockets, 3)
		for _, s := range opener.sockets {
			assert.True(t, s.closed)
		}
	})
}

// TestTxConn ensures that links prefer connections that can send a packet
// in place.
func TestTxConn(t *testing.T) {
	pool := makeTestPool(t, 1)
	// Two of the three groups have two queues of the second NIC, the other has one.
	conns := newTestConns(t, testConf, 1, 5)
	openTestConns(t, pool, 2, conns)
	l := &linkBase{txConns: conns[1:]}
	l.indexTxConns()

	scion := string(make([]byte, 100))
	used := make(map[*udpConnection]bool)
	for flow := range 200 {
		raw := []byte(scion)
		raw[3] = byte(flow)
		for _, from := range conns {
			p := receivedPacket(t, from, string(raw))
			c := l.txConn(p)
			require.Equal(t, from.frames.ID(), c.frames.ID(), "packet has to be copied")
			require.True(t, c == l.txConn(p), "flow doesn't stick to one connection")
			require.True(t, slices.Contains(l.txConns, c))
			used[c] = true
			pool.Put(p)
		}
	}
	assert.Len(t, used, 5, "some connections never send")

	// Packets from elsewhere can use any connection.
	clear(used)
	for flow := range 200 {
		raw := []byte(scion)
		raw[3] = byte(flow)
		used[l.txConn(newTestPacket(t, raw))] = true
	}
	assert.Len(t, used, 5)
	other := newTestConns(t, testConf, 1)
	openTestConns(t, pool, 1, other)
	require.GreaterOrEqual(t, int(other[0].frames.ID()), len(l.txConnsByPool))
	c := l.txConn(receivedPacket(t, other[0], scion))
	assert.True(t, slices.Contains(l.txConns, c))
}

// TestSenderTransmit tests which packets go out in place and which get copied,
// and ensures that all buffers return where they came from.
func TestSenderTransmit(t *testing.T) {
	pool := makeTestPool(t, 1)
	conns := newTestConns(t, testConf, 1, 1, 1)
	sockets := openTestConns(t, pool, 2, conns)
	sending, sameGroup, otherGroup := conns[0], conns[2], conns[1]
	s := newSender(sending, 8, pool)

	testCases := map[string]struct {
		packet  func() *router.Packet
		inPlace bool
	}{
		"same connection": {
			packet:  func() *router.Packet { return receivedPacket(t, sending, "test") },
			inPlace: true,
		},
		"other connection of the group": {
			packet: func() *router.Packet {
				return receivedPacket(t, sameGroup, "test")
			},
			inPlace: true,
		},
		"other group": {
			packet: func() *router.Packet {
				return receivedPacket(t, otherGroup, "test")
			},
		},
		"router's own buffer": {
			packet: func() *router.Packet { return newTestPacket(t, []byte("test")) },
		},
		"SCMP message at the end of the frame": {
			packet: func() *router.Packet {
				p := receivedPacket(t, sending, "")
				p.RawPacket = p.RawPacket[cap(p.RawPacket)-4 : cap(p.RawPacket)]
				copy(p.RawPacket, "test")
				return p
			},
			inPlace: true,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			p := tc.packet()
			fromHeap := p.FramePoolID() == 0
			start := &p.RawPacket[0]
			s.transmit([]*router.Packet{p})

			addrs, packets := sockets[0].finish()
			require.Equal(t, []string{"test"}, packets)
			assert.Equal(t, tc.inPlace, &sockets[0].umem.mem[addrs[0]] == start)
			assert.True(t, s.reclaim())
			requireNoneLost(t, conns)
			if fromHeap {
				assert.Same(t, p, pool.Get())
			}
		})
	}
	metrics := sending.metrics[router.ClassOfSize(len("test"))]
	assert.EqualValues(t, len(testCases),
		testutil.ToFloat64(metrics.Output[0].OutputPacketsTotal))

	t.Run("copy fills the frame", func(t *testing.T) {
		raw := bytes.Repeat([]byte("x"), 2048-afxdp.TxMetadataLen)
		p := newTestPacket(t, raw)
		s.transmit([]*router.Packet{p})
		_, packets := sockets[0].finish()
		assert.Equal(t, []string{string(raw)}, packets)
		assert.Same(t, p, pool.Get())
		assert.True(t, s.reclaim())
		requireNoneLost(t, conns)
	})

	t.Run("too large for a frame", func(t *testing.T) {
		tooLarge := newTestPacket(t, make([]byte, 2048))
		s.transmit([]*router.Packet{tooLarge, receivedPacket(t, sending, "next")})
		_, packets := sockets[0].finish()
		assert.Equal(t, []string{"next"}, packets)
		assert.Same(t, tooLarge, pool.Get())
		sc := router.ClassOfSize(2048)
		assert.EqualValues(t, 1,
			testutil.ToFloat64(sending.metrics[sc].DroppedPacketsInvalid))
		assert.True(t, s.reclaim())
		requireNoneLost(t, conns)
	})
}

// TestSenderBusy ensures that packets get dropped if the NIC can't keep up,
// but no frame leaks.
func TestSenderBusy(t *testing.T) {
	pool := makeTestPool(t, 100)
	conns := newTestConns(t, testConf, 1, 1, 1)
	sockets := openTestConns(t, pool, 2, conns)
	sending, otherGroup := conns[0], conns[1]
	s := newSender(sending, 8, pool)
	metrics := sending.metrics[router.ClassOfSize(1)]
	dropped := func() int {
		return int(testutil.ToFloat64(metrics.DroppedPacketsBusyForwarder[0]))
	}

	const maxInFlight = 64 - 16
	for i := range maxInFlight + 16 {
		from := []*udpConnection{sending, otherGroup}[i%2]
		s.transmit([]*router.Packet{
			receivedPacket(t, from, "a"), newTestPacket(t, []byte("b")),
		})
		assert.Equal(t, max(0, 2*(i+1)-maxInFlight), dropped())
	}
	assert.EqualValues(t, maxInFlight, sockets[0].InFlight())

	_, packets := sockets[0].finish()
	assert.Len(t, packets, maxInFlight)
	s.transmit([]*router.Packet{receivedPacket(t, sending, "c")})
	_, packets = sockets[0].finish()
	assert.Equal(t, []string{"c"}, packets, "the connection doesn't recover")
	s.reclaim()
	requireNoneLost(t, conns)

	// If nothing is free, a copy needs a frame that the NIC is done with.
	inPlace := receivedPacket(t, sending, "in place")
	taken := make([]uint64, sending.frames.NumFree())
	require.Equal(t, len(taken), sending.frames.Take(taken, 0))
	before := dropped()
	s.transmit([]*router.Packet{inPlace})
	sockets[0].finish()
	s.transmit([]*router.Packet{newTestPacket(t, []byte("copy"))})
	_, packets = sockets[0].finish()
	assert.Equal(t, []string{"copy"}, packets)
	assert.Equal(t, before, dropped())
	s.reclaim()

	// Without one, only packets in place get through.
	inPlace = receivedPacket(t, sending, "in place")
	require.Zero(t, sending.frames.NumFree())
	s.transmit([]*router.Packet{
		receivedPacket(t, otherGroup, "d"), inPlace, newTestPacket(t, []byte("e")),
	})
	_, packets = sockets[0].finish()
	assert.Equal(t, []string{"in place"}, packets)
	assert.Equal(t, before+2, dropped())
	s.reclaim()
	sending.frames.Free(taken)
	requireNoneLost(t, conns)
}

// testLink hands received packets to onReceive.
type testLink struct {
	router.Link
	onReceive func(p *router.Packet) bool
}

func (testLink) start(context.Context, []chan *router.Packet, router.PacketPool) {}
func (testLink) stop()                                                           {}

func (l testLink) receive(p *router.Packet) bool { return l.onReceive(p) }

// testLocal is the local address of the links in [startTestConns].
var testLocal = netip.MustParseAddrPort("192.0.2.2:2")

// startTestConns starts conns. onReceive gets the UDP payloads of received packets.
func startTestConns(
	t *testing.T, pool router.PacketPool, conns []*udpConnection,
	onReceive func(p *router.Packet) bool,
) {
	t.Helper()
	local := addrPort{ip: testLocal.Addr(), port: testLocal.Port()}
	for _, c := range conns {
		c.intLinks[local] = testLink{onReceive: onReceive}
		c.start(8, pool)
		t.Cleanup(c.stop)
	}
}

// wrap adds headers that get the payload to [testLocal].
func wrap(payload string) []byte {
	src := netip.MustParseAddrPort("192.0.2.1:1")
	raw := make([]byte, headers.LenEth+headers.LenIPv4+headers.LenUDP, 2048)
	headers.BuildEth(raw, [6]byte{}, [6]byte{}, headers.EtherTypeIPv4)
	headers.BuildIPv4(raw[headers.LenEth:], src.Addr().As4(), testLocal.Addr().As4(),
		headers.LenIPv4+headers.LenUDP+len(payload))
	headers.BuildUDP(raw[headers.LenEth+headers.LenIPv4:], src.Port(), testLocal.Port(),
		headers.LenUDP+len(payload))
	return append(raw, payload...)
}

// TestForwarding tests sending from every connection to every connection,
// within and across groups.
func TestForwarding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := makeTestPool(t, 1)
		conns := newTestConns(t, testConf, 1, 1, 2)
		sockets := openTestConns(t, pool, 2, conns)
		startTestConns(t, pool, conns, func(p *router.Packet) bool {
			to := conns[p.RawPacket[0]-'0']
			to.queue <- p
			return true
		})

		for round := range 200 {
			var want [4][]string
			for from, s := range sockets {
				for to := range conns {
					payload := fmt.Sprintf("%d: packet %d from %d", to, round, from)
					want[to] = append(want[to], payload)
					require.True(t, s.deliver(wrap(payload)))
				}
			}
			synctest.Wait()
			for i, s := range sockets {
				_, packets := s.finish()
				require.ElementsMatch(t, want[i], packets,
					"packets sent by connection %d", i)
			}
		}
		time.Sleep(time.Second)
		requireNoneLost(t, conns)
	})
}

// TestReceiveInvalid ensures that invalid packets don't leak frames.
func TestReceiveInvalid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := makeTestPool(t, 1)
		conns := newTestConns(t, testConf, 1)
		sockets := openTestConns(t, pool, 1, conns)
		startTestConns(t, pool, conns, func(*router.Packet) bool {
			t.Error("link received an invalid packet")
			return true
		})

		otherPort := wrap("test")
		otherPort[headers.LenEth+headers.LenIPv4+3]++
		tcp := wrap("test")
		tcp[headers.LenEth+9] = 6
		arp := wrap("test")
		arp[13] = 6
		invalid := [][]byte{
			otherPort, tcp, arp, wrap("")[:headers.LenEth+headers.LenIPv4], {0},
		}
		for range 100 {
			for _, raw := range invalid {
				require.True(t, sockets[0].deliver(raw))
			}
			synctest.Wait()
		}
		requireNoneLost(t, conns)
		dropped := 0.0
		for _, m := range conns[0].metrics {
			dropped += testutil.ToFloat64(m.DroppedPacketsInvalid)
		}
		assert.EqualValues(t, 100*len(invalid), dropped)
	})
}

// TestStarvedReceiver ensures that a receiver that runs out of frames leaves
// some for copies, and recovers once there are more.
func TestStarvedReceiver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := makeTestPool(t, 1)
		conns := newTestConns(t, testConf, 1, 1)
		sockets := openTestConns(t, pool, 2, conns)
		held := make(chan *router.Packet, 200)
		startTestConns(t, pool, conns, func(p *router.Packet) bool {
			held <- p
			return true
		})

		for sockets[0].deliver(wrap("test")) {
			time.Sleep(rxTimeoutStarved * time.Millisecond)
		}
		reserve := 2 * 64 / 8
		assert.Equal(t, reserve, conns[0].frames.NumFree())
		assert.Len(t, held, 2*64-16-reserve, "the other connection keeps 16 frames")

		conns[0].queue <- newTestPacket(t, []byte("BFD"))
		synctest.Wait()
		_, packets := sockets[0].finish()
		assert.Equal(t, []string{"BFD"}, packets)

		for len(held) > 0 {
			pool.Put(<-held)
		}
		time.Sleep(rxTimeoutStarved * time.Millisecond)
		synctest.Wait()
		require.True(t, sockets[0].deliver(wrap("test")),
			"the connection doesn't recover")
		synctest.Wait()
		pool.Put(<-held)
		time.Sleep(time.Second)
		requireNoneLost(t, conns)
	})
}

// floodedSocket always has more to receive until toCome runs out.
type floodedSocket struct {
	*fakeSocket
	packet     []byte
	toCome     int
	received   int
	batchSizes []int // len(descs) of each Receive that got something.
}

func (s *floodedSocket) Receive(descs []afxdp.Desc) []afxdp.Desc {
	received := s.fakeSocket.Receive(descs)
	if len(received) > 0 {
		s.batchSizes = append(s.batchSizes, len(descs))
	}
	return received
}

func (s *floodedSocket) Wait(timeoutMS int) error {
	for range s.conf.RxSize {
		if s.toCome == 0 {
			return s.fakeSocket.Wait(timeoutMS)
		}
		s.toCome--
		if s.deliver(s.packet) {
			s.received++
		}
	}
	return nil
}

// fastSocket sends packets right away.
type fastSocket struct {
	*fakeSocket
	sent int
}

func (s *fastSocket) FlushTx() error {
	err := s.fakeSocket.FlushTx()
	_, packets := s.finish()
	s.sent += len(packets)
	return err
}

// TestOverload ensures that a single, overloaded CPU doesn't spend most of
// its time on packets that get dropped later.
func TestOverload(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	synctest.Test(t, func(t *testing.T) {
		pool := makeTestPool(t, 1)
		conf := testConf
		conf.NumFrames = 2048
		conns := newTestConns(t, conf, 1, 1)
		sockets := openTestConns(t, pool, 2, conns)
		from := &floodedSocket{
			fakeSocket: sockets[0],
			// Valid enough for receivePacket.
			packet: wrap(string(make([]byte, 100))),
			toCome: 20000,
		}
		to := &fastSocket{fakeSocket: sockets[1]}
		conns[0].socket, conns[1].socket = from, to

		// Longer than the send queue, so either can overflow.
		procQ := make(chan *router.Packet, 1024)
		defer close(procQ)
		link := &linkBase{pool: pool, metrics: newTestMetrics()}
		go func() {
			for p := range procQ {
				link.enqueue(conns[1], p)
			}
		}()
		startTestConns(t, pool, conns, func(p *router.Packet) bool {
			return receivePacket(
				p, nil, link.metrics, []chan *router.Packet{procQ}, 0, pool)
		})
		synctest.Wait()
		require.Zero(t, from.toCome)
		assert.Greater(t, to.sent, from.received/2)
		time.Sleep(time.Second)
		requireNoneLost(t, conns)
	})
}

// TestYieldToSender ensures that a receiver yields and then takes less at once
// if the queue of its own sender overflowed.
func TestYieldToSender(t *testing.T) {
	const numPackets = 1000
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for _, queueFull := range []bool{false, true} {
		t.Run(fmt.Sprintf("queueFull=%t", queueFull), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool := makeTestPool(t, 1)
				conns := newTestConns(t, testConf, 1)
				s := &floodedSocket{
					fakeSocket: openTestConns(t, pool, 1, conns)[0],
					packet:     wrap("packet"),
					toCome:     numPackets,
				}
				conns[0].socket = s
				conns[0].queueFull.Store(queueFull)

				// Count how many packets arrive without anyone else getting to run.
				var inARow, most atomic.Uint32
				go func() {
					for range numPackets {
						inARow.Store(0)
						runtime.Gosched()
					}
				}()
				startTestConns(t, pool, conns, func(p *router.Packet) bool {
					most.Store(max(most.Load(), inARow.Add(1)))
					pool.Put(p)
					return true
				})
				synctest.Wait()
				require.Zero(t, s.toCome)
				assert.Equal(t, queueFull, most.Load() < numPackets/4,
					"%d in a row", most.Load())
				batchSize := 64
				if queueFull {
					batchSize = 32
				}
				for _, n := range s.batchSizes {
					assert.Equal(t, batchSize, n)
				}
			})
		})
	}
}

// TestReceiveLess ensures that a receiver takes less at once
// if a processor queue overflowed.
func TestReceiveLess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := makeTestPool(t, 1)
		conns := newTestConns(t, testConf, 1)
		s := &floodedSocket{
			fakeSocket: openTestConns(t, pool, 1, conns)[0],
			packet:     wrap("packet"),
			toCome:     5 * int(testConf.RxSize), // RxSize of them arrive at a time.
		}
		conns[0].socket = s
		n := 0
		startTestConns(t, pool, conns, func(p *router.Packet) bool {
			pool.Put(p)
			n++
			return n != 20 && n != 40 // In the second and third batch.
		})
		synctest.Wait()
		require.Equal(t, 5*int(testConf.RxSize), n)
		assert.Equal(t, []int{64, 64, 32, 32, 64}, s.batchSizes[:5])
	})
}

// slowSocket mimics copy mode: each flush sends only a few packets, while more arrive.
type slowSocket struct {
	*fakeSocket
	arrive func()
	holds  int // The NIC returns frames once it has that many.
	sent   []string
}

func (s *slowSocket) FlushTx() error {
	s.arrive()
	err := s.fakeSocket.FlushTx()
	if len(s.fakeSocket.sent) >= s.holds {
		s.finish()
	}
	return err
}

func (s *slowSocket) finish() {
	_, packets := s.fakeSocket.finish()
	s.sent = append(s.sent, packets...)
}

// TestSlowFlush ensures that a burst doesn't overflow the queue
// as long as there's room on the TX ring.
func TestSlowFlush(t *testing.T) {
	const numPackets = 160
	testCases := map[string]struct {
		maxSockets int
		holds      int
	}{
		"out of frames":                               {maxSockets: 1, holds: 1},
		"out of frames, NIC returns them late":        {maxSockets: 1, holds: 16},
		"too many in flight":                          {maxSockets: 2, holds: 1},
		"too many in flight, NIC returns frames late": {maxSockets: 2, holds: 16},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool := makeTestPool(t, numPackets)
				conns := newTestConns(t, testConf, 1, 1)
				s := &slowSocket{
					fakeSocket: openTestConns(t, pool, tc.maxSockets, conns)[0],
					holds:      tc.holds,
				}
				// 8 packets arrive for every 4 sent. That leaves 80 in the end,
				// but the queue only fits 64.
				s.perFlush = 4
				var want []string
				arrive := func(n int) {
					for ; n > 0 && len(want) < numPackets; n-- {
						want = append(want, fmt.Sprint(len(want)))
						select {
						case conns[0].queue <- newTestPacket(
							t, []byte(want[len(want)-1])):
						default:
							t.Errorf("no room for packet %d", len(want)-1)
						}
					}
				}
				s.arrive = func() { arrive(8) }
				conns[0].socket = s

				arrive(1)
				startTestConns(t, pool, conns, nil)
				synctest.Wait()
				s.finish()
				assert.Equal(t, want, s.sent)
				assert.Len(t, want, numPackets)
				time.Sleep(time.Second)
				requireNoneLost(t, conns)
			})
		})
	}
}

// TestIdleSender ensures that an idle sender takes care of packets in flight
// without keeping the CPU busy.
func TestIdleSender(t *testing.T) {
	run := func(
		name string, conf socketConfig,
		test func(t *testing.T, c *udpConnection, s *fakeSocket),
	) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool := makeTestPool(t, 1)
				conns := newTestConns(t, conf, 1)
				sockets := openTestConns(t, pool, 1, conns)
				startTestConns(t, pool, conns, nil)
				test(t, conns[0], sockets[0])
				synctest.Wait()
				requireNoneLost(t, conns)

				sockets[0].takeFlushes()
				time.Sleep(time.Minute)
				assert.Zero(t, sockets[0].takeFlushes(),
					"there is nothing left to wait for")
			})
		})
	}
	const slowFlushes = 10 * time.Second / maxReclaimInterval

	run("few packets", testConf, func(t *testing.T, c *udpConnection, s *fakeSocket) {
		c.queue <- receivedPacket(t, c, "a")
		time.Sleep(10 * time.Second)
		assert.Equal(t, 1, s.takeFlushes())
		s.finish()
	})
	run("many packets, slow NIC", testConf, func(
		t *testing.T, c *udpConnection, s *fakeSocket,
	) {
		for range 40 {
			c.queue <- receivedPacket(t, c, "a")
		}
		synctest.Wait()
		s.takeFlushes()
		time.Sleep(10 * time.Second)
		assert.EqualValues(t, 40, s.InFlight())
		assert.InDelta(t, slowFlushes, s.takeFlushes(), 10)

		s.finish()
		time.Sleep(maxReclaimInterval)
		synctest.Wait()
		assert.Zero(t, s.InFlight())
	})
	run("busy NIC", testConf, func(t *testing.T, c *udpConnection, s *fakeSocket) {
		s.setBusy(true)
		c.queue <- receivedPacket(t, c, "a")
		time.Sleep(10 * time.Second)
		assert.InDelta(t, slowFlushes, s.takeFlushes(), 10)

		s.setBusy(false)
		time.Sleep(maxReclaimInterval)
		synctest.Wait()
		_, packets := s.finish()
		assert.Equal(t, []string{"a"}, packets)
	})

	conf := testConf
	conf.CqSize = 4
	run("small completion ring", conf, func(
		t *testing.T, c *udpConnection, s *fakeSocket,
	) {
		var want, got []string
		for i := range 7 {
			want = append(want, fmt.Sprint(i))
			c.queue <- receivedPacket(t, c, want[i])
			synctest.Wait()
			if i == 5 {
				_, got = s.finish()
				require.Equal(t, want[:4], got)
			}
		}
		for range 2 {
			time.Sleep(maxReclaimInterval)
			synctest.Wait()
			_, packets := s.finish()
			got = append(got, packets...)
		}
		assert.Equal(t, want, got)
	})
}
