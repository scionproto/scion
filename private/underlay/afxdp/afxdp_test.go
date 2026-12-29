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

package afxdp

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// ringStart makes the ring indices wrap around early in each test.
const ringStart = ^uint32(0) - 10

// fakeKernel is the kernel's end of a socket.
type fakeKernel struct {
	s    *Socket
	busy error // What sendto returns once the device is full, or nil if it never is.
	room int   // How many packets fit until then.

	calls int
	sent  []uint64 // Addresses of packets sent but not completed.

	// The kernel's own copies of the TX ring indices.
	// It publishes txCons only when it looks for new packets,
	// or since Linux 6.17, after each call.
	txProd, txCons uint32
	since617       bool
}

func newFakeSocket(conf SocketConfig, zerocopy bool) (*Socket, *fakeKernel) {
	ptrs := func(size uint32) queuePtrs {
		prod, cons := ringStart, ringStart
		return queuePtrs{
			cachedProd: ringStart,
			cachedCons: ringStart,
			mask:       size - 1,
			size:       size,
			prod:       &prod,
			cons:       &cons,
			flags:      new(uint32),
		}
	}
	umem := &UMEM{mem: make([]byte, conf.NumFrames*2048), frameSize: 2048}
	s := &Socket{
		conf:        conf,
		umem:        umem,
		filled:      umem.newFrameSet(),
		inFlight:    umem.newFrameSet(),
		received:    ringStart,
		completed:   ringStart,
		isZerocopy:  zerocopy,
		maxInFlight: conf.maxInFlight(zerocopy),
		tx:          &xdpUQueue{ptrs(conf.TxSize), make([]unix.XDPDesc, conf.TxSize)},
		rx:          &xdpUQueue{ptrs(conf.RxSize), make([]unix.XDPDesc, conf.RxSize)},
		cq:          &xdpUMemQueue{ptrs(conf.CqSize), make([]uint64, conf.CqSize)},
		fq:          &xdpUMemQueue{ptrs(conf.RxSize), make([]uint64, conf.RxSize)},
	}
	s.tx.cachedCons += conf.TxSize
	k := &fakeKernel{s: s, txProd: ringStart, txCons: ringStart}
	s.wakeup = func(int) error { return k.sendto() }
	return s, k
}

// sendto mimics __xsk_generic_xmit, which sends packets in copy mode.
func (k *fakeKernel) sendto() error {
	k.calls++
	tx := k.s.tx
	if k.since617 {
		defer func() { *tx.cons = k.txCons }()
	}
	for n := uint32(0); ; n++ {
		if k.txCons == k.txProd {
			*tx.cons, k.txProd = k.txCons, *tx.prod
		}
		if k.txCons == k.txProd {
			return nil
		}
		if n == 32 {
			return unix.EAGAIN
		}
		if uint32(len(k.sent))+*k.s.cq.prod-*k.s.cq.cons == k.s.cq.size {
			return nil // No room for the completion.
		}
		if k.busy != nil && k.room == 0 && k.busy != unix.EBUSY {
			return k.busy
		}
		k.sent = append(k.sent, tx.descs[k.txCons&tx.mask].Addr)
		k.txCons++
		if k.busy != nil && k.room == 0 {
			return k.busy // The driver dropped the packet.
		}
		k.room--
	}
}

// complete returns the frames of the first n sent packets.
func (k *fakeKernel) complete(n int) {
	cq := k.s.cq
	for _, addr := range k.sent[:n] {
		cq.addrs[*cq.prod&cq.mask] = addr
		*cq.prod++
	}
	k.sent = k.sent[n:]
}

// deliver receives n packets into the next frames of the fill ring.
func (k *fakeKernel) deliver(n int) {
	fq, rx := k.s.fq, k.s.rx
	for range n {
		if *fq.cons == *fq.prod || *rx.prod-*rx.cons == rx.size {
			panic("no frame or no room on the RX ring")
		}
		rx.descs[*rx.prod&rx.mask] = unix.XDPDesc{
			Addr: fq.addrs[*fq.cons&fq.mask]&^2047 + 256, Len: 100,
		}
		*fq.cons++
		*rx.prod++
	}
}

// deliverAgain mimics a buggy driver that receives
// into a frame that isn't on the fill ring.
func (k *fakeKernel) deliverAgain(addr uint64) {
	rx := k.s.rx
	rx.descs[*rx.prod&rx.mask] = unix.XDPDesc{Addr: addr, Len: 100}
	*rx.prod++
}

func submitN(t *testing.T, s *Socket, first, n int) {
	t.Helper()
	for i := first; i < first+n; i++ {
		require.True(t, s.Submit(uint64(i)*2048, 100), "packet %d", i)
	}
}

func addrs(first, n int) []uint64 {
	a := make([]uint64, n)
	for i := range a {
		a[i] = uint64(first+i) * 2048
	}
	return a
}

// TestFlushTxCopyMode ensures that all packets get sent in copy mode,
// although the kernel sends only a few per call.
func TestFlushTxCopyMode(t *testing.T) {
	conf := SocketConfig{NumFrames: 1024, RxSize: 512, TxSize: 512, CqSize: 512}
	for _, n := range []int{0, 1, 31, 32, 33, 65, 250, 512} {
		t.Run(fmt.Sprintf("%d packets", n), func(t *testing.T) {
			s, k := newFakeSocket(conf, false)
			submitN(t, s, 0, n)
			assert.Empty(t, k.sent, "nothing happens before the flush")
			require.NoError(t, s.FlushTx())
			assert.Len(t, k.sent, min(n, 32), "the caller may have other things to do")
			assert.EqualValues(t, n, *s.tx.prod-ringStart, "poll can send the others")
			assert.False(t, s.TxBusy())
			for s.TxPending() {
				require.NoError(t, s.FlushTx())
			}
			assert.Equal(t, addrs(0, n), append([]uint64{}, k.sent...))
			assert.Equal(t, (n+31)/32, k.calls)

			assert.Equal(t, uint32(n), s.InFlight())
			k.complete(n)
			completed := make([]uint64, 1000)
			assert.Equal(t, n, s.Completed(completed))
			assert.Equal(t, addrs(0, n), completed[:n])
			assert.Zero(t, s.InFlight())
		})
	}
}

// flushAll flushes until it's no longer of use and returns the number of system calls.
func flushAll(t *testing.T, s *Socket, k *fakeKernel) int {
	t.Helper()
	before := k.calls
	require.NoError(t, s.FlushTx())
	for s.TxPending() {
		require.NoError(t, s.FlushTx())
	}
	return k.calls - before
}

// TestFlushTxBusy ensures that FlushTx can tell a busy device from
// the end of a batch. The kernel returns EAGAIN for both.
func TestFlushTxBusy(t *testing.T) {
	conf := SocketConfig{NumFrames: 1024, RxSize: 512, TxSize: 512, CqSize: 512}
	for _, busy := range []error{unix.EAGAIN, unix.ENOBUFS, unix.ENETDOWN} {
		for _, room := range []int{0, 1, 31, 32, 33, 64, 99} {
			for _, since617 := range []bool{false, true} {
				name := fmt.Sprintf("%v after %d packets, %t", busy, room, since617)
				t.Run(name, func(t *testing.T) {
					s, k := newFakeSocket(conf, false)
					k.busy, k.room, k.since617 = busy, room, since617
					// The number of calls must not grow with each attempt.
					for i := range 6 {
						submitN(t, s, 48*i, 48)
						err := s.FlushTx()
						for s.TxPending() {
							err = s.FlushTx()
						}
						if s.TxBusy() && busy == unix.ENETDOWN {
							assert.ErrorIs(t, err, busy)
						} else {
							assert.NoError(t, err, "that's normal under load")
						}
						assert.LessOrEqual(t, k.calls, (48*(i+1)+31)/32)
						assert.Equal(t, 48*(i+1) > room, s.TxBusy())
						assert.Len(t, k.sent, min(48*(i+1), room))
						k.calls = 0
					}

					// The device recovers. The rest must go out even without new packets.
					k.busy = nil
					assert.Equal(t, (288-room+31)/32, flushAll(t, s, k))
					assert.Equal(t, addrs(0, 288), k.sent)
					assert.False(t, s.TxBusy())
					assert.Zero(t, flushAll(t, s, k), "nothing left to do")
				})
			}
		}
	}
}

// TestFlushTxDrop ensures that the rest still gets sent
// if the driver drops a packet, which makes sendto return early.
func TestFlushTxDrop(t *testing.T) {
	conf := SocketConfig{NumFrames: 1024, RxSize: 512, TxSize: 512, CqSize: 512}
	for _, since617 := range []bool{false, true} {
		t.Run(fmt.Sprint(since617), func(t *testing.T) {
			s, k := newFakeSocket(conf, false)
			k.busy, k.room, k.since617 = unix.EBUSY, 40, since617
			submitN(t, s, 0, 43)
			for i := range 3 {
				assert.Len(t, k.sent, []int{0, 41, 42}[i])
				flushAll(t, s, k)
				assert.Equal(t, i < 2 || !since617, s.TxBusy())
			}
			flushAll(t, s, k)
			assert.Equal(t, addrs(0, 43), k.sent)
			assert.False(t, s.TxBusy())
		})
	}
}

// TestFlushTxPoll ensures that FlushTx copes with the receiver's poll
// sending packets behind its back.
func TestFlushTxPoll(t *testing.T) {
	conf := SocketConfig{NumFrames: 1024, RxSize: 512, TxSize: 512, CqSize: 512}
	for _, polls := range []int{1, 3, 4} {
		t.Run(fmt.Sprintf("%d calls", polls), func(t *testing.T) {
			s, k := newFakeSocket(conf, false)
			for i := range 3 {
				submitN(t, s, 128*i, 128)
				require.NoError(t, s.FlushTx())
				for range polls {
					_ = k.sendto()
				}
				flushAll(t, s, k)
				assert.Equal(t, addrs(0, 128*(i+1)), k.sent)
				assert.False(t, s.TxBusy())
			}
		})
	}
}

// TestTxSocket ensures that a [TxSocket], unlike a [Socket],
// flushes everything at once and waits for room.
func TestTxSocket(t *testing.T) {
	conf := SocketConfig{NumFrames: 256, TxSize: 128, CqSize: 256}
	socket, k := newFakeSocket(conf, false)
	s := &TxSocket{
		socket:     socket,
		umem:       socket.umem,
		freeFrames: addrs(0, 256),
		compBuf:    make([]uint64, 64),
	}
	for i := range 128 + 1 {
		f := s.NextFrame()
		require.NotNil(t, f.Buf)
		assert.EqualValues(t, TxMetadataLen, f.Addr%2048)
		require.NoError(t, s.Submit(f.Addr, 100))
		assert.Equal(t, i == 128, len(k.sent) > 0)
	}
	require.NoError(t, s.FlushTx())
	assert.Len(t, k.sent, 128+1)
	k.complete(100)
	assert.EqualValues(t, 64, s.PollCompletions(1000))
	assert.EqualValues(t, 36, s.PollCompletions(1000))
	assert.Len(t, s.freeFrames, 256-29)
	for _, addr := range s.freeFrames {
		assert.Zero(t, addr%2048)
	}
}

// TestFlushTxZerocopy ensures that FlushTx makes a system call in zero-copy
// mode only if the driver asks for one.
func TestFlushTxZerocopy(t *testing.T) {
	conf := SocketConfig{NumFrames: 1024, RxSize: 512, TxSize: 512, CqSize: 512}
	s, k := newFakeSocket(conf, true)
	k.busy = unix.EAGAIN // The driver sends, not the call.

	submitN(t, s, 0, 100)
	*s.tx.flags = unix.XDP_RING_NEED_WAKEUP
	require.NoError(t, s.FlushTx())
	assert.Equal(t, 1, k.calls)
	assert.EqualValues(t, 100, *s.tx.prod-ringStart, "the driver has to see all packets")
	assert.False(t, s.TxPending())
	assert.True(t, s.TxBusy())

	submitN(t, s, 100, 100)
	*s.tx.flags = 0
	require.NoError(t, s.FlushTx())
	assert.Equal(t, 1, k.calls)
	assert.Equal(t, uint32(200), *s.tx.prod-*s.tx.cons)
	assert.False(t, s.TxBusy())
}

func TestSubmitLimits(t *testing.T) {
	testCases := map[string]struct {
		conf     SocketConfig
		zerocopy bool
		want     int
	}{
		"ring full": {
			conf: SocketConfig{NumFrames: 1024, RxSize: 64, TxSize: 128, CqSize: 512},
			want: 128,
		},
		"in flight": {
			conf: SocketConfig{NumFrames: 128, RxSize: 64, TxSize: 64, CqSize: 512},
			want: 64,
		},
		// The kernel stops sending once the completion ring is full,
		// so more would be useless.
		"completion ring, copy mode": {
			conf: SocketConfig{NumFrames: 1024, RxSize: 64, TxSize: 128, CqSize: 32},
			want: 32,
		},
		"completion ring, zero-copy": {
			conf:     SocketConfig{NumFrames: 1024, RxSize: 64, TxSize: 128, CqSize: 32},
			zerocopy: true,
			want:     128,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			s, k := newFakeSocket(tc.conf, tc.zerocopy)
			submitN(t, s, 0, tc.want)
			assert.False(t, s.Submit(0, 100))
			if tc.zerocopy {
				return
			}
			for s.TxPending() {
				require.NoError(t, s.FlushTx())
			}
			require.Len(t, k.sent, tc.want)
			k.complete(10)
			require.Equal(t, 10, s.Completed(make([]uint64, 100)))
			submitN(t, s, tc.want, 10)
		})
	}
}

func TestReceive(t *testing.T) {
	conf := SocketConfig{NumFrames: 128, RxSize: 64, TxSize: 64, CqSize: 64}
	s, k := newFakeSocket(conf, false)
	descs := make([]Desc, 10)
	assert.Empty(t, s.Receive(descs))
	assert.Equal(t, 64, s.FillRoom())
	s.Fill(addrs(0, 64))
	assert.Zero(t, s.FillRoom())
	assert.Empty(t, s.Receive(descs))

	next := 0 // The frame of the next packet.
	for range 50 {
		k.deliver(13)
		assert.Zero(t, s.FillRoom(), "the kernel still has all frames")
		for _, want := range []int{10, 3, 0} {
			got := s.Receive(descs)
			require.Len(t, got, want)
			for _, d := range got {
				require.Equal(t, Desc{Addr: uint64(next)*2048 + 256, Len: 100}, d)
				next = (next + 1) % 64
			}
		}
		assert.Equal(t, 13, s.FillRoom())
		// Any address within the frame will do.
		for i := range 13 {
			s.Fill([]uint64{uint64((next+64-13+i)%64)*2048 + 300})
		}
	}
}

// TestReceiveAgain ensures that the caller never gets a frame twice,
// even if a buggy driver returns it twice.
func TestReceiveAgain(t *testing.T) {
	conf := SocketConfig{NumFrames: 128, RxSize: 64, TxSize: 64, CqSize: 64}
	s, k := newFakeSocket(conf, true)
	s.Fill(addrs(0, 64))
	descs := make([]Desc, 10)

	k.deliver(2)
	require.Len(t, s.Receive(descs), 2)

	// We own frames 0 and 1, and 100 was never on the ring.
	k.deliverAgain(256)
	k.deliver(1)
	k.deliverAgain(2048 + 256)
	k.deliverAgain(2*2048 + 256) // Ours since the packet before.
	k.deliverAgain(100*2048 + 256)
	k.deliver(1)
	assert.Equal(t, []Desc{{2*2048 + 256, 100}, {3*2048 + 256, 100}}, s.Receive(descs))
	assert.Equal(t, 4, s.FillRoom())

	k.deliverAgain(256)
	assert.Empty(t, s.Receive(descs))
	assert.Equal(t, 4, s.FillRoom())

	// Back to normal.
	s.Fill(addrs(0, 4))
	assert.Zero(t, s.FillRoom())
	k.deliver(64)
	for i := range 64 {
		want := Desc{Addr: uint64(i+4)%64*2048 + 256, Len: 100}
		require.Equal(t, []Desc{want}, s.Receive(descs[:1]))
	}
	assert.Equal(t, 64, s.FillRoom())
}

// TestWait ensures that Wait calls poll only if there's nothing to receive
// or the driver needs a kick.
func TestWait(t *testing.T) {
	conf := SocketConfig{NumFrames: 128, RxSize: 64, TxSize: 64, CqSize: 64}
	s, k := newFakeSocket(conf, true)
	callsPoll := pollDetector(t, s)

	s.Fill(addrs(0, 64))
	assert.True(t, callsPoll(), "no packets")
	k.deliver(2)
	assert.False(t, callsPoll(), "packets")
	*s.fq.flags = unix.XDP_RING_NEED_WAKEUP
	assert.True(t, callsPoll(), "packets, but the driver needs a call")
	*s.fq.flags = 0
	require.Len(t, s.Receive(make([]Desc, 1)), 1)
	assert.False(t, callsPoll(), "one more packet")
	require.Len(t, s.Receive(make([]Desc, 1)), 1)
	assert.True(t, callsPoll(), "no more packets")
}

// TestWaitTxPending ensures that Wait calls poll in copy mode
// if too much piles up on the TX ring, since poll also sends.
func TestWaitTxPending(t *testing.T) {
	conf := SocketConfig{NumFrames: 128, RxSize: 64, TxSize: 64, CqSize: 64}
	for _, zerocopy := range []bool{false, true} {
		t.Run(fmt.Sprintf("zerocopy=%t", zerocopy), func(t *testing.T) {
			s, k := newFakeSocket(conf, zerocopy)
			callsPoll := pollDetector(t, s)
			s.Fill(addrs(64, 64))
			k.deliver(1)
			k.busy = unix.EAGAIN
			if zerocopy {
				*s.tx.flags = 0 // The driver polls the ring.
			}

			submitN(t, s, 0, 16)
			require.NoError(t, s.FlushTx())
			assert.False(t, callsPoll(), "a few packets to send")
			submitN(t, s, 16, 1)
			assert.False(t, callsPoll(), "one that the kernel can't see yet")
			require.NoError(t, s.FlushTx())
			assert.Equal(t, !zerocopy, callsPoll(), "many packets to send")
			submitN(t, s, 17, 47)
			require.NoError(t, s.FlushTx())
			assert.Equal(t, !zerocopy, callsPoll(), "a full ring")
			*s.tx.cons += 48
			assert.False(t, callsPoll(), "a few packets left")
		})
	}
}

// pollDetector returns a function that reports whether [Socket.Wait] calls poll.
func pollDetector(t *testing.T, s *Socket) func() bool {
	t.Helper()
	var pipe [2]int
	require.NoError(t, unix.Pipe2(pipe[:], unix.O_CLOEXEC))
	t.Cleanup(func() {
		unix.Close(pipe[0])
		unix.Close(pipe[1])
	})
	s.fd = pipe[0] // Nothing to read, so poll runs into its timeout.
	return func() bool {
		// Fast once means no poll. Slow could also be a busy machine.
		for range 5 {
			start := time.Now()
			require.NoError(t, s.Wait(10))
			if time.Since(start) < 10*time.Millisecond {
				return false
			}
		}
		return true
	}
}

func TestSubmitCsumOffload(t *testing.T) {
	conf := SocketConfig{NumFrames: 128, RxSize: 64, TxSize: 64, CqSize: 64}
	s, _ := newFakeSocket(conf, true)
	const addr = 3*2048 + 100
	require.True(t, s.SubmitCsumOffload(addr, 200, 54, 6))
	assert.Equal(t, unix.XDPDesc{Addr: addr, Len: 200, Options: unix.XDP_TX_METADATA},
		s.tx.descs[ringStart&s.tx.mask])
	// struct xsk_tx_metadata: flags, csum_start, csum_offset, padding.
	want := []byte{
		unix.XDP_TXMD_FLAGS_CHECKSUM, 0, 0, 0, 0, 0, 0, 0, 54, 0, 6, 0, 0, 0, 0, 0,
	}
	assert.Equal(t, want, s.umem.mem[addr-TxMetadataLen:addr])
	assert.Equal(t, make([]byte, 200), s.umem.mem[addr:addr+200])
}

// TestCompletedAgain is like [TestReceiveAgain], but for sent packets.
func TestCompletedAgain(t *testing.T) {
	conf := SocketConfig{NumFrames: 128, RxSize: 64, TxSize: 64, CqSize: 64}
	s, k := newFakeSocket(conf, false)
	submitN(t, s, 0, 5)
	require.NoError(t, s.FlushTx())
	require.Len(t, k.sent, 5)

	k.sent = []uint64{0, 2048, 0, 2048, 100 * 2048, 2 * 2048}
	k.complete(6)
	completed := make([]uint64, 10)
	require.Equal(t, 3, s.Completed(completed))
	assert.Equal(t, addrs(0, 3), completed[:3])
	assert.Equal(t, uint32(2), s.InFlight())

	k.sent = []uint64{0}
	k.complete(1)
	assert.Zero(t, s.Completed(completed))
	assert.Equal(t, uint32(2), s.InFlight())
}
