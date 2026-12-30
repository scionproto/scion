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

package router

import (
	"bytes"
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/slayers"
)

const testFrameSize = 2048

func newTestFramePool(t *testing.T, pool *PacketPool, numFrames int) *FramePool {
	t.Helper()
	f, err := pool.NewFramePool(make([]byte, numFrames*testFrameSize), testFrameSize)
	require.NoError(t, err)
	return f
}

func TestNewFramePool(t *testing.T) {
	testCases := map[string]struct {
		length    int
		frameSize int
		want      error
	}{
		"one frame":     {length: 2048, frameSize: 2048},
		"larger frames": {length: 5 * 4096, frameSize: 4096},
		"no frame":      {length: 0, frameSize: 2048, want: errFrameLayout},
		"part of a frame": {
			length: 3 * 2048, frameSize: 4096, want: errFrameLayout,
		},
		"frames not power of two": {
			length: 4 * 3000, frameSize: 3000, want: errFrameLayout,
		},
		"frames too small":         {length: 4096, frameSize: 1024, want: errFrameLayout},
		"frame size not specified": {length: 4096, frameSize: 0, want: errFrameLayout},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			pool := makePacketPool(0, 0)
			f, err := pool.NewFramePool(make([]byte, tc.length), tc.frameSize)
			require.ErrorIs(t, err, tc.want)
			if tc.want == nil {
				assert.Equal(t, tc.length/tc.frameSize, f.NumFree())
			}
		})
	}

	t.Run("too many pools", func(t *testing.T) {
		pool := makePacketPool(0, 0)
		ids := map[uint8]bool{0: true} // Reserved for the router's own buffers.
		for range math.MaxUint8 {
			f := newTestFramePool(t, &pool, 1)
			require.False(t, ids[f.ID()], "ID used twice")
			ids[f.ID()] = true
		}
		_, err := pool.NewFramePool(make([]byte, testFrameSize), testFrameSize)
		require.ErrorIs(t, err, errTooManyFramePools)
	})
}

func TestFramePoolTake(t *testing.T) {
	pool := makePacketPool(0, 0)
	f := newTestFramePool(t, &pool, 8)

	addrs := make([]uint64, 5)
	assert.Equal(t, 5, f.Take(addrs, 0))
	assert.Equal(t, 1, f.Take(addrs[:3], 2), "Take must leave the reserve")
	assert.Equal(t, 0, f.Take(addrs[:3], 2), "only the reserve is left")
	assert.Equal(t, 0, f.Take(addrs[:3], 100))
	assert.Equal(t, 2, f.NumFree())

	f = newTestFramePool(t, &pool, 8)
	addrs = make([]uint64, 10)
	require.Equal(t, 8, f.Take(addrs, 0))
	addrs = addrs[:8]
	assert.ElementsMatch(t,
		[]uint64{0, 2048, 4096, 6144, 8192, 10240, 12288, 14336}, addrs)

	for i := range addrs {
		addrs[i] += uint64(i * 290)
	}
	f.Free(addrs)
	assert.Equal(t, 8, f.NumFree())
	assert.Equal(t, 8, f.Take(addrs, 0))
	assert.ElementsMatch(t,
		[]uint64{0, 2048, 4096, 6144, 8192, 10240, 12288, 14336}, addrs)

	f.Free(addrs)
	assert.Panics(t, func() { f.Free(addrs[:1]) }, "all frames are already free")
}

// TestFramePoolPacket ensures that a packet can use its whole frame,
// but nothing beyond.
func TestFramePoolPacket(t *testing.T) {
	pool := makePacketPool(0, 100)
	f := newTestFramePool(t, &pool, 3)
	mem := f.Bytes(0)
	mem = mem[:cap(mem)]
	require.Len(t, mem, testFrameSize, "Bytes must not reach into the next frame")

	const start = testFrameSize + 256
	copy(f.Bytes(start), "ethernet, IP, UDP, payload")
	p := f.Packet(start, 26)
	assert.Equal(t, "ethernet, IP, UDP, payload", string(p.RawPacket))
	assert.Equal(t, testFrameSize-256, cap(p.RawPacket))
	assert.Equal(t, f.ID(), p.FramePoolID())

	p.RawPacket = p.RawPacket[19:]
	assert.Equal(t, uint64(start+19), f.Addr(p))
	assert.Equal(t, "UDP, payload", string(p.WithHeader(5)))
	assert.Len(t, p.WithHeader(256+19), 256+19+7,
		"the header can take all of the headroom")
	assert.Panics(t, func() { p.WithHeader(256 + 19 + 1) }, "the frame starts there")

	copy(p.HeadBytes(4), "head")
	assert.Equal(t, "head", string(f.Bytes(testFrameSize)[:4]))
	assert.Equal(t, "payload", string(p.RawPacket))

	p.Link = newMockLink(1)
	p.egress = 5
	p.TrafficType = ttOut
	pool.ResetPacket(p)
	want := Packet{
		buffer:    p.buffer,
		framePool: f.ID(),
		RawPacket: f.Bytes(testFrameSize + 100),
	}
	assert.Equal(t, want, *p)

	// The next packet in the frame must start out blank.
	p.Link = newMockLink(1)
	p.egress = 5
	p.TrafficType = ttOut
	p = f.Packet(start+10, 5)
	want.RawPacket = f.Bytes(start + 10)[:5]
	assert.Equal(t, want, *p)
}

// TestPacketPoolPut ensures that packets return to the pool they came from.
func TestPacketPoolPut(t *testing.T) {
	pool := makePacketPool(1, 0)
	pool.Put(new(Packet).init(make([]byte, bufSize)))
	f1 := newTestFramePool(t, &pool, 4)
	f2 := newTestFramePool(t, &pool, 4)
	copied := pool // The router and its underlays work on copies.

	take := func(f *FramePool) *Packet {
		var addrs [1]uint64
		require.Equal(t, 1, f.Take(addrs[:], 0))
		return f.Packet(addrs[0]+300, 100)
	}
	heap, p1, p2 := pool.Get(), take(f1), take(f2)
	assert.Zero(t, heap.FramePoolID())
	assert.Equal(t, []int{0, 3, 3}, []int{len(pool.pool), f1.NumFree(), f2.NumFree()})
	copied.Put(p2)
	assert.Equal(t, []int{0, 3, 4}, []int{len(pool.pool), f1.NumFree(), f2.NumFree()})
	copied.Put(heap)
	assert.Equal(t, []int{1, 3, 4}, []int{len(pool.pool), f1.NumFree(), f2.NumFree()})
	p1.RawPacket = p1.WithHeader(42)
	copied.Put(p1)
	assert.Equal(t, []int{1, 4, 4}, []int{len(pool.pool), f1.NumFree(), f2.NumFree()})
}

// TestFramePoolConcurrent ensures that no frame ever has two owners
// while goroutines pass them around as in the router.
func TestFramePoolConcurrent(t *testing.T) {
	const numFrames, numGoroutines, numRounds = 64, 8, 2000
	pool := makePacketPool(0, 0)
	f := newTestFramePool(t, &pool, numFrames)
	var owned [numFrames]atomic.Bool
	packets := make(chan *Packet, numFrames)

	var producers, consumers sync.WaitGroup
	for range numGoroutines {
		producers.Go(func() {
			addrs := make([]uint64, 5)
			for range numRounds {
				n := f.Take(addrs, 3)
				for _, addr := range addrs[:n] {
					if owned[addr/testFrameSize].Swap(true) {
						t.Error("frame has two owners")
					}
					p := f.Packet(addr+256, 60)
					p.RawPacket[0] = byte(addr / testFrameSize)
					packets <- p
				}
			}
		})
		consumers.Go(func() {
			for p := range packets {
				i := f.Addr(p) / testFrameSize
				if p.RawPacket[0] != byte(i) {
					t.Error("packet was overwritten")
				}
				owned[i].Store(false)
				if i%2 == 0 {
					pool.Put(p)
				} else {
					f.Free([]uint64{f.Addr(p)})
				}
			}
		})
	}
	producers.Wait()
	close(packets)
	consumers.Wait()
	assert.Equal(t, numFrames, f.NumFree())
}

// TestSlowPathInFrame ensures that SCMP messages come out the same in a small
// frame as in the router's own, larger buffers.
func TestSlowPathInFrame(t *testing.T) {
	const underlayHeadroom = 96
	dp := newDP([]uint16{1}, nil, MockConnOpener{Ctrl: gomock.NewController(t)}, nil,
		addr.MustParseIA("1-ff00:0:110"), nil, testKey)
	dp.underlayHeadroom = underlayHeadroom
	pool := makePacketPool(0, 0)

	for name, length := range map[string]int{
		"short":         110,
		"quoted whole":  1100,
		"quoted partly": testFrameSize - 256 - 42, // The most that fits.
	} {
		for _, start := range []int{
			256 + 42, // The usual start of the SCION header.
			50,       // Not enough headroom for the SCMP headers.
		} {
			spkt := prepBaseMsg(t, 0)
			spkt.DstIA = addr.MustParseIA("1-ff00:0:f1") // Not the last AS on the path.
			raw := append(toMsg(t, spkt), bytes.Repeat([]byte("x"), length)...)[:length]

			process := func(p *Packet) []byte {
				p.Link = newMockLink(1)
				copy(p.RawPacket, raw)
				require.Equal(t, pSlowPath, newPacketProcessor(dp).processPkt(p), name)
				require.NoError(t, newSlowPathProcessor(dp).processPacket(p), name)
				p.WithHeader(underlayHeadroom) // Panics if there's not enough room.
				assert.LessOrEqual(t, len(p.RawPacket), slayers.MaxSCMPPacketLen, name)
				return p.RawPacket
			}
			f := newTestFramePool(t, &pool, 3)
			mem := f.mem
			inFrame := process(f.Packet(uint64(testFrameSize+start), len(raw)))
			inHeap := process(NewPacket(raw, nil, nil, 1, 0))
			assert.Equal(t, inHeap, inFrame, name)

			unused := make([]byte, testFrameSize)
			assert.Equal(t, unused, mem[:testFrameSize], "%s: frame before changed", name)
			assert.Equal(t, unused, mem[2*testFrameSize:],
				"%s: frame after changed", name)
		}
	}
}
