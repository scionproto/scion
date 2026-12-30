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
	"errors"
	"math"
	"math/bits"
	"sync"
	"unsafe"
)

var (
	errFrameLayout = errors.New(
		"memory is not a whole number of power-of-two sized frames")
	errTooManyFramePools = errors.New("too many frame pools")
)

// framePools maps [Packet.FramePoolID] to the pools of a [PacketPool].
type framePools struct {
	// mtx protects count. Entries of byID are set before any packet refers to them.
	mtx sync.Mutex
	// count is the number of pools, and thus the last ID. 0 isn't used.
	count int
	byID  [math.MaxUint8 + 1]*FramePool
}

// FramePool manages the frames of a memory region (UMEM) that an underlay shares
// with its sockets. Any of those sockets can send a packet that another one received,
// without a copy. If nobody sends it, [PacketPool.Put] returns the frame to the pool.
//
// At any time, a frame belongs to the pool, to the underlay (after [FramePool.Take])
// or to the router (after [FramePool.Packet]). The underlay refers to it by address:
// an offset into the region, anywhere in the frame.
type FramePool struct {
	mem     []byte
	packets []Packet // packets[i] uses frame i.
	shift   int      // log2 of the frame size.
	id      uint8

	mtx sync.Mutex
	// free is a stack, to reuse frames while they're still in the CPU cache.
	free []uint64
}

// FrameOverhead is how many bytes a [FramePool] needs per frame, besides the frame.
const FrameOverhead = uint64(unsafe.Sizeof(Packet{}) + unsafe.Sizeof(uint64(0)))

// NewFramePool makes a pool of the frames in mem, which must outlive the router.
// frameSize must be a power of two of at least 2048, so that SCMP errors fit in place.
func (p *PacketPool) NewFramePool(mem []byte, frameSize int) (*FramePool, error) {
	if frameSize < 2048 || bits.OnesCount(uint(frameSize)) != 1 ||
		len(mem) == 0 || len(mem)%frameSize != 0 {
		return nil, errFrameLayout
	}
	p.framePools.mtx.Lock()
	defer p.framePools.mtx.Unlock()
	if p.framePools.count == math.MaxUint8 {
		return nil, errTooManyFramePools
	}
	p.framePools.count++

	numFrames := len(mem) / frameSize
	f := &FramePool{
		mem:     mem,
		packets: make([]Packet, numFrames),
		shift:   bits.TrailingZeros(uint(frameSize)),
		id:      uint8(p.framePools.count),
		free:    make([]uint64, numFrames),
	}
	for i := range numFrames {
		start := i * frameSize
		f.packets[i].init(mem[start : start+frameSize : start+frameSize])
		f.packets[i].framePool = f.id
		f.free[numFrames-1-i] = uint64(start) // First frame on top.
	}
	p.framePools.byID[f.id] = f
	return f, nil
}

// ID returns the pool's [Packet.FramePoolID], which is never 0.
func (f *FramePool) ID() uint8 {
	return f.id
}

// Take hands free frames to the underlay. It stores their addresses in addrs
// and returns how many it got. It never touches the last reserve free frames.
func (f *FramePool) Take(addrs []uint64, reserve int) int {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	n := max(0, min(len(addrs), len(f.free)-reserve))
	rest := len(f.free) - n
	copy(addrs, f.free[rest:])
	f.free = f.free[:rest]
	return n
}

// Free returns frames from the underlay to the pool.
func (f *FramePool) Free(addrs []uint64) {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	if len(f.free)+len(addrs) > len(f.packets) {
		// Two packets would share a frame, and we can't tell which.
		panic("frame freed twice")
	}
	for _, addr := range addrs {
		f.free = append(f.free, addr>>f.shift<<f.shift)
	}
}

func (f *FramePool) NumFree() int {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	return len(f.free)
}

// Packet hands a frame with a received packet to the router.
// RawPacket is the length bytes at addr, everything else is blank.
func (f *FramePool) Packet(addr uint64, length int) *Packet {
	p := &f.packets[addr>>f.shift]
	frameEnd := (addr>>f.shift + 1) << f.shift
	*p = Packet{
		buffer:    p.buffer,
		framePool: f.id,
		RawPacket: f.mem[addr : addr+uint64(length) : frameEnd],
	}
	return p
}

// Addr hands the frame of p back to the underlay and returns the address of p.RawPacket.
// p stays intact until the frame is freed or reused.
func (f *FramePool) Addr(p *Packet) uint64 {
	return uint64(uintptr(unsafe.Pointer(unsafe.SliceData(p.RawPacket))) -
		uintptr(unsafe.Pointer(&f.mem[0])))
}

// Bytes returns the frame's memory from addr on.
func (f *FramePool) Bytes(addr uint64) []byte {
	frameEnd := (addr>>f.shift + 1) << f.shift
	return f.mem[addr:frameEnd:frameEnd]
}

func (f *FramePool) put(p *Packet) {
	addr := [1]uint64{f.Addr(p)}
	f.Free(addr[:])
}
