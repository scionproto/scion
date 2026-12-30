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

import "errors"

// TxSocket is a TX-only [Socket] that comes with its own [UMEM]
// and manages the frames itself. It's not safe for concurrent use.
type TxSocket struct {
	socket *Socket
	umem   *UMEM

	// freeFrames is a stack of free frame addresses.
	freeFrames []uint64

	// compBuf is [TxSocket.PollCompletions]'s scratch buffer.
	compBuf []uint64
}

// Frame represents a borrowed UMEM frame from a [TxSocket].
type Frame struct {
	// Buf points directly into UMEM and can be modified without an extra copy.
	Buf []byte

	// Addr is the UMEM address of Buf, for [TxSocket.Submit].
	Addr uint64
}

// OpenTx opens a TX-only socket on a new UMEM. iface must be from [NewTxInterface].
func OpenTx(
	conf SocketConfig, iface *Interface, preferHugepages, preferZerocopy bool,
) (*TxSocket, error) {
	conf.TxOnly = true
	if err := conf.ValidateAndSetDefaults(); err != nil {
		return nil, err
	}
	umem, err := NewUMEM(conf.NumFrames, conf.FrameSize, preferHugepages)
	if err != nil {
		return nil, err
	}
	socket, err := umem.Open(conf, iface, preferZerocopy, nil)
	if err != nil {
		_ = umem.Close()
		return nil, err
	}
	s := &TxSocket{
		socket:     socket,
		umem:       umem,
		freeFrames: make([]uint64, conf.NumFrames),
		compBuf:    make([]uint64, conf.BatchSize),
	}
	for i := range s.freeFrames {
		s.freeFrames[i] = uint64(i) * uint64(conf.FrameSize)
	}
	return s, nil
}

// IsZerocopy reports whether the socket uses zero-copy.
func (s *TxSocket) IsZerocopy() bool { return s.socket.IsZerocopy() }

// IsHugepages reports whether the UMEM was mmapped via hugepages.
func (s *TxSocket) IsHugepages() bool { return s.umem.IsHugepages() }

// PrefillTx copies template into every frame. Generators can patch only
// mutable fields in frames returned by [TxSocket.NextFrame], avoiding hot-path
// full copies. The kernel leaves TX payloads unchanged, so the template survives
// completion-ring reuse. Oversized templates are truncated to the size of [Frame.Buf].
// Call PrefillTx before any Submit.
func (s *TxSocket) PrefillTx(template []byte) {
	for _, addr := range s.freeFrames {
		copy(s.frame(addr).Buf, template)
	}
}

func (s *TxSocket) frame(addr uint64) Frame {
	frameEnd := addr + uint64(s.umem.frameSize)
	addr += TxMetadataLen
	return Frame{Buf: s.umem.mem[addr:frameEnd:frameEnd], Addr: addr}
}

// NextFrame returns a writable UMEM buffer and address,
// to be passed to [TxSocket.Submit].
// A zero value means none is available; retry after [TxSocket.PollCompletions].
func (s *TxSocket) NextFrame() Frame {
	if len(s.freeFrames) == 0 && s.PollCompletions(uint32(len(s.compBuf))) == 0 {
		return Frame{}
	}
	n := len(s.freeFrames) - 1
	addr := s.freeFrames[n]
	s.freeFrames = s.freeFrames[:n]
	return s.frame(addr)
}

// Submit queues the first length bytes of a frame for the next [TxSocket.FlushTx],
// and waits for room if necessary. length must be at least 1 and at most len(Buf),
// or the kernel drops the packet and leaks the frame.
func (s *TxSocket) Submit(addr uint64, length uint32) error {
	for !s.socket.Submit(addr, length) {
		if err := s.socket.FlushTx(); err != nil {
			return err
		}
		s.PollCompletions(uint32(len(s.compBuf)))
	}
	return nil
}

// FlushTx passes submitted frames to the kernel.
func (s *TxSocket) FlushTx() error {
	for {
		if err := s.socket.FlushTx(); err != nil || !s.socket.TxPending() {
			return err
		}
	}
}

// PollCompletions reclaims up to maxFrames sent frames and returns how many it got.
// maxFrames is capped at [SocketConfig.BatchSize].
func (s *TxSocket) PollCompletions(maxFrames uint32) uint32 {
	n := s.socket.Completed(s.compBuf[:min(maxFrames, uint32(len(s.compBuf)))])
	for _, addr := range s.compBuf[:n] {
		s.freeFrames = append(s.freeFrames, addr-TxMetadataLen)
	}
	return uint32(n)
}

// Close releases the socket and its UMEM.
func (s *TxSocket) Close() error {
	return errors.Join(s.socket.Close(), s.umem.Close())
}
