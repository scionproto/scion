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
	"math"
	"slices"

	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/bytesize"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/private/underlay/afxdp"
	"github.com/scionproto/scion/router"
)

// ConnOpener is an interface to enable unit testing of
// this specific underlay implementation.
type ConnOpener interface {
	// See the functions of the same names in package afxdp.
	MaxSocketsPerUMEM(bytesPerSocket uint64) int
	CanLock(length uint64) bool
	AvailableMemory() (memory, hugepages uint64, err error)
	NewUMEM(numFrames, frameSize uint32, preferHugepages bool) (UMEM, error)
}

// UMEM is the part of [afxdp.UMEM] that this package uses.
type UMEM interface {
	Bytes() []byte
	IsHugepages() bool
	Open(
		conf afxdp.SocketConfig, xdpInterface *afxdp.Interface,
		preferZerocopy bool, fill []uint64,
	) (Socket, error)
}

// Socket is the part of [afxdp.Socket] that this package uses.
type Socket interface {
	Wait(timeoutMS int) error
	Receive(descs []afxdp.Desc) []afxdp.Desc
	FillRoom() int
	Fill(addrs []uint64)

	Submit(addr uint64, length uint32) bool
	SubmitCsumOffload(addr uint64, length uint32, csumStart, csumOffset uint16) bool
	FlushTx() error
	TxPending() bool
	TxBusy() bool
	InFlight() uint32
	Completed(addrs []uint64) int

	IsZerocopy() bool
	CopyReason() error
	IsCsumOffload() bool
	Stats() (afxdp.SocketStats, error)
	Close() error
}

// udpOpener is the default ConnOpener: opens AF_XDP sockets.
type udpOpener struct{}

func (udpOpener) MaxSocketsPerUMEM(bytesPerSocket uint64) int {
	return afxdp.MaxSocketsPerUMEM(bytesPerSocket)
}

func (udpOpener) CanLock(length uint64) bool { return afxdp.CanLock(length) }

func (udpOpener) AvailableMemory() (memory, hugepages uint64, err error) {
	return afxdp.AvailableMemory()
}

func (udpOpener) NewUMEM(
	numFrames, frameSize uint32, preferHugepages bool,
) (UMEM, error) {
	u, err := afxdp.NewUMEM(numFrames, frameSize, preferHugepages)
	if err != nil {
		return nil, err
	}
	return umem{u}, nil
}

type umem struct{ *afxdp.UMEM }

func (u umem) Open(
	conf afxdp.SocketConfig, xdpInterface *afxdp.Interface,
	preferZerocopy bool, fill []uint64,
) (Socket, error) {
	s, err := u.UMEM.Open(conf, xdpInterface, preferZerocopy, fill)
	if err != nil {
		return nil, err
	}
	return s, nil
}

type socketConfig struct {
	afxdp.SocketConfig
	preferZerocopy  bool
	preferHugepages bool
}

// connGroup is a group of connections that share a UMEM,
// so they can send each other's packets in place.
// See "Shared UMEM" in README.md.
type connGroup []*udpConnection

const megabyte = 1e6

// baseMemory is roughly what the router needs besides packets and sockets.
const baseMemory = 64 * megabyte

// groupConnections splits conns into as few groups as the memory limit allows.
// Fewer groups mean fewer copies and more TX queues to choose from,
// but also more memory: see [afxdp.SocketConfig.KernelMemory].
//
// conns must be sorted by NIC,
// so that each group gets queues of every NIC that has enough.
// Otherwise, all traffic between two NICs could need copies.
//
// maxMemory is router.afxdp.max_memory.
// otherMemory is the part of it that's not for groups.
func groupConnections(
	conns []*udpConnection, opener ConnOpener, maxMemory, otherMemory uint64,
) ([]connGroup, error) {
	if len(conns) == 0 {
		return nil, nil
	}
	fewest := minGroups(conns, opener)
	available := availableMemory(conns, opener)
	limit := available
	if maxMemory > 0 {
		limit = min(limit, maxMemory)
	}

	var groups []connGroup
	var needed, minimum, optimal uint64
	for n := fewest; n <= len(conns); n++ {
		candidate := divide(conns, n)
		memory := otherMemory
		for _, g := range candidate {
			memory += g.memory()
		}
		if n == fewest {
			minimum, optimal = memory, memory
		}
		minimum = min(minimum, memory)
		if groups == nil && memory <= limit {
			groups, needed = candidate, memory
		}
	}

	details := []any{
		"limit", bytesize.Size(limit), "available", bytesize.Size(available),
		"minimum", megabytes(minimum), "optimal", megabytes(optimal),
	}
	switch {
	case maxMemory > available:
		return nil, serrors.New("router.afxdp.max_memory exceeds the available memory",
			append(details, "max_memory", bytesize.Size(maxMemory))...)
	case groups == nil && maxMemory > 0:
		return nil, serrors.New("memory limit too low, increase router.afxdp.max_memory",
			details...)
	case groups == nil:
		return nil, serrors.New("not enough memory available", details...)
	}
	msg := "Grouped AF_XDP sockets to share memory"
	if len(groups) > fewest {
		msg += ". More memory would avoid copies between groups"
	}
	log.Info(msg, append(details,
		"needed", megabytes(needed), "sockets", len(conns), "groups", len(groups))...)
	return groups, nil
}

// minGroups returns into how many groups conns have to be split, regardless of memory.
func minGroups(conns []*udpConnection, opener ConnOpener) int {
	var maxFrames uint32
	for _, c := range conns {
		maxFrames = max(maxFrames, c.conf.NumFrames)
	}
	numFrames, frameSize := connGroup(conns).frames()
	maxSockets := opener.MaxSocketsPerUMEM(uint64(maxFrames) * uint64(frameSize))
	n := (len(conns) + maxSockets - 1) / maxSockets
	if n == len(conns) {
		return n
	}
	// Worst case: groups that mix zero-copy and copy mode register their UMEM twice.
	required := 2 * uint64(numFrames) * uint64(frameSize)
	if !opener.CanLock(required) {
		log.Info("RLIMIT_MEMLOCK is too low for AF_XDP sockets to share memory, "+
			"so packets have to be copied", "required", required)
		return len(conns)
	}
	return n
}

// divide splits conns into n groups of about the same size.
func divide(conns []*udpConnection, n int) []connGroup {
	groups := make([]connGroup, n)
	for i, c := range conns {
		groups[i%n] = append(groups[i%n], c)
	}
	return groups
}

// availableMemory returns how many bytes the system has left for conns.
func availableMemory(conns []*udpConnection, opener ConnOpener) uint64 {
	memory, hugepages, err := opener.AvailableMemory()
	if err != nil {
		log.Info("Can't determine the available memory", "err", err)
		return math.MaxUint64
	}
	// Hugepages can't hold anything but UMEM.
	var umem uint64
	_, frameSize := connGroup(conns).frames()
	for _, c := range conns {
		umem += umemSize(c.conf.NumFrames, frameSize)
	}
	if connGroup(conns).preferHugepages() && umem <= hugepages {
		memory += umem
	}
	return memory / megabyte * megabyte
}

func umemSize(numFrames, frameSize uint32) uint64 {
	const mask = afxdp.HugepageSize - 1
	return (uint64(numFrames)*uint64(frameSize) + mask) &^ mask
}

// megabytes rounds up, so that the result is a sufficient router.afxdp.max_memory.
func megabytes(n uint64) bytesize.Size {
	return bytesize.Size((n + megabyte - 1) / megabyte * megabyte)
}

// memory estimates how many bytes the group needs, in the kernel and in here.
func (g connGroup) memory() uint64 {
	numFrames, frameSize := g.frames()
	n := umemSize(numFrames, frameSize) + uint64(numFrames)*router.FrameOverhead
	for _, c := range g {
		n += c.conf.KernelMemory(uint64(numFrames))
	}
	return n
}

func (g connGroup) preferHugepages() bool {
	return !slices.ContainsFunc(g, func(c *udpConnection) bool {
		return !c.conf.preferHugepages
	})
}

func (g connGroup) frames() (numFrames, frameSize uint32) {
	for _, c := range g {
		numFrames += c.conf.NumFrames
		frameSize = max(frameSize, c.conf.FrameSize)
	}
	return numFrames, frameSize
}

// open allocates the group's UMEM and opens its sockets.
func (g connGroup) open(opener ConnOpener, pool router.PacketPool) error {
	numFrames, frameSize := g.frames()
	preferHugepages := g.preferHugepages()
	umem, err := opener.NewUMEM(numFrames, frameSize, preferHugepages)
	if err != nil {
		return serrors.Wrap("allocating memory for AF_XDP sockets", err,
			"frames", numFrames, "frame_size", frameSize)
	}
	if preferHugepages && !umem.IsHugepages() {
		log.Info("AF_XDP hugepages not available, falling back to normal pages",
			"bytes", len(umem.Bytes()))
	}
	frames, err := pool.NewFramePool(umem.Bytes(), int(frameSize))
	if err != nil {
		return serrors.Wrap("creating frame pool", err)
	}
	log.Debug("Allocated memory for AF_XDP sockets",
		"sockets", len(g), "frames", numFrames, "frame_size", frameSize,
		"hugepages", umem.IsHugepages())

	// Keep some frames for packets that have to be copied, such as BFD messages.
	// Otherwise, sessions could go down under load.
	rxReserve := min(defaultBatchSize*len(g), int(numFrames)/8)
	for _, c := range g {
		if err := c.openSocket(umem, frames, rxReserve); err != nil {
			return err
		}
	}
	return nil
}

// openSocket opens the connection's socket. frames must be the pool of umem.
func (u *udpConnection) openSocket(
	umem UMEM, frames *router.FramePool, rxReserve int,
) error {
	fill := make([]uint64, u.conf.RxSize)
	fill = fill[:frames.Take(fill, 0)]
	socket, err := umem.Open(
		u.conf.SocketConfig, u.xdpInterface, u.conf.preferZerocopy, fill)
	if err != nil {
		return serrors.Wrap("opening AF_XDP socket", err,
			"interface", u.name, "queue", u.queueID)
	}
	if reason := socket.CopyReason(); reason != nil {
		log.Info("AF_XDP zerocopy not available, falling back to copy mode",
			"interface", u.name, "queue", u.queueID, "reason", reason)
	}
	log.Debug("Opened AF_XDP socket",
		"interface", u.name,
		"queue", u.queueID,
		"zerocopy", socket.IsZerocopy(),
		"csum_offload", socket.IsCsumOffload())
	u.socket = socket
	u.csumOffload = socket.IsCsumOffload()
	u.frames = frames
	u.rxReserve = rxReserve
	return nil
}

func (u *udpConnection) closeSocket() {
	if u.socket != nil {
		u.socket.Close()
	}
}
