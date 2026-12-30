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
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/private/underlay/afxdp"
	"github.com/scionproto/scion/router"
	"github.com/scionproto/scion/router/underlayproviders/afxdpudpip/internal/headers"
)

const (
	// rxTimeout is how often an idle receiver checks if it should stop, in milliseconds.
	rxTimeout = 200
	// rxTimeoutStarved applies while frames are scarce,
	// to notice soon when some are freed.
	rxTimeoutStarved = 1

	// An idle sender checks on packets in flight at intervals that double from min to max.
	minReclaimInterval = time.Millisecond
	maxReclaimInterval = 128 * time.Millisecond
)

// addrPort is like netip.AddrPort but with mutable (for us) fields.
// This saves an address copy.
type addrPort struct {
	ip   netip.Addr
	port uint16
}

type fourTuple struct {
	src addrPort
	dst addrPort
}

// udpConnection manages an AF_XDP socket bound to a specific interface and queue.
// Connections that share a UMEM send each other's packets in place and copy all others.
// See "Shared UMEM" in README.md.
// The xdpInterface is shared across connections on the same NIC.
// The underlay closes it, not the connection.
type udpConnection struct {
	localMAC     net.HardwareAddr
	xdpInterface *afxdp.Interface
	conf         socketConfig
	name         string                // NIC name, for logs and the nic label.
	ptpLinks     map[fourTuple]udpLink // Link map for specific remote addresses.
	intLinks     map[addrPort]udpLink  // Link map for unknown remote addresses.

	// queue is the outgoing packet queue (packets with headers prepended)
	queue chan *router.Packet
	// queueFull is set when queue overflows, and cleared once the sender has made room.
	queueFull    atomic.Bool
	metrics      *router.InterfaceMetrics
	receiverDone chan struct{}
	senderDone   chan struct{}
	seed         uint32
	running      atomic.Bool
	csumOffload  bool // If true, use SubmitCsumOffload for IPv6 TX packets.
	queueID      uint32
	ifIndex      int // Kernel interface index for neighbor filtering.

	// Set by [udpConnection.openSocket]:

	socket Socket
	// frames is the pool that the connection shares with the rest of its group.
	frames *router.FramePool
	// rxReserve is how many free frames the receiver leaves to the senders.
	rxReserve int
}

// start puts the connection in the running state.
func (u *udpConnection) start(batchSize int, pool router.PacketPool) {
	wasRunning := u.running.Swap(true)
	if wasRunning {
		return
	}

	go func() {
		defer log.HandlePanic()
		u.receive(pool)
		close(u.receiverDone)
	}()

	go func() {
		defer log.HandlePanic()
		u.send(batchSize, pool)
		close(u.senderDone)
	}()
}

// stop puts the connection in the stopped state.
// Only closes the socket; the shared xdpInterface is closed by the underlay.
func (u *udpConnection) stop() {
	wasRunning := u.running.Swap(false)

	if wasRunning {
		close(u.queue) // Unblock sender
		<-u.receiverDone
		<-u.senderDone
		u.closeSocket()
	}
}

// receive processes incoming packets from the AF_XDP socket.
func (u *udpConnection) receive(pool router.PacketPool) {
	descs := make([]afxdp.Desc, defaultBatchSize)
	refill := make([]uint64, defaultBatchSize)

	busy := false // Whether a processor queue overflowed.
	for u.running.Load() {
		timeout := rxTimeout
		if !u.refill(refill) {
			timeout = rxTimeoutStarved
		}
		if err := u.socket.Wait(timeout); err != nil {
			continue
		}
		batchSize := defaultBatchSize
		if busy || u.queueFull.Load() {
			// Someone downstream can't keep up. Yield in case it's for lack of CPU time,
			// and receive less at once, since the surplus would only be dropped.
			batchSize /= 2
			runtime.Gosched()
		}
		busy = false
		for _, desc := range u.socket.Receive(descs[:batchSize]) {
			p := u.frames.Packet(desc.Addr, int(desc.Len))
			l := u.findLink(p)
			if l == nil {
				sc := router.ClassOfSize(int(desc.Len))
				u.metrics[sc].DroppedPacketsInvalid.Inc()
				pool.Put(p)
				continue
			}
			if !l.receive(p) {
				busy = true
			}
		}
	}
}

// refill tops up the fill ring once it's worth it.
// It returns false if it runs out of free frames. buf is scratch space.
func (u *udpConnection) refill(buf []uint64) bool {
	enough := max(1, min(len(buf), int(u.conf.RxSize)/4))
	for u.socket.FillRoom() >= enough {
		n := u.frames.Take(buf[:min(len(buf), u.socket.FillRoom())], u.rxReserve)
		if n == 0 {
			return false
		}
		u.socket.Fill(buf[:n])
	}
	return true
}

// findLink parses a received Ethernet frame, strips the headers from p.RawPacket
// and returns the link that the packet belongs to, or nil if there's none.
func (u *udpConnection) findLink(p *router.Packet) udpLink {
	data := p.RawPacket
	if len(data) < headers.LenEth {
		return nil
	}

	etherType := binary.BigEndian.Uint16(data[12:14])

	var srcDst fourTuple
	var srcIPBytes []byte
	var payloadOffset int

	switch etherType {
	case headers.EtherTypeIPv4:
		if len(data) < headers.LenEth+headers.LenIPv4 {
			return nil
		}
		ipHdrLen := int(data[headers.LenEth]&0x0F) * 4
		if ipHdrLen < headers.LenIPv4 || len(data) < headers.LenEth+ipHdrLen+headers.LenUDP {
			return nil
		}
		if data[headers.LenEth+9] != headers.IPProtoUDP {
			return nil
		}

		srcDst.src.ip = netip.AddrFrom4([4]byte(data[headers.LenEth+12 : headers.LenEth+16]))
		srcDst.dst.ip = netip.AddrFrom4([4]byte(data[headers.LenEth+16 : headers.LenEth+20]))
		srcIPBytes = data[headers.LenEth+12 : headers.LenEth+16]

		udpStart := headers.LenEth + ipHdrLen
		payloadOffset = udpStart + headers.LenUDP
		srcDst.src.port = binary.BigEndian.Uint16(data[udpStart : udpStart+2])
		srcDst.dst.port = binary.BigEndian.Uint16(data[udpStart+2 : udpStart+4])

	case headers.EtherTypeIPv6:
		if len(data) < headers.LenEth+headers.LenIPv6+headers.LenUDP {
			return nil
		}
		if data[headers.LenEth+6] != headers.IPProtoUDP {
			return nil
		}

		srcDst.src.ip = netip.AddrFrom16([16]byte(data[headers.LenEth+8 : headers.LenEth+24]))
		srcDst.dst.ip = netip.AddrFrom16([16]byte(data[headers.LenEth+24 : headers.LenEth+40]))
		srcIPBytes = data[headers.LenEth+8 : headers.LenEth+24]

		udpStart := headers.LenEth + headers.LenIPv6
		payloadOffset = udpStart + headers.LenUDP
		srcDst.src.port = binary.BigEndian.Uint16(data[udpStart : udpStart+2])
		srcDst.dst.port = binary.BigEndian.Uint16(data[udpStart+2 : udpStart+4])

	default:
		// The XDP program redirects only UDP over IPv4 and IPv6.
		// ARP and other EtherTypes go to the kernel (XDP_PASS).
		return nil
	}

	if len(data) < payloadOffset {
		return nil
	}

	// Set packet payload (SCION data starts after UDP header).
	p.RawPacket = data[payloadOffset:]

	// Try PTP links first (external/sibling with known remote).
	if l, found := u.ptpLinks[srcDst]; found {
		return l
	}

	// Try internal links (unknown remote).
	if l, found := u.intLinks[srcDst.dst]; found {
		setRemoteAddr(p, srcIPBytes, srcDst.src.port)
		return l
	}

	return nil
}

// send processes outgoing packets from the queue.
func (u *udpConnection) send(batchSize int, pool router.PacketPool) {
	s := newSender(u, batchSize, pool)
	pkts := make([]*router.Packet, 0, batchSize)

	for u.running.Load() {
		// Block on first packet.
		pkt, ok := s.next()
		if !ok {
			break
		}
		pkts = append(pkts[:0], pkt)

		// Batch more packets (non-blocking).
	batch:
		for len(pkts) < batchSize {
			select {
			case pkt, ok := <-u.queue:
				if !ok {
					break batch
				}
				pkts = append(pkts, pkt)
			default:
				break batch
			}
		}
		if u.queueFull.Load() {
			u.queueFull.Store(false)
		}
		s.transmit(pkts)
	}
}

// sender is the state of [udpConnection.send].
type sender struct {
	*udpConnection
	pool router.PacketPool
	// sent are the packets submitted since the last flush.
	sent []*router.Packet
	// copies is scratch space for frames to copy packets into.
	copies []uint64
	// completed is scratch space for completions.
	// Its length is also the threshold for [sender.isReclaimDue].
	completed []uint64

	// timer wakes up an idle sender to check on packets in flight.
	timer         *time.Timer
	timerRunning  bool
	timerInterval time.Duration
}

func newSender(u *udpConnection, batchSize int, pool router.PacketPool) *sender {
	numCompleted := max(1,
		min(u.conf.BatchSize, u.conf.CqSize, (u.conf.NumFrames-u.conf.RxSize)/4))
	s := &sender{
		udpConnection: u,
		pool:          pool,
		sent:          make([]*router.Packet, 0, batchSize),
		copies:        make([]uint64, batchSize),
		completed:     make([]uint64, numCompleted),
		timer:         time.NewTimer(0),
		timerInterval: minReclaimInterval,
	}
	s.timer.Stop()
	return s
}

// next waits for a packet to send and flushes what's left on the TX ring
// in the meantime. It returns false if the queue is closed.
//
// Nobody tells us when a frame is done or a busy device has room again,
// so check on a timer. Timers are slow compared to the queue though,
// so a few packets in flight can wait for the next one.
func (s *sender) next() (*router.Packet, bool) {
	for s.socket.TxPending() || s.socket.TxBusy() || s.isReclaimDue() {
		// Fast path without the timer.
		select {
		case p, ok := <-s.queue:
			return p, ok
		default:
		}
		if s.socket.TxPending() {
			s.flush()
			continue
		}
		if !s.timerRunning {
			s.timer.Reset(s.timerInterval)
			s.timerRunning = true
		}
		select {
		case p, ok := <-s.queue:
			return p, ok
		case <-s.timer.C:
			s.timerRunning = false
			if s.reclaim() {
				s.timerInterval = minReclaimInterval
			} else {
				s.timerInterval = min(2*s.timerInterval, maxReclaimInterval)
			}
			s.flush()
		}
	}
	p, ok := <-s.queue
	return p, ok
}

// transmit takes ownership of pkts and sends them, or drops those that don't fit.
//
// In copy mode, it flushes just one batch, so that the caller can move more packets
// from the queue to the TX ring before the next one.
// Otherwise, a burst could overflow the queue while the ring still has room.
func (s *sender) transmit(pkts []*router.Packet) {
	numCopies := 0
	for _, p := range pkts {
		if !s.isInPlace(p) {
			numCopies++
		}
	}
	copies := s.takeCopies(numCopies)

	for i, p := range pkts {
		var addr uint64
		if s.isInPlace(p) {
			addr = s.frames.Addr(p)
		} else {
			if len(copies) == 0 {
				s.drop(p)
				continue
			}
			addr = copies[len(copies)-1] + afxdp.TxMetadataLen
			frame := s.frames.Bytes(addr)
			if len(p.RawPacket) > len(frame) {
				sc := router.ClassOfSize(len(p.RawPacket))
				s.metrics[sc].DroppedPacketsInvalid.Inc()
				s.pool.Put(p)
				continue
			}
			copy(frame, p.RawPacket)
		}

		ok := s.submit(addr, p.RawPacket)
		for more := true; more && !ok; {
			more = s.makeRoom()
			ok = s.submit(addr, p.RawPacket)
		}
		if !ok {
			// No room for the rest either.
			for _, p := range pkts[i:] {
				s.drop(p)
			}
			break
		}
		if !s.isInPlace(p) {
			copies = copies[:len(copies)-1]
		}
		s.sent = append(s.sent, p)
	}

	// Reclaim first: the kernel doesn't send while the completion ring is full.
	if s.isReclaimDue() {
		s.reclaim()
	}
	s.flush()
	if len(copies) > 0 {
		s.frames.Free(copies)
	}
	if s.timerInterval > minReclaimInterval {
		s.timerInterval = minReclaimInterval
		s.timerRunning = false // Restart it with the new interval.
	}
}

// takeCopies returns up to n free frames to copy packets into.
func (s *sender) takeCopies(n int) []uint64 {
	if n == 0 {
		return nil
	}
	got := s.frames.Take(s.copies[:n], 0)
	for more := true; more && got < n; {
		more = s.makeRoom()
		got += s.frames.Take(s.copies[got:n], 0)
	}
	return s.copies[:got]
}

// makeRoom flushes and reclaims once.
// It returns false if it's pointless to try again right away.
func (s *sender) makeRoom() bool {
	s.flush()
	s.reclaim()
	return s.socket.TxPending()
}

// isInPlace reports whether the socket can send p from where it is.
func (s *sender) isInPlace(p *router.Packet) bool {
	return p.FramePoolID() == s.frames.ID()
}

// submit returns false if there's no room.
func (s *sender) submit(addr uint64, raw []byte) bool {
	// Use checksum offload for IPv6 packets when supported.
	if s.csumOffload && len(raw) >= headers.LenEth &&
		binary.BigEndian.Uint16(raw[12:14]) == headers.EtherTypeIPv6 {
		// IPv6: csum_start is offset to UDP header, csum_offset is 6
		// (the checksum field within the UDP header).
		csumStart := uint16(headers.LenEth + headers.LenIPv6)
		csumOffset := uint16(6)
		return s.socket.SubmitCsumOffload(addr, uint32(len(raw)), csumStart, csumOffset)
	}
	return s.socket.Submit(addr, uint32(len(raw)))
}

// flush passes submitted packets to the kernel and releases those that were copied.
func (s *sender) flush() {
	if err := s.socket.FlushTx(); err != nil {
		log.Debug("AF_XDP flush error", "err", err)
	}
	if len(s.sent) == 0 {
		return
	}
	// In-place packets are still intact: only reclaim frees their frames.
	router.UpdateOutputMetrics(s.metrics, s.sent)
	for _, p := range s.sent {
		if !s.isInPlace(p) {
			s.pool.Put(p)
		}
	}
	s.sent = s.sent[:0]
}

// isReclaimDue reports whether enough packets are in flight to be worth a look.
// It must be true if the completion ring could be full,
// since that stops the kernel from sending.
func (s *sender) isReclaimDue() bool {
	return s.socket.InFlight() >= uint32(len(s.completed))
}

// reclaim frees the frames of sent packets. It returns false if there were none.
func (s *sender) reclaim() bool {
	reclaimed := false
	for {
		n := s.socket.Completed(s.completed)
		if n > 0 {
			s.frames.Free(s.completed[:n])
			reclaimed = true
		}
		if n < len(s.completed) {
			return reclaimed
		}
	}
}

func (s *sender) drop(p *router.Packet) {
	sc := router.ClassOfSize(len(p.RawPacket))
	s.metrics[sc].DroppedPacketsBusyForwarder[p.TrafficType].Inc()
	s.pool.Put(p)
}

// makeHashSeed creates a new random hash seed for processor queue distribution.
func makeHashSeed() uint32 {
	hashSeed := router.Fnv1aOffset32
	randomBytes := make([]byte, 4)
	if _, err := rand.Read(randomBytes); err != nil {
		panic("Error while generating random value")
	}
	for _, c := range randomBytes {
		hashSeed = router.HashFNV1a(hashSeed, c)
	}
	return hashSeed
}

// newUdpConnection creates a new AF_XDP connection on the given interface and queue.
// It has no socket until the underlay starts. The xdpInterface is shared across
// connections on the same NIC and must not be closed by this connection.
func newUdpConnection(
	intf net.Interface,
	queueID uint32,
	qSize int,
	conf socketConfig,
	xdpInterface *afxdp.Interface,
	metrics *router.InterfaceMetrics,
) (*udpConnection, error) {
	conf.QueueID = queueID
	if err := conf.ValidateAndSetDefaults(); err != nil {
		return nil, serrors.Wrap("checking AF_XDP socket options", err)
	}

	hwAddr := intf.HardwareAddr
	if len(hwAddr) == 0 {
		hwAddr = zeroMacAddr[:]
	}

	queue := make(chan *router.Packet, qSize)

	return &udpConnection{
		localMAC:     hwAddr,
		xdpInterface: xdpInterface,
		conf:         conf,
		name:         intf.Name,
		ptpLinks:     make(map[fourTuple]udpLink),
		intLinks:     make(map[addrPort]udpLink),
		queue:        queue,
		metrics:      metrics,
		seed:         makeHashSeed(),
		receiverDone: make(chan struct{}),
		senderDone:   make(chan struct{}),
		queueID:      queueID,
		ifIndex:      intf.Index,
	}, nil
}
