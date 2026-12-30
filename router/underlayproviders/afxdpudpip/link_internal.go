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
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/router"
	"github.com/scionproto/scion/router/bfd"
	"github.com/scionproto/scion/router/underlayproviders/afxdpudpip/internal/headers"
)

// linkInternal is a link without a fixed remote address.
// The destination is determined per-packet via [linkInternal.Resolve].
type linkInternal struct {
	linkBase
	svc              *router.Services[netip.AddrPort]
	dispatchStart    uint16
	dispatchEnd      uint16
	dispatchRedirect uint16

	// Cached header template (no dest MAC/IP/port - patched per packet).
	header []byte
}

// getRemoteAddr extracts the destination IP and port from the packet's head bytes.
func getRemoteAddr(p *router.Packet, is4 bool) ([]byte, uint16) {
	if is4 {
		bh := p.HeadBytes(6)
		return bh[:4], binary.BigEndian.Uint16(bh[4:6])
	}
	bh := p.HeadBytes(18)
	return bh[:16], binary.BigEndian.Uint16(bh[16:18])
}

// setRemoteAddr stores the destination IP and port in the packet's head bytes.
func setRemoteAddr(p *router.Packet, ip []byte, port uint16) {
	bh := p.HeadBytes(len(ip) + 2)
	copy(bh, ip)
	binary.BigEndian.PutUint16(bh[len(ip):], port)
}

func (l *linkInternal) packHeader() {
	l.header = headers.Template(zeroMacAddr, l.localMAC(), *l.localAddr, netip.AddrPort{})
}

// finishPacket prepends headers and patches destination + lengths + checksums.
// On success (true), the packet is ready to send and the caller owns it.
// On failure (false), the packet was returned to the pool or queued until the
// destination MAC is known; the caller must not touch it.
func (l *linkInternal) finishPacket(p *router.Packet, csumOffload bool) bool {
	dstIPBytes, dstPort := getRemoteAddr(p, l.is4)
	dstIP, ok := netip.AddrFromSlice(dstIPBytes)
	if !ok {
		log.Debug("Dropping packet with broken remote address", "raw", dstIPBytes)
		sc := router.ClassOfSize(len(p.RawPacket))
		l.metrics[sc].DroppedPacketsInvalid.Inc()
		l.pool.Put(p)
		return false
	}

	dstMac, known, flush := l.lookupNeighbor(dstIP, p, nil)
	if flush {
		l.sendQueued(dstIP)
	}
	if !known {
		return false
	}

	p.RawPacket = p.WithHeader(len(l.header))
	copy(p.RawPacket, l.header)
	headers.SetDst(p.RawPacket, dstMac, dstIPBytes, dstPort)
	headers.Finish(p.RawPacket, l.is4, csumOffload)
	return true
}

func (l *linkInternal) start(
	ctx context.Context,
	procQs []chan *router.Packet,
	pool router.PacketPool,
) {
	wasRunning := l.running.Swap(true)
	if wasRunning {
		return
	}

	l.procQs = procQs
	l.pool = pool
	l.indexTxConns()

	l.neighbors.start(l.pool)

	// This only adds a cache entry that never resolves.
	// The kernel has no neighbor entry for its own address.
	localIP := l.localAddr.Addr()
	l.neighbors.seekNeighbor(&localIP)

}

func (l *linkInternal) stop() {
	l.running.Store(false)
	l.neighbors.stop()
}

func (l *linkInternal) IfID() uint16 {
	return 0
}

func (l *linkInternal) Scope() router.LinkScope {
	return router.Internal
}

func (l *linkInternal) BFDSession() *bfd.Session {
	return nil
}

func (l *linkInternal) IsUp() bool {
	return true
}

// Resolve updates the packet's underlay destination according to the given SCION address.
func (l *linkInternal) Resolve(p *router.Packet, dst addr.Host, port uint16) error {
	var dstAddr netip.Addr
	switch dst.Type() {
	case addr.HostTypeSVC:
		a, ok := l.svc.Any(dst.SVC().Base())
		if !ok {
			return router.ErrNoSVCBackend
		}
		dstAddr = a.Addr()
		port = a.Port()
	case addr.HostTypeIP:
		dstAddr = dst.IP()
		if dstAddr.Is4In6() {
			return router.ErrUnsupportedV4MappedV6Address
		}
		if dstAddr.IsUnspecified() {
			return router.ErrUnsupportedUnspecifiedAddress
		}
	default:
		panic(fmt.Sprintf("unexpected address type: %s", dst.Type()))
	}

	// Port redirection for dispatcher
	if port < l.dispatchStart || port > l.dispatchEnd {
		port = l.dispatchRedirect
	}

	setRemoteAddr(p, dstAddr.AsSlice(), port)
	return nil
}

// sendQueued sends the packets that waited for the given neighbor.
// Callers must not hold [neighborCache.lock].
func (l *linkInternal) sendQueued(dstIP netip.Addr) {
	for _, p := range l.neighbors.takeQueue(dstIP) {
		l.Send(p)
	}
}

func (l *linkInternal) Send(p *router.Packet) bool {
	c := l.txConn(p)
	return l.finishPacket(p, c.csumOffload) && l.enqueue(c, p)
}

func (l *linkInternal) SendBlocking(p *router.Packet) {
	c := l.txConn(p)
	if l.finishPacket(p, c.csumOffload) {
		c.queue <- p
	}
}

func (l *linkInternal) receive(p *router.Packet) bool {
	return receivePacket(p, l, l.metrics, l.procQs, l.seed, l.pool)
}

func newInternalLink(
	localAddr *netip.AddrPort,
	rxConns, txConns []*udpConnection,
	svc *router.Services[netip.AddrPort],
	dispatchStart, dispatchEnd, dispatchRedirect uint16,
	conf NeighborConfig,
	metrics *router.InterfaceMetrics,
) *linkInternal {
	il := &linkInternal{
		linkBase: linkBase{
			localAddr: localAddr,
			rxConns:   rxConns,
			txConns:   txConns,
			metrics:   metrics,
			seed:      txConns[0].seed,
			is4:       localAddr.Addr().Is4(),
		},
		svc:              svc,
		dispatchStart:    dispatchStart,
		dispatchEnd:      dispatchEnd,
		dispatchRedirect: dispatchRedirect,
	}
	// This link patches the destination MAC per packet, so it has no header to
	// rebuild. It only has to send what waited for the address.
	il.neighbors = newNeighborCache(
		"internal",
		txConns[0].localMAC,
		localAddr.Addr(),
		txConns[0].ifIndex,
		conf,
		func(ip netip.Addr) { il.sendQueued(ip) },
	)
	il.neighbors.onDrop = il.dropPackets
	il.packHeader()

	// Register this link in all RX connections so any RX queue can dispatch to it.
	ap := addrPort{ip: localAddr.Addr(), port: localAddr.Port()}
	for _, c := range rxConns {
		c.intLinks[ap] = il
	}

	log.Debug("***** AF_XDP Link", "scope", "internal", "local", localAddr,
		"localMAC", txConns[0].localMAC,
		"rx_queues", len(rxConns), "tx_queues", len(txConns))
	return il
}

func (l *linkInternal) String() string {
	return fmt.Sprintf("Internal: local: %s rx_queues: %d tx_queues: %d",
		l.localAddr, len(l.rxConns), len(l.txConns))
}
