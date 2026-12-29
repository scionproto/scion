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
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/router"
	"github.com/scionproto/scion/router/bfd"
	"github.com/scionproto/scion/router/underlayproviders/afxdpudpip/internal/headers"
)

// linkPTP is a point-to-point link using AF_XDP for packet I/O.
// Multiple AF_XDP sockets (one per NIC queue) are used for parallel TX/RX.
// TX packets are routed to sockets via a flow hash to prevent reordering.
type linkPTP struct {
	linkBase
	remoteAddr      *netip.AddrPort
	bfdSession      *bfd.Session
	neighborUpdated chan struct{}
	stopped         chan struct{}
	scope           router.LinkScope
	ifID            uint16 // 0 for sibling links

	// Cached header template, nil until the peer MAC is known and again after each
	// MAC change. Each packet gets a copy with its length and checksum fields patched.
	header atomic.Pointer[[]byte]
}

// buildHeader builds the header template for the peer at mac and caches it.
// The caller must hold the neighbor cache lock, so a MAC change clears the
// header only after it's stored and a stale header can't stick around.
func (l *linkPTP) buildHeader(mac [6]byte) *[]byte {
	hdr := headers.Template(mac, l.localMAC(), *l.localAddr, *l.remoteAddr)
	l.header.Store(&hdr)
	return &hdr
}

// finishPacket prepends headers to the packet and fixes up length/checksum fields.
// On success (true), the packet is ready to send and the caller owns it.
// On failure (false), the packet was returned to the pool or queued until the
// peer MAC is known; the caller must not touch it.
func (l *linkPTP) finishPacket(p *router.Packet, csumOffload bool) bool {
	hdrp := l.header.Load()
	if hdrp == nil {
		_, known, flush := l.lookupNeighbor(l.remoteAddr.Addr(), p,
			func(mac [6]byte) { hdrp = l.buildHeader(mac) })
		if flush {
			l.sendQueued()
		}
		if !known {
			return false
		}
	}

	p.RawPacket = p.WithHeader(len(*hdrp))
	copy(p.RawPacket, *hdrp)
	headers.Finish(p.RawPacket, l.is4, csumOffload)
	return true
}

func (l *linkPTP) start(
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

	// Start the netlink watcher before the first lookup. It subscribes in its own
	// goroutine and can still miss an update that arrives before it has subscribed.
	l.neighbors.start(l.pool)

	peerIP := l.remoteAddr.Addr()
	l.neighbors.seekNeighbor(&peerIP)

	if l.bfdSession == nil {
		return
	}
	go func() {
		defer log.HandlePanic()
		// Start the session once the peer MAC is known. Until then, BFD packets would
		// only wait in the neighbor queue, and nothing else would re-probe the peer.
		if !l.awaitNeighbor(peerIP) {
			return
		}
		if err := l.bfdSession.Run(ctx); err != nil &&
			!errors.Is(err, bfd.ErrAlreadyRunning) {
			log.Error("BFD session failed to start",
				"remote address", l.remoteAddr,
				"err", err)
		}
	}()
}

// awaitNeighbor blocks until the peer MAC is resolved, re-probing on a timer.
// It reports false when the link stops first.
func (l *linkPTP) awaitNeighbor(peerIP netip.Addr) bool {
	t := time.NewTicker(neighborRetryInterval)
	defer t.Stop()
	for {
		if l.neighbors.resolved(peerIP) {
			return true
		}
		select {
		case <-l.neighborUpdated:
		case <-t.C:
			l.neighbors.seekNeighbor(&peerIP)
		case <-l.stopped:
			return false
		}
	}
}

func (l *linkPTP) stop() {
	if wasRunning := l.running.Swap(false); wasRunning {
		close(l.stopped)
	}
	if l.bfdSession != nil {
		l.bfdSession.Close()
	}
	l.neighbors.stop()
}

func (l *linkPTP) IfID() uint16 {
	return l.ifID
}

func (l *linkPTP) Scope() router.LinkScope {
	return l.scope
}

func (l *linkPTP) BFDSession() *bfd.Session {
	return l.bfdSession
}

func (l *linkPTP) IsUp() bool {
	return l.bfdSession == nil || l.bfdSession.IsUp()
}

func (l *linkPTP) Resolve(p *router.Packet, host addr.Host, port uint16) error {
	log.Debug("Trying to resolve inbound address on non-internal link")
	return errResolveOnNonInternalLink
}

// sendQueued sends the packets that waited for the peer's MAC address.
// Callers must not hold [neighborCache.lock].
func (l *linkPTP) sendQueued() {
	for _, p := range l.neighbors.takeQueue(l.remoteAddr.Addr()) {
		l.Send(p)
	}
}

func (l *linkPTP) Send(p *router.Packet) bool {
	c := l.txConn(p)
	return l.finishPacket(p, c.csumOffload) && l.enqueue(c, p)
}

func (l *linkPTP) SendBlocking(p *router.Packet) {
	c := l.txConn(p)
	if l.finishPacket(p, c.csumOffload) {
		c.queue <- p
	}
}

func (l *linkPTP) receive(p *router.Packet) bool {
	return receivePacket(p, l, l.metrics, l.procQs, l.seed, l.pool)
}

func newPtpLink(
	scope router.LinkScope,
	ifID uint16,
	localAddr *netip.AddrPort,
	remoteAddr *netip.AddrPort,
	rxConns, txConns []*udpConnection,
	bfd *bfd.Session,
	conf NeighborConfig,
	metrics *router.InterfaceMetrics,
) *linkPTP {
	l := &linkPTP{
		linkBase: linkBase{
			localAddr: localAddr,
			rxConns:   rxConns,
			txConns:   txConns,
			metrics:   metrics,
			seed:      txConns[0].seed,
			is4:       localAddr.Addr().Is4(),
		},
		remoteAddr:      remoteAddr,
		bfdSession:      bfd,
		neighborUpdated: make(chan struct{}, 1),
		stopped:         make(chan struct{}),
		scope:           scope,
		ifID:            ifID,
	}
	cacheName, scopeName := "extTo_", "external"
	if scope == router.Sibling {
		cacheName, scopeName = "sibTo_", "sibling"
	}
	l.neighbors = newNeighborCache(
		cacheName+remoteAddr.String(),
		txConns[0].localMAC,
		localAddr.Addr(),
		txConns[0].ifIndex,
		conf,
		func(netip.Addr) {
			// Rebuild the header on the next packet, wake [linkPTP.awaitNeighbor],
			// and send what waited for the address.
			l.header.Store(nil)
			select {
			case l.neighborUpdated <- struct{}{}:
			default:
			}
			l.sendQueued()
		},
	)
	l.neighbors.onDrop = l.dropPackets

	// Register this link in all RX connections so any RX queue can dispatch to it.
	ft := fourTuple{
		src: addrPort{ip: remoteAddr.Addr(), port: remoteAddr.Port()},
		dst: addrPort{ip: localAddr.Addr(), port: localAddr.Port()},
	}
	for _, c := range rxConns {
		c.ptpLinks[ft] = l
	}

	log.Debug("***** AF_XDP Link", "scope", scopeName, "local", localAddr,
		"localMAC", txConns[0].localMAC, "remote", remoteAddr,
		"rx_queues", len(rxConns), "tx_queues", len(txConns))
	return l
}

func (l *linkPTP) String() string {
	scope := "External"
	if l.scope == router.Sibling {
		scope = "Sibling"
	}
	return fmt.Sprintf("%s: local: %s remote: %s rx_queues: %d tx_queues: %d",
		scope, l.localAddr, l.remoteAddr, len(l.rxConns), len(l.txConns))
}
