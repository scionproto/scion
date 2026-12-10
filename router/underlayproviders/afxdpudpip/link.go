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
	"net/netip"
	"sync/atomic"

	"github.com/scionproto/scion/router"
)

// linkBase holds what [linkPTP] and [linkInternal] share.
type linkBase struct {
	procQs    []chan *router.Packet
	pool      router.PacketPool
	localAddr *netip.AddrPort
	rxConns   []*udpConnection
	txConns   []*udpConnection
	metrics   *router.InterfaceMetrics
	neighbors *neighborCache
	running   atomic.Bool
	seed      uint32
	is4       bool
}

func (l *linkBase) Metrics() *router.InterfaceMetrics {
	return l.metrics
}

// localMAC is all zeros on loopback.
func (l *linkBase) localMAC() [6]byte {
	var mac [6]byte
	copy(mac[:], l.txConns[0].localMAC)
	return mac
}

// txConn picks the connection that sends p by hashing its SCION header,
// so call it before finishPacket prepends the underlay headers.
func (l *linkBase) txConn(p *router.Packet) *udpConnection {
	return l.txConns[computeConnIdx(p.RawPacket, len(l.txConns), l.seed)]
}

func (l *linkBase) enqueue(c *udpConnection, p *router.Packet) bool {
	select {
	case c.queue <- p:
		return true
	default:
		l.drop(p)
		return false
	}
}

// lookupNeighbor returns the MAC address of ip, where p goes next.
// If the address isn't known yet, the cache starts a probe and p waits in the
// neighbor's queue, or is dropped if there's no room, and known is false.
// Either way, the caller must not use p again.
// If the address is known and locked isn't nil, it calls locked with the MAC
// address before it releases the neighbor cache lock.
//
// flush means this lookup resolved the address.
// No netlink update follows, so the caller must send what's queued for ip.
func (l *linkBase) lookupNeighbor(
	ip netip.Addr,
	p *router.Packet,
	locked func(mac [6]byte),
) (mac [6]byte, known, flush bool) {
	var evicted *router.Packet
	held := false
	l.neighbors.lock.Lock()
	mac, known, flush = l.neighbors.get(ip)
	if known {
		if locked != nil {
			locked(mac)
		}
	} else {
		evicted, held = l.neighbors.hold(ip, p)
	}
	l.neighbors.lock.Unlock()

	if evicted != nil {
		l.drop(evicted)
	}
	if !known && !held {
		l.drop(p)
	}
	return mac, known, flush
}

func (l *linkBase) drop(p *router.Packet) {
	sc := router.ClassOfSize(len(p.RawPacket))
	l.metrics[sc].DroppedPacketsBusyForwarder[p.TrafficType].Inc()
	l.pool.Put(p)
}

func (l *linkBase) dropPackets(pkts []*router.Packet) {
	for _, p := range pkts {
		l.drop(p)
	}
}
