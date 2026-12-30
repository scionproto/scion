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
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/private/underlay/afxdp"
	"github.com/scionproto/scion/private/underlay/conn"
	"github.com/scionproto/scion/router"
	"github.com/scionproto/scion/router/bfd"
	"github.com/scionproto/scion/router/underlayproviders/afxdpudpip/internal/headers"
)

// defaultBatchSize is the most frames a connection takes from its RX ring at once.
// Neither router.batch_size nor the batch_size link option changes it.
const defaultBatchSize = 64

var (
	errResolveOnNonInternalLink = errors.New(
		"unsupported address resolution on link not internal",
	)
	errInvalidServiceAddress = errors.New("invalid service address")
	errShortPacket           = errors.New("packet is too short")
	errDuplicateRemote       = errors.New("duplicate remote address")
)

// connectionKey uniquely identifies an AF_XDP connection by interface index and queue ID.
type connectionKey struct {
	ifIndex int
	queueID uint32
}

// underlay implements [router.Underlay] with AF_XDP sockets.
// ARP/NDP is handled by the kernel via XDP_PASS in the sockfilter eBPF program.
type underlay struct {
	lock      sync.Mutex // Prevents race between adding connections and Start/Stop.
	batchSize int
	allLinks  map[netip.AddrPort]udpLink

	// allConnections maps one per (interface, queue) pair.
	allConnections map[connectionKey]*udpConnection
	// allInterfaces maps one XDP interface per NIC (keyed by ifIndex).
	// Multiple connections on the same NIC share one XDP interface.
	allInterfaces map[int]*afxdp.Interface
	// connOpener is a [udpOpener], except in unit tests.
	connOpener ConnOpener
	// socketConf applies to connections created from now on.
	socketConf        socketConfig
	maxMemory         uint64 // See [router.RunConfig].
	svc               *router.Services[netip.AddrPort]
	receiveBufferSize int
	sendBufferSize    int
	neighborConf      NeighborConfig
	dispatchStart     uint16
	dispatchEnd       uint16
	dispatchRedirect  uint16

	// metricsRegister registers the kernel-side stats collector exactly once
	// across repeated Start() invocations.
	metricsRegister sync.Once
}

type udpLink interface {
	router.Link
	start(ctx context.Context, procQs []chan *router.Packet, pool router.PacketPool)
	stop()
	// receive takes a packet from a connection. It returns false
	// if it had to drop the packet because the processors can't keep up.
	receive(p *router.Packet) bool
}

func init() {
	// Not the udpip default, so the router uses it only if the configuration prefers it.
	router.AddUnderlayProvider("udpip:afxdp", underlayProvider{})
}

// underlayProvider implements [router.UnderlayProvider].
type underlayProvider struct{}

// New returns a new underlay for exclusive use by the caller.
func (underlayProvider) New(runConfig router.RunConfig) router.Underlay {
	return &underlay{
		batchSize:      runConfig.BatchSize,
		allLinks:       make(map[netip.AddrPort]udpLink),
		allConnections: make(map[connectionKey]*udpConnection),
		allInterfaces:  make(map[int]*afxdp.Interface),
		connOpener:     udpOpener{},
		socketConf:     socketConfig{preferZerocopy: true, preferHugepages: true},
		maxMemory:      runConfig.AFXDP.MaxMemory,
		svc:            router.NewServices[netip.AddrPort](),
		neighborConf: NeighborConfig{
			QueueLen:      runConfig.AFXDP.Neighbor.QueueLen,
			QueueTotal:    runConfig.AFXDP.Neighbor.QueueTotal,
			CacheMax:      runConfig.AFXDP.Neighbor.CacheMax,
			ProbeInterval: runConfig.AFXDP.Neighbor.ProbeInterval,
			ProbeAttempts: runConfig.AFXDP.Neighbor.ProbeAttempts,
		}.withDefaults(),
		receiveBufferSize: runConfig.ReceiveBufferSize,
		sendBufferSize:    runConfig.SendBufferSize,
	}
}

// SetConnOpener installs the given opener. opener must be an implementation of
// [ConnOpener] or panic will ensue. Only for use in unit tests.
func (u *underlay) SetConnOpener(opener any) {
	u.connOpener = opener.(ConnOpener)
}

func (u *underlay) NumConnections() int {
	u.lock.Lock()
	defer u.lock.Unlock()
	return len(u.allConnections)
}

func (u *underlay) Headroom() int {
	// Enough headroom for TX metadata + ethernet + max(ip) + udp headers
	// on outgoing packets.
	// For internal links, setRemoteAddr stores dst IP + dst port
	// (16 + 2 bytes for IPv6) in the headroom via packet.HeadBytes.
	return afxdp.TxMetadataLen + headers.LenEth + headers.LenIPv6 + headers.LenUDP +
		net.IPv6len + 2
}

// applyPreferences updates the socket configuration with the given options.
// The changes apply to every connection created later, for any link.
// Caller must hold u.lock.
func (u *underlay) applyPreferences(opts Options) {
	conf := &u.socketConf
	conf.preferZerocopy = orDefault(opts.PreferZerocopy, conf.preferZerocopy)
	conf.preferHugepages = orDefault(opts.PreferHugepages, conf.preferHugepages)
	conf.NumFrames = orDefault(opts.NumFrames, conf.NumFrames)
	conf.FrameSize = orDefault(opts.FrameSize, conf.FrameSize)
	conf.RxSize = orDefault(opts.RxSize, conf.RxSize)
	conf.TxSize = orDefault(opts.TxSize, conf.TxSize)
	conf.CqSize = orDefault(opts.CqSize, conf.CqSize)
	conf.BatchSize = orDefault(opts.BatchSize, conf.BatchSize)
}

func orDefault[T any](v *T, def T) T {
	if v == nil {
		return def
	}
	return *v
}

func (u *underlay) SetDispatchPorts(start, end, redirect uint16) {
	log.Debug("SetDispatchPorts", "start", start, "end", end, "redirect", redirect)
	u.dispatchStart = start
	u.dispatchEnd = end
	u.dispatchRedirect = redirect
}

// AddSvc adds the address for the given service.
func (u *underlay) AddSvc(svc addr.SVC, host addr.Host, port uint16) error {
	addr := netip.AddrPortFrom(host.IP(), port)
	if !addr.IsValid() {
		return errInvalidServiceAddress
	}
	u.svc.AddSvc(svc, addr)

	// Resolve the MAC now. Services are the destination of every beacon the
	// router delivers locally, and the first packet to an unresolved address
	// waits in the neighbor queue until ARP/NDP completes.
	u.lock.Lock()
	internal, _ := u.allLinks[netip.AddrPort{}].(*linkInternal)
	u.lock.Unlock()
	if internal != nil {
		ip := addr.Addr()
		internal.neighbors.seekNeighbor(&ip)
	}
	return nil
}

// DelSvc deletes the address for the given service.
func (u *underlay) DelSvc(svc addr.SVC, host addr.Host, port uint16) error {
	addr := netip.AddrPortFrom(host.IP(), port)
	if !addr.IsValid() {
		return errInvalidServiceAddress
	}
	u.svc.DelSvc(svc, addr)
	return nil
}

// Start activates all connections and links.
func (u *underlay) Start(
	ctx context.Context, pool router.PacketPool, procQs []chan *router.Packet,
) error {
	u.lock.Lock()
	if len(procQs) == 0 {
		u.lock.Unlock()
		return nil
	}
	if err := u.openSockets(pool); err != nil {
		u.lock.Unlock()
		return err
	}
	connSnapshot := slices.Collect(maps.Values(u.allConnections))
	linkSnapshot := slices.Collect(maps.Values(u.allLinks))
	u.lock.Unlock()

	u.metricsRegister.Do(func() {
		if err := prometheus.Register(newStatsCollector(u)); err != nil {
			log.Info("afxdpudpip stats collector not registered", "err", err)
		}
	})

	// Start links first. A connection hands received packets to its links,
	// which have no processor queues or pool until they start.
	for _, l := range linkSnapshot {
		l.start(ctx, procQs, pool)
	}
	for _, c := range connSnapshot {
		c.start(u.batchSize, pool)
	}
	return nil
}

// openSockets opens all sockets that are still missing.
// That has to wait until all connections exist, since a shared UMEM can't grow.
// Caller must hold u.lock.
func (u *underlay) openSockets(pool router.PacketPool) error {
	keys := slices.SortedFunc(maps.Keys(u.allConnections), func(a, b connectionKey) int {
		return cmp.Or(
			cmp.Compare(a.ifIndex, b.ifIndex),
			cmp.Compare(a.queueID, b.queueID),
		)
	})
	var conns []*udpConnection
	for _, key := range keys {
		if c := u.allConnections[key]; c.socket == nil {
			conns = append(conns, c)
		}
	}
	groups, err := groupConnections(
		conns, u.connOpener, u.maxMemory, baseMemory+pool.Memory())
	if err != nil {
		return err
	}
	for _, group := range groups {
		if err := group.open(u.connOpener, pool); err != nil {
			for _, c := range conns {
				c.closeSocket()
			}
			return err
		}
	}
	return nil
}

// Stop stops all connections and links. The UMEM stays mapped
// because processors may still be working on its packets.
func (u *underlay) Stop() {
	// Held through teardown to block the stats collector.
	u.lock.Lock()
	defer u.lock.Unlock()

	for _, c := range u.allConnections {
		c.stop()
	}
	for _, l := range u.allLinks {
		l.stop()
	}
	// Close shared XDP interfaces after all sockets are closed.
	for _, xi := range u.allInterfaces {
		xi.Close()
	}
	clear(u.allConnections)
	clear(u.allLinks)
	clear(u.allInterfaces)
}

// receivePacket updates input metrics, hashes the packet to a processor queue,
// and enqueues it. It returns false if that queue is full.
func receivePacket(
	p *router.Packet,
	link router.Link,
	metrics *router.InterfaceMetrics,
	procQs []chan *router.Packet,
	seed uint32,
	pool router.PacketPool,
) bool {
	sc := router.ClassOfSize(len(p.RawPacket))
	metrics[sc].InputPacketsTotal.Inc()
	metrics[sc].InputBytesTotal.Add(float64(len(p.RawPacket)))
	procID, err := computeProcID(p.RawPacket, len(procQs), seed)
	if err != nil {
		log.Debug("Error while computing procID", "err", err)
		pool.Put(p)
		metrics[sc].DroppedPacketsInvalid.Inc()
		return true
	}

	p.Link = link

	select {
	case procQs[procID] <- p:
		return true
	default:
		pool.Put(p)
		metrics[sc].DroppedPacketsBusyProcessor.Inc()
		return false
	}
}

// computeProcID hashes the SCION flow ID and addresses to determine the processor queue.
func computeProcID(data []byte, numProcRoutines int, hashSeed uint32) (uint32, error) {
	if len(data) < slayers.CmnHdrLen {
		return 0, errShortPacket
	}
	// Byte 9 of the SCION [common header] holds DT|DL in bits 7..4 and ST|SL in bits 3..0.
	//
	// [common header]: https://docs.scion.org/en/latest/protocols/scion-header.html#common-header
	const addrTypeByteOff = 9
	addrTypeByte := data[addrTypeByteOff]
	dstHostAddrLen := slayers.AddrType((addrTypeByte >> 4) & 0xf).Length()
	srcHostAddrLen := slayers.AddrType(addrTypeByte & 0xf).Length()
	addrHdrLen := 2*addr.IABytes + srcHostAddrLen + dstHostAddrLen
	if len(data) < slayers.CmnHdrLen+addrHdrLen {
		return 0, errShortPacket
	}

	// Hash the 20-bit FlowID (bits 12..31 of the common header): the low 4
	// bits of byte 1 followed by bytes 2..3. Then mix in the full Address
	// Header (src/dst IA + host addrs) that follows the common header.
	const flowIDHighByte = 1
	flowIDHigh := data[flowIDHighByte] & 0x0F
	s := hashSeed
	s = router.HashFNV1a(s, flowIDHigh)
	for _, c := range data[2:4] {
		s = router.HashFNV1a(s, c)
	}
	for _, c := range data[slayers.CmnHdrLen : slayers.CmnHdrLen+addrHdrLen] {
		s = router.HashFNV1a(s, c)
	}

	return s % uint32(numProcRoutines), nil
}

// computeConnIdx hashes the SCION flow ID and addresses to select a connection for TX.
// This ensures packets from the same flow always use the same queue,
// preventing reordering.
func computeConnIdx(data []byte, numConns int, seed uint32) int {
	if numConns <= 1 {
		return 0
	}
	idx, err := computeProcID(data, numConns, seed)
	if err != nil {
		return 0
	}
	return int(idx)
}

// detectQueues reads sysfs to discover available RX and TX queues for
// a network interface. Returns sorted lists of queue IDs.
// Each falls back to [0] independently if detection fails.
func detectQueues(ifName string) (rx, tx []uint32) {
	entries, err := os.ReadDir(fmt.Sprintf("/sys/class/net/%s/queues", ifName))
	if err != nil {
		log.Debug("Cannot read NIC queues from sysfs, using queue 0",
			"interface", ifName, "err", err)
		return []uint32{0}, []uint32{0}
	}

	for _, e := range entries {
		name := e.Name()
		if after, ok := strings.CutPrefix(name, "rx-"); ok {
			id, err := strconv.ParseUint(after, 10, 32)
			if err != nil {
				continue
			}
			rx = append(rx, uint32(id))
		} else if after0, ok0 := strings.CutPrefix(name, "tx-"); ok0 {
			id, err := strconv.ParseUint(after0, 10, 32)
			if err != nil {
				continue
			}
			tx = append(tx, uint32(id))
		}
	}

	if len(rx) == 0 {
		log.Debug("No RX queues found in sysfs, using queue 0",
			"interface", ifName)
		rx = []uint32{0}
	}
	if len(tx) == 0 {
		log.Debug("No TX queues found in sysfs, using queue 0",
			"interface", ifName)
		tx = []uint32{0}
	}

	slices.Sort(rx)
	slices.Sort(tx)
	log.Debug("Auto-detected NIC queues",
		"interface", ifName, "rx_queues", rx, "tx_queues", tx)
	return rx, tx
}

// getOrCreateInterface returns the shared XDP interface for the given NIC,
// creating and attaching the XDP program if this is the first use.
// Caller must hold u.lock.
func (u *underlay) getOrCreateInterface(intf net.Interface) (*afxdp.Interface, error) {
	xi := u.allInterfaces[intf.Index]
	if xi != nil {
		return xi, nil
	}
	xi, err := afxdp.NewInterface(intf.Name)
	if err != nil {
		return nil, serrors.Wrap("creating XDP interface", err,
			"interface", intf.Name)
	}
	u.allInterfaces[intf.Index] = xi
	return xi, nil
}

// getUdpConnections returns the appropriate udpConnections for the given address
// and queue IDs; creating them if they don't exist. rxQueueIDs and txQueueIDs
// may overlap; shared queue IDs reuse the same connection. If either slice is nil,
// the corresponding queues are auto-detected from sysfs.
func (u *underlay) getUdpConnections(
	qSize int, local *netip.AddrPort,
	rxQueueIDs, txQueueIDs []uint32,
	metrics *router.InterfaceMetrics,
) (rxConns, txConns []*udpConnection, err error) {
	localAddr := local.Addr()
	localAddrStr := localAddr.String()

	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	for _, intf := range interfaces {
		if addrs, err := intf.Addrs(); err == nil {
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if ok {
					if ipNet.IP.String() == localAddrStr ||
						(localAddr.IsLoopback() && intf.Name == "lo") {

						// Auto-detect queues if not explicitly specified.
						if len(rxQueueIDs) == 0 || len(txQueueIDs) == 0 {
							detectedRx, detectedTx := detectQueues(intf.Name)
							if len(rxQueueIDs) == 0 {
								rxQueueIDs = detectedRx
							}
							if len(txQueueIDs) == 0 {
								txQueueIDs = detectedTx
							}
						}

						// Get or create the shared XDP interface for this NIC.
						xi, err := u.getOrCreateInterface(intf)
						if err != nil {
							return nil, nil, err
						}

						// Add the destination address/port to the XDP filter.
						if err := xi.AddAddrPort(*local); err != nil {
							return nil, nil, serrors.Wrap(
								"adding address to XDP filter", err)
						}

						// Collect all unique queue IDs (union of RX and TX).
						allQueueIDs := make(map[uint32]struct{},
							len(rxQueueIDs)+len(txQueueIDs))
						for _, q := range rxQueueIDs {
							allQueueIDs[q] = struct{}{}
						}
						for _, q := range txQueueIDs {
							allQueueIDs[q] = struct{}{}
						}

						// Create/reuse a connection for each unique queue ID.
						connByQueue := make(map[uint32]*udpConnection, len(allQueueIDs))
						for qID := range allQueueIDs {
							key := connectionKey{
								ifIndex: intf.Index,
								queueID: qID,
							}
							c := u.allConnections[key]
							if c == nil {
								log.Debug("New AF_XDP connection created",
									"addr", localAddrStr,
									"interface", intf.Name,
									"queue", qID)
								c, err = newUdpConnection(
									intf, qID, qSize,
									u.socketConf, xi, metrics,
								)
								if err != nil {
									return nil, nil, err
								}
								u.allConnections[key] = c
							}
							connByQueue[qID] = c
						}

						// Build rxConns and txConns preserving the
						// order of the requested queue IDs.
						rxConns = make([]*udpConnection, len(rxQueueIDs))
						for i, qID := range rxQueueIDs {
							rxConns[i] = connByQueue[qID]
						}
						txConns = make([]*udpConnection, len(txQueueIDs))
						for i, qID := range txQueueIDs {
							txConns[i] = connByQueue[qID]
						}
						return rxConns, txConns, nil
					}
				}
			}
		}
	}

	return nil, nil, errors.New("no interface with the requested address")
}

// NewExternalLink returns an external link over the UDP/IP underlay.
// The options string is a JSON object that [parseOptions] decodes into [Options].
// If no queues are specified, all available queues are auto-detected from sysfs.
func (u *underlay) NewExternalLink(
	qSize int,
	bfd *bfd.Session,
	local string,
	remote string,
	options string,
	ifID uint16,
	metrics *router.InterfaceMetrics,
) (router.Link, error) {
	localAddr, err := conn.ResolveAddrPortOrPort(local)
	if err != nil {
		return nil, serrors.Wrap("resolving local address", err)
	}
	remoteAddr, err := conn.ResolveAddrPort(remote)
	if err != nil {
		return nil, serrors.Wrap("resolving remote address", err)
	}
	opts, err := parseOptions(options)
	if err != nil {
		return nil, serrors.Wrap("parsing options", err)
	}

	u.lock.Lock()
	defer u.lock.Unlock()

	u.applyPreferences(opts)

	if l := u.allLinks[remoteAddr]; l != nil {
		return nil, serrors.Join(errDuplicateRemote, nil, "addr", remote)
	}
	rxConns, txConns, err := u.getUdpConnections(
		qSize, &localAddr, opts.RxQueues, opts.TxQueues, metrics,
	)
	if err != nil {
		return nil, err
	}
	l := newPtpLink(router.External, ifID,
		&localAddr, &remoteAddr, rxConns, txConns, bfd, u.neighborConf, metrics)
	u.allLinks[remoteAddr] = l
	return l, nil
}

// NewSiblingLink returns a sibling link over the UDP/IP underlay.
// The options string is a JSON object that [parseOptions] decodes into [Options].
// If no queues are specified, all available queues are auto-detected from sysfs.
func (u *underlay) NewSiblingLink(
	qSize int,
	bfd *bfd.Session,
	local string,
	remote string,
	options string,
	metrics *router.InterfaceMetrics,
) (router.Link, error) {
	localAddr, err := conn.ResolveAddrPortOrPort(local)
	if err != nil {
		return nil, serrors.Wrap("resolving local address", err)
	}
	remoteAddr, err := conn.ResolveAddrPort(remote)
	if err != nil {
		return nil, serrors.Wrap("resolving remote address", err)
	}
	opts, err := parseOptions(options)
	if err != nil {
		return nil, serrors.Wrap("parsing options", err)
	}

	u.lock.Lock()
	defer u.lock.Unlock()

	u.applyPreferences(opts)

	if l := u.allLinks[remoteAddr]; l != nil {
		return l, nil
	}
	rxConns, txConns, err := u.getUdpConnections(
		qSize, &localAddr, opts.RxQueues, opts.TxQueues, metrics,
	)
	if err != nil {
		return nil, err
	}
	l := newPtpLink(router.Sibling, 0,
		&localAddr, &remoteAddr, rxConns, txConns, bfd, u.neighborConf, metrics)
	u.allLinks[remoteAddr] = l
	return l, nil
}

// NewInternalLink returns an internal link over the UDP/IP underlay.
// Internal links always use queue 0 for RX and TX, which assumes a single-queue
// interface such as loopback.
func (u *underlay) NewInternalLink(
	local string, qSize int, metrics *router.InterfaceMetrics,
) (router.Link, error) {
	u.lock.Lock()
	defer u.lock.Unlock()

	localAddr, err := conn.ResolveAddrPort(local)
	if err != nil {
		return nil, serrors.Wrap("resolving local address", err)
	}
	q0 := []uint32{0}
	rxConns, txConns, err := u.getUdpConnections(
		qSize, &localAddr, q0, q0, metrics,
	)
	if err != nil {
		return nil, err
	}

	il := newInternalLink(
		&localAddr, rxConns, txConns, u.svc,
		u.dispatchStart, u.dispatchEnd, u.dispatchRedirect, u.neighborConf, metrics,
	)
	u.allLinks[netip.AddrPort{}] = il
	return il, nil
}
