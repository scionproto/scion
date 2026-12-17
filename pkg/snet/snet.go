// Copyright 2017 ETH Zurich
// Copyright 2019 ETH Zurich, Anapaya Systems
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

// Package snet implements interfaces net.Conn and net.PacketConn for SCION
// connections.
//
// New networking contexts can be created using NewNetwork. Calling the Dial or
// Listen methods on the networking context yields connections that run in that
// context.
//
// A connection can be created by calling Dial or Listen. For Dial, the
// remote address is fixed, meaning only Read and Write can be used. Attempting
// to ReadFrom or WriteTo a connection created by Dial is an invalid operation.
// For Listen, the remote address cannot be fixed. ReadFrom can be used to read
// from the connection and find out the sender's address; and WriteTo can be
// used to send a message to a chosen destination.
//
// Multiple networking contexts can share the same SCIOND.
//
// Write calls never return SCMP errors directly. If a write call caused an
// SCMP message to be received by the Conn, it can be inspected by calling
// Read. In this case, the error value is non-nil and can be type asserted to
// *OpError. Method SCMP() can be called on the error to extract the SCMP
// header.
package snet

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/metrics/v2"
	"github.com/scionproto/scion/pkg/private/common"
	"github.com/scionproto/scion/pkg/private/serrors"
)

// Topology provides information about the topology of the local ISD-AS.
type Topology struct {
	// LocalIA is local ISD-AS.
	LocalIA addr.IA
	// PortRange is the directly dispatched port range. Start and End are
	// inclusive.
	PortRange TopologyPortRange
	// Interface provides information about a local interface. If the interface
	// is not present, the second return value must be false.
	Interface func(uint16) (netip.AddrPort, bool)
}

// TopologyPortRange is the range of ports that are directly dispatched to the
// application. The range is inclusive.
type TopologyPortRange struct {
	Start, End uint16
}

var _ Network = (*SCIONNetwork)(nil)

type SCIONNetworkMetrics struct {
	// Dials records the total number of Dial calls received by the network.
	Dials metrics.Counter
	// Listens records the total number of Listen calls received by the network.
	Listens metrics.Counter
}

// SCIONNetwork is the SCION networking context.
type SCIONNetwork struct {
	// Topology provides local AS information, needed to handle sockets and
	// traffic. Note that the Interfaces method might be called once per packet,
	// so an efficient implementation is strongly recommended.
	Topology Topology
	// ReplyPather is used to create reply paths when reading packets on Conn
	// (that implements net.Conn). If unset, the default reply pather is used,
	// which parses the incoming path as a path.Path and reverses it.
	ReplyPather ReplyPather
	// Metrics holds the metrics emitted by the network.
	Metrics SCIONNetworkMetrics
	// SCMPHandler describes the network behaviour upon receiving SCMP traffic.
	SCMPHandler       SCMPHandler
	PacketConnMetrics SCIONPacketConnMetrics
	// STUNEnabled indicates whether STUN should be used for NAT traversal.
	// It has no effect if Underlay is set.
	STUNEnabled bool
	// Underlay, if set, opens the underlay connection of each socket instead
	// of a UDP socket that talks to the routers of the local AS directly, for
	// example a SNAP tunnel.
	//
	// The sockets are then end hosts of the AS that the underlay attaches to,
	// which need not be the AS of the machine. Paths, the local ISD-AS and
	// Topology must be those of that AS: the border routers there reject paths
	// that start in another AS.
	Underlay UnderlayDialer
}

// UnderlayConn is the connection on which a SCION socket sends and receives
// serialized SCION packets.
type UnderlayConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
}

// UnderlayDialer opens the underlay connections of SCION sockets.
//
// An underlay attaches the sockets to one AS, the AS of the underlay: the
// packets that they send enter the data plane of that AS, and the packets for
// their host address in that AS reach them. The AS need not be the one of
// the machine, for example with a tunnel to a SNAP in another AS. Paths used
// on the sockets must start in the AS of the underlay. See
// SCIONNetwork.Underlay.
type UnderlayDialer interface {
	// DialUnderlay opens the underlay connection for a SCION socket that
	// listens on local. local may be nil or have an unspecified IP or a zero
	// port. The LocalAddr of the returned connection is the SCION host
	// address and port of the socket in the AS of the underlay; packets sent
	// on it must use that address as their source. As with a UDP socket, an
	// IPv4 address must be in its 4-byte form: the 16-byte form (as from
	// net.ParseIP) becomes the IPv6 address ::ffff:a.b.c.d when converted to
	// a netip.Addr, and would be sent as an IPv6 source address.
	//
	// WriteTo on the connection receives the underlay next hop of the path,
	// that is, the address of a border router of the AS of the underlay. An
	// underlay that chooses the border router itself, such as a tunnel, may
	// ignore it.
	DialUnderlay(ctx context.Context, local *net.UDPAddr) (UnderlayConn, error)
}

// OpenRaw returns a PacketConn which listens on the specified address.
// Nil or unspecified addresses are not supported, unless Underlay is set.
// If the address port is 0 a valid and free SCION/UDP port is automatically chosen.
// Otherwise, the specified port must be a valid SCION/UDP port.
func (n *SCIONNetwork) OpenRaw(ctx context.Context, addr *net.UDPAddr) (PacketConn, error) {
	if n.Underlay != nil {
		conn, err := n.Underlay.DialUnderlay(ctx, addr)
		if err != nil {
			return nil, serrors.Wrap("opening underlay connection", err)
		}
		return &SCIONPacketConn{
			conn:        conn,
			SCMPHandler: n.SCMPHandler,
			Metrics:     n.PacketConnMetrics,
			Topology:    n.Topology,
		}, nil
	}
	var pconn *net.UDPConn
	var err error
	if addr == nil || addr.IP.IsUnspecified() {
		return nil, serrors.New("nil or unspecified address is not supported")
	}
	start, end := n.Topology.PortRange.Start, n.Topology.PortRange.End
	if addr.Port == 0 {
		pconn, err = listenUDPRange(addr, start, end)
	} else {
		if addr.Port < int(start) || addr.Port > int(end) {
			// XXX(JordiSubira): We allow listening UDP/SCION outside the endhost range,
			// however, in this setup the shim dispatcher is needed to receive packets, i.e.,
			// BRs send packet to fix port 30041 (where the shim should be listening on) and
			// the shim forwards it to underlay UDP/IP port (where we bind the UDP/SCION
			// socket).
			log.Info("Provided port is outside the SCION/UDP range, "+
				"it will only receive packets if shim dispatcher is configured",
				"start", start, "end", end, "port", addr.Port)
		}
		pconn, err = net.ListenUDP(addr.Network(), addr)
	}
	if err != nil {
		return nil, err
	}
	return &SCIONPacketConn{
		conn:        pconn,
		SCMPHandler: n.SCMPHandler,
		Metrics:     n.PacketConnMetrics,
		Topology:    n.Topology,
	}, nil
}

// Dial returns a SCION connection to remote. Parameter network must be "udp".
// The returned connection's Read and Write methods can be used to receive
// and send SCION packets.
// Remote address requires a path and the underlay next hop to be set if the
// destination is in a remote AS.
//
// The context is used for connection setup, it doesn't affect the returned
// connection.
func (n *SCIONNetwork) Dial(ctx context.Context, network string, listen *net.UDPAddr,
	remote *UDPAddr) (*Conn, error) {
	// XXX(JordiSubira): Currently Dial does not check that received packets are
	// originated from the expected remote address. This should be adapted to
	// check that the remote packets are originated from the expected remote address.

	metrics.CounterInc(n.Metrics.Dials)
	if network != "udp" {
		return nil, serrors.New("Unknown network", "network", network)
	}
	if remote == nil {
		return nil, serrors.New("Unable to dial to nil remote")
	}
	packetConn, err := n.OpenRaw(ctx, listen)
	if err != nil {
		return nil, err
	}
	log.FromCtx(ctx).Debug("UDP socket opened on", "addr", packetConn.LocalAddr(), "to", remote)

	if n.STUNEnabled && n.Underlay == nil {
		scionPacketConn, ok := packetConn.(*SCIONPacketConn)
		if !ok {
			return nil, serrors.New("expected SCIONPacketConn", "type", common.TypeOf(packetConn))
		}
		stunConn, err := newSTUNConn(scionPacketConn.conn)
		if err != nil {
			return nil, serrors.Wrap("error creating STUN conn", err)
		}
		scionPacketConn.conn = stunConn
		packetConn = scionPacketConn
	}

	return NewCookedConn(packetConn, n.Topology, WithReplyPather(n.ReplyPather), WithRemote(remote))
}

// Listen opens a Conn. The returned connection's ReadFrom and WriteTo methods
// can be used to receive and send SCION packets with per-packet addressing.
// Parameter network must be "udp".
// Nil or unspecified addresses are not supported, unless Underlay is set.
//
// The context is used for connection setup, it doesn't affect the returned
// connection.
func (n *SCIONNetwork) Listen(
	ctx context.Context,
	network string,
	listen *net.UDPAddr,
) (*Conn, error) {

	metrics.CounterInc(n.Metrics.Listens)
	if network != "udp" {
		return nil, serrors.New("Unknown network", "network", network)
	}
	packetConn, err := n.OpenRaw(ctx, listen)
	if err != nil {
		return nil, err
	}
	log.FromCtx(ctx).Debug("UDP socket opened on", "addr", packetConn.LocalAddr())
	return NewCookedConn(packetConn, n.Topology, WithReplyPather(n.ReplyPather))
}

func listenUDPRange(addr *net.UDPAddr, start, end uint16) (*net.UDPConn, error) {
	// XXX(JordiSubira): For now, we iterate on the complete SCION/UDP
	// range, in decreasing order, taking the first unused port.
	//
	// If the defined range, intersects with the well-known port range, i.e.,
	// 1-1023, we just start considering from 1024 onwards.
	// The decreasing order first try to use the higher port numbers, normally used
	// by ephemeral connections, letting free the lower port numbers, normally used
	// by longer-lived applications, e.g., server applications.
	//
	// Ideally we would only take a standard ephemeral range, e.g., 32768-65535,
	// Unfortunately, this range was occupied by the old dispatcher.
	// The default range for the dispatched ports is 31000-32767.
	// By configuration other port ranges may be defined and restricting to the default
	// range for applications may cause problems.
	//
	// TODO: Replace this implementation with pseudorandom port checking.
	restrictedStart := start
	if start < 1024 {
		restrictedStart = 1024
	}
	for port := end; port >= restrictedStart; port-- {
		pconn, err := net.ListenUDP(addr.Network(), &net.UDPAddr{
			IP:   addr.IP,
			Port: int(port),
		})
		if err == nil {
			return pconn, nil
		}
		if errorIsAddrUnavailable(err) {
			continue
		}
		return nil, err
	}
	return nil, serrors.Wrap("binding to port range", ErrAddrInUse,
		"start", restrictedStart, "end", end)

}
