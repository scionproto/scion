// Copyright 2026 ETH Zurich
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

package connect

import (
	"context"

	"connectrpc.com/connect"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/metrics"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/proto/endhost"
	"github.com/scionproto/scion/private/topology"
)

type UnderlayServer struct {
	Topology *topology.Loader
	Requests metrics.Counter
}

// ListUnderlays returns the UDP/IP underlay of the local AS. If the request
// is for another AS, the response is empty.
func (u UnderlayServer) ListUnderlays(ctx context.Context,
	req *connect.Request[endhost.ListUnderlaysRequest]) (
	*connect.Response[endhost.ListUnderlaysResponse], error) {

	// TODO: Currently only the UDP Underlay is returned, add support for snap later
	logger := log.FromCtx(ctx)
	logger.Debug("Received ListUnderlays request")
	if u.Requests != nil {
		u.Requests.Add(1)
	}

	localIA := u.Topology.IA()
	// No ISD-AS or 0 means all local ASes.
	if req.Msg.IsdAs != nil && *req.Msg.IsdAs != 0 {
		requestedIA := addr.IA(*req.Msg.IsdAs)
		if requestedIA.IsWildcard() {
			return nil, connect.NewError(connect.CodeInvalidArgument,
				serrors.New("wildcard ISD-AS is not allowed", "isd_as", requestedIA))
		}
		if requestedIA != localIA {
			return connect.NewResponse(&endhost.ListUnderlaysResponse{}), nil
		}
	}
	routers, err := u.Topology.BorderRouters()
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}

	res := &endhost.ListUnderlaysResponse{
		Udp: &endhost.UdpUnderlay{
			LocalAses: []*endhost.LocalAs{{IsdAs: uint64(localIA), Mtu: uint32(u.Topology.MTU())}},
		},
	}
	// The topology has the dispatched ports, which are the direct ports of the
	// API. If they are not configured, the topology returns (0, 0), which must
	// be sent as an explicit empty range, i.e., start > end.
	start, end := uint32(1), uint32(0)
	if portStart, portEnd := u.Topology.PortRange(); portStart != 0 || portEnd != 0 {
		start, end = uint32(portStart), uint32(portEnd)
	}
	for _, router := range routers {
		interfaces := make([]uint32, len(router.IfIDs))
		for i, ifID := range router.IfIDs {
			interfaces[i] = uint32(ifID)
		}
		res.Udp.Routers = append(res.Udp.Routers, &endhost.Router{
			IsdAs:       uint64(localIA),
			Address:     router.InternalAddr.String(),
			Interfaces:  interfaces,
			DirectPorts: &endhost.Router_PortRange{Start: start, End: end},
		})
	}
	logger.Debug("Replied with", "udp underlay routers", len(routers))
	return connect.NewResponse(res), nil
}
