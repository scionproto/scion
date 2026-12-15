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

package failover

import (
	"net"
	"net/netip"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/addrutil"
)

// Reasons for rejecting a path, see RejectedPath.Reason.
var (
	ErrWrongSource        = serrors.New("path does not start in the local AS")
	ErrWrongDestination   = serrors.New("path does not end in the remote AS")
	ErrPathExpired        = serrors.New("path is expired")
	ErrNoNextHop          = serrors.New("path to a remote AS has no next hop")
	ErrNextHopUnreachable = serrors.New("next hop is not reached from the local address")
)

// RejectedPath is a path that was not used, and why.
type RejectedPath struct {
	Path   snet.Path
	Reason error
}

// Filter splits paths into those usable from local to remote, in order, and
// the rejected ones. A usable path goes from local.IA to remote, is not
// expired, and has a next hop the kernel reaches with local.Host.IP as source.
// The route is looked up once per next hop; no packets are sent.
func Filter(
	local *snet.UDPAddr,
	remote addr.IA,
	paths []snet.Path,
) ([]snet.Path, []RejectedPath) {
	return filter(local, remote, paths, time.Now(), addrutil.ResolveLocal)
}

func filter(
	local *snet.UDPAddr,
	remote addr.IA,
	paths []snet.Path,
	now time.Time,
	resolveLocal func(dst net.IP) (net.IP, error),
) ([]snet.Path, []RejectedPath) {
	var (
		ok        []snet.Path
		rejected  []RejectedPath
		reachable = make(map[netip.Addr]error)
	)
	for _, p := range paths {
		reason := checkPath(local, remote, p, now, func(nh net.IP) error {
			key, _ := netip.AddrFromSlice(nh)
			key = key.Unmap()
			if err, seen := reachable[key]; seen {
				return err
			}
			err := checkNextHop(local.Host.IP, nh, resolveLocal)
			reachable[key] = err
			return err
		})
		if reason != nil {
			rejected = append(rejected, RejectedPath{Path: p, Reason: reason})
			continue
		}
		ok = append(ok, p)
	}
	return ok, rejected
}

func checkPath(
	local *snet.UDPAddr,
	remote addr.IA,
	p snet.Path,
	now time.Time,
	checkNextHop func(net.IP) error,
) error {
	if src := p.Source(); src != local.IA {
		return serrors.JoinNoStack(ErrWrongSource, nil, "source", src, "local", local.IA)
	}
	if dst := p.Destination(); dst != remote {
		return serrors.JoinNoStack(ErrWrongDestination, nil, "destination", dst, "remote", remote)
	}
	if md := p.Metadata(); md != nil && !md.Expiry.IsZero() && !now.Before(md.Expiry) {
		return serrors.JoinNoStack(ErrPathExpired, nil, "expiry", md.Expiry)
	}
	nh := p.UnderlayNextHop()
	if nh == nil {
		// Without a next hop, snet sends to the host directly (same AS only).
		if remote != local.IA {
			return ErrNoNextHop
		}
		return nil
	}
	return checkNextHop(nh.IP)
}

func checkNextHop(
	localIP, nextHop net.IP,
	resolveLocal func(dst net.IP) (net.IP, error),
) error {
	src, err := resolveLocal(nextHop)
	if err != nil {
		return serrors.JoinNoStack(ErrNextHopUnreachable, err, "next_hop", nextHop)
	}
	if !src.Equal(localIP) {
		return serrors.JoinNoStack(ErrNextHopUnreachable, nil,
			"next_hop", nextHop, "kernel_source", src, "local", localIP)
	}
	return nil
}
