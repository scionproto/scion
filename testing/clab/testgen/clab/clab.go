// Copyright 2026 Anapaya Systems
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

// Package clab generates a containerlab topology from a resolved network. Each
// containerlab node is one host; an AS's hosts share the management network
// (their static management IP is the host's AS-internal address), which provides
// intra-AS connectivity. Inter-AS links are dedicated containerlab veth links
// between the hosts' data-plane interfaces (eth1, eth2, …). The clab-node
// controller (testing/clab/controller) derives its interface addressing and its
// services from the per-host prism config.yml bind-mounted into the node.
//
// Optional host links (see [hydrate.HostLink]) connect an AS's host-1 node to
// the machine running the lab via a containerlab "host:" link. The node side is
// configured by the controller like any other interface; the machine side
// (address, plus a route to host-1's address over the link) is configured by
// containerlab itself, with exec commands that target the host after the
// node's links are created.
package clab

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"slices"

	"go.yaml.in/yaml/v4"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/testing/clab/testgen/hydrate"
	"github.com/scionproto/scion/testing/clab/testgen/out"
)

const nodeImage = "scion/clab-node:latest"

// Options configures clab generation.
type Options struct {
	// LabName is the containerlab lab name.
	LabName string
	// MgmtV4 is the IPv4 management subnet (must contain every AS's v4 subnet).
	MgmtV4 netip.Prefix
	// MgmtV6 is the IPv6 management subnet; the zero value disables IPv6 mgmt.
	MgmtV6 netip.Prefix
	// Monitoring adds Prometheus and Grafana nodes, set up with [monitoring.Files].
	// It requires MgmtV4.
	Monitoring bool
}

// Generate writes the containerlab topology file.
func Generate(network *hydrate.Network, dir out.Dir, opts Options, w io.Writer) error {
	topo, err := buildTopology(network, dir, opts)
	if err != nil {
		return err
	}
	raw, err := yaml.Marshal(topo)
	if err != nil {
		return serrors.Wrap("marshaling clab topology", err)
	}
	if err := out.WriteFile(dir.Clab(opts.LabName), raw); err != nil {
		return err
	}
	fmt.Fprintf(w, "clab: wrote %s\n", dir.Clab(opts.LabName))
	if opts.Monitoring {
		prometheus, grafana := monitoringAddrs(opts.MgmtV4)
		if err := writeMonitoring(network, dir, prometheus); err != nil {
			return err
		}
		fmt.Fprintf(w, "clab: Prometheus at http://%s, Grafana at http://%s\n",
			netip.AddrPortFrom(prometheus, 9090), netip.AddrPortFrom(grafana, 3000))
	}
	return nil
}

// clabTopology mirrors the subset of the containerlab schema we emit.
type clabTopology struct {
	Name     string    `yaml:"name"`
	Mgmt     *mgmt     `yaml:"mgmt,omitempty"`
	Topology topoBlock `yaml:"topology"`
}

type mgmt struct {
	Network    string `yaml:"network"`
	IPv4Subnet string `yaml:"ipv4-subnet,omitempty"`
	IPv6Subnet string `yaml:"ipv6-subnet,omitempty"`
}

type topoBlock struct {
	Defaults nodeDefaults     `yaml:"defaults"`
	Nodes    map[string]*node `yaml:"nodes"`
	Links    []link           `yaml:"links"`
}

type nodeDefaults struct {
	Kind  string `yaml:"kind"`
	Image string `yaml:"image"`
}

type node struct {
	Image    string            `yaml:"image,omitempty"`
	MgmtIPv4 string            `yaml:"mgmt-ipv4,omitempty"`
	MgmtIPv6 string            `yaml:"mgmt-ipv6,omitempty"`
	Env      map[string]string `yaml:"env,omitempty"`
	Binds    []string          `yaml:"binds,omitempty"`
	Stages   *stages           `yaml:"stages,omitempty"`
}

// stages are the containerlab node lifecycle stages we hook into.
type stages struct {
	CreateLinks *stage `yaml:"create-links,omitempty"`
}

type stage struct {
	Exec []stageExec `yaml:"exec"`
}

// stageExec is a command containerlab runs when a node enters or exits a stage,
// either in the node or (target "host") on the machine running the lab.
type stageExec struct {
	Command string `yaml:"command"`
	Target  string `yaml:"target"`
	Phase   string `yaml:"phase"`
}

type link struct {
	Endpoints []string `yaml:"endpoints"`
}

func buildTopology(network *hydrate.Network, dir out.Dir, opts Options) (*clabTopology, error) {
	t := &clabTopology{
		Name: opts.LabName,
		Mgmt: &mgmt{Network: opts.LabName + "-mgmt"},
		Topology: topoBlock{
			Defaults: nodeDefaults{Kind: "linux", Image: nodeImage},
			Nodes:    map[string]*node{},
		},
	}
	if opts.MgmtV4.IsValid() {
		t.Mgmt.IPv4Subnet = opts.MgmtV4.String()
	}
	if opts.MgmtV6.IsValid() {
		t.Mgmt.IPv6Subnet = opts.MgmtV6.String()
	}

	for _, as := range network.ASes {
		for _, host := range as.Hosts {
			n, err := buildNode(as, host, dir)
			if err != nil {
				return nil, err
			}
			t.Topology.Nodes[nodeName(as.IA, host.Name)] = n
		}
	}
	t.Topology.Links = buildLinks(network)
	if opts.Monitoring {
		prometheus, grafana, err := monitoringNodes(dir, opts)
		if err != nil {
			return nil, err
		}
		t.Topology.Nodes["prometheus"] = prometheus
		t.Topology.Nodes["grafana"] = grafana
	}
	for _, as := range network.ASes {
		for _, host := range as.Hosts {
			hl := host.HostLink
			if hl == nil {
				continue
			}
			name := nodeName(as.IA, host.Name)
			t.Topology.Links = append(t.Topology.Links, link{Endpoints: []string{
				name + ":" + hl.EthName,
				"host:" + hl.HostIface,
			}})
			t.Topology.Nodes[name].Stages = hostLinkStages(host)
		}
	}
	return t, nil
}

func buildNode(as *hydrate.AS, host *hydrate.Host, dir out.Dir) (*node, error) {
	hostRel, err := filepath.Rel(dir.Base(), dir.Host(as.IA, host.Name))
	if err != nil {
		return nil, serrors.Wrap("computing host bind path", err)
	}
	cryptoRel, err := filepath.Rel(dir.Base(), filepath.Join(dir.AS(as.IA), "crypto"))
	if err != nil {
		return nil, serrors.Wrap("computing crypto bind path", err)
	}
	keysRel, err := filepath.Rel(dir.Base(), filepath.Join(dir.AS(as.IA), "keys"))
	if err != nil {
		return nil, serrors.Wrap("computing keys bind path", err)
	}
	n := &node{
		Binds: []string{
			hostRel + ":/etc/scion:rw",
			cryptoRel + ":/etc/scion/crypto:ro",
			keysRel + ":/etc/scion/keys:ro",
			"trcs:/etc/scion/certs:ro",
		},
	}
	if host.Addr.Is6() {
		n.MgmtIPv6 = host.Addr.String()
	} else {
		n.MgmtIPv4 = host.Addr.String()
	}
	return n, nil
}

// buildLinks emits one containerlab link per inter-AS link, pairing the two
// border-router data-plane interfaces. Each link is emitted once, keyed off the
// lexicographically smaller endpoint.
func buildLinks(network *hydrate.Network) []link {
	type (
		endpoint struct {
			node string
			eth  string
		}
		intfKey struct {
			ia   addr.IA
			ifID uint64
		}
	)

	index := map[intfKey]endpoint{}
	for _, as := range network.ASes {
		for _, br := range as.BorderRouters {
			for _, intf := range br.Interfaces {
				index[intfKey{as.IA, uint64(intf.IfID)}] = endpoint{
					node: nodeName(as.IA, br.Host),
					eth:  intf.EthName,
				}
			}
		}
	}

	var links []link
	for _, as := range network.ASes {
		for _, br := range as.BorderRouters {
			for _, intf := range br.Interfaces {
				var (
					local  = intfKey{as.IA, uint64(intf.IfID)}
					remote = intfKey{intf.RemoteIA, uint64(intf.RemoteIfID)}

					// We only want to add the link once.
					less = cmp.Or(
						cmp.Compare(local.ia, remote.ia),
						cmp.Compare(local.ifID, remote.ifID),
					) == -1
				)
				if less {
					a := index[local]
					b := index[remote]
					links = append(links, link{Endpoints: []string{
						a.node + ":" + a.eth,
						b.node + ":" + b.eth,
					}})
				}
			}
		}
	}
	slices.SortFunc(links, func(a, b link) int {
		return cmp.Compare(a.Endpoints[0], b.Endpoints[0])
	})
	return links
}

// nodeName is the containerlab node name for a host: the AS in file format
// followed by the host name, e.g. "1-ff00_0_110-host-1".
func nodeName(ia addr.IA, host string) string {
	return fmt.Sprintf("%s-%s", addr.FormatIA(ia, addr.WithFileSeparator()), host)
}

// hostLinkStages configures the machine side of a host's host link once
// containerlab has created the node's links: it assigns the machine-side
// address and routes the host's AS-internal address over the link. Without
// that route the machine would reach the host (and thus the AS's daemon and
// border router) over the management network, and SCION clients on the machine
// would pick the management address as their source instead of the host-link
// address.
func hostLinkStages(h *hydrate.Host) *stages {
	hl := h.HostLink
	ip, nodad := "ip", ""
	if hl.HostAddr.Is6() {
		ip, nodad = "ip -6", " nodad"
	}
	cmds := []string{
		fmt.Sprintf("%s addr replace %s dev %s%s",
			ip, netip.PrefixFrom(hl.HostAddr, hl.Net.Bits()), hl.HostIface, nodad),
		fmt.Sprintf("%s route replace %s via %s dev %s",
			ip, netip.PrefixFrom(h.Addr, h.Addr.BitLen()), hl.NodeAddr, hl.HostIface),
	}
	st := &stage{}
	for _, c := range cmds {
		st.Exec = append(st.Exec, stageExec{Command: c, Target: "host", Phase: "on-exit"})
	}
	return &stages{CreateLinks: st}
}
