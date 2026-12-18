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

package control_test

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/gateway/control"
	"github.com/scionproto/scion/gateway/dataplane"
)

// policyWriter is a session in the routing table. Its value is the ID of the session policy of
// the session.
type policyWriter int

func (policyWriter) Write(gopacket.Packet) {}

func TestFirstMatchingClassWins(t *testing.T) {
	const classes = `"TrafficClasses": {
		"voice": "dscp=0x2e",
		"web": "any(dstport=80, dstport=443)"
	}`
	testCases := map[string]struct {
		SessionPolicies string
		// Expected gives the session policy ID for each packet.
		Expected map[string]int
	}{
		"voice first": {
			SessionPolicies: `[
				{"ID": 1, "TrafficClass": "cls=voice"},
				{"ID": 2, "TrafficClass": "cls=web"},
				{"ID": 0}
			]`,
			Expected: map[string]int{"voice": 1, "web": 2, "voice to web": 1, "other": 0},
		},
		"web first": {
			SessionPolicies: `[
				{"ID": 2, "TrafficClass": "cls=web"},
				{"ID": 1, "TrafficClass": "cls=voice"},
				{"ID": 0}
			]`,
			Expected: map[string]int{"voice": 1, "web": 2, "voice to web": 2, "other": 0},
		},
		"failover of the first class gives the priority": {
			SessionPolicies: `[
				{"ID": 1, "TrafficClass": "cls=voice"},
				{"ID": 2, "TrafficClass": "cls=web"},
				{"ID": 3, "TrafficClass": "dscp=0x2e"},
				{"ID": 0}
			]`,
			Expected: map[string]int{"voice": 1, "web": 2, "voice to web": 1, "other": 0},
		},
	}
	packets := map[string]layers.IPv4{
		"voice":        tcpPacket(t, 0x2e, 22),
		"web":          tcpPacket(t, 0, 443),
		"voice to web": tcpPacket(t, 0x2e, 80),
		"other":        tcpPacket(t, 0, 22),
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			policies, _, err := control.ParseTrafficPolicy([]byte(`{` + classes + `,
				"ASes": {"1-ff00:0:111": {"Nets": ["10.1.0.0/16"],
				"SessionPolicies": ` + tc.SessionPolicies + `}}}`))
			require.NoError(t, err)
			configs, err := control.BuildSessionConfigs(policies,
				remoteGateways(ia111, testGateways(t, 1)))
			require.NoError(t, err)
			policyIDs := make(map[uint8]int, len(configs))
			for _, c := range configs {
				policyIDs[c.ID] = c.PolicyID
			}
			chains, sessionMap := control.BuildRoutingChains(configs)
			rt := dataplane.NewRoutingTable(chains)
			// A class with a failover has more than one session. The router uses the first
			// session of the list while it is healthy.
			for matcherID, sessionIDs := range sessionMap {
				require.NoError(t, rt.SetSession(matcherID,
					policyWriter(policyIDs[sessionIDs[0]])))
			}
			for packet, policyID := range tc.Expected {
				assert.Equal(t, policyWriter(policyID), rt.RouteIPv4(packets[packet]),
					"packet: %s", packet)
			}
		})
	}
}

// tcpPacket returns an IPv4 packet to the AS 1-ff00:0:111 with a TCP header.
func tcpPacket(t *testing.T, dscp uint8, dstPort uint16) layers.IPv4 {
	t.Helper()
	tcp := &layers.TCP{SrcPort: 40000, DstPort: layers.TCPPort(dstPort)}
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, tcp)
	require.NoError(t, err)
	return layers.IPv4{
		BaseLayer: layers.BaseLayer{Payload: buf.Bytes()},
		Version:   4,
		TOS:       dscp << 2,
		Protocol:  layers.IPProtocolTCP,
		SrcIP:     net.IP{192, 168, 0, 1},
		DstIP:     net.IP{10, 1, 0, 1},
	}
}
