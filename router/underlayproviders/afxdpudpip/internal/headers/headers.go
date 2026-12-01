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

// Package headers builds and sizes the fixed Ethernet / IPv4 / IPv6 / UDP
// headers used by the afxdpudpip underlay. The implementation is specialized
// for SCION underlay traffic: no IPv4 options, no IPv6 extension headers,
// DF=1 on IPv4, hop limit / TTL 64. The layouts follow [RFC 791] (IPv4),
// [RFC 8200] (IPv6) and [RFC 768] (UDP).
//
// [RFC 791]: https://www.rfc-editor.org/rfc/rfc791
// [RFC 8200]: https://www.rfc-editor.org/rfc/rfc8200
// [RFC 768]: https://www.rfc-editor.org/rfc/rfc768
package headers

import (
	"encoding/binary"
	"net/netip"

	"github.com/scionproto/scion/private/underlay/checksum"
)

// Fixed header lengths (no options / extension headers).
const (
	LenEth  = 14
	LenIPv4 = 20
	LenIPv6 = 40
	LenUDP  = 8
)

// EtherTypes from the [IEEE EtherType registry].
//
// [IEEE EtherType registry]: https://standards-oui.ieee.org/ethertype/eth.csv
const (
	EtherTypeIPv4 = 0x0800
	EtherTypeIPv6 = 0x86DD
)

// IPProtoUDP is the IP protocol number of UDP in the [IANA protocol numbers] registry.
//
// [IANA protocol numbers]: https://www.iana.org/assignments/protocol-numbers
const IPProtoUDP = 17

// defaultTTL is the IPv4 TTL and IPv6 Hop Limit of outgoing packets.
// 64 is the default from Assigned Numbers [RFC 1700],
// which [RFC 1122] and [RFC 4861] defer to.
// RFC 1122 requires a fixed TTL to be configurable. This one is not.
//
// [RFC 1700]: https://www.rfc-editor.org/rfc/rfc1700#page-64
// [RFC 1122]: https://www.rfc-editor.org/rfc/rfc1122#page-34
// [RFC 4861]: https://www.rfc-editor.org/rfc/rfc4861#section-6.3.2
const defaultTTL = 64

// BuildEth writes a 14-byte Ethernet II header into buf, with EtherType framing
// as in [RFC 894].
//
// [RFC 894]: https://www.rfc-editor.org/rfc/rfc894
func BuildEth(buf []byte, dstMAC, srcMAC [6]byte, etherType uint16) {
	_ = buf[LenEth-1] // bounds-check elimination
	copy(buf[0:6], dstMAC[:])
	copy(buf[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(buf[12:14], etherType)
}

// BuildIPv4 writes a 20-byte IPv4 header (no options, DF=1, ID=0, TTL=64)
// into buf and computes the header checksum. totalLen is the IPv4 total
// length (header + payload, incl. UDP).
func BuildIPv4(buf []byte, srcIP, dstIP [4]byte, totalLen int) {
	_ = buf[LenIPv4-1]
	// Version 4, IHL 5
	buf[0] = 0x45
	// DSCP + ECN
	buf[1] = 0
	// Total length
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	// Identification
	binary.BigEndian.PutUint16(buf[4:6], 0)
	// Flags (DF=1) + Fragment offset 0
	binary.BigEndian.PutUint16(buf[6:8], 0x4000)
	// TTL
	buf[8] = defaultTTL
	// Protocol
	buf[9] = IPProtoUDP
	// Header checksum (filled below)
	buf[10] = 0
	buf[11] = 0
	copy(buf[12:16], srcIP[:])
	copy(buf[16:20], dstIP[:])
	binary.BigEndian.PutUint16(buf[10:12], checksum.IPv4Header(buf[:LenIPv4]))
}

// BuildIPv6 writes a 40-byte IPv6 header (traffic class 0, flow label 0,
// hop limit 64) into buf. payloadLen is the IPv6 payload length (everything
// after the IPv6 header, i.e. UDP header + payload).
func BuildIPv6(buf []byte, srcIP, dstIP [16]byte, payloadLen int) {
	_ = buf[LenIPv6-1]
	buf[0] = 0x60 // Version 6, traffic class high 4 bits 0
	buf[1] = 0    // Traffic class low 4 bits + flow label high 4 bits
	buf[2] = 0    // Flow label
	buf[3] = 0
	binary.BigEndian.PutUint16(buf[4:6], uint16(payloadLen))
	buf[6] = IPProtoUDP // Next header
	buf[7] = defaultTTL // Hop limit
	copy(buf[8:24], srcIP[:])
	copy(buf[24:40], dstIP[:])
}

// BuildUDP writes an 8-byte UDP header into buf with the checksum field zeroed.
// Callers that need a checksum (mandatory for IPv6 per [RFC 8200] section 8.1)
// must set it with [checksum.UDP6] once the payload is in place,
// or seed it with [checksum.UDP6Pseudo] when the NIC completes it.
//
// [RFC 8200]: https://www.rfc-editor.org/rfc/rfc8200#section-8.1
func BuildUDP(buf []byte, srcPort, dstPort uint16, udpTotalLen int) {
	_ = buf[LenUDP-1]
	binary.BigEndian.PutUint16(buf[0:2], srcPort)
	binary.BigEndian.PutUint16(buf[2:4], dstPort)
	binary.BigEndian.PutUint16(buf[4:6], uint16(udpTotalLen))
	buf[6] = 0
	buf[7] = 0
}

// Template returns the Ethernet, IP and UDP headers for packets from src to dst.
// src sets the IP version, and [Finish] fills in lengths and checksums.
// dst can be zero if [SetDst] sets it per packet.
func Template(dstMAC, srcMAC [6]byte, src, dst netip.AddrPort) []byte {
	if src.Addr().Is4() {
		var dstIP [4]byte
		if dst.Addr().Is4() {
			dstIP = dst.Addr().As4()
		}
		hdr := make([]byte, LenEth+LenIPv4+LenUDP)
		BuildEth(hdr, dstMAC, srcMAC, EtherTypeIPv4)
		BuildIPv4(hdr[LenEth:], src.Addr().As4(), dstIP, 0)
		BuildUDP(hdr[LenEth+LenIPv4:], src.Port(), dst.Port(), 0)
		return hdr
	}
	var dstIP [16]byte
	if dst.Addr().IsValid() {
		dstIP = dst.Addr().As16()
	}
	hdr := make([]byte, LenEth+LenIPv6+LenUDP)
	BuildEth(hdr, dstMAC, srcMAC, EtherTypeIPv6)
	BuildIPv6(hdr[LenEth:], src.Addr().As16(), dstIP, 0)
	BuildUDP(hdr[LenEth+LenIPv6:], src.Port(), dst.Port(), 0)
	return hdr
}

// SetDst writes the destination MAC, IP address and port into frame,
// which starts with headers from [Template].
// dstIP is 4 bytes long for IPv4 and 16 for IPv6.
func SetDst(frame []byte, dstMAC [6]byte, dstIP []byte, dstPort uint16) {
	copy(frame[0:6], dstMAC[:])
	if len(dstIP) == 4 {
		copy(frame[LenEth+16:LenEth+20], dstIP)
		binary.BigEndian.PutUint16(frame[LenEth+LenIPv4+2:], dstPort)
		return
	}
	copy(frame[LenEth+24:LenEth+40], dstIP)
	binary.BigEndian.PutUint16(frame[LenEth+LenIPv6+2:], dstPort)
}

// Finish fills in the length and checksum fields of frame,
// which holds headers from [Template] and then the UDP payload.
// IPv4 frames get no UDP checksum, which [RFC 768] allows.
// With csumOffload, an IPv6 frame's UDP checksum holds only the pseudo-header sum,
// and the NIC adds the rest when it sends the frame.
//
// [RFC 768]: https://www.rfc-editor.org/rfc/rfc768
func Finish(frame []byte, is4, csumOffload bool) {
	if is4 {
		udpLen := len(frame) - LenEth - LenIPv4
		binary.BigEndian.PutUint16(frame[LenEth+2:], uint16(LenIPv4+udpLen))
		binary.BigEndian.PutUint16(frame[LenEth+LenIPv4+4:], uint16(udpLen))

		// The IPv4 header checksum is always done in software.
		// The header is only 20 bytes, and AF_XDP TX metadata
		// can only offload the L4 checksum.
		frame[LenEth+10] = 0
		frame[LenEth+11] = 0
		binary.BigEndian.PutUint16(frame[LenEth+10:],
			checksum.IPv4Header(frame[LenEth:LenEth+LenIPv4]))

		frame[LenEth+LenIPv4+6] = 0
		frame[LenEth+LenIPv4+7] = 0
		return
	}

	udpOff := LenEth + LenIPv6
	udpLen := len(frame) - udpOff
	binary.BigEndian.PutUint16(frame[LenEth+4:], uint16(udpLen))
	binary.BigEndian.PutUint16(frame[udpOff+4:], uint16(udpLen))
	frame[udpOff+6] = 0
	frame[udpOff+7] = 0

	srcIP := [16]byte(frame[LenEth+8 : LenEth+24])
	dstIP := [16]byte(frame[LenEth+24 : LenEth+40])
	var csum uint16
	if csumOffload {
		csum = checksum.UDP6Pseudo(srcIP, dstIP, udpLen)
	} else {
		csum = checksum.UDP6(srcIP, dstIP, frame[udpOff:udpOff+LenUDP], frame[udpOff+LenUDP:])
	}
	binary.BigEndian.PutUint16(frame[udpOff+6:], csum)
}
