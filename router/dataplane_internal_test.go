// Copyright 2023 ETH Zurich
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

package router

import (
	"bytes"
	"context"
	"errors"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/golang/mock/gomock"
	"github.com/gopacket/gopacket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/ptr"
	"github.com/scionproto/scion/pkg/private/util"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/slayers/path/scion"
	underlayconn "github.com/scionproto/scion/private/underlay/conn"
	"github.com/scionproto/scion/router/control"
	"github.com/scionproto/scion/router/mock_router"
)

var testKey = []byte("testkey_xxxxxxxx")

// TestReceiver sets up a mocked batchConn, starts the receiver that reads from
// this batchConn and forwards it to the processing routines channels. We verify
// by directly reading from the processing routine channels that we received
// the same number of packets as the receiver received.
func TestReceiver(t *testing.T) {
	ctrl := gomock.NewController(t)
	dp := newDataPlane(RunConfig{NumProcessors: 1, BatchSize: 64}, false)
	counter := 0
	mInternal := mock_router.NewMockBatchConn(ctrl)
	done := make(chan bool)
	closeChan := make(chan struct{})
	mInternal.EXPECT().Close().DoAndReturn(
		func() error {
			close(closeChan)
			return nil
		}).AnyTimes()
	mInternal.EXPECT().WriteBatch(gomock.Any(), 0).DoAndReturn(
		func(ms underlayconn.Messages, flags int) (int, error) {
			<-closeChan
			return 0, nil
		}).AnyTimes()
	mInternal.EXPECT().ReadBatch(gomock.Any()).DoAndReturn(
		func(m underlayconn.Messages) (int, error) {
			for i := range 10 {
				payload := bytes.Repeat([]byte("actualpayloadbytes"), i)
				raw := serializedBaseMsg(t, payload, 0)
				copy(m[i].Buffers[0], raw)
				m[i].N = len(raw)
				m[i].Addr = &net.UDPAddr{IP: net.IP{10, 0, 200, 200}}
				counter++
			}
			return 10, nil
		},
	).Times(2)
	mInternal.EXPECT().ReadBatch(gomock.Any()).DoAndReturn(
		func(m underlayconn.Messages) (int, error) {
			done <- true
			<-closeChan // Nothing more to read. Wait for shutdown.
			return 0, nil
		},
	).Times(1)

	dp.underlays["udpip"].SetConnOpener(MockConnOpener{Ctrl: ctrl, Conn: mInternal})

	assert.NoError(t, dp.AddInternalInterface(addr.Host{}, "udpip", "127.0.0.1:0"))

	dp.initPacketPool(64)
	procCh, _ := dp.initQueues(64)
	initialPoolSize := len(dp.packetPool.pool)
	dp.setRunning()
	require.NoError(t, dp.underlays["udpip"].Start(context.Background(), dp.packetPool, procCh))
	ptrMap := make(map[uintptr]struct{})
	for i := range 21 {
		select {
		case pkt := <-procCh[0]:
			// make sure that the pool size has decreased
			assert.Greater(t, initialPoolSize, len(dp.packetPool.pool))
			// make sure that the packet has the right size
			assert.Equal(t, 84+i%10*18, len(pkt.RawPacket))
			// make sure that the source address was set correctly
			assert.Equal(
				t,
				net.UDPAddr{IP: net.IP{10, 0, 200, 200}},
				*(*net.UDPAddr)(pkt.RemoteAddr),
			)
			// make sure that the received pkt buffer has not been seen before
			ptr := reflect.ValueOf(pkt.RawPacket).Pointer()
			assert.NotContains(t, ptrMap, ptr)
			ptrMap[ptr] = struct{}{}
		case <-time.After(50 * time.Millisecond):
			// make sure that the processing routine received exactly 20 messages
			if i != 20 {
				t.Fail()
			}
		}
	}
	<-done

	dp.setStopping()

	// make sure that the packet pool has the expected size after the test
	assert.Equal(t, initialPoolSize-dp.RunConfig.BatchSize-20, len(dp.packetPool.pool))
	dp.underlays["udpip"].Stop()
}

// TestForwarder sets up a mocked batchConn, starts the forwarder that will write to
// this batchConn and forwards some packets to the channel of the forwarder. We then
// verify that the forwarder has sent all the packets, no packets got reordered
// and that the buffers have been returned to the buffer pool.
func TestForwarder(t *testing.T) {
	ctrl := gomock.NewController(t)
	done := make(chan struct{})

	prepareDP := func(ctrl *gomock.Controller) *dataPlane {
		ret := newDataPlane(
			RunConfig{NumProcessors: 20, BatchSize: 64, NumSlowPathProcessors: 1}, false)
		mConn := mock_router.NewMockBatchConn(ctrl)
		var totalCount, expectedPktId atomic.Int32
		closeChan := make(chan struct{})
		var once sync.Once
		mConn.EXPECT().Close().DoAndReturn(
			func() error {
				once.Do(func() { close(closeChan) })
				return nil
			}).AnyTimes()
		mConn.EXPECT().ReadBatch(gomock.Any()).DoAndReturn(
			func(ms underlayconn.Messages) (int, error) {
				<-closeChan
				return 0, nil
			}).AnyTimes()
		mConn.EXPECT().WriteBatch(gomock.Any(), 0).DoAndReturn(
			func(ms underlayconn.Messages, flags int) (int, error) {
				if totalCount.Load() == 255 {
					return 0, nil
				}
				for i, m := range ms {
					totalCount.Add(1)
					// 1/5 of the packets (randomly chosen) are errors
					if mrand.IntN(5) == 0 {
						expectedPktId.Add(1)
						ms = ms[:i]
						break
					} else {
						pktId := int32(m.Buffers[0][0])
						if !assert.Equal(t, expectedPktId.Load(), pktId) {
							t.Log("packets got reordered.",
								"expected", expectedPktId.Load(), "got", pktId, "ms", ms)
						}
						if totalCount.Load() <= 100 {
							// The first 100 packets are sent through the internal link
							// They carry an explicit destination address.
							assert.NotNil(t, m.Addr)
						} else {
							// The other packets are sent through the external link. The
							// destination is implicit and must not be copied to the batch
							// messages.
							// Addr == nil is a stronger check than assert.Nil
							assert.True(t, m.Addr == nil)
						}
						expectedPktId.Add(1)
					}
				}
				if totalCount.Load() == 255 {
					done <- struct{}{}
				}
				if len(ms) == 0 {
					return 0, nil
				}

				return len(ms), nil
			}).AnyTimes()

		ret.underlays["udpip"].SetConnOpener(MockConnOpener{Ctrl: ctrl, Conn: mConn})

		if err := ret.AddInternalInterface(addr.Host{}, "udpip", "127.0.0.1:0"); err != nil {
			panic(err)
		}
		l := control.LinkEnd{
			IA:   addr.MustParseIA("1-ff00:0:1"),
			Addr: "10.0.0.100:0",
		}
		r := control.LinkEnd{
			IA:   addr.MustParseIA("1-ff00:0:3"),
			Addr: "10.0.0.200:0",
		}
		lh := addr.HostIP(netip.MustParseAddrPort(l.Addr).Addr())
		rh := addr.HostIP(netip.MustParseAddrPort(r.Addr).Addr())
		nobfd := control.BFD{Disable: ptr.To(true)}
		link := control.LinkInfo{
			Protocol: "udpip",
			Local:    l,
			Remote:   r,
			BFD:      nobfd,
		}
		if err := ret.AddExternalInterface(42, link, lh, rh); err != nil {
			panic(err)
		}
		return ret
	}
	dp := prepareDP(ctrl)
	dp.initPacketPool(64)
	procQs, _ := dp.initQueues(64)
	intf := dp.interfaces[0]
	extf := dp.interfaces[42]
	initialPoolSize := len(dp.packetPool.pool)
	dp.setRunning()
	require.NoError(t, dp.underlays["udpip"].Start(context.Background(), dp.packetPool, procQs))
	dstAddr := &net.UDPAddr{IP: net.IP{10, 0, 200, 200}}
	for i := range 255 {
		pkt := dp.packetPool.Get()
		pkt.RawPacket = pkt.RawPacket[:1]
		pkt.RawPacket[0] = byte(i)
		if i < 100 {
			pkt.RemoteAddr = unsafe.Pointer(dstAddr)
		}

		assert.NotEqual(t, initialPoolSize, len(dp.packetPool.pool))

		// Normal use would be
		// intf.Send(pkt):
		// However we want to exclude queue overflow from the test. So we want a blocking send.
		if i < 100 {
			intf.SendBlocking(pkt)
		} else {
			if i == 100 {
				// take a short break, else the two links will run in parallel and our ordering
				// check will see it (since we use the same mock connection for both).
				time.Sleep(200 * time.Millisecond)
			}
			extf.SendBlocking(pkt)
		}
	}

	select {
	case <-done:
		dp.underlays["udpip"].Stop()
		dp.setStopping()
		time.Sleep(100 * time.Millisecond)
		assert.Equal(t, initialPoolSize, len(dp.packetPool.pool))
	case <-time.After(100 * time.Millisecond):
		dp.underlays["udpip"].Stop()
		dp.setStopping()
		t.Fail()
	}
}

func TestSlowPathProcessing(t *testing.T) {
	ctrl := gomock.NewController(t)

	// ProcessPacket assumes some pre-conditions:
	// * The ingress interface has to exist. This mock map is good for the test cases we have.
	// * InternalNextHops may not be nil. Empty is ok for all the test cases we have.
	mockExternalInterfaces := []uint16{1}
	mockInternalNextHops := map[uint16]netip.AddrPort{}

	testCases := map[string]struct {
		mockMsg                 func() []byte
		prepareDP               func(*gomock.Controller) *dataPlane
		expectedSlowPathRequest slowPathRequest
		srcInterface            uint16
		expectedLayerType       gopacket.LayerType
	}{
		"svc nobackend": {
			prepareDP: func(ctrl *gomock.Controller) *dataPlane {
				return newDP(
					mockExternalInterfaces,
					nil,
					MockConnOpener{Ctrl: ctrl},
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"),
					nil, testKey)
			},
			mockMsg: func() []byte {
				spkt := prepBaseMsg(t, 0)
				assert.NoError(t, spkt.SetDstAddr(addr.MustParseHost("CS")))
				spkt.DstIA = addr.MustParseIA("1-ff00:0:110")
				ret := toMsg(t, spkt)
				return ret
			},
			srcInterface: 1,
			expectedSlowPathRequest: slowPathRequest{
				spType: slowPathType(slayers.SCMPTypeDestinationUnreachable),
				code:   slayers.SCMPCodeNoRoute,
			},
			expectedLayerType: slayers.LayerTypeSCMPDestinationUnreachable,
		},
		"svc invalid": {
			prepareDP: func(ctrl *gomock.Controller) *dataPlane {
				return newDP(
					mockExternalInterfaces,
					nil,
					MockConnOpener{Ctrl: ctrl},
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, testKey)
			},
			mockMsg: func() []byte {
				spkt := prepBaseMsg(t, 0)
				assert.NoError(t, spkt.SetDstAddr(addr.MustParseHost("CS")))
				spkt.DstIA = addr.MustParseIA("1-ff00:0:110")
				ret := toMsg(t, spkt)
				return ret
			},
			srcInterface: 1,
			expectedSlowPathRequest: slowPathRequest{
				spType: slowPathType(slayers.SCMPTypeDestinationUnreachable),
				code:   slayers.SCMPCodeNoRoute,
			},
			expectedLayerType: slayers.LayerTypeSCMPDestinationUnreachable,
		},
		"invalid dest": {
			prepareDP: func(ctrl *gomock.Controller) *dataPlane {
				return newDP(
					mockExternalInterfaces,
					nil,
					MockConnOpener{Ctrl: ctrl},
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, testKey)
			},
			mockMsg: func() []byte {
				spkt := prepBaseMsg(t, 0)
				spkt.DstIA = addr.MustParseIA("1-ff00:0:f1")
				ret := toMsg(t, spkt)
				return ret
			},
			srcInterface: 1,
			expectedSlowPathRequest: slowPathRequest{
				spType:  slowPathType(slayers.SCMPTypeParameterProblem),
				code:    slayers.SCMPCodeInvalidDestinationAddress,
				pointer: 0xc,
			},
			expectedLayerType: slayers.LayerTypeSCMPParameterProblem,
		},
		"invalid dest addr": {
			prepareDP: func(ctrl *gomock.Controller) *dataPlane {
				return newDP(
					mockExternalInterfaces,
					nil,
					MockConnOpener{Ctrl: ctrl},
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, testKey)
			},
			mockMsg: func() []byte {
				spkt := prepBaseMsg(t, 0)
				spkt.RawDstAddr = []byte("invalid")
				spkt.DstAddrType = 1 // invalid address type
				ret := toMsg(t, spkt)
				return ret
			},
			srcInterface: 1,
			expectedSlowPathRequest: slowPathRequest{
				spType: slowPathType(slayers.SCMPTypeParameterProblem),
				code:   slayers.SCMPCodeInvalidDestinationAddress,
			},
			expectedLayerType: slayers.LayerTypeSCMPParameterProblem,
		},
		"invalid dest v4mapped": {
			prepareDP: func(ctrl *gomock.Controller) *dataPlane {
				return newDP(
					mockExternalInterfaces,
					nil,
					MockConnOpener{Ctrl: ctrl},
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, testKey)
			},
			mockMsg: func() []byte {
				spkt := prepBaseMsg(t, 0)
				spkt.DstAddrType = slayers.T16Ip
				spkt.RawDstAddr = []byte{
					0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 200, 200,
				}
				ret := toMsg(t, spkt)
				return ret
			},
			srcInterface: 1,
			expectedSlowPathRequest: slowPathRequest{
				spType: slowPathType(slayers.SCMPTypeParameterProblem),
				code:   slayers.SCMPCodeInvalidDestinationAddress,
			},
			expectedLayerType: slayers.LayerTypeSCMPParameterProblem,
		},
		"invalid dest unspecified": {
			prepareDP: func(ctrl *gomock.Controller) *dataPlane {
				return newDP(
					mockExternalInterfaces,
					nil,
					MockConnOpener{Ctrl: ctrl},
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, testKey)
			},
			mockMsg: func() []byte {
				spkt := prepBaseMsg(t, 0)
				spkt.DstAddrType = slayers.T4Ip
				spkt.RawDstAddr = []byte{0, 0, 0, 0}
				ret := toMsg(t, spkt)
				return ret
			},
			srcInterface: 1,
			expectedSlowPathRequest: slowPathRequest{
				spType: slowPathType(slayers.SCMPTypeParameterProblem),
				code:   slayers.SCMPCodeInvalidDestinationAddress,
			},
			expectedLayerType: slayers.LayerTypeSCMPParameterProblem,
		},
		"invalid src v4mapped": {
			prepareDP: func(ctrl *gomock.Controller) *dataPlane {
				return newDP(
					mockExternalInterfaces,
					nil,
					MockConnOpener{Ctrl: ctrl},
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:111"), nil, testKey)
			},
			mockMsg: func() []byte {
				spkt := prepBaseMsgHop0Out(t, 0)
				assert.NoError(t,
					spkt.SetDstAddr(addr.HostIP(netip.AddrFrom4([4]byte{10, 0, 200, 200}))))
				spkt.SrcAddrType = slayers.T16Ip
				spkt.RawSrcAddr = []byte{
					0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 200, 100,
				}
				ret := toMsg(t, spkt)
				return ret
			},
			srcInterface: 0,
			expectedSlowPathRequest: slowPathRequest{
				spType: slowPathType(slayers.SCMPTypeParameterProblem),
				code:   slayers.SCMPCodeInvalidSourceAddress,
			},
			expectedLayerType: slayers.LayerTypeSCMPParameterProblem,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dp := tc.prepareDP(ctrl)

			rp := tc.mockMsg()
			pkt := NewPacket(rp, nil, nil, tc.srcInterface, 0)
			pkt.Link = newMockLink(tc.srcInterface)

			processor := newPacketProcessor(dp)
			disp := processor.processPkt(pkt)
			assert.Equal(t, pSlowPath, disp)
			assert.Equal(t, tc.expectedSlowPathRequest, pkt.slowPathRequest)
			slowPathProcessor := newSlowPathProcessor(dp)
			err := slowPathProcessor.processPacket(pkt)
			assert.NoError(t, err)

			// here we parse the outgoing packet to verify that it contains the correct SCMP
			// header and typecodes.
			packet := gopacket.NewPacket(pkt.RawPacket, slayers.LayerTypeSCION, gopacket.Default)
			scmp := packet.Layer(slayers.LayerTypeSCMP).(*slayers.SCMP)
			expectedTypeCode := slayers.CreateSCMPTypeCode(
				slayers.SCMPType(tc.expectedSlowPathRequest.spType),
				tc.expectedSlowPathRequest.code)
			assert.Equal(t, expectedTypeCode, scmp.TypeCode)
			assert.NotNil(t, packet.Layer(tc.expectedLayerType))
		})
	}
}

// TestDispatchedPorts checks that the internal link delivers packets for ports in the
// dispatched range to that port, and packets for any other port to the shim dispatcher.
func TestDispatchedPorts(t *testing.T) {
	ctrl := gomock.NewController(t)
	d := newDataPlane(RunConfig{NumProcessors: 1, BatchSize: 64}, false)
	d.underlays["udpip"].SetConnOpener(MockConnOpener{Ctrl: ctrl})
	d.SetPortRange(31000, 32767)
	internalAddr := netip.MustParseAddrPort("198.51.100.1:3333")
	require.NoError(t, d.AddInternalInterface(
		addr.HostIP(internalAddr.Addr()), "udpip", internalAddr.String()))
	require.NoError(t, d.AddSvc(addr.SvcCS, addr.MustParseHost("10.0.200.200"), 30254))

	testCases := map[string]struct {
		dst  addr.Host
		port uint16
		want netip.AddrPort
	}{
		"below range": {
			dst:  addr.MustParseHost("10.0.100.100"),
			port: 30999,
			want: netip.MustParseAddrPort("10.0.100.100:30041"),
		},
		"range start": {
			dst:  addr.MustParseHost("10.0.100.100"),
			port: 31000,
			want: netip.MustParseAddrPort("10.0.100.100:31000"),
		},
		"range end": {
			dst:  addr.MustParseHost("10.0.100.100"),
			port: 32767,
			want: netip.MustParseAddrPort("10.0.100.100:32767"),
		},
		"above range": {
			dst:  addr.MustParseHost("10.0.100.100"),
			port: 32768,
			want: netip.MustParseAddrPort("10.0.100.100:30041"),
		},
		"svc outside range": {
			dst:  addr.HostSVC(addr.SvcCS),
			port: 31000, // Ignored. The port comes from the service record.
			want: netip.MustParseAddrPort("10.0.200.200:30041"),
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			var p Packet
			require.NoError(t, d.interfaces[0].Resolve(&p, tc.dst, tc.port))
			got := (*net.UDPAddr)(p.RemoteAddr).AddrPort()
			assert.Equal(t, tc.want, got)
		})
	}

	assert.Panics(t, func() { d.SetPortRange(1, 2) }, "the link already has its range")
}

type failingUnderlay struct {
	Underlay
	stopped bool
}

func (*failingUnderlay) NumConnections() int { return 1 }
func (*failingUnderlay) Headroom() int       { return 0 }
func (u *failingUnderlay) Stop()             { u.stopped = true }

func (*failingUnderlay) Start(context.Context, PacketPool, []chan *Packet) error {
	return errors.New("test error")
}

func TestRunUnderlayFails(t *testing.T) {
	conf := RunConfig{NumProcessors: 1, NumSlowPathProcessors: 1, BatchSize: 1}
	d := newDataPlane(conf, false)
	u := &failingUnderlay{}
	d.underlays = map[string]Underlay{"test": u}
	d.numInterfaces = 1

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	assert.ErrorContains(t, d.Run(ctx), "test error")
	assert.True(t, u.stopped)
	assert.False(t, d.isRunning())
}

// namedProvider is an UnderlayProvider that tests tell apart by its name.
type namedProvider string

func (namedProvider) New(RunConfig) Underlay { return nil }

// TestUnderlayProvider checks that the router uses the preferred underlay,
// or else the default.
func TestUnderlayProvider(t *testing.T) {
	inet := namedProvider("inet")
	afxdp := namedProvider("afxdp")
	all := map[string]UnderlayProvider{
		"udpip":       inet, // The default.
		"udpip:inet":  inet,
		"udpip:afxdp": afxdp,
	}
	optInOnly := map[string]UnderlayProvider{
		"udpip:afxdp": afxdp,
	}
	testCases := map[string]struct {
		registered map[string]UnderlayProvider
		preference map[string]string
		want       UnderlayProvider // nil if none is found.
	}{
		"no preference": {
			registered: all,
			want:       inet,
		},
		"preference for other protocol": {
			registered: all,
			preference: map[string]string{"other": "afxdp"},
			want:       inet,
		},
		"default preferred": {
			registered: all,
			preference: map[string]string{"udpip": "inet"},
			want:       inet,
		},
		"opt-in preferred": {
			registered: all,
			preference: map[string]string{"udpip": "afxdp"},
			want:       afxdp,
		},
		"unavailable preferred": {
			registered: all,
			preference: map[string]string{"udpip": "unknown"},
			want:       inet,
		},
		"only opt-in registered": {
			registered: optInOnly,
		},
		"only opt-in registered and preferred": {
			registered: optInOnly,
			preference: map[string]string{"udpip": "afxdp"},
			want:       afxdp,
		},
	}

	// Not parallel, since this replaces the registry that all tests share.
	saved := underlayProviders
	t.Cleanup(func() { underlayProviders = saved })
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			underlayProviders = tc.registered
			got, found := underlayProvider("udpip", tc.preference)
			assert.Equal(t, tc.want != nil, found)
			assert.Equal(t, tc.want, got)
		})
	}
}

func toMsg(t *testing.T, spkt *slayers.SCION) []byte {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	payload := []byte("actualpayloadbytes")
	err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true},
		spkt, gopacket.Payload(payload))
	require.NoError(t, err)
	raw := buffer.Bytes()
	ret := make([]byte, bufSize)
	copy(ret, raw)
	return ret[:len(raw)]
}

func computeMAC(t *testing.T, key []byte, info path.InfoField, hf path.HopField) [path.MacLen]byte {
	mac, err := scrypto.InitMac(key)
	require.NoError(t, err)
	return path.MAC(mac, info, hf, nil)
}

func serializedBaseMsg(t *testing.T, payload []byte, flowId uint32) []byte {
	s := prepBaseMsg(t, flowId)
	buffer := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buffer,
		gopacket.SerializeOptions{FixLengths: true},
		s, gopacket.Payload(payload))
	assert.NoError(t, err)
	return buffer.Bytes()
}

// Prepares a message that is arriving at its last hop, incoming through interface 1.
func prepBaseMsg(t *testing.T, flowId uint32) *slayers.SCION {
	spkt := &slayers.SCION{
		Version:      0,
		TrafficClass: 0xb8,
		FlowID:       flowId,
		NextHdr:      slayers.L4UDP,
		PathType:     scion.PathType,
		DstIA:        addr.MustParseIA("1-ff00:0:110"),
		SrcIA:        addr.MustParseIA("1-ff00:0:111"),
		Path:         &scion.Raw{},
		PayloadLen:   18,
	}

	dpath := &scion.Decoded{
		Base: scion.Base{
			PathMeta: scion.MetaHdr{
				CurrHF: 2,
				SegLen: [3]uint8{3, 0, 0},
			},
			NumINF:  1,
			NumHops: 3,
		},
		InfoFields: []path.InfoField{
			{SegID: 0x111, ConsDir: true, Timestamp: util.TimeToSecs(time.Now())},
		},

		HopFields: []path.HopField{
			{ConsIngress: 41, ConsEgress: 40},
			{ConsIngress: 31, ConsEgress: 30},
			{ConsIngress: 1, ConsEgress: 0},
		},
	}
	dpath.HopFields[2].Mac = computeMAC(t, testKey, dpath.InfoFields[0], dpath.HopFields[2])
	spkt.Path = dpath
	return spkt
}

// Prepares a message that is at its first hop and outgoing via interface 1.
func prepBaseMsgHop0Out(t *testing.T, flowId uint32) *slayers.SCION {
	spkt := &slayers.SCION{
		Version:      0,
		TrafficClass: 0xb8,
		FlowID:       flowId,
		NextHdr:      slayers.L4UDP,
		PathType:     scion.PathType,
		DstIA:        addr.MustParseIA("1-ff00:0:110"),
		SrcIA:        addr.MustParseIA("1-ff00:0:111"),
		Path:         &scion.Raw{},
		PayloadLen:   18,
	}

	dpath := &scion.Decoded{
		Base: scion.Base{
			PathMeta: scion.MetaHdr{
				CurrHF: 0,
				SegLen: [3]uint8{3, 0, 0},
			},
			NumINF:  1,
			NumHops: 3,
		},
		InfoFields: []path.InfoField{
			{SegID: 0x111, ConsDir: true, Timestamp: util.TimeToSecs(time.Now())},
		},

		HopFields: []path.HopField{
			{ConsIngress: 0, ConsEgress: 1},
			{ConsIngress: 41, ConsEgress: 40},
			{ConsIngress: 31, ConsEgress: 30},
		},
	}
	dpath.HopFields[0].Mac = computeMAC(t, testKey, dpath.InfoFields[0], dpath.HopFields[0])
	spkt.Path = dpath
	return spkt
}
