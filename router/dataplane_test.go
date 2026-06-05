// Copyright 2020 Anapaya Systems
// Copyright 2023 ETH Zurich
// Copyright 2025 SCION Association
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

package router_test

import (
	"bytes"
	"context"
	"fmt"
	"hash"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	libepic "github.com/scionproto/scion/pkg/experimental/epic"
	"github.com/scionproto/scion/pkg/private/ptr"
	"github.com/scionproto/scion/pkg/private/util"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/slayers/path/empty"
	"github.com/scionproto/scion/pkg/slayers/path/epic"
	"github.com/scionproto/scion/pkg/slayers/path/onehop"
	"github.com/scionproto/scion/pkg/slayers/path/scion"
	"github.com/scionproto/scion/private/topology"
	"github.com/scionproto/scion/private/underlay/conn"
	"github.com/scionproto/scion/router"
	"github.com/scionproto/scion/router/control"
	"github.com/scionproto/scion/router/mock_router"
)

var (
	srcUDPPort = 50001
	dstUDPPort = 50002
)

func TestDataPlaneAddInternalInterface(t *testing.T) {
	localAddr := "198.51.100.1:2222"
	localHost := addr.HostIP(netip.MustParseAddrPort(localAddr).Addr())
	t.Run("fails after serve", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		d := router.NewDPRaw(router.RunConfig{}, false)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		d.MockStart()
		assert.Error(t, d.AddInternalInterface(localHost, "udpip", localAddr))
	})
	t.Run("single set works", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		d := router.NewDPRaw(router.RunConfig{}, false)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		assert.NoError(t, d.AddInternalInterface(localHost, "udpip", localAddr))
	})
	t.Run("double set fails", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		d := router.NewDPRaw(router.RunConfig{}, false)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		assert.NoError(t, d.AddInternalInterface(localHost, "udpip", localAddr))
		assert.Error(t, d.AddInternalInterface(localHost, "udpip", localAddr))
	})
}

func TestDataPlaneSetKey(t *testing.T) {
	t.Run("fails after serve", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		d.MockStart()
		assert.Error(t, d.SetKey([]byte("dummy")))
	})
	t.Run("setting nil value is not allowed", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		d.MockStart()
		assert.Error(t, d.SetKey(nil))
	})
	t.Run("single set works", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		assert.NoError(t, d.SetKey([]byte("dummy key xxxxxx")))
	})
	t.Run("double set fails", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		assert.NoError(t, d.SetKey([]byte("dummy key xxxxxx")))
		assert.Error(t, d.SetKey([]byte("dummy key xxxxxx")))
	})
}

func TestDataPlaneAddExternalInterface(t *testing.T) {
	l := control.LinkEnd{
		IA:   addr.MustParseIA("1-ff00:0:1"),
		Addr: "10.0.0.100:0",
	}
	r1 := control.LinkEnd{
		IA:   addr.MustParseIA("1-ff00:0:3"),
		Addr: "10.0.0.200:0",
	}
	r2 := control.LinkEnd{
		IA:   addr.MustParseIA("1-ff00:0:4"),
		Addr: "10.0.0.201:0",
	}
	lh := addr.HostIP(netip.MustParseAddrPort(l.Addr).Addr())
	rh1 := addr.HostIP(netip.MustParseAddrPort(r1.Addr).Addr())
	rh2 := addr.HostIP(netip.MustParseAddrPort(r2.Addr).Addr())
	nobfd := control.BFD{Disable: ptr.To(true)}
	link1 := control.LinkInfo{
		Provider: "udpip",
		Local:    l,
		Remote:   r1,
		BFD:      nobfd,
	}
	link2 := control.LinkInfo{
		Provider: "udpip",
		Local:    l,
		Remote:   r2,
		BFD:      nobfd,
	}
	t.Run("fails after start", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		d := router.NewDPRaw(router.RunConfig{}, false)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		d.MockStart()
		assert.Error(t, d.AddExternalInterface(42, link1, lh, rh1))
	})
	t.Run("setting blank src is not allowed", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		d := router.NewDPRaw(router.RunConfig{}, false)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		link3 := control.LinkInfo{
			Provider: "udpip",
			Local:    control.LinkEnd{},
			Remote:   r1,
			BFD:      nobfd,
		}
		assert.Error(t, d.AddExternalInterface(42, link3, lh, rh1))
	})
	t.Run("setting blank dst is not allowed", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		d := router.NewDPRaw(router.RunConfig{}, false)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		link3 := control.LinkInfo{
			Provider: "udpip",
			Local:    l,
			Remote:   control.LinkEnd{},
			BFD:      nobfd,
		}
		assert.Error(t, d.AddExternalInterface(42, link3, lh, rh1))
	})
	t.Run("normal add works", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		d := router.NewDPRaw(router.RunConfig{}, false)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		assert.NoError(t,
			d.AddExternalInterface(42, link1, lh, rh1))
		assert.NoError(t,
			d.AddExternalInterface(45, link2, lh, rh2))
	})
	t.Run("overwrite ifID fails", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		d := router.NewDPRaw(router.RunConfig{}, false)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		assert.NoError(t,
			d.AddExternalInterface(42, link1, lh, rh1))
		assert.Error(t,
			d.AddExternalInterface(42, link2, lh, rh2))
	})
	t.Run("reuse dst addr fails", func(t *testing.T) {
		ctrl := gomock.NewController(t)

		d := router.NewDPRaw(router.RunConfig{}, false)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		assert.NoError(t,
			d.AddExternalInterface(42, link1, lh, rh1))
		assert.Error(t,
			d.AddExternalInterface(45, link1, lh, rh1))
	})
}

func TestDataPlaneAddSVC(t *testing.T) {
	t.Run("succeeds after serve", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		d.MockStart()
		assert.NoError(t, d.AddSvc(addr.SvcCS, addr.HostIP(netip.IPv4Unspecified()), 0))
	})
	t.Run("adding empty value is not allowed", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		assert.Error(t, d.AddSvc(addr.SvcCS, addr.HostIP(netip.Addr{}), 0))
	})
	t.Run("normal set works", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		assert.NoError(t, d.AddSvc(addr.SvcCS, addr.HostIP(netip.IPv4Unspecified()), 0))
		assert.NoError(t, d.AddSvc(addr.SvcDS, addr.HostIP(netip.IPv4Unspecified()), 0))
	})
	t.Run("set multiple times works", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		assert.NoError(t, d.AddSvc(addr.SvcCS, addr.HostIP(netip.IPv4Unspecified()), 0))
		assert.NoError(t, d.AddSvc(addr.SvcCS, addr.HostIP(netip.IPv4Unspecified()), 0))
	})
}

func TestDataPlaneAddNextHop(t *testing.T) {
	l := control.LinkEnd{
		IA:   addr.MustParseIA("1-ff00:0:1"),
		Addr: "10.0.0.100:0",
	}
	r1 := control.LinkEnd{
		IA:   addr.MustParseIA("1-ff00:0:3"),
		Addr: "10.0.0.200:0",
	}
	r2 := control.LinkEnd{
		IA:   addr.MustParseIA("1-ff00:0:4"),
		Addr: "10.0.0.201:0",
	}
	internal := "10.10.0.1:2222"
	localHost := addr.HostIP(netip.MustParseAddrPort(internal).Addr())
	lh := addr.HostIP(netip.MustParseAddrPort(l.Addr).Addr())
	rh1 := addr.HostIP(netip.MustParseAddrPort(r1.Addr).Addr())
	rh2 := addr.HostIP(netip.MustParseAddrPort(r2.Addr).Addr())
	nobfd := control.BFD{Disable: ptr.To(true)}
	link1 := control.LinkInfo{
		Provider: "udpip",
		Local:    l,
		Remote:   r1,
		BFD:      nobfd,
	}
	link2 := control.LinkInfo{
		Provider: "udpip",
		Local:    l,
		Remote:   r2,
		BFD:      nobfd,
	}

	t.Run("fails after start", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		ctrl := gomock.NewController(t)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		assert.NoError(t, d.AddInternalInterface(localHost, "udpip", internal))
		d.MockStart()
		assert.Error(t, d.AddNextHop(45, link1, lh, rh1))
	})
	t.Run("setting nil src is not allowed", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		ctrl := gomock.NewController(t)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		link3 := control.LinkInfo{
			Provider: "udpip",
			Local:    control.LinkEnd{},
			Remote:   r1,
			BFD:      nobfd,
		}
		assert.NoError(t, d.AddInternalInterface(localHost, "udpip", internal))
		assert.Error(t, d.AddNextHop(45, link3, lh, rh1))
	})

	t.Run("setting nil dst is not allowed", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		ctrl := gomock.NewController(t)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		link3 := control.LinkInfo{
			Provider: "udpip",
			Local:    l,
			Remote:   control.LinkEnd{},
			BFD:      nobfd,
		}
		assert.NoError(t, d.AddInternalInterface(localHost, "udpip", internal))
		assert.Error(t, d.AddNextHop(45, link3, lh, rh1))
	})

	t.Run("normal add works", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		ctrl := gomock.NewController(t)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		assert.NoError(t, d.AddInternalInterface(localHost, "udpip", internal))
		assert.NoError(t, d.AddNextHop(45, link1, lh, rh1))
		assert.NoError(t, d.AddNextHop(43, link2, lh, rh2))
	})

	t.Run("overwrite fails", func(t *testing.T) {
		d := router.NewDPRaw(router.RunConfig{}, false)
		ctrl := gomock.NewController(t)
		d.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl})
		assert.NoError(t, d.AddInternalInterface(localHost, "udpip", internal))
		assert.NoError(t, d.AddNextHop(45, link1, lh, rh1))
		assert.Error(t, d.AddNextHop(45, link2, lh, rh1))
	})
}

func TestDataPlaneRun(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)

	testCases := map[string]struct {
		prepareDP func(*gomock.Controller, chan<- struct{}) *router.DataPlane
	}{
		"route 10 msg from external to internal": {
			prepareDP: func(ctrl *gomock.Controller, done chan<- struct{}) *router.DataPlane {
				ret := router.NewDPRaw(
					router.RunConfig{
						NumProcessors:         8,
						BatchSize:             256,
						NumSlowPathProcessors: 1,
					},
					false,
				)

				key := []byte("testkey_xxxxxxxx")
				local := addr.MustParseIA("1-ff00:0:110")

				totalCount := 10
				mInternal := mock_router.NewMockBatchConn(ctrl)
				mInternal.EXPECT().ReadBatch(gomock.Any()).Return(0, nil).AnyTimes()

				mInternal.EXPECT().WriteBatch(gomock.Any(), 0).DoAndReturn(
					func(ms conn.Messages, flags int) (int, error) {
						if totalCount == 0 {
							t.Fail()
							return 0, nil
						}
						for _, msg := range ms {
							want := bytes.Repeat([]byte("actualpayloadbytes"), 10-totalCount)
							if len(msg.Buffers[0]) != len(want)+84 {
								return 1, nil
							}
							totalCount--
							if totalCount == 0 {
								done <- struct{}{}
							}
						}
						return len(ms), nil
					}).AnyTimes()
				ret.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl, Conn: mInternal})
				assert.NoError(t, ret.AddInternalInterface(addr.Host{}, "udpip", "127.0.0.1:0"))

				mExternal := mock_router.NewMockBatchConn(ctrl)
				mExternal.EXPECT().ReadBatch(gomock.Any()).DoAndReturn(
					func(m conn.Messages) (int, error) {
						// 10 scion messages to external
						for i := range totalCount {
							spkt, dpath := prepBaseMsg(time.Now())
							spkt.DstIA = local
							spkt.RawDstAddr = []byte{192, 168, 1, 1}
							dpath.HopFields = []path.HopField{
								{ConsIngress: 41, ConsEgress: 40},
								{ConsIngress: 31, ConsEgress: 30},
								{ConsIngress: 1, ConsEgress: 0},
							}
							dpath.Base.PathMeta.CurrHF = 2
							dpath.HopFields[2].Mac = computeMAC(t, key,
								dpath.InfoFields[0], dpath.HopFields[2])
							spkt.Path = dpath
							payload := bytes.Repeat([]byte("actualpayloadbytes"), i)
							buffer := gopacket.NewSerializeBuffer()

							// IMPORTANT: We don't actually include a SCION/UDP Header.
							// However, prepBaseMsg does pretend that there's a SCIONUDP Header.
							// Remove that. Since the removal of the dispatcher, the router snoops
							// into L4 and would mistake our payload for a broken SCION/UDP header.
							spkt.NextHdr = slayers.ExperimentationAndTesting

							err := gopacket.SerializeLayers(buffer,
								gopacket.SerializeOptions{FixLengths: true},
								spkt, gopacket.Payload(payload))

							require.NoError(t, err)
							raw := buffer.Bytes()
							copy(m[i].Buffers[0], raw)
							m[i].N = len(raw)
							m[i].Addr = &net.UDPAddr{IP: net.IP{10, 0, 200, 200}}
						}
						return 10, nil
					},
				).Times(1)
				mExternal.EXPECT().ReadBatch(gomock.Any()).Return(0, nil).AnyTimes()
				mExternal.EXPECT().WriteBatch(gomock.Any(), gomock.Any()).Return(0, nil).AnyTimes()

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
					Provider: "udpip",
					Local:    l,
					Remote:   r,
					BFD:      nobfd,
				}

				ret.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl, Conn: mExternal})
				assert.NoError(t, ret.AddExternalInterface(1, link, lh, rh))

				assert.NoError(t, ret.SetIA(local))
				assert.NoError(t, ret.SetKey(key))
				return ret
			},
		},
		"bfd bootstrap internal session": {
			prepareDP: func(ctrl *gomock.Controller, done chan<- struct{}) *router.DataPlane {
				ret := router.NewDPRaw(
					router.RunConfig{
						NumProcessors:         8,
						BatchSize:             256,
						NumSlowPathProcessors: 1,
					},
					false,
				)

				postInternalBFD := func(id layers.BFDDiscriminator, src netip.AddrPort) []byte {
					scn := &slayers.SCION{
						NextHdr:  slayers.L4BFD,
						PathType: empty.PathType,
						Path:     &empty.Path{},
					}
					bfdL := &layers.BFD{
						Version:           1,
						DetectMultiplier:  layers.BFDDetectMultiplier(2),
						MyDiscriminator:   id,
						YourDiscriminator: 0,
					}

					assert.NoError(t, scn.SetSrcAddr(addr.HostIP(src.Addr())))
					buffer := gopacket.NewSerializeBuffer()
					assert.NoError(t, gopacket.SerializeLayers(buffer,
						gopacket.SerializeOptions{FixLengths: true}, scn, bfdL))
					return buffer.Bytes()
				}
				assert.NoError(t, ret.SetKey([]byte("randomkeyformacs")))

				// We don't care what happens on the internal connection. Sink it.
				mInternal := mock_router.NewMockBatchConn(ctrl)
				mInternal.EXPECT().ReadBatch(gomock.Any()).Return(0, nil).AnyTimes()
				mInternal.EXPECT().WriteBatch(gomock.Any(), gomock.Any()).Return(0, nil).AnyTimes()
				ret.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl, Conn: mInternal})
				assert.NoError(t, ret.AddInternalInterface(addr.Host{}, "udpip", "127.0.0.1:0"))

				mtx := sync.Mutex{}
				expectRemoteDiscriminators := map[layers.BFDDiscriminator]struct{}{}
				routers := map[netip.AddrPort][]uint16{
					netip.MustParseAddrPort("10.0.200.200:0"): {2, 3},
					netip.MustParseAddrPort("10.0.200.201:0"): {4},
				}

				l := control.LinkEnd{
					IA:   addr.MustParseIA("1-ff00:0:1"),
					Addr: "10.0.200.100:0",
				}
				lh := addr.HostIP(netip.MustParseAddrPort(l.Addr).Addr())

				// One sibling connection per remote router. We pretend a BFD pkt was received on
				// each. We expect to see BFD packets flowing in the opposite direction.
				i := 1
				for remote, ifIDs := range routers { // post a BFD packet from each neighbor router
					mSibling := mock_router.NewMockBatchConn(ctrl)
					mSibling.EXPECT().ReadBatch(gomock.Any()).DoAndReturn(
						func(m conn.Messages) (int, error) {
							disc := layers.BFDDiscriminator(i)
							raw := postInternalBFD(disc, remote)
							copy(m[0].Buffers[0], raw)
							m[0].Addr = net.UDPAddrFromAddrPort(remote)
							m[0].Buffers[0] = m[0].Buffers[0][:len(raw)]
							m[0].N = len(raw)
							mtx.Lock()
							expectRemoteDiscriminators[disc] = struct{}{}
							mtx.Unlock()
							return 1, nil
						},
					).Times(1)
					i++
					mSibling.EXPECT().ReadBatch(gomock.Any()).Return(0, nil).AnyTimes()
					mSibling.EXPECT().WriteBatch(gomock.Any(), gomock.Any()).DoAndReturn(
						func(msgs conn.Messages, _ int) (int, error) {
							pkt := gopacket.NewPacket(msgs[0].Buffers[0],
								slayers.LayerTypeSCION, gopacket.Default)
							if b := pkt.Layer(layers.LayerTypeBFD); b != nil {
								v := b.(*layers.BFD).YourDiscriminator
								mtx.Lock()
								delete(expectRemoteDiscriminators, v)
								if len(expectRemoteDiscriminators) == 0 {
									done <- struct{}{}
								}
								mtx.Unlock()
								return 1, nil
							}

							return 0, fmt.Errorf("no valid BFD message")
						}).MinTimes(1)
					mSibling.EXPECT().WriteBatch(gomock.Any(),
						gomock.Any()).Return(0, nil).AnyTimes()
					ret.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl, Conn: mSibling})
					r := control.LinkEnd{
						Addr: remote.String(),
					}
					rh := addr.HostIP(netip.MustParseAddrPort(r.Addr).Addr())
					link := control.LinkInfo{
						Provider: "udpip",
						Local:    l,
						Remote:   r,
						BFD:      bfd(),
					}
					for _, ifID := range ifIDs {
						// Sibling links to the same sibling are de-duped, so we will only need
						// one sibling connection for them all.
						assert.NoError(t, ret.AddNextHop(ifID, link, lh, rh))
					}
				}

				return ret
			},
		},
		"bfd sender internal": {
			prepareDP: func(ctrl *gomock.Controller, done chan<- struct{}) *router.DataPlane {
				ret := router.NewDPRaw(
					router.RunConfig{
						NumProcessors:         8,
						BatchSize:             256,
						NumSlowPathProcessors: 1,
					},
					false,
				)

				l := control.LinkEnd{
					IA:   addr.MustParseIA("1-ff00:0:1"),
					Addr: "10.0.200.100:0",
				}
				lh := addr.HostIP(netip.MustParseAddrPort(l.Addr).Addr())
				r := control.LinkEnd{
					IA:   addr.MustParseIA("1-ff00:0:1"),
					Addr: "10.0.200.200:0",
				}
				rh := addr.HostIP(netip.MustParseAddrPort(r.Addr).Addr())
				link := control.LinkInfo{
					Provider: "udpip",
					Local:    l,
					Remote:   r,
					BFD:      bfd(),
				}

				mInternal := mock_router.NewMockBatchConn(ctrl)
				mInternal.EXPECT().WriteBatch(gomock.Any(), gomock.Any()).DoAndReturn(
					func(msgs conn.Messages, _ int) (int, error) {
						pkt := gopacket.NewPacket(msgs[0].Buffers[0],
							slayers.LayerTypeSCION, gopacket.Default)

						if b := pkt.Layer(layers.LayerTypeBFD); b == nil {
							return 1, nil
						}

						if scnL := pkt.Layer(slayers.LayerTypeSCION); scnL != nil {
							s := scnL.(*slayers.SCION)
							a, err := s.SrcAddr()
							if err != nil {
								return 1, nil
							}
							if a.IP() != netip.MustParseAddrPort(l.Addr).Addr() {
								return 1, nil
							}

							b, err := s.DstAddr()
							if err != nil {
								return 1, nil
							}
							if b.IP() != netip.MustParseAddrPort(r.Addr).Addr() {
								return 1, nil
							}

							if s.PathType != empty.PathType {
								return 1, nil
							}
							if _, ok := s.Path.(empty.Path); !ok {
								return 1, nil
							}
						}
						done <- struct{}{}
						return 1, nil
					}).MinTimes(1)
				mInternal.EXPECT().ReadBatch(gomock.Any()).Return(0, nil).AnyTimes()

				assert.NoError(t, ret.SetKey([]byte("randomkeyformacs")))
				// Let the same connection be used for internal and sibling. We only send on the
				// latter and we don't care what we receive or where.
				ret.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl, Conn: mInternal})
				assert.NoError(t, ret.AddInternalInterface(addr.Host{}, "udpip", "127.0.0.1:0"))
				assert.NoError(t, ret.AddNextHop(3, link, lh, rh))
				return ret
			},
		},
		"bfd sender external": {
			prepareDP: func(ctrl *gomock.Controller, done chan<- struct{}) *router.DataPlane {
				ret := router.NewDPRaw(
					router.RunConfig{
						NumProcessors:         8,
						BatchSize:             256,
						NumSlowPathProcessors: 1,
					},
					false,
				)

				ifID := uint16(1)
				mInternal := mock_router.NewMockBatchConn(ctrl)
				mInternal.EXPECT().ReadBatch(gomock.Any()).Return(0, nil).AnyTimes()

				mExternal := mock_router.NewMockBatchConn(ctrl)
				mExternal.EXPECT().ReadBatch(gomock.Any()).Return(0, nil).AnyTimes()
				mExternal.EXPECT().WriteBatch(gomock.Any(), gomock.Any()).DoAndReturn(
					func(msgs conn.Messages, _ int) (int, error) {
						pkt := gopacket.NewPacket(msgs[0].Buffers[0],
							slayers.LayerTypeSCION, gopacket.Default)

						if b := pkt.Layer(layers.LayerTypeBFD); b == nil {
							return 1, nil
						}

						if scnL := pkt.Layer(slayers.LayerTypeSCION); scnL != nil {
							s := scnL.(*slayers.SCION)
							if s.PathType != onehop.PathType {
								return 1, nil
							}

							v, ok := s.Path.(*onehop.Path)
							if !ok {
								return 1, nil
							}
							if v.FirstHop.ConsEgress != ifID {
								return 1, nil
							}
						}

						done <- struct{}{}
						return 1, nil
					}).MinTimes(1)
				mExternal.EXPECT().WriteBatch(gomock.Any(), gomock.Any()).Return(0, nil).AnyTimes()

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

				link := control.LinkInfo{
					Provider: "udpip",
					Local:    l,
					Remote:   r,
					BFD:      bfd(),
				}

				assert.NoError(t, ret.SetKey([]byte("randomkeyformacs")))
				ret.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl, Conn: mInternal})
				assert.NoError(t, ret.AddInternalInterface(addr.Host{}, "udpip", "127.0.0.1:0"))
				ret.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl, Conn: mExternal})
				assert.NoError(t, ret.AddExternalInterface(ifID, link, lh, rh))
				return ret
			},
		},
		"bfd bootstrap external session": {
			prepareDP: func(ctrl *gomock.Controller, done chan<- struct{}) *router.DataPlane {
				ret := router.NewDPRaw(
					router.RunConfig{
						NumProcessors:         8,
						BatchSize:             256,
						NumSlowPathProcessors: 1,
					},
					false,
				)
				postExternalBFD := func(id layers.BFDDiscriminator, fromIfID uint16) []byte {
					scn := &slayers.SCION{
						NextHdr:  slayers.L4BFD,
						PathType: onehop.PathType,
						Path: &onehop.Path{
							FirstHop: path.HopField{ConsEgress: fromIfID},
						},
					}
					bfdL := &layers.BFD{
						Version:           1,
						DetectMultiplier:  layers.BFDDetectMultiplier(2),
						MyDiscriminator:   id,
						YourDiscriminator: 0,
					}

					buffer := gopacket.NewSerializeBuffer()
					assert.NoError(t, gopacket.SerializeLayers(buffer,
						gopacket.SerializeOptions{FixLengths: true}, scn, bfdL))
					return buffer.Bytes()
				}

				mInternal := mock_router.NewMockBatchConn(ctrl)
				mInternal.EXPECT().ReadBatch(gomock.Any()).Return(0, nil).AnyTimes()

				mtx := sync.Mutex{}
				expectRemoteDiscriminators := map[int]struct{}{}

				mExternal := mock_router.NewMockBatchConn(ctrl)
				mExternal.EXPECT().ReadBatch(gomock.Any()).DoAndReturn(
					func(m conn.Messages) (int, error) {
						raw := postExternalBFD(2, 1)
						expectRemoteDiscriminators[2] = struct{}{}
						copy(m[0].Buffers[0], raw)
						m[0].Buffers[0] = m[0].Buffers[0][:len(raw)]
						m[0].N = len(raw)
						m[0].Addr = &net.UDPAddr{IP: net.IP{10, 0, 200, 200}}
						return 1, nil
					},
				).Times(1)
				mExternal.EXPECT().ReadBatch(gomock.Any()).Return(0, nil).AnyTimes()

				mExternal.EXPECT().WriteBatch(gomock.Any(), gomock.Any()).DoAndReturn(
					func(msgs conn.Messages, _ int) (int, error) {
						pkt := gopacket.NewPacket(msgs[0].Buffers[0],
							slayers.LayerTypeSCION, gopacket.Default)

						if b := pkt.Layer(layers.LayerTypeBFD); b != nil {
							v := int(b.(*layers.BFD).YourDiscriminator)
							mtx.Lock()
							defer mtx.Unlock()
							delete(expectRemoteDiscriminators, v)
							if len(expectRemoteDiscriminators) == 0 {
								done <- struct{}{}
							}
							return 1, nil
						}
						return 0, fmt.Errorf("no valid BFD message")
					}).MinTimes(1)
				mExternal.EXPECT().WriteBatch(gomock.Any(), gomock.Any()).Return(0, nil).AnyTimes()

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
				link := control.LinkInfo{
					Provider: "udpip",
					Local:    l,
					Remote:   r,
					BFD:      bfd(),
				}

				assert.NoError(t, ret.SetKey([]byte("randomkeyformacs")))
				ret.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl, Conn: mInternal})
				assert.NoError(t, ret.AddInternalInterface(addr.Host{}, "udpip", "127.0.0.1:0"))
				ret.SetConnOpener("udpip", router.MockConnOpener{Ctrl: ctrl, Conn: mExternal})
				assert.NoError(t, ret.AddExternalInterface(1, link, lh, rh))
				return ret
			},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ch := make(chan struct{})
			dp := tc.prepareDP(ctrl, ch)
			errors := make(chan error)
			ctx, cancelF := context.WithCancel(context.Background())
			defer cancelF()
			go func() {
				errors <- dp.Run(ctx)
			}()

			for done := false; !done; {
				select {
				case <-ch:
					done = true
				case err := <-errors:
					require.NoError(t, err)
				case <-time.After(3 * time.Second):
					t.Fatalf("time out")
				}
			}
		})
	}
}

// Returns true if we expect no output packet.
// That includes the processing of BFD packets.
func discarded(t *testing.T, disp router.Disposition) {
	require.Equal(t, disp, router.PDiscard)
}

// Returns trues if we expect an output packet.
// That includes slowpath processing.
func notDiscarded(t *testing.T, disp router.Disposition) {
	require.NotEqual(t, disp, router.PDiscard)
}

func TestProcessPkt(t *testing.T) {
	ctrl := gomock.NewController(t)

	key := []byte("testkey_xxxxxxxx")
	otherKey := []byte("testkey_yyyyyyyy")
	now := time.Now()
	epicTS, err := libepic.CreateTimestamp(now, now)
	require.NoError(t, err)

	// ProcessPacket assumes some pre-conditions:
	// * The ingress interface has to exist. This mock map is good for most test cases.
	//   Others need a custom one.
	// * InternalNextHops may not be nil. Empty is ok (sufficient unless testing AS transit).
	mockExternalInterfaces := []uint16{1, 2, 3}
	mockInternalNextHops := map[uint16]netip.AddrPort{}

	testCases := map[string]struct {
		mockMsg    func(bool) *router.Packet
		prepareDP  func(*gomock.Controller) *router.DataPlane
		assertFunc func(*testing.T, router.Disposition)
	}{
		"inbound": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					mockExternalInterfaces,
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, dpath := prepBaseMsg(now)
				spkt.DstIA = addr.MustParseIA("1-ff00:0:110")
				dst := addr.MustParseHost("10.0.100.100")
				assert.NoError(t, spkt.SetDstAddr(dst))
				dpath.HopFields = []path.HopField{
					{ConsIngress: 41, ConsEgress: 40},
					{ConsIngress: 31, ConsEgress: 30},
					{ConsIngress: 1, ConsEgress: 0},
				}
				dpath.Base.PathMeta.CurrHF = 2
				dpath.HopFields[2].Mac = computeMAC(t, key, dpath.InfoFields[0], dpath.HopFields[2])

				var dstAddr *net.UDPAddr
				ingress := uint16(1)
				egress := uint16(0)
				if afterProcessing {
					dstAddr = &net.UDPAddr{IP: dst.IP().AsSlice(), Port: dstUDPPort}
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, dstAddr, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"inbound_longpath": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					mockExternalInterfaces,
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, dpath := prepBaseMsg(now)
				spkt.DstIA = addr.MustParseIA("1-ff00:0:110")
				dst := addr.MustParseHost("10.0.100.100")
				assert.NoError(t, spkt.SetDstAddr(dst))
				dpath.HopFields = []path.HopField{
					{ConsIngress: 41, ConsEgress: 40},
					{ConsIngress: 31, ConsEgress: 30},
					{ConsIngress: 1, ConsEgress: 0},
				}

				// Everything is the same as in the inbound test, except that we tossed in
				// 64 extra hops and two extra segments.
				dpath.Base.PathMeta.CurrHF = 2
				dpath.Base.PathMeta.SegLen = [3]uint8{24, 24, 17}
				dpath.InfoFields = append(
					dpath.InfoFields,
					path.InfoField{SegID: 0x112, ConsDir: true, Timestamp: util.TimeToSecs(now)},
					path.InfoField{SegID: 0x113, ConsDir: true, Timestamp: util.TimeToSecs(now)},
				)
				dpath.Base.NumINF = 3
				dpath.Base.NumHops = 65
				dpath.HopFields[2].Mac = computeMAC(t, key, dpath.InfoFields[0], dpath.HopFields[2])

				var dstAddr *net.UDPAddr
				ingress := uint16(1)
				egress := uint16(0)
				if afterProcessing {
					dstAddr = &net.UDPAddr{IP: dst.IP().AsSlice(), Port: topology.EndhostPort}
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, dstAddr, ingress, egress)
			},
			assertFunc: discarded,
		},
		"outbound": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{1},
					map[uint16]topology.LinkType{
						1: topology.Child,
					},
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, dpath := prepBaseMsg(now)
				spkt.SrcIA = addr.MustParseIA("1-ff00:0:110")
				dpath.HopFields = []path.HopField{
					{ConsIngress: 0, ConsEgress: 1},
					{ConsIngress: 31, ConsEgress: 30},
					{ConsIngress: 41, ConsEgress: 40},
				}
				dpath.Base.PathMeta.CurrHF = 0
				dpath.HopFields[0].Mac = computeMAC(t, key, dpath.InfoFields[0], dpath.HopFields[0])
				ingress := uint16(0)
				egress := uint16(0)
				if afterProcessing {
					assert.NoError(t, dpath.IncPath())
					dpath.InfoFields[0].UpdateSegID(dpath.HopFields[0].Mac)
					egress = 1
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"outbound svc src": {
			// Regression test: validateSrcHost used to panic on SVC source addresses.
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{1},
					map[uint16]topology.LinkType{
						1: topology.Child,
					},
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, dpath := prepBaseMsg(now)
				spkt.SrcIA = addr.MustParseIA("1-ff00:0:110")
				assert.NoError(t, spkt.SetSrcAddr(addr.HostSVC(addr.SvcCS)))
				dpath.HopFields = []path.HopField{
					{ConsIngress: 0, ConsEgress: 1},
					{ConsIngress: 31, ConsEgress: 30},
					{ConsIngress: 41, ConsEgress: 40},
				}
				dpath.Base.PathMeta.CurrHF = 0
				dpath.HopFields[0].Mac = computeMAC(t,
					key, dpath.InfoFields[0], dpath.HopFields[0])
				ingress := uint16(0)
				egress := uint16(0)
				if afterProcessing {
					assert.NoError(t, dpath.IncPath())
					dpath.InfoFields[0].UpdateSegID(dpath.HopFields[0].Mac)
					egress = 1
				}
				return router.NewPacket(
					toBytes(t, spkt, dpath), nil, nil, ingress, egress,
				)
			},
			assertFunc: notDiscarded,
		},
		"brtransit": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{1, 2},
					map[uint16]topology.LinkType{
						1: topology.Parent,
						2: topology.Child,
					},
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, dpath := prepBaseMsg(now)
				dpath.HopFields = []path.HopField{
					{ConsIngress: 31, ConsEgress: 30},
					{ConsIngress: 1, ConsEgress: 2},
					{ConsIngress: 40, ConsEgress: 41},
				}
				dpath.Base.PathMeta.CurrHF = 1
				dpath.HopFields[1].Mac = computeMAC(t, key, dpath.InfoFields[0], dpath.HopFields[1])
				ingress := uint16(1)
				egress := uint16(0)
				if afterProcessing {
					assert.NoError(t, dpath.IncPath())
					dpath.InfoFields[0].UpdateSegID(dpath.HopFields[1].Mac)
					egress = 2
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"brtransit non consdir": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{1, 2},
					map[uint16]topology.LinkType{
						2: topology.Parent,
						1: topology.Child,
					},
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, dpath := prepBaseMsg(now)
				dpath.HopFields = []path.HopField{
					{ConsIngress: 31, ConsEgress: 30},
					{ConsIngress: 2, ConsEgress: 1},
					{ConsIngress: 40, ConsEgress: 41},
				}
				dpath.Base.PathMeta.CurrHF = 1
				dpath.InfoFields[0].ConsDir = false
				dpath.HopFields[1].Mac = computeMAC(t, key, dpath.InfoFields[0], dpath.HopFields[1])
				ingress := uint16(1)
				egress := uint16(0)
				if afterProcessing {
					require.NoError(t, dpath.IncPath())
					egress = 2
				} else {
					dpath.InfoFields[0].UpdateSegID(dpath.HopFields[1].Mac)
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"brtransit peering consdir": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{1, 2},
					map[uint16]topology.LinkType{
						1: topology.Peer,
						2: topology.Child,
					},
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				// Story: the packet just left segment 0 which ends at
				// (peering) hop 0 and is landing on segment 1 which
				// begins at (peering) hop 1. We do not care what hop 0
				// looks like. The forwarding code is looking at hop 1 and
				// should leave the message in shape to be processed at hop 2.
				spkt, _ := prepBaseMsg(now)
				dpath := &scion.Decoded{
					Base: scion.Base{
						PathMeta: scion.MetaHdr{
							CurrHF:  1,
							CurrINF: 1,
							SegLen:  [3]uint8{1, 2, 0},
						},
						NumINF:  2,
						NumHops: 3,
					},
					InfoFields: []path.InfoField{
						// up seg
						{SegID: 0x111, ConsDir: true, Timestamp: util.TimeToSecs(now), Peer: true},
						// core seg
						{SegID: 0x222, ConsDir: true, Timestamp: util.TimeToSecs(now), Peer: true},
					},
					HopFields: []path.HopField{
						{ConsIngress: 31, ConsEgress: 30},
						{ConsIngress: 1, ConsEgress: 2},
						{ConsIngress: 40, ConsEgress: 41},
					},
				}

				// Make obvious the unusual aspect of the path: two
				// hopfield MACs (1 and 2) derive from the same SegID
				// accumulator value. However, the forwarding code isn't
				// supposed to even look at the second one. The SegID
				// accumulator value can be anything (it comes from the
				// parent hop of HF[1] in the original beaconned segment,
				// which is not in the path). So, we use one from an
				// info field because computeMAC makes that easy.
				dpath.HopFields[1].Mac = computeMAC(
					t, key, dpath.InfoFields[1], dpath.HopFields[1])
				dpath.HopFields[2].Mac = computeMAC(
					t, otherKey, dpath.InfoFields[1], dpath.HopFields[2])
				ingress := uint16(1) // from peering link
				egress := uint16(0)
				if afterProcessing {
					assert.NoError(t, dpath.IncPath())

					// ... The SegID accumulator wasn't updated from HF[1],
					// it is still the same. That is the key behavior.
					egress = 2
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"brtransit peering non consdir": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{1, 2},
					map[uint16]topology.LinkType{
						1: topology.Peer,
						2: topology.Child,
					},
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				// Story: the packet lands on the last (peering) hop of
				// segment 0. After processing, the packet is ready to
				// be processed by the first (peering) hop of segment 1.
				spkt, _ := prepBaseMsg(now)
				dpath := &scion.Decoded{
					Base: scion.Base{
						PathMeta: scion.MetaHdr{
							CurrHF:  1,
							CurrINF: 0,
							SegLen:  [3]uint8{2, 1, 0},
						},
						NumINF:  2,
						NumHops: 3,
					},
					InfoFields: []path.InfoField{
						// up seg
						{SegID: 0x111, ConsDir: false, Timestamp: util.TimeToSecs(now), Peer: true},
						// down seg
						{SegID: 0x222, ConsDir: true, Timestamp: util.TimeToSecs(now), Peer: true},
					},
					HopFields: []path.HopField{
						{ConsIngress: 31, ConsEgress: 30},
						{ConsIngress: 1, ConsEgress: 2},
						{ConsIngress: 40, ConsEgress: 41},
					},
				}

				// Make obvious the unusual aspect of the path: two
				// hopfield MACs (0 and 1) derive from the same SegID
				// accumulator value. However, the forwarding code isn't
				// supposed to even look at the first one. The SegID
				// accumulator value can be anything (it comes from the
				// parent hop of HF[1] in the original beaconned segment,
				// which is not in the path). So, we use one from an
				// info field because computeMAC makes that easy.
				dpath.HopFields[0].Mac = computeMAC(
					t, otherKey, dpath.InfoFields[0], dpath.HopFields[0])
				dpath.HopFields[1].Mac = computeMAC(
					t, key, dpath.InfoFields[0], dpath.HopFields[1])

				// We're going against construction order, so the accumulator
				// value is that of the previous hop in traversal order. The
				// story starts with the packet arriving at hop 1, so the
				// accumulator value must match hop field 0. In this case,
				// it is identical to that for hop field 1, which we made
				// identical to the original SegID. So, we're all set.
				ingress := uint16(2) // from child link
				egress := uint16(0)
				if afterProcessing {
					assert.NoError(t, dpath.IncPath())

					// The SegID should not get updated on arrival. If it is, then MAC validation
					// of HF1 will fail. Otherwise, this isn't visible because we changed segment.
					egress = 1
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"peering consdir downstream": {
			// Similar to previous test case but looking at what
			// happens on the next hop.
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{1, 2},
					map[uint16]topology.LinkType{
						1: topology.Peer,
						2: topology.Child,
					},
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				// Story: the packet just left hop 1 (the first hop
				// of peering down segment 1) and is processed at hop 2
				// which is not a peering hop.
				spkt, _ := prepBaseMsg(now)
				dpath := &scion.Decoded{
					Base: scion.Base{
						PathMeta: scion.MetaHdr{
							CurrHF:  2,
							CurrINF: 1,
							SegLen:  [3]uint8{1, 3, 0},
						},
						NumINF:  2,
						NumHops: 4,
					},
					InfoFields: []path.InfoField{
						// up seg
						{SegID: 0x111, ConsDir: true, Timestamp: util.TimeToSecs(now), Peer: true},
						// core seg
						{SegID: 0x222, ConsDir: true, Timestamp: util.TimeToSecs(now), Peer: true},
					},
					HopFields: []path.HopField{
						{ConsIngress: 31, ConsEgress: 30},
						{ConsIngress: 40, ConsEgress: 41},
						{ConsIngress: 1, ConsEgress: 2},
						{ConsIngress: 50, ConsEgress: 51},
						// There has to be a 4th hop to make
						// the 3rd router agree that the packet
						// is not at destination yet.
					},
				}

				// Make obvious the unusual aspect of the path: two
				// hopfield MACs (1 and 2) derive from the same SegID
				// accumulator value. The router shouldn't need to
				// know this or do anything special. The SegID
				// accumulator value can be anything (it comes from the
				// parent hop of HF[1] in the original beaconned segment,
				// which is not in the path). So, we use one from an
				// info field because computeMAC makes that easy.
				dpath.HopFields[1].Mac = computeMAC(
					t, otherKey, dpath.InfoFields[1], dpath.HopFields[1])
				dpath.HopFields[2].Mac = computeMAC(
					t, key, dpath.InfoFields[1], dpath.HopFields[2])
				ingress := uint16(1)
				egress := uint16(0)
				// The SegID we provide is that of HF[2] which happens to be SEG[1]'s SegID,
				// so, already set for the before-processing state.
				if afterProcessing {
					assert.NoError(t, dpath.IncPath())

					// ... The SegID accumulator should have been updated.
					dpath.InfoFields[1].UpdateSegID(dpath.HopFields[2].Mac)
					egress = 2
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"peering non consdir upstream": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{1, 2},
					map[uint16]topology.LinkType{
						1: topology.Peer,
						2: topology.Child,
					},
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				// Story: the packet lands on the second (non-peering) hop of
				// segment 0 (a peering segment). After processing, the packet
				// is ready to be processed by the third (peering) hop of segment 0.
				spkt, _ := prepBaseMsg(now)
				dpath := &scion.Decoded{
					Base: scion.Base{
						PathMeta: scion.MetaHdr{
							CurrHF:  1,
							CurrINF: 0,
							SegLen:  [3]uint8{3, 1, 0},
						},
						NumINF:  2,
						NumHops: 4,
					},
					InfoFields: []path.InfoField{
						// up seg
						{SegID: 0x111, ConsDir: false, Timestamp: util.TimeToSecs(now), Peer: true},
						// down seg
						{SegID: 0x222, ConsDir: true, Timestamp: util.TimeToSecs(now), Peer: true},
					},
					HopFields: []path.HopField{
						{ConsIngress: 31, ConsEgress: 30},
						{ConsIngress: 1, ConsEgress: 2},
						{ConsIngress: 40, ConsEgress: 41},
						{ConsIngress: 50, ConsEgress: 51},
						// The second segment (4th hop) has to be
						// there but the packet isn't processed
						// at that hop for this test.
					},
				}

				// Make obvious the unusual aspect of the path: two
				// hopfield MACs (1 and 2) derive from the same SegID
				// accumulator value. The SegID accumulator value can
				// be anything (it comes from the parent hop of HF[1]
				// in the original beaconned segment, which is not in
				// the path). So, we use one from an info field because
				// computeMAC makes that easy.
				dpath.HopFields[1].Mac = computeMAC(
					t, key, dpath.InfoFields[0], dpath.HopFields[1])
				dpath.HopFields[2].Mac = computeMAC(
					t, otherKey, dpath.InfoFields[0], dpath.HopFields[2])

				ingress := uint16(2) // from child link
				egress := uint16(0)
				if afterProcessing {
					assert.NoError(t, dpath.IncPath())

					// After-processing, the SegID should have been updated
					// (on ingress) to be that of HF[1], which happens to be
					// the Segment's SegID. That is what we already have as
					// we only change it in the before-processing version
					// of the packet.
					egress = 1
				} else {
					// We're going against construction order, so the before-processing accumulator
					// value is that of the previous hop in traversal order. The story starts with
					// the packet arriving at hop 1, so the accumulator value must match hop field
					// 0, which derives from hop field[1]. HopField[0]'s MAC is not checked during
					// this test.
					dpath.InfoFields[0].UpdateSegID(dpath.HopFields[1].Mac)
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"astransit direct": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{1}, // Interface 3 is in the external interfaces of a sibling router
					map[uint16]topology.LinkType{
						1: topology.Core,
						3: topology.Core,
					},
					nil, // No special connOpener.
					map[uint16]netip.AddrPort{
						uint16(3): netip.MustParseAddrPort("10.0.200.200:30043"),
					}, addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, dpath := prepBaseMsg(now)
				dpath.HopFields = []path.HopField{
					{ConsIngress: 31, ConsEgress: 30},
					{ConsIngress: 1, ConsEgress: 3},
					{ConsIngress: 50, ConsEgress: 51},
				}
				dpath.HopFields[1].Mac = computeMAC(t, key, dpath.InfoFields[0], dpath.HopFields[1])
				var dstAddr *net.UDPAddr
				ingress := uint16(1)
				egress := uint16(0) // To make sure it gets updated.
				if afterProcessing {
					egress = uint16(3) // The sibling router is locally mapped to the egress ifID.
					// The link is specific to the sibling. It has the address. So we don't expect:
					// dstAddr = &net.UDPAddr{IP: net.ParseIP("10.0.200.200").To4(), Port: 30043}
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, dstAddr, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"astransit xover": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{51},
					map[uint16]topology.LinkType{
						51: topology.Child,
						3:  topology.Core,
					},
					nil, // No special connOpener.
					map[uint16]netip.AddrPort{
						uint16(3): netip.MustParseAddrPort("10.0.200.200:30043"),
					}, addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, _ := prepBaseMsg(now)
				dpath := &scion.Decoded{
					Base: scion.Base{
						PathMeta: scion.MetaHdr{
							CurrINF: 0,
							CurrHF:  1,
							SegLen:  [3]uint8{2, 2, 0},
						},
						NumINF:  2,
						NumHops: 4,
					},
					InfoFields: []path.InfoField{
						// up seg
						{SegID: 0x111, ConsDir: false, Timestamp: util.TimeToSecs(now)},
						// core seg
						{SegID: 0x222, ConsDir: false, Timestamp: util.TimeToSecs(now)},
					},
					HopFields: []path.HopField{
						{ConsIngress: 31, ConsEgress: 0}, // Src
						{ConsIngress: 0, ConsEgress: 51}, // IA 110
						{ConsIngress: 3, ConsEgress: 0},  // IA 110
						{ConsIngress: 0, ConsEgress: 1},  // Dst
					},
				}
				dpath.HopFields[1].Mac = computeMAC(t, key, dpath.InfoFields[0], dpath.HopFields[1])
				dpath.HopFields[2].Mac = computeMAC(t, key, dpath.InfoFields[1], dpath.HopFields[2])

				var dstAddr *net.UDPAddr
				ingress := uint16(51) // == consEgress, bc non-consdir
				egress := uint16(0)   // To check that it is updated
				if afterProcessing {
					dpath.PathMeta.CurrHF++
					dpath.PathMeta.CurrINF++
					egress = uint16(3) // Internal hop => egress points at sibling router.
					// The link is specific to the sibling. It has the address. So we don't expect:
					// dstAddr = &net.UDPAddr{IP: net.ParseIP("10.0.200.200").To4(), Port: 30043}
				} else {
					dpath.InfoFields[0].UpdateSegID(dpath.HopFields[1].Mac)
				}

				return router.NewPacket(toBytes(t, spkt, dpath), nil, dstAddr, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"svc": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				dp := router.NewDP(
					mockExternalInterfaces,
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
				assert.NoError(
					t,
					dp.AddSvc(
						addr.SvcCS,
						addr.MustParseHost("10.0.200.200"),
						uint16(dstUDPPort),
					),
				)
				return dp
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, dpath := prepBaseMsg(now)
				assert.NoError(t, spkt.SetDstAddr(addr.MustParseHost("CS")))
				spkt.DstIA = addr.MustParseIA("1-ff00:0:110")
				dpath.HopFields = []path.HopField{
					{ConsIngress: 41, ConsEgress: 40},
					{ConsIngress: 31, ConsEgress: 30},
					{ConsIngress: 1, ConsEgress: 0},
				}
				dpath.Base.PathMeta.CurrHF = 2
				dpath.HopFields[2].Mac = computeMAC(t, key, dpath.InfoFields[0], dpath.HopFields[2])
				var dstAddr *net.UDPAddr
				ingress := uint16(1)
				egress := uint16(0)
				if afterProcessing {
					dstAddr = &net.UDPAddr{
						IP:   net.ParseIP("10.0.200.200").To4(),
						Port: dstUDPPort,
					}
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, dstAddr, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"onehop inbound": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				dp := router.NewDP(
					mockExternalInterfaces,
					nil,
					nil, // No special connOpener.
					nil,
					addr.MustParseIA("1-ff00:0:110"),
					map[uint16]addr.IA{
						uint16(1): addr.MustParseIA("1-ff00:0:111"),
					}, key)
				assert.NoError(
					t,
					dp.AddSvc(
						addr.SvcCS,
						addr.MustParseHost("172.0.2.10"),
						uint16(dstUDPPort),
					),
				)
				return dp
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, _ := prepBaseMsg(now)
				spkt.PathType = onehop.PathType
				spkt.SrcIA = addr.MustParseIA("1-ff00:0:111")
				spkt.DstIA = addr.MustParseIA("1-ff00:0:110")
				err := spkt.SetDstAddr(addr.HostSVC(addr.SvcCS.Multicast()))
				require.NoError(t, err)
				dpath := &onehop.Path{
					Info: path.InfoField{
						ConsDir:   true,
						SegID:     0x222,
						Timestamp: 0x100,
					},
					FirstHop: path.HopField{
						ExpTime:     63,
						ConsIngress: 0,
						ConsEgress:  21,
						Mac:         [path.MacLen]byte{1, 2, 3, 4, 5, 6},
					},
				}
				var dstAddr *net.UDPAddr
				ingress := uint16(1)
				egress := uint16(0)
				if afterProcessing {
					dpath.SecondHop = path.HopField{
						ExpTime:     63,
						ConsIngress: 1,
					}
					dpath.SecondHop.Mac = computeMAC(t, key, dpath.Info, dpath.SecondHop)

					sp, err := dpath.ToSCIONDecoded()
					require.NoError(t, err)
					_, err = sp.Reverse()
					require.NoError(t, err)

					dstAddr = &net.UDPAddr{
						IP:   net.ParseIP("172.0.2.10").To4(), // Else we get a v4mapped address.
						Port: dstUDPPort,
					}
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, dstAddr, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"onehop inbound invalid src": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					mockExternalInterfaces,
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"),
					map[uint16]addr.IA{
						uint16(1): addr.MustParseIA("1-ff00:0:111"),
					}, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, _ := prepBaseMsg(now)
				spkt.PathType = onehop.PathType
				spkt.SrcIA = addr.MustParseIA("1-ff00:0:110") // sneaky
				spkt.DstIA = addr.MustParseIA("1-ff00:0:111")
				err := spkt.SetDstAddr(addr.HostSVC(addr.SvcCS.Multicast()))
				require.NoError(t, err)
				dpath := &onehop.Path{
					Info: path.InfoField{
						ConsDir:   true,
						SegID:     0x222,
						Timestamp: 0x100,
					},
					FirstHop: path.HopField{
						IngressRouterAlert: true,
						EgressRouterAlert:  true,
						ExpTime:            63,
						ConsIngress:        0,
						ConsEgress:         21,
						Mac:                [path.MacLen]byte{1, 2, 3, 4, 5, 6},
					},
				}
				ingress := uint16(2)
				egress := uint16(21)
				return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, ingress, egress)
			},
			assertFunc: discarded,
		},
		"reversed onehop outbound": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				dp := router.NewDP(
					[]uint16{1},
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
				assert.NoError(
					t,
					dp.AddSvc(
						addr.SvcCS,
						addr.MustParseHost("172.0.2.10"),
						uint16(dstUDPPort),
					),
				)
				return dp
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, _ := prepBaseMsg(now)
				spkt.PathType = scion.PathType
				spkt.SrcIA = addr.MustParseIA("1-ff00:0:110")
				err := spkt.SetDstAddr(addr.HostSVC(addr.SvcCS.Multicast()))
				require.NoError(t, err)
				dpath := &onehop.Path{
					Info: path.InfoField{
						ConsDir:   true,
						SegID:     0x222,
						Timestamp: util.TimeToSecs(time.Now()),
					},
					FirstHop: path.HopField{
						ExpTime:     63,
						ConsIngress: 0,
						ConsEgress:  21,
						Mac:         [path.MacLen]byte{1, 2, 3, 4, 5, 6},
					},
					SecondHop: path.HopField{
						ExpTime:     63,
						ConsIngress: 1,
					},
				}
				dpath.SecondHop.Mac = computeMAC(t, key, dpath.Info, dpath.SecondHop)
				sp, err := dpath.ToSCIONDecoded()
				require.NoError(t, err)
				require.NoError(t, sp.IncPath())
				p, err := sp.Reverse()
				require.NoError(t, err)
				sp = p.(*scion.Decoded)

				ingress := uint16(0)
				egress := uint16(0)
				if afterProcessing {
					require.NoError(t, sp.IncPath())
					egress = 1
				}
				return router.NewPacket(toBytes(t, spkt, sp), nil, nil, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"onehop outbound": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					[]uint16{2},
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"),
					map[uint16]addr.IA{
						uint16(2): addr.MustParseIA("1-ff00:0:111"),
					}, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, _ := prepBaseMsg(now)
				spkt.PathType = onehop.PathType
				spkt.SrcIA = addr.MustParseIA("1-ff00:0:110")
				spkt.DstIA = addr.MustParseIA("1-ff00:0:111")
				err := spkt.SetDstAddr(addr.HostSVC(addr.SvcCS.Multicast()))
				require.NoError(t, err)
				dpath := &onehop.Path{
					Info: path.InfoField{
						ConsDir:   true,
						SegID:     0x222,
						Timestamp: 0x100,
					},
					FirstHop: path.HopField{
						ExpTime:     63,
						ConsIngress: 0,
						ConsEgress:  2,
					},
				}
				dpath.FirstHop.Mac = computeMAC(t, key, dpath.Info, dpath.FirstHop)

				ingress := uint16(0)
				egress := uint16(0)
				if afterProcessing {
					dpath.Info.UpdateSegID(dpath.FirstHop.Mac)
					egress = 2
				}
				return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, ingress, egress)
			},
			assertFunc: notDiscarded,
		},
		"epic inbound": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					mockExternalInterfaces,
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, epicpath, dpath := prepEpicMsg(t,
					afterProcessing, key, epicTS, now)

				prepareEpicCrypto(t, spkt, epicpath, dpath, key)
				return toIP(t, spkt, epicpath, afterProcessing, 1, 0)
			},
			assertFunc: notDiscarded,
		},
		"epic malformed path": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					mockExternalInterfaces,
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, epicpath, dpath := prepEpicMsg(t,
					afterProcessing, key, epicTS, now)
				prepareEpicCrypto(t, spkt, epicpath, dpath, key)

				// Wrong path type
				return toIP(t, spkt, &scion.Decoded{}, afterProcessing, 1, 0)
			},
			assertFunc: discarded,
		},
		"epic invalid timestamp": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					mockExternalInterfaces,
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, epicpath, dpath := prepEpicMsg(t,
					afterProcessing, key, epicTS, now)

				// Invalid timestamp
				epicpath.PktID.Timestamp = epicpath.PktID.Timestamp + 250000

				prepareEpicCrypto(t, spkt, epicpath, dpath, key)
				return toIP(t, spkt, epicpath, afterProcessing, 1, 0)
			},
			assertFunc: discarded,
		},
		"epic invalid LHVF": {
			prepareDP: func(ctrl *gomock.Controller) *router.DataPlane {
				return router.NewDP(
					mockExternalInterfaces,
					nil,
					nil, // No special connOpener.
					mockInternalNextHops,
					addr.MustParseIA("1-ff00:0:110"), nil, key)
			},
			mockMsg: func(afterProcessing bool) *router.Packet {
				spkt, epicpath, dpath := prepEpicMsg(t,
					afterProcessing, key, epicTS, now)
				prepareEpicCrypto(t, spkt, epicpath, dpath, key)

				// Invalid LHVF
				epicpath.LHVF = []byte{0, 0, 0, 0}

				return toIP(t, spkt, epicpath, afterProcessing, 1, 0)
			},
			assertFunc: discarded,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dp := tc.prepareDP(ctrl)
			pkt, want := tc.mockMsg(false), tc.mockMsg(true)
			disp := dp.ProcessPkt(pkt)
			tc.assertFunc(t, disp)
			if disp == router.PDiscard {
				return
			}
			assertPktEqual(t, want, pkt)
		})
	}
}

func TestMembershipMACIsolation(t *testing.T) {
	now := time.Now()

	const (
		publicISD              = addr.ISD(1)
		privateISD             = addr.ISD(25)
		hopFieldDefaultExpTime = 63
	)
	baseKey := []byte("testkey_base____")

	kd, err := scrypto.NewMembershipKeyDerivation(baseKey)
	require.NoError(t, err)

	newDP := func() *router.DataPlane {
		return router.NewDP(
			// interface 1
			[]uint16{1},
			nil,
			nil,
			map[uint16]netip.AddrPort{},
			addr.MustParseIA("1-ff00:0:110"),
			nil,
			baseKey,
		)
	}

	buildPkt := func(dstIA addr.IA, macFactory func() hash.Hash) *router.Packet {
		spkt, dpath := prepBaseMsg(now)
		spkt.DstIA = dstIA
		require.NoError(t, spkt.SetDstAddr(addr.MustParseHost("10.0.100.100")))
		dpath.HopFields = []path.HopField{
			{ConsIngress: 41, ConsEgress: 40, ExpTime: hopFieldDefaultExpTime},
			{ConsIngress: 31, ConsEgress: 30, ExpTime: hopFieldDefaultExpTime},
			// this hop field is checked later on, it is the ingress to AS 110
			{ConsIngress: 1, ConsEgress: 0, ExpTime: hopFieldDefaultExpTime},
		}
		dpath.Base.PathMeta.CurrHF = 2
		// set the MAC for our hop field of interest
		dpath.HopFields[2].Mac = path.MAC(macFactory(), dpath.InfoFields[0], dpath.HopFields[2], nil)
		return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, 1, 0)
	}

	// send packet to private membership with hopfield signed using private membership forwarding key -> should not be dropped
	t.Run("accepts matching membership MAC", func(t *testing.T) {
		t.Parallel()

		dp := newDP()
		require.NoError(t, dp.AddLocalIA(addr.MustParseIA("25-ff00:0:110")))
		require.NoError(t, dp.SetMembershipKeys(kd, []addr.ISD{privateISD}))
		macKey, err := kd.DeriveKey(privateISD)
		require.NoError(t, err)

		macFactory, err := scrypto.HFMacFactory(macKey)
		require.NoError(t, err)

		disp := dp.ProcessPkt(buildPkt(addr.MustParseIA("25-ff00:0:110"), macFactory))
		// Check if no MAC failure
		require.NotEqual(t, router.PSlowPath, disp)
	})

	// send packet to private membership with hopfield signed using public membership forwarding key -> should be dropped
	t.Run("rejects mismatched membership MAC", func(t *testing.T) {
		t.Parallel()

		dp := newDP()
		require.NoError(t, dp.AddLocalIA(addr.MustParseIA("25-ff00:0:110")))
		require.NoError(t, dp.SetMembershipKeys(kd, []addr.ISD{privateISD}))

		macFactory, err := scrypto.HFMacFactory(baseKey)
		require.NoError(t, err)

		disp := dp.ProcessPkt(buildPkt(addr.MustParseIA("25-ff00:0:110"), macFactory))
		//Check if we have a MAC failure
		require.Equal(t, router.PSlowPath, disp)
	})
}

// TestMembershipTrafficContainment verifies that a shared private-only interface
// enforces ISD-level traffic containment. In the private ISD design, one physical
// interface is shared across all private memberships and marked PrivateOnly=true
// with an empty AllowedPriv list (= allow any served private membership ISD).
//
//   - Public-ISD traffic arriving on the private-only interface is dropped
//   - Private-ISD traffic arriving on the same interface is accepted
func TestMembershipTrafficContainment(t *testing.T) {
	now := time.Now()

	const (
		privateISD             = addr.ISD(25)
		hopFieldDefaultExpTime = 63
	)
	baseKey := []byte("testkey_base____")

	kd, err := scrypto.NewMembershipKeyDerivation(baseKey)
	require.NoError(t, err)
	privateMacFactory, err := kd.MACFactory(privateISD)
	require.NoError(t, err)
	publicMacFactory, err := scrypto.HFMacFactory(baseKey)
	require.NoError(t, err)

	// newDP builds a dual-member dataplane with one shared private-only interface (if 1).
	// PrivateOnly=true, AllowedPriv=[] means: block public ISD traffic, pass any served
	// private membership ISD (here ISD 25).
	newDP := func() *router.DataPlane {
		dp := router.NewDP(
			[]uint16{},
			nil, nil,
			map[uint16]netip.AddrPort{},
			addr.MustParseIA("1-ff00:0:110"),
			nil,
			baseKey,
		)
		require.NoError(t, dp.AddLocalIA(addr.MustParseIA("25-ff00:0:110")))
		require.NoError(t, dp.SetMembershipKeys(kd, []addr.ISD{privateISD}))
		lh := addr.HostIP(netip.MustParseAddr("203.0.113.0")) // AS 110
		rh := addr.HostIP(netip.MustParseAddr("203.0.113.1")) // neighbor
		require.NoError(t, dp.AddExternalInterface(1, control.LinkInfo{
			Provider:    "udpip",
			Local:       control.LinkEnd{IA: addr.MustParseIA("1-ff00:0:1"), Addr: "203.0.113.0:3333"},
			Remote:      control.LinkEnd{IA: addr.MustParseIA("25-ff00:0:1"), Addr: "203.0.113.1:3333"},
			BFD:         control.BFD{Disable: ptr.To(true)},
			PrivateOnly: true,
		}, lh, rh))
		return dp
	}

	buildPkt := func(t *testing.T, dstIA addr.IA, macFactory func() hash.Hash) *router.Packet {
		t.Helper()
		info := path.InfoField{SegID: 0x111, ConsDir: true, Timestamp: util.TimeToSecs(now)}
		hops := []path.HopField{
			{ConsIngress: 41, ConsEgress: 40, ExpTime: hopFieldDefaultExpTime},
			{ConsIngress: 1, ConsEgress: 0, ExpTime: hopFieldDefaultExpTime},
		}
		hops[1].Mac = path.MAC(macFactory(), info, hops[1], nil)

		spkt, _ := prepBaseMsg(now)
		spkt.DstIA = dstIA
		require.NoError(t, spkt.SetDstAddr(addr.MustParseHost("10.0.100.100")))
		dpath := &scion.Decoded{
			Base: scion.Base{
				PathMeta: scion.MetaHdr{CurrHF: 1, SegLen: [3]uint8{2, 0, 0}},
				NumINF:   1,
				NumHops:  2,
			},
			InfoFields: []path.InfoField{info},
			HopFields:  hops,
		}
		return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, 1, 0)
	}

	// Public-ISD traffic arrives on the shared private-only interface
	// isPrivateMembershipISD(1) = false → allowOnInterface returns false → dropped
	t.Run("public service blocked on shared private-only interface", func(t *testing.T) {
		t.Parallel()

		dp := newDP()
		pkt := buildPkt(t, addr.MustParseIA("1-ff00:0:320"), publicMacFactory)
		require.Equal(t, router.PDiscard, dp.ProcessPkt(pkt))
	})

	// Private-ISD traffic arrives on the shared private-only interface
	// isPrivateMembershipISD(25) = true, AllowedPriv empty → passes; MAC matches
	t.Run("private service reachable via shared private-only interface", func(t *testing.T) {
		t.Parallel()

		dp := newDP()
		pkt := buildPkt(t, addr.MustParseIA("25-ff00:0:110"), privateMacFactory)
		require.NotEqual(t, router.PSlowPath, dp.ProcessPkt(pkt))
	})
}

// TestMembershipSegmentStitchingIsolation verifies that stitching a public path
// segment (PS1, ISD 1) with a private path segment (PS2, ISD 25) — as a SCION
// daemon would do when building a path from control-service segments — cannot
// produce a packet that a private-ISD router accepts.
func TestMembershipSegmentStitchingIsolation(t *testing.T) {
	now := time.Now()

	const (
		privateISD             = addr.ISD(25)
		hopFieldDefaultExpTime = 63
	)
	// 3 ASes, each with its own independent 16-byte base forwarding key.
	// The crossover AS (1-ff00:0:110 / 25-ff00:0:110) is the router under test.
	key320 := []byte("key_320_________") // 1-ff00:0:320 (public child)
	key110 := []byte("key_110_________") // 1-ff00:0:110 / 25-ff00:0:110  (core, crossover)
	key100 := []byte("key_100_________") // 25-ff00:0:100  (private core)

	kd110, err := scrypto.NewMembershipKeyDerivation(key110)
	require.NoError(t, err)

	// newDP creates the dual-membership crossover router using key110.
	newDP := func() *router.DataPlane {
		dp := router.NewDP(
			[]uint16{1},
			nil,
			nil,
			map[uint16]netip.AddrPort{},
			addr.MustParseIA("1-ff00:0:110"),
			nil,
			key110,
		)
		require.NoError(t, dp.AddLocalIA(addr.MustParseIA("25-ff00:0:110")))
		require.NoError(t, dp.SetMembershipKeys(kd110, []addr.ISD{privateISD}))
		return dp
	}

	mac320, err := scrypto.HFMacFactory(key320)
	require.NoError(t, err)
	mac110std, err := scrypto.HFMacFactory(key110) // crossover AS, standard (PS1)
	require.NoError(t, err)
	mac110priv, err := kd110.MACFactory(privateISD) // crossover AS, ISD-25 derived (PS2)
	require.NoError(t, err)
	kd100, err := scrypto.NewMembershipKeyDerivation(key100)
	require.NoError(t, err)
	mac100, err := kd100.MACFactory(privateISD)
	require.NoError(t, err)

	// PS1: public up-segment (ISD 1)
	// 1-ff00:0:320 ──if12──► 1-ff00:0:110
	ps1Info := path.InfoField{SegID: 0x111, ConsDir: true, Timestamp: util.TimeToSecs(now)}
	ps1HF0 := path.HopField{ConsIngress: 11, ConsEgress: 12, ExpTime: hopFieldDefaultExpTime}
	ps1HF1 := path.HopField{ConsIngress: 1, ConsEgress: 0, ExpTime: hopFieldDefaultExpTime}
	ps1HF0.Mac = path.MAC(mac320(), ps1Info, ps1HF0, nil)
	ps1HF1.Mac = path.MAC(mac110std(), ps1Info, ps1HF1, nil)
	ps1Hops := []path.HopField{ps1HF0, ps1HF1}

	ps2Info := path.InfoField{SegID: 0x222, ConsDir: true, Timestamp: util.TimeToSecs(now)}

	// PS2 used in the stitched attack path: 25-ff00:0:110 ──if21──► 25-ff00:0:100
	// These hops are never the current hop in the attack test (the MAC check fails
	// at HF[1] in PS1 before the path ever advances to PS2), so their MACs are zero.
	ps2FwdHops := []path.HopField{
		{ConsIngress: 0, ConsEgress: 21, ExpTime: hopFieldDefaultExpTime}, // 25-ff00:0:110
		{ConsIngress: 22, ConsEgress: 0, ExpTime: hopFieldDefaultExpTime}, // 25-ff00:0:100
	}

	// PS2 used in the acceptance test: 25-ff00:0:100 ──if21──► 25-ff00:0:110
	// A private packet arriving at the crossover's private face for local delivery.
	ps2RevHF0 := path.HopField{ConsIngress: 0, ConsEgress: 21, ExpTime: hopFieldDefaultExpTime}
	ps2RevHF1 := path.HopField{ConsIngress: 1, ConsEgress: 0, ExpTime: hopFieldDefaultExpTime}
	ps2RevHF0.Mac = path.MAC(mac100(), ps2Info, ps2RevHF0, nil)
	ps2RevHF1.Mac = path.MAC(mac110priv(), ps2Info, ps2RevHF1, nil)
	ps2RevHops := []path.HopField{ps2RevHF0, ps2RevHF1}

	// stitchedPath is the full attack path:
	//   1-ff00:0:320 ──PS1──► 1-ff00:0:110 ──PS2──► 25-ff00:0:100
	// SegLen=[2,2,0]: two hops per segment, four total.
	// DstIA = 25-ff00:0:100 (private destination, not local to the crossover router).
	stitchedPath := func(currHF, currINF uint8) *scion.Decoded {
		hops := make([]path.HopField, 0, len(ps1Hops)+len(ps2FwdHops))
		hops = append(hops, ps1Hops...)
		hops = append(hops, ps2FwdHops...)
		return &scion.Decoded{
			Base: scion.Base{
				PathMeta: scion.MetaHdr{
					CurrHF:  currHF,
					CurrINF: currINF,
					SegLen:  [3]uint8{2, 2, 0},
				},
				NumINF:  2,
				NumHops: 4,
			},
			InfoFields: []path.InfoField{ps1Info, ps2Info},
			HopFields:  hops,
		}
	}

	buildPkt := func(t *testing.T, dpath *scion.Decoded, dstIA, srcIA addr.IA) *router.Packet {
		t.Helper()
		spkt, _ := prepBaseMsg(now)
		spkt.DstIA = dstIA
		spkt.SrcIA = srcIA
		require.NoError(t, spkt.SetDstAddr(addr.MustParseHost("10.0.100.100")))
		return router.NewPacket(toBytes(t, spkt, dpath), nil, nil, 1, 0)
	}

	// Stitching attack: attacker combines PS1 and PS2 into one path, setting DstIA
	// into the private ISD. The router is at the PS1 terminal (CurrHF=1, CurrINF=0,
	// which is also the entry point of AS 110). getMACFactory(DstIA.ISD()==25) returns the
	// ISD-25 derived key. That key cannot verify HF[1], which AS 1-ff00:0:110 signed
	// with its own public-ISD forwarding key → MAC failure
	t.Run("rejects stitched path: PS1 hop signed with AS own key, DstIA in private ISD", func(t *testing.T) {
		t.Parallel()

		dp := newDP()
		pkt := buildPkt(t, stitchedPath(1, 0),
			addr.MustParseIA("25-ff00:0:100"), addr.MustParseIA("1-ff00:0:320"))
		require.Equal(t, router.PSlowPath, dp.ProcessPkt(pkt))
	})

	// Legitimate private path: a plain PS2 arriving at AS 110's private face.
	// No PS1 involved — this is an independent packet already inside ISD 25.
	// AS 100 signs HF[0], AS 110 signs HF[1] with its ISD-25 derived key.
	// getMACFactory(25) returns that same key → MAC match → local delivery
	t.Run("accepts PS2-only path signed with ISD-25 key", func(t *testing.T) {
		t.Parallel()

		ps2Only := &scion.Decoded{
			Base: scion.Base{
				PathMeta: scion.MetaHdr{CurrHF: 1, SegLen: [3]uint8{2, 0, 0}},
				NumINF:   1,
				NumHops:  2,
			},
			InfoFields: []path.InfoField{ps2Info},
			HopFields:  ps2RevHops,
		}

		dp := newDP()
		pkt := buildPkt(t, ps2Only,
			addr.MustParseIA("25-ff00:0:110"), addr.MustParseIA("2-ff00:0:222"))
		require.NotEqual(t, router.PSlowPath, dp.ProcessPkt(pkt))
	})
}

func assertPktEqual(t *testing.T, a, b *router.Packet) {
	// router.Packet.RemoteAddr is declared as unsafe.Pointer, so it can only be compared
	// by address. That isn't what we want. We want the actual addresses compared. We know that
	// those addresses are net.UDPAddress because we put them there. So, compare them separately.
	assert.Equal(t, (*net.UDPAddr)(a.RemoteAddr), (*net.UDPAddr)(b.RemoteAddr))
	a.RemoteAddr = nil
	b.RemoteAddr = nil
	assert.Equal(t, a, b)
}

func toBytes(t *testing.T, spkt *slayers.SCION, dpath path.Path) []byte {
	t.Helper()
	spkt.Path = dpath
	buffer := gopacket.NewSerializeBuffer()
	scionudpLayer := &slayers.UDP{}
	scionudpLayer.SrcPort = uint16(srcUDPPort)
	scionudpLayer.DstPort = uint16(dstUDPPort)
	scionudpLayer.SetNetworkLayerForChecksum(spkt)
	payload := []byte("actualpayloadbytes")
	err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true},
		spkt, scionudpLayer, gopacket.Payload(payload))
	require.NoError(t, err)
	return buffer.Bytes()
}

func prepBaseMsg(now time.Time) (*slayers.SCION, *scion.Decoded) {
	spkt := &slayers.SCION{
		Version:      0,
		TrafficClass: 0xb8,
		FlowID:       0xdead,
		NextHdr:      slayers.L4UDP,
		PathType:     scion.PathType,
		DstIA:        addr.MustParseIA("4-ff00:0:411"),
		SrcIA:        addr.MustParseIA("2-ff00:0:222"),
		Path:         &scion.Raw{},
		PayloadLen:   26, // scionudpLayer + len("actualpayloadbytes")
	}

	dpath := &scion.Decoded{
		Base: scion.Base{
			PathMeta: scion.MetaHdr{
				CurrHF: 1,
				SegLen: [3]uint8{3, 0, 0},
			},
			NumINF:  1,
			NumHops: 3,
		},
		InfoFields: []path.InfoField{
			{SegID: 0x111, ConsDir: true, Timestamp: util.TimeToSecs(now)},
		},

		HopFields: []path.HopField{},
	}
	return spkt, dpath
}

func prepEpicMsg(t *testing.T, afterProcessing bool, key []byte,
	epicTS uint32, now time.Time,
) (*slayers.SCION, *epic.Path, *scion.Decoded) {
	spkt, dpath := prepBaseMsg(now)
	spkt.PathType = epic.PathType

	spkt.DstIA = addr.MustParseIA("1-ff00:0:110")
	dpath.HopFields = []path.HopField{
		{ConsIngress: 41, ConsEgress: 40},
		{ConsIngress: 31, ConsEgress: 30},
		{ConsIngress: 0o1, ConsEgress: 0},
	}
	dpath.Base.PathMeta.CurrHF = 2
	dpath.Base.PathMeta.CurrINF = 0

	pktID := epic.PktID{
		Timestamp: epicTS,
		Counter:   libepic.PktCounterFromCore(1, 2),
	}

	epicpath := &epic.Path{
		PktID: pktID,
		PHVF:  make([]byte, 4),
		LHVF:  make([]byte, 4),
	}
	require.NoError(t, spkt.SetSrcAddr(addr.MustParseHost("10.0.200.200")))

	spkt.Path = epicpath

	return spkt, epicpath, dpath
}

func prepareEpicCrypto(t *testing.T, spkt *slayers.SCION,
	epicpath *epic.Path, dpath *scion.Decoded, key []byte,
) {
	// Calculate SCION MAC
	dpath.HopFields[2].Mac = computeMAC(t, key, dpath.InfoFields[0], dpath.HopFields[2])
	scionPath, err := dpath.ToRaw()
	require.NoError(t, err)
	epicpath.ScionPath = scionPath

	// Generate EPIC authenticator
	authLast := computeFullMAC(t, key, dpath.InfoFields[0], dpath.HopFields[2])

	// Calculate PHVF and LHVF
	macLast, err := libepic.CalcMac(authLast, epicpath.PktID,
		spkt, dpath.InfoFields[0].Timestamp, nil)
	require.NoError(t, err)
	copy(epicpath.LHVF, macLast)
}

func toIP(
	t *testing.T,
	spkt *slayers.SCION,
	path path.Path,
	afterProcessing bool,
	ingress, egress uint16,
) *router.Packet {
	// Encapsulate in IPv4
	var dstAddr *net.UDPAddr
	dst := addr.MustParseHost("10.0.100.100")
	require.NoError(t, spkt.SetDstAddr(dst))
	if afterProcessing {
		dstAddr = &net.UDPAddr{IP: dst.IP().AsSlice(), Port: dstUDPPort}
	} else {
		egress = 0
	}
	return router.NewPacket(toBytes(t, spkt, path), nil, dstAddr, ingress, egress)
}

func computeMAC(t *testing.T, key []byte, info path.InfoField, hf path.HopField) [path.MacLen]byte {
	mac, err := scrypto.InitMac(key)
	require.NoError(t, err)
	return path.MAC(mac, info, hf, nil)
}

func computeFullMAC(t *testing.T, key []byte, info path.InfoField, hf path.HopField) []byte {
	mac, err := scrypto.InitMac(key)
	require.NoError(t, err)
	return path.FullMAC(mac, info, hf, nil)
}

func bfd() control.BFD {
	return control.BFD{
		Disable:               ptr.To(false),
		DetectMult:            3,
		DesiredMinTxInterval:  1 * time.Millisecond,
		RequiredMinRxInterval: 25 * time.Millisecond,
	}
}
