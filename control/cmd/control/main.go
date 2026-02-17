// Copyright 2020 Anapaya Systems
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

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"hash"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
	promgrpc "github.com/grpc-ecosystem/go-grpc-prometheus"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"

	cs "github.com/scionproto/scion/control"
	"github.com/scionproto/scion/control/beacon"
	"github.com/scionproto/scion/control/beaconing"
	beaconingconnect "github.com/scionproto/scion/control/beaconing/connect"
	beaconinggrpc "github.com/scionproto/scion/control/beaconing/grpc"
	beaconinghappy "github.com/scionproto/scion/control/beaconing/happy"
	"github.com/scionproto/scion/control/config"
	"github.com/scionproto/scion/control/drkey"
	drkeyconnect "github.com/scionproto/scion/control/drkey/connect"
	drkeygrpc "github.com/scionproto/scion/control/drkey/grpc"
	drkeyhappy "github.com/scionproto/scion/control/drkey/happy"
	"github.com/scionproto/scion/control/ifstate"
	api "github.com/scionproto/scion/control/mgmtapi"
	"github.com/scionproto/scion/control/onehop"
	"github.com/scionproto/scion/control/segreg"
	segregconnect "github.com/scionproto/scion/control/segreg/connect"
	segreggrpc "github.com/scionproto/scion/control/segreg/grpc"
	"github.com/scionproto/scion/control/segreq"
	segreqconnect "github.com/scionproto/scion/control/segreq/connect"
	segreqgrpc "github.com/scionproto/scion/control/segreq/grpc"
	cstrust "github.com/scionproto/scion/control/trust"
	cstrustconnect "github.com/scionproto/scion/control/trust/connect"
	cstrustgrpc "github.com/scionproto/scion/control/trust/grpc"
	"github.com/scionproto/scion/pkg/addr"
	libconnect "github.com/scionproto/scion/pkg/connect"
	"github.com/scionproto/scion/pkg/connect/happy"
	libdrkey "github.com/scionproto/scion/pkg/drkey"
	"github.com/scionproto/scion/pkg/experimental/hiddenpath"
	libgrpc "github.com/scionproto/scion/pkg/grpc"
	"github.com/scionproto/scion/pkg/log"
	libmetrics "github.com/scionproto/scion/pkg/metrics/v2"
	"github.com/scionproto/scion/pkg/private/prom"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	cpconnect "github.com/scionproto/scion/pkg/proto/control_plane/v1/control_planeconnect"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	dpb "github.com/scionproto/scion/pkg/proto/discovery"
	dconnect "github.com/scionproto/scion/pkg/proto/discovery/v1/discoveryconnect"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
	discoveryext "github.com/scionproto/scion/pkg/segment/extensions/discovery"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/addrutil"
	"github.com/scionproto/scion/pkg/snet/squic"
	"github.com/scionproto/scion/private/app"
	infraenv "github.com/scionproto/scion/private/app/appnet"
	"github.com/scionproto/scion/private/app/command"
	"github.com/scionproto/scion/private/app/launcher"
	caapi "github.com/scionproto/scion/private/ca/api"
	caconfig "github.com/scionproto/scion/private/ca/config"
	"github.com/scionproto/scion/private/ca/renewal"
	renewalconnect "github.com/scionproto/scion/private/ca/renewal/connect"
	renewalgrpc "github.com/scionproto/scion/private/ca/renewal/grpc"
	"github.com/scionproto/scion/private/discovery"
	discoveryconnect "github.com/scionproto/scion/private/discovery/connect"
	"github.com/scionproto/scion/private/drkey/drkeyutil"
	"github.com/scionproto/scion/private/keyconf"
	cppkiapi "github.com/scionproto/scion/private/mgmtapi/cppki/api"
	"github.com/scionproto/scion/private/mgmtapi/jwtauth"
	segapi "github.com/scionproto/scion/private/mgmtapi/segments/api"
	"github.com/scionproto/scion/private/periodic"
	"github.com/scionproto/scion/private/segment/segfetcher"
	segfetcherconnect "github.com/scionproto/scion/private/segment/segfetcher/connect"
	segfetchergrpc "github.com/scionproto/scion/private/segment/segfetcher/grpc"
	segfetcherhappy "github.com/scionproto/scion/private/segment/segfetcher/happy"
	"github.com/scionproto/scion/private/segment/seghandler"
	infra "github.com/scionproto/scion/private/segment/verifier"
	"github.com/scionproto/scion/private/service"
	"github.com/scionproto/scion/private/storage"
	beaconstoragemetrics "github.com/scionproto/scion/private/storage/beacon/metrics"
	"github.com/scionproto/scion/private/storage/drkey/level1"
	"github.com/scionproto/scion/private/storage/drkey/secret"
	pathstoragemetrics "github.com/scionproto/scion/private/storage/path/metrics"
	truststoragefspersister "github.com/scionproto/scion/private/storage/trust/fspersister"
	truststoragemetrics "github.com/scionproto/scion/private/storage/trust/metrics"
	"github.com/scionproto/scion/private/topology"
	"github.com/scionproto/scion/private/trust"
	"github.com/scionproto/scion/private/trust/compat"
	trustconnect "github.com/scionproto/scion/private/trust/connect"
	trustgrpc "github.com/scionproto/scion/private/trust/grpc"
	trusthappy "github.com/scionproto/scion/private/trust/happy"
	trustmetrics "github.com/scionproto/scion/private/trust/metrics"
)

var (
	globalCfg config.Config
)

func main() {
	application := launcher.Application{
		ApplicationBase: launcher.ApplicationBase{
			TOMLConfig: &globalCfg,
			ShortName:  "SCION Control Service",
			// TODO(scrye): Deprecated additional sampler, remove once Anapaya/scion#5000 is in.
			Samplers: []func(command.Pather) *cobra.Command{newSamplePolicy},
			Main:     realMain,
		},
	}
	application.Run()
}

func realMain(ctx context.Context) error {
	trustMetrics := trustmetrics.New()
	metrics := cs.NewMetrics()
	topo, err := topology.NewLoader(topology.LoaderCfg{
		File:      globalCfg.General.Topology(),
		Reload:    app.SIGHUPChannel(ctx),
		Validator: &topology.ControlValidator{ID: globalCfg.General.ID},
		Metrics:   metrics.TopoLoader,
	})
	if err != nil {
		return serrors.Wrap("creating topology loader", err)
	}
	rpcClientConfig := happy.Config{
		NoPreferred: globalCfg.RPC.ConnectrpcClientDisabled,
		NoFallback:  globalCfg.RPC.GrpcClientDisabled,
	}
	g, errCtx := errgroup.WithContext(ctx)
	g.Go(func() error {
		defer log.HandlePanic()
		return topo.Run(errCtx)
	})
	intfs := ifstate.NewInterfaces(adaptInterfaceMap(topo.InterfaceInfoMap()), ifstate.Config{})
	g.Go(func() error {
		defer log.HandlePanic()
		sub := topo.Subscribe()
		defer sub.Close()
		for {
			select {
			case <-sub.Updates:
				intfs.Update(adaptInterfaceMap(topo.InterfaceInfoMap()))
			case <-errCtx.Done():
				return nil
			}
		}
	})

	closer, err := cs.InitTracer(globalCfg.Tracing, globalCfg.General.ID)
	if err != nil {
		return serrors.Wrap("initializing tracer", err)
	}
	defer closer.Close()

	revCache := storage.NewRevocationStorage()
	defer revCache.Close()
	pathDB, err := storage.NewPathStorage(globalCfg.PathDB, metrics.CleanerMetrics.PathStorage)
	if err != nil {
		return serrors.Wrap("initializing path storage", err)
	}
	pathDB = pathstoragemetrics.WrapDB(pathDB, pathstoragemetrics.Config{
		Driver: string(storage.BackendSqlite),
		QueriesTotal: func(driver, operation, result string) libmetrics.Counter {
			return metrics.PathDBQueriesTotal.With(prometheus.Labels{
				"driver":         driver,
				"operation":      operation,
				prom.LabelResult: result,
			})
		},
	})
	defer pathDB.Close()

	membershipKeyDerivation, err := cs.MembershipMACGenFactory(globalCfg.General.ConfigDir)
	if err != nil {
		return err
	}

	macGen, err := cs.MACGenFactory(globalCfg.General.ConfigDir)
	if err != nil {
		return err
	}

	trustDB, err := storage.NewTrustStorage(globalCfg.TrustDB)
	if err != nil {
		return serrors.Wrap("initializing trust storage", err)
	}
	defer trustDB.Close()
	trustDB = truststoragefspersister.WrapDB(
		trustDB,
		truststoragefspersister.Config{
			TRCDir: filepath.Join(globalCfg.General.ConfigDir, "certs"),
			Metrics: truststoragefspersister.Metrics{
				TRCFileWriteSuccesses: metrics.TrustTRCFileWritesTotal.With(prometheus.Labels{
					prom.LabelResult: truststoragefspersister.WriteSuccess,
				}),
				TRCFileWriteErrors: metrics.TrustTRCFileWritesTotal.With(prometheus.Labels{
					prom.LabelResult: truststoragefspersister.WriteError,
				}),
				TRCFileStatErrors: metrics.TrustTRCFileWritesTotal.With(prometheus.Labels{
					prom.LabelResult: truststoragefspersister.StatError,
				}),
			},
		},
	)
	trustDB = truststoragemetrics.WrapDB(trustDB, truststoragemetrics.Config{
		Driver: string(storage.BackendSqlite),
		QueriesTotal: func(driver, operation, result string) libmetrics.Counter {
			return metrics.TrustDBQueriesTotal.With(prometheus.Labels{
				"driver":         driver,
				"operation":      operation,
				prom.LabelResult: result,
			})
		},
	})
	if err := cs.LoadTrustMaterial(ctx, globalCfg.General.ConfigDir, trustDB); err != nil {
		return err
	}

	signerGenMetrics := cstrust.SignerGenMetrics{
		SignerLastGenerated: metrics.TrustEngineLastSignerGeneration,
		SignerExpiration:    metrics.TrustEngineSignerExpiration,
	}
	privateMemberships := topo.PrivateISDMemberships()
	type privateMembershipInfo struct {
		cfg topology.PrivateISDMembership
		ia  addr.IA
	}
	privateInfos := make([]privateMembershipInfo, 0, len(privateMemberships))
	var basePrivate *topology.PrivateISDMembership
	for _, pm := range privateMemberships {
		ia, err := addr.IAFrom(pm.ISD, topo.IA().AS())
		if err != nil {
			return serrors.Wrap("deriving private IA", err, "isd", pm.ISD, "as", topo.IA().AS())
		}
		if ia == topo.IA() {
			// Match the primary IA; remember it to configure the base membership as private.
			pmCopy := pm
			basePrivate = &pmCopy
			continue
		}
		privateInfos = append(privateInfos, privateMembershipInfo{cfg: pm, ia: ia})
	}

	// Get all tls loaders for the public and all the private isd memberships
	serverLoaders := make(map[addr.IA]cstrust.TLSCertificateLoader, len(privateInfos)+1)
	clientLoaders := make(map[addr.IA]cstrust.TLSCertificateLoader, len(privateInfos)+1)
	serverLoaders[topo.IA()] = cs.NewTLSCertificateLoader(
		topo.IA(), x509.ExtKeyUsageServerAuth, trustDB, globalCfg.General.ConfigDir,
		trustMetrics, signerGenMetrics,
	)
	clientLoaders[topo.IA()] = cs.NewTLSCertificateLoader(
		topo.IA(), x509.ExtKeyUsageClientAuth, trustDB, globalCfg.General.ConfigDir,
		trustMetrics, signerGenMetrics,
	)
	for _, info := range privateInfos {
		ia := info.ia
		serverLoaders[ia] = cs.NewTLSCertificateLoader(
			ia, x509.ExtKeyUsageServerAuth, trustDB, globalCfg.General.ConfigDir,
			trustMetrics, signerGenMetrics,
		)
		clientLoaders[ia] = cs.NewTLSCertificateLoader(
			ia, x509.ExtKeyUsageClientAuth, trustDB, globalCfg.General.ConfigDir,
			trustMetrics, signerGenMetrics,
		)
	}
	tlsLoaders := newIALoaders(topo.IA(), serverLoaders, clientLoaders)

	// FIXME: readability would be improved if we could be consistent with address
	// representations in NetworkConfig (string or cooked, chose one).
	nc := infraenv.NetworkConfig{
		IA:     topo.IA(),
		Public: topo.ControlServiceAddress(globalCfg.General.ID),
		QUIC: infraenv.QUIC{
			TLSVerifier: trust.NewTLSCryptoVerifier(trustDB),
			// use own wrapper here that looks at the IA and selects correct membership certificate
			// the IA is either found by looking at the sni value (server) or by looking at the context (client)
			GetCertificate:       tlsLoaders.GetCertificate,
			GetClientCertificate: tlsLoaders.GetClientCertificate,
		},
		SVCResolver: topo,
		SCMPHandler: snet.DefaultSCMPHandler{
			RevocationHandler: cs.RevocationHandler{RevCache: revCache},
			SCMPErrors:        metrics.SCMPErrors,
		},
		SCIONNetworkMetrics:    metrics.SCIONNetworkMetrics,
		SCIONPacketConnMetrics: metrics.SCIONPacketConnMetrics,
		MTU:                    topo.MTU(),
		Topology:               adaptTopology(topo),
	}
	beaconDB, err := storage.NewBeaconStorage(globalCfg.BeaconDB, topo.IA(),
		metrics.CleanerMetrics.BeaconStorage)
	if err != nil {
		return serrors.Wrap("initializing beacon storage", err)
	}
	defer beaconDB.Close()
	beaconDB = beaconstoragemetrics.WrapDB(beaconDB, beaconstoragemetrics.Config{
		Driver: string(storage.BackendSqlite),
		QueriesTotal: func(driver, operation, result string) libmetrics.Counter {
			return metrics.BeaconDBQueriesTotal.With(prometheus.Labels{
				"driver":         driver,
				"operation":      operation,
				prom.LabelResult: result,
			})
		},
	})

	corePolicies, err := cs.LoadCorePolicies(globalCfg.BS.Policies)
	if err != nil {
		return serrors.Wrap("loading core policies", err)
	}
	nonCorePolicies, err := cs.LoadNonCorePolicies(globalCfg.BS.Policies)
	if err != nil {
		return serrors.Wrap("loading non-core policies", err)
	}
	basePolicies := loadedPolicies{}
	if topo.Core() {
		basePolicies.CorePolicies = &corePolicies
	} else {
		basePolicies.NonCorePolicies = &nonCorePolicies
	}
	baseStore, baseAllowLoop, err := createBeaconStore(
		basePolicies,
		beaconDB,
		trust.FetchingProvider{
			DB:       trustDB,
			Recurser: trust.NeverRecurser{},
			Requests: trustMetrics.ProviderRequests,
			// XXX(roosd): Do not set fetcher or router because they are not
			// used and we rather panic if they are reached due to a implementation
			// bug.
		},
		topo.IA().ISD(),
	)
	if err != nil {
		return serrors.Wrap("initializing beacon store", err)
	}
	multiInserter := newMultiBeaconInserter(beaconDB, &corePolicies, &nonCorePolicies)

	baseEnv := membershipEnv{
		IA:           topo.IA(),
		Core:         topo.Core(),
		Store:        baseStore,
		AllowIsdLoop: baseAllowLoop,
		Policies:     basePolicies,
		IsPrivate:    false,
	}
	if basePrivate != nil {
		// Treat primary IA as private if it matches a private membership.
		baseEnv.IsPrivate = true
		baseEnv.PrivateISD = basePrivate.ISD
		baseEnv.CertIssuer = basePrivate.CertIssuer
		// Adjust core flag based on the private membership role.
		baseEnv.Core = basePrivate.Core
	}
	membershipEnvs := []membershipEnv{baseEnv}
	for _, info := range privateInfos {
		pm := info.cfg
		ia := info.ia
		pol := loadedPolicies{}
		if pm.Core {
			pol.CorePolicies = &corePolicies
		} else {
			pol.NonCorePolicies = &nonCorePolicies
		}
		//Create one Beacon Store per ISD membership
		store, allow, err := createBeaconStore(
			pol,
			beaconDB,
			trust.FetchingProvider{
				DB:       trustDB,
				Recurser: trust.NeverRecurser{},
			},
			ia.ISD(),
		)
		if err != nil {
			return serrors.Wrap("initializing private beacon store", err, "isd", pm.ISD)
		}
		membershipEnvs = append(membershipEnvs, membershipEnv{
			IA:           ia,
			Core:         pm.Core,
			Store:        store,
			AllowIsdLoop: allow,
			Policies:     pol,
			IsPrivate:    true,
			PrivateISD:   pm.ISD,
			CertIssuer:   pm.CertIssuer,
		})
	}

	membershipNetworks := make(map[addr.IA]*membershipNetwork, len(membershipEnvs))
	sharedCfg := nc
	sharedCfg.IA = topo.IA()
	sharedCfg.Topology.LocalIA = topo.IA()

	sharedStack, err := sharedCfg.QUICStack(ctx)
	if err != nil {
		return serrors.Wrap("initializing shared QUIC stack", err, "ia", topo.IA())
	}
	privateStacks := make(map[*infraenv.QUICStack]struct{})

	for i := range membershipEnvs {
		env := &membershipEnvs[i]
		memberCfg := nc
		memberCfg.IA = env.IA
		memberTopo := adaptTopology(topo)
		memberTopo.LocalIA = env.IA
		memberCfg.Topology = memberTopo

		// derive per-membership MAC generator for one-hop paths
		var membershipMACGen func() hash.Hash
		if env.PrivateISD == 0 {
			// use default MAC
			membershipMACGen = macGen
		} else {
			// use derived membership MAC
			var err error
			membershipMACGen, err = membershipKeyDerivation.MACFactory(env.PrivateISD)
			if err != nil {
				return serrors.Wrap("creating MAC generator for private ISD", err,
					"isd", env.PrivateISD, "membership_ia", env.IA)
			}
		}

		rewriter := &onehop.AddressRewriter{
			Rewriter: memberCfg.AddressRewriter(),
			MAC:      membershipMACGen(),
		}

		stack := sharedStack
		if env.IA != topo.IA() {
			stack, err = memberCfg.QUICClientStack(ctx)
			if err != nil {
				return serrors.Wrap("initializing membership QUIC stack", err, "ia", env.IA)
			}
			privateStacks[stack] = struct{}{}
		}

		grpcDialer := &libgrpc.QUICDialer{Rewriter: rewriter, Dialer: newSNIDialer(stack, env.IA)}

		connectTLS := func() *tls.Config {
			if sharedStack.InsecureDialer.TLSConfig == nil {
				return nil
			}
			cfg := sharedStack.InsecureDialer.TLSConfig.Clone()
			cfg.NextProtos = []string{"h3"}
			return cfg
		}()

		connectDialer := (&squic.EarlyDialerFactory{Transport: stack.InsecureDialer.Transport, TLSConfig: connectTLS, Rewriter: rewriter}).NewDialer

		registrar := &beaconinghappy.Registrar{
			Connect:   beaconingconnect.Registrar{Dialer: connectDialer},
			Grpc:      beaconinggrpc.Registrar{Dialer: grpcDialer},
			RpcConfig: rpcClientConfig,
		}

		membershipNetworks[env.IA] = &membershipNetwork{
			Env:           env,
			Config:        memberCfg,
			Stack:         stack,
			Rewriter:      rewriter,
			GRPCDialer:    grpcDialer,
			ConnectDialer: connectDialer,
			Registrar:     registrar,
		}
	}

	registrarRPCs := make(map[addr.IA]beaconing.RPC, len(membershipNetworks))
	for ia, network := range membershipNetworks {
		registrarRPCs[ia] = network.Registrar
	}
	multiRPC := multiRegistrar{
		defaultIA:  topo.IA(),
		registrars: registrarRPCs,
	}
	baseNetwork, ok := membershipNetworks[topo.IA()]
	if !ok {
		return serrors.New("missing network for local membership", "ia", topo.IA())
	}
	ctxSigner, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	signer := cs.NewSigner(ctxSigner, topo.IA(), trustDB, globalCfg.General.ConfigDir,
		trustMetrics, signerGenMetrics)
	for i := range membershipEnvs {
		env := &membershipEnvs[i]
		if env.IA == topo.IA() {
			env.Signer = signer
			continue
		}
		env.Signer = cs.NewSigner(ctxSigner, env.IA, trustDB, globalCfg.General.ConfigDir,
			trustMetrics, signerGenMetrics)
	}
	privateIAs := make([]addr.IA, 0, len(membershipEnvs))
	for _, env := range membershipEnvs {
		if env.IsPrivate {
			privateIAs = append(privateIAs, env.IA)
		}
	}

	trustengineCache := globalCfg.TrustEngine.Cache.New()
	cacheHits := trustMetrics.CacheHits
	inspector := trust.CachingInspector{
		Inspector: trust.DBInspector{
			DB: trustDB,
		},
		CacheHits:          cacheHits,
		MaxCacheExpiration: globalCfg.TrustEngine.Cache.Expiration.Duration,
		Cache:              trustengineCache,
	}
	// Base/public trust fetching provider (kept for compatibility).
	provider := trust.FetchingProvider{
		DB: trustDB,
		Fetcher: trusthappy.Fetcher{
			Connect: trustconnect.Fetcher{
				IA: topo.IA(),
				Dialer: wrapEarlyDialer((&squic.EarlyDialerFactory{
					Transport: baseNetwork.Stack.InsecureDialer.Transport,
					TLSConfig: libconnect.AdaptClientTLS(baseNetwork.Stack.InsecureDialer.TLSConfig),
					Rewriter:  baseNetwork.Rewriter,
				}).NewDialer),
			},
			Grpc: trustgrpc.Fetcher{
				IA:       topo.IA(),
				Dialer:   baseNetwork.GRPCDialer,
				Requests: trustMetrics.RPCFetches,
			},
			RpcConfig: rpcClientConfig,
		},
		Recurser: trust.ASLocalRecurser{IA: topo.IA()},
		Requests: trustMetrics.ProviderRequests,
		// XXX(roosd): cyclic dependency on router. It is set below.
	}

	// Build per-membership trust providers using that membership's dialers.
	trustProviders := make(map[addr.IA]trust.FetchingProvider, len(membershipEnvs))
	for _, env := range membershipEnvs {
		netw, ok := membershipNetworks[env.IA]
		if !ok {
			continue
		}
		trustProviders[env.IA] = trust.FetchingProvider{
			DB: trustDB,
			Fetcher: trusthappy.Fetcher{
				Connect: trustconnect.Fetcher{
					IA:     env.IA,
					Dialer: netw.ConnectDialer,
				},
				Grpc: trustgrpc.Fetcher{
					IA:       env.IA,
					Dialer:   netw.GRPCDialer,
					Requests: trustMetrics.RPCFetches,
				},
				RpcConfig: rpcClientConfig,
			},
			Recurser: trust.ASLocalRecurser{IA: env.IA},
			Requests: trustMetrics.ProviderRequests,
			// Router set below when available.
		}
	}

	// Build verifiers per-membership.
	verifiersByISD := make(map[addr.ISD]compat.Verifier)
	for _, env := range membershipEnvs {
		engine := trust.Provider(provider)
		if tp, ok := trustProviders[env.IA]; ok {
			engine = tp
		}
		v := compat.Verifier{
			Verifier: trust.Verifier{
				Engine:             engine,
				CacheHits:          cacheHits,
				MaxCacheExpiration: globalCfg.TrustEngine.Cache.Expiration.Duration,
				Cache:              trustengineCache,
				Verifications:      trustMetrics.VerifierSignatures,
			},
		}
		verifiersByISD[env.IA.ISD()] = v
	}
	// Base verifier used for default/public membership.
	verifier := verifiersByISD[topo.IA().ISD()]
	fetcherCfg := segreq.FetcherConfig{
		IA:            topo.IA(),
		MTU:           topo.MTU(),
		Core:          topo.Core(),
		NextHopper:    topo,
		PathDB:        pathDB,
		RevCache:      revCache,
		QueryInterval: globalCfg.PS.QueryInterval.Duration,
		RPC: &segfetcherhappy.Requester{
			Connect: &segfetcherconnect.Requester{
				Dialer: wrapEarlyDialer((&squic.EarlyDialerFactory{
					Transport: baseNetwork.Stack.InsecureDialer.Transport,
					TLSConfig: libconnect.AdaptClientTLS(baseNetwork.Stack.InsecureDialer.TLSConfig),
					Rewriter:  baseNetwork.Rewriter,
				}).NewDialer),
			},
			Grpc: &segfetchergrpc.Requester{
				Dialer: baseNetwork.GRPCDialer,
			},
			RpcConfig: rpcClientConfig,
		},
		Inspector: inspector,
		Verifier:  verifier,
		Metrics:   segfetcher.NewMetrics(),
	}
	provider.Router = trust.AuthRouter{
		ISD:    topo.IA().ISD(),
		DB:     trustDB,
		Router: segreq.NewRouter(fetcherCfg),
	}
	defaultFetcher := segreq.NewFetcher(fetcherCfg)
	coreChecker := segreq.CoreChecker{Inspector: inspector}
	forwardLookup := newMembershipLookuper(topo.IA())
	authLookup := newMembershipLookuper(topo.IA())
	hasCoreMembership := false

	//initialize special lookupers that adapt behavior depending on AS membership
	//use a fetcher with the membership networks we initialized before already for the segment registration
	for _, env := range membershipEnvs {
		network, ok := membershipNetworks[env.IA]
		if !ok {
			return serrors.New("missing network for membership", "ia", env.IA)
		}

		var (
			cfg               segreq.FetcherConfig
			membershipFetcher *segfetcher.Fetcher
		)
		if env.IA == topo.IA() {
			cfg = fetcherCfg
			membershipFetcher = defaultFetcher
		} else {
			cfg = segreq.FetcherConfig{
				IA:            env.IA,
				MTU:           topo.MTU(),
				Core:          env.Core,
				NextHopper:    topo,
				PathDB:        pathDB,
				RevCache:      revCache,
				QueryInterval: globalCfg.PS.QueryInterval.Duration,
				RPC: &segfetcherhappy.Requester{
					Connect: &segfetcherconnect.Requester{
						Dialer: network.ConnectDialer,
					},
					Grpc: &segfetchergrpc.Requester{
						Dialer: network.GRPCDialer,
					},
				},
				Inspector: inspector,
				Verifier:  verifiersByISD[env.IA.ISD()],
			}
			membershipFetcher = segreq.NewFetcher(cfg)
		}

		// Ensure per-membership trust providers use a router built with the membership cfg
		if tp, ok := trustProviders[env.IA]; ok {
			tp.Router = trust.AuthRouter{ISD: env.IA.ISD(), DB: trustDB, Router: segreq.NewRouter(cfg)}
			trustProviders[env.IA] = tp
		}

		forwardLookup.Add(env.IA, &segreq.ForwardingLookup{
			LocalIA:     env.IA,
			CoreChecker: coreChecker,
			Fetcher:     membershipFetcher,
			Expander: segreq.WildcardExpander{
				LocalIA:   env.IA,
				Core:      env.Core,
				Inspector: inspector,
				PathDB:    pathDB,
			},
		})
		if env.Core {
			hasCoreMembership = true
			authLookup.Add(env.IA, &segreq.AuthoritativeLookup{
				LocalIA:     env.IA,
				CoreChecker: coreChecker,
				PathDB:      pathDB,
			})
		}
	}

	quicServer := grpc.NewServer(
		grpc.Creds(libgrpc.PassThroughCredentials{}),
		libgrpc.UnaryServerInterceptor(),
		libgrpc.DefaultMaxConcurrentStreams(),
	)
	connectInter := http.NewServeMux()
	connectIntra := http.NewServeMux()

	// Register trust material related handlers.
	byISDProviders := make(map[addr.ISD]trust.Provider)
	for ia, tp := range trustProviders {
		byISDProviders[ia.ISD()] = tp
	}
	trustServer := &cstrustgrpc.MaterialServer{
		Provider: trustProviderSelector{def: provider, byISD: byISDProviders},
		IA:       topo.IA(),
		Requests: func(client, reqType, result string) libmetrics.Counter {
			return metrics.TrustEngineRequestsTotal.With(prometheus.Labels{
				"client":   client,
				"req_type": reqType,
				"result":   result,
			})
		},
	}
	cppb.RegisterTrustMaterialServiceServer(quicServer, trustServer)
	connectInter.Handle(cpconnect.NewTrustMaterialServiceHandler(cstrustconnect.MaterialServer{
		MaterialServer: trustServer,
	}))
	connectIntra.Handle(cpconnect.NewTrustMaterialServiceHandler(cstrustconnect.MaterialServer{
		MaterialServer: trustServer,
	}))

	// Handle beaconing.
	segmentCreationServer := &beaconinggrpc.SegmentCreationServer{
		Handler: &beaconing.Handler{
			LocalIA:            topo.IA(),
			AdditionalLocalIAs: privateIAs,
			Inserter:           multiInserter,
			Interfaces:         intfs,
			Verifier:           verifierSelector{def: verifier, byISD: verifiersByISD},
			BeaconsHandled: func(ingressInterface uint16, neighborIA addr.IA,
				result string) libmetrics.Counter {
				return metrics.BeaconingReceivedTotal.With(prometheus.Labels{
					"ingress_interface": strconv.Itoa(int(ingressInterface)),
					prom.LabelNeighIA:   neighborIA.String(),
					prom.LabelResult:    result,
				})
			},
		},
	}
	cppb.RegisterSegmentCreationServiceServer(quicServer, segmentCreationServer)
	connectInter.Handle(
		cpconnect.NewSegmentCreationServiceHandler(beaconingconnect.SegmentCreationServer{
			SegmentCreationServer: segmentCreationServer,
		}),
	)

	// Handle segment lookup
	authLookupServer := &segreqgrpc.LookupServer{
		Lookuper: authLookup,
		RevCache: revCache,
		Requests: func(segType string, dstISD addr.ISD, result string) libmetrics.Counter {
			return metrics.SegmentLookupRequestsTotal.With(prometheus.Labels{
				"dst_isd":        dstISD.String(),
				"seg_type":       segType,
				prom.LabelResult: result,
			})
		},
		SegmentsSent: func(segType string, dstISD addr.ISD) libmetrics.Counter {
			return metrics.SegmentLookupSegmentsSentTotal.With(prometheus.Labels{
				"dst_isd":  dstISD.String(),
				"seg_type": segType,
			})
		},
	}
	forwardingLookupServer := &segreqgrpc.LookupServer{
		Lookuper: forwardLookup,
		RevCache: revCache,
		Requests: func(segType string, dstISD addr.ISD, result string) libmetrics.Counter {
			return metrics.SegmentLookupRequestsTotal.With(prometheus.Labels{
				"dst_isd":        dstISD.String(),
				"seg_type":       segType,
				prom.LabelResult: result,
			})
		},
		SegmentsSent: func(segType string, dstISD addr.ISD) libmetrics.Counter {
			return metrics.SegmentLookupSegmentsSentTotal.With(prometheus.Labels{
				"dst_isd":  dstISD.String(),
				"seg_type": segType,
			})
		},
	}

	// Always register a forwarding lookup for AS internal requests.
	connectIntra.Handle(cpconnect.NewSegmentLookupServiceHandler(segreqconnect.LookupServer{
		LookupServer: forwardingLookupServer,
	}))
	// Handle segment lookup (authoritative) if core anywhere.
	if hasCoreMembership {
		cppb.RegisterSegmentLookupServiceServer(quicServer, authLookupServer)
		connectInter.Handle(cpconnect.NewSegmentLookupServiceHandler(segreqconnect.LookupServer{
			LookupServer: authLookupServer,
		}))
	}

	// Handle segment registration if core anywhere.
	if hasCoreMembership {
		registrationServer := &segreggrpc.RegistrationServer{
			LocalIA: topo.IA(),
			SegHandler: seghandler.Handler{
				Verifier: &seghandler.DefaultVerifier{Verifier: verifierSelector{def: verifier, byISD: verifiersByISD}},
				Storage:  &seghandler.DefaultStorage{PathDB: pathDB, RevCache: revCache},
			},
			Registrations: func(src, segType, result string) libmetrics.Counter {
				return metrics.SegmentRegistrationsTotal.With(prometheus.Labels{
					"src":            src,
					"seg_type":       segType,
					prom.LabelResult: result,
				})
			},
		}
		cppb.RegisterSegmentRegistrationServiceServer(quicServer, registrationServer)
		connectInter.Handle(cpconnect.NewSegmentRegistrationServiceHandler(
			segregconnect.RegistrationServer{RegistrationServer: registrationServer},
		))
	}

	var chainBuilder renewal.ChainBuilder
	var caClient *caapi.Client
	var caHealthCached *cachedCAHealth
	if globalCfg.CA.Mode != config.Disabled {
		regHandlers := metrics.RenewalRegisteredHandlers
		regHandlers.With(prometheus.Labels{"type": "legacy"}).Set(0)
		regHandlers.With(prometheus.Labels{"type": "in-process"}).Set(0)
		regHandlers.With(prometheus.Labels{"type": "delegating"}).Set(0)
		renewalServer := &renewalgrpc.RenewalServer{
			IA:        topo.IA(),
			CMSSigner: signer,
			Metrics: renewalgrpc.RenewalServerMetrics{
				Success: metrics.RenewalServerRequestsTotal.With(
					prometheus.Labels{prom.LabelResult: prom.Success},
				),
				BackendErrors: metrics.RenewalServerRequestsTotal.With(
					prometheus.Labels{prom.LabelResult: prom.StatusErr},
				),
			},
		}

		switch globalCfg.CA.Mode {
		case config.InProcess:
			regHandlers.With(prometheus.Labels{"type": "in-process"}).Set(1)
			cmsCtr := metrics.RenewalHandledRequestsTotal.MustCurryWith(
				prometheus.Labels{"type": "in-process"},
			)
			chainBuilder = cs.NewChainBuilder(
				cs.ChainBuilderConfig{
					IA:                   topo.IA(),
					DB:                   trustDB,
					MaxValidity:          globalCfg.CA.MaxASValidity.Duration,
					ConfigDir:            globalCfg.General.ConfigDir,
					Metrics:              metrics.RenewalMetrics,
					ForceECDSAWithSHA512: !globalCfg.Features.AppropriateDigest,
				},
			)

			renewalServer.CMSHandler = &renewalgrpc.CMS{
				IA:           topo.IA(),
				ChainBuilder: chainBuilder,
				Verifier: renewal.RequestVerifier{
					TRCFetcher: trustDB,
				},
				Metrics: renewalgrpc.CMSHandlerMetrics{
					Success:       cmsCtr.With(prometheus.Labels{prom.LabelResult: prom.Success}),
					DatabaseError: cmsCtr.With(prometheus.Labels{prom.LabelResult: prom.ErrDB}),
					InternalError: cmsCtr.With(
						prometheus.Labels{prom.LabelResult: prom.ErrInternal},
					),
					NotFoundError: cmsCtr.With(
						prometheus.Labels{prom.LabelResult: prom.ErrNotFound},
					),
					ParseError:  cmsCtr.With(prometheus.Labels{prom.LabelResult: prom.ErrParse}),
					VerifyError: cmsCtr.With(prometheus.Labels{prom.LabelResult: prom.ErrVerify}),
				},
			}
		case config.Delegating:
			regHandlers.With(prometheus.Labels{"type": "delegating"}).Set(1)
			delCtr := metrics.RenewalHandledRequestsTotal.MustCurryWith(
				prometheus.Labels{"type": "delegating"},
			)
			sharedSecret := caconfig.NewPEMSymmetricKey(globalCfg.CA.Service.SharedSecret)
			subject := globalCfg.General.ID
			if globalCfg.CA.Service.ClientID != "" {
				subject = globalCfg.CA.Service.ClientID
			}
			caClient = &caapi.Client{
				Server: globalCfg.CA.Service.Address,
				Client: jwtauth.NewHTTPClient(
					&jwtauth.JWTTokenSource{
						Subject:   subject,
						Generator: sharedSecret.Get,
						Lifetime:  globalCfg.CA.Service.Lifetime.Duration,
					},
				),
			}
			caHealthCached = &cachedCAHealth{status: api.Unavailable}
			updateCAHealthMetrics(metrics.CAHealth, api.Unavailable)
			renewalServer.CMSHandler = &renewalgrpc.DelegatingHandler{
				Client: caClient,
				Metrics: renewalgrpc.DelegatingHandlerMetrics{
					BadRequests: delCtr.With(prometheus.Labels{
						prom.LabelResult: prom.ErrInvalidReq,
					}),
					InternalError: delCtr.With(prometheus.Labels{
						prom.LabelResult: prom.ErrInternal,
					}),
					Unavailable: delCtr.With(prometheus.Labels{
						prom.LabelResult: prom.ErrUnavailable,
					}),
					Success: delCtr.With(prometheus.Labels{
						prom.LabelResult: prom.Success,
					}),
				},
			}
			// Periodically check the connection to the CA backend
			// SA1019: fix later (https://github.com/scionproto/scion/issues/4776).
			//nolint:staticcheck
			caHealthChecker := periodic.Start(
				periodic.Func{
					TaskName: "ca healthcheck",
					Task: func(ctx context.Context) {
						status, err := getCAHealth(ctx, caClient)
						if err != nil {
							log.Info("Failed to check the CA health status",
								"err", err,
								"server", caClient.Server,
							)
							updateCAHealthMetrics(metrics.CAHealth, api.Unavailable)
							caHealthCached.SetStatus(api.Unavailable)
							return
						}
						updateCAHealthMetrics(metrics.CAHealth, status)
						caHealthCached.SetStatus(status)
					},
				},
				30*time.Second,
				10*time.Second,
			)
			caHealthChecker.TriggerRun()
		default:
			return serrors.New("unsupported CA handler", "mode", globalCfg.CA.Mode)
		}

		cppb.RegisterChainRenewalServiceServer(quicServer, renewalServer)
		connectInter.Handle(cpconnect.NewChainRenewalServiceHandler(
			renewalconnect.RenewalServer{RenewalServer: renewalServer},
		))
		connectIntra.Handle(cpconnect.NewChainRenewalServiceHandler(renewalconnect.RenewalServer{
			RenewalServer: renewalServer,
		}))
	}

	// Frequently regenerate signers to catch problems, and update the metrics.
	//nolint:staticcheck // SA1019: fix later (https://github.com/scionproto/scion/issues/4776).
	periodic.Start(
		periodic.Func{
			TaskName: "signer generator",
			Task: func(ctx context.Context) {
				if _, err := signer.Sign(ctx, []byte{}); err != nil {
					log.Info("Failed signer health check", "err", err)
				}
				if chainBuilder.PolicyGen != nil {
					if _, err := chainBuilder.PolicyGen.Generate(ctx); err != nil {
						log.Info("Failed renewal signer health check", "err", err)
					}
				}
			},
		},
		10*time.Second,
		5*time.Second,
	)

	//nolint:staticcheck // SA1019: fix later (https://github.com/scionproto/scion/issues/4776).
	trcRunner := periodic.Start(
		periodic.Func{
			TaskName: "trc expiration updater",
			Task: func(ctx context.Context) {
				trc, err := provider.GetSignedTRC(ctx,
					cppki.TRCID{
						ISD:    topo.IA().ISD(),
						Serial: scrypto.LatestVer,
						Base:   scrypto.LatestVer,
					},
					trust.AllowInactive(),
				)
				if err != nil {
					log.Info("Cannot resolve TRC for local ISD", "err", err)
					return
				}
				libmetrics.GaugeSetTimestamp(
					metrics.TrustLatestTRCNotBefore, trc.TRC.Validity.NotBefore,
				)
				libmetrics.GaugeSetTimestamp(
					metrics.TrustLatestTRCNotAfter, trc.TRC.Validity.NotAfter,
				)
				metrics.TrustLatestTRCSerial.Set(float64(trc.TRC.ID.Serial))
			},
		},
		10*time.Second,
		5*time.Second,
	)
	trcRunner.TriggerRun()

	ds := discovery.Topology{
		Information: topo,
		Requests: func(reqType, result string) libmetrics.Counter {
			return metrics.DiscoveryRequestsTotal.With(prometheus.Labels{
				"req_type":       reqType,
				prom.LabelResult: result,
			})
		},
	}
	dpb.RegisterDiscoveryServiceServer(quicServer, ds)
	connectInter.Handle(
		dconnect.NewDiscoveryServiceHandler(discoveryconnect.Topology{Topology: ds}),
	)

	hpCfg := cs.HiddenPathConfigurator{
		LocalIA:           topo.IA(),
		Verifier:          verifier,
		Signer:            signer,
		PathDB:            pathDB,
		Dialer:            baseNetwork.GRPCDialer,
		FetcherConfig:     fetcherCfg,
		IntraASTCPServer:  connectIntra,
		InterASQUICServer: quicServer,
	}
	hpWriterCfg, err := hpCfg.Setup(globalCfg.PS.HiddenPathsCfg)
	if err != nil {
		return err
	}

	// DRKey feature
	var drkeyEngine *drkey.ServiceEngine
	var epochDuration time.Duration
	if globalCfg.DRKey.Enabled() {
		epochDuration = drkeyutil.LoadEpochDuration()
		log.Debug("DRKey debug info", "epoch duration", epochDuration.String())
		masterKey, err := loadMasterSecret(globalCfg.General.ConfigDir)
		if err != nil {
			return serrors.Wrap("loading master secret in DRKey", err)
		}
		svBackend, err := storage.NewDRKeySecretValueStorage(globalCfg.DRKey.SecretValueDB)
		if err != nil {
			return serrors.Wrap("initializing Secret Value DB", err)
		}
		svDB := &secret.Database{
			Backend: svBackend,
			Metrics: &secret.Metrics{
				QueriesTotal: func(op, label string) libmetrics.Counter {
					return metrics.DRKeySecretValueQueriesTotal.With(prometheus.Labels{
						"operation":      op,
						prom.LabelResult: label,
					})
				},
			},
		}
		defer svDB.Close()
		level1Backend, err := storage.NewDRKeyLevel1Storage(globalCfg.DRKey.Level1DB)
		if err != nil {
			return serrors.Wrap("initializing DRKey DB", err)
		}
		level1DB := &level1.Database{
			Backend: level1Backend,
			Metrics: &level1.Metrics{
				QueriesTotal: func(op, label string) libmetrics.Counter {
					return metrics.DRKeyLevel1QueriesTotal.With(prometheus.Labels{
						"operation":      op,
						prom.LabelResult: label,
					})
				},
			},
		}
		defer level1DB.Close()

		// Base/public DRKey fetcher (connect + gRPC) using public dialers.
		drkeyFetcher := drkeyhappy.Fetcher{
			Connect: &drkeyconnect.Fetcher{
				Dialer: wrapEarlyDialer((&squic.EarlyDialerFactory{
					Transport: baseNetwork.Stack.Dialer.Transport,
					TLSConfig: libconnect.AdaptClientTLS(baseNetwork.Stack.Dialer.TLSConfig),
					Rewriter:  nc.AddressRewriter(),
				}).NewDialer),
				Router:     segreq.NewRouter(fetcherCfg),
				MaxRetries: 20,
			},
			Grpc: &drkeygrpc.Fetcher{
				Dialer: &libgrpc.QUICDialer{
					Rewriter: nc.AddressRewriter(),
					Dialer:   wrapConnDialer(baseNetwork.Stack.Dialer, topo.IA()),
				},
				Router:     segreq.NewRouter(fetcherCfg),
				MaxRetries: 20,
			},
			RpcConfig: rpcClientConfig,
		}

		// Build per-membership DRKey fetchers using that membership's dialers
		drkeyByISD := make(map[addr.ISD]drkeyhappy.Fetcher, len(membershipEnvs))
		for _, env := range membershipEnvs {
			netw, ok := membershipNetworks[env.IA]
			if !ok {
				continue
			}
			drkeyByISD[env.IA.ISD()] = drkeyhappy.Fetcher{
				Connect: &drkeyconnect.Fetcher{
					Dialer:     netw.ConnectDialer,
					Router:     segreq.NewRouter(fetcherCfg),
					MaxRetries: 20,
				},
				Grpc: &drkeygrpc.Fetcher{
					Dialer:     netw.GRPCDialer,
					Router:     segreq.NewRouter(fetcherCfg),
					MaxRetries: 20,
				},
				RpcConfig: rpcClientConfig,
			}
		}
		selector := drkeyFetcherSelector{def: drkeyFetcher, byISD: drkeyByISD}
		prefetchKeeper, err := drkey.NewLevel1ARC(globalCfg.DRKey.PrefetchEntries)
		if err != nil {
			return err
		}
		drkeyEngine = &drkey.ServiceEngine{
			SecretBackend:  drkey.NewSecretValueBackend(svDB, masterKey.Key0, epochDuration),
			LocalIA:        topo.IA(),
			DB:             level1DB,
			Fetcher:        &selector,
			PrefetchKeeper: prefetchKeeper,
		}
		drkeyService := &drkeygrpc.Server{
			LocalIA:                   topo.IA(),
			ClientCertificateVerifier: nc.QUIC.TLSVerifier,
			Engine:                    drkeyEngine,
			AllowedSVHostProto:        globalCfg.DRKey.Delegation.ToAllowedSet(),
		}
		cppb.RegisterDRKeyInterServiceServer(quicServer, drkeyService)
		connectInter.Handle(cpconnect.NewDRKeyInterServiceHandler(drkeyconnect.Server{
			Server: drkeyService,
		}))
		connectIntra.Handle(cpconnect.NewDRKeyIntraServiceHandler(drkeyconnect.Server{
			Server: drkeyService,
		}))
		log.Info("DRKey is enabled")
	} else {
		log.Info("DRKey is DISABLED by configuration")
	}

	promgrpc.Register(quicServer)

	var cleanup app.Cleanup
	grpcConns := make(chan *quic.Conn)

	cleanup.Add(func() error {
		if err := sharedStack.Listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			return err
		}
		if err := sharedStack.Dialer.Transport.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			return err
		}
		return nil
	})
	for stack := range privateStacks {
		st := stack
		cleanup.Add(func() error {
			if st.Listener != nil {
				if err := st.Listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					return err
				}
			}
			if st.Dialer != nil && st.Dialer.Transport != nil {
				if err := st.Dialer.Transport.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					return err
				}
			}
			return nil
		})
	}

	g.Go(func() error {
		defer log.HandlePanic()
		for {
			conn, err := sharedStack.Listener.Accept(context.Background())
			if err == quic.ErrServerClosed {
				return http.ErrServerClosed
			}
			if err != nil {
				return err
			}
			go func() {
				defer log.HandlePanic()
				if conn.ConnectionState().TLS.NegotiatedProtocol != "h3" {
					log.Debug("Routing QUIC connection to gRPC",
						"alpn", conn.ConnectionState().TLS.NegotiatedProtocol,
						"remote", conn.RemoteAddr().String(),
					)
					grpcConns <- conn
					return
				}
				if !globalCfg.RPC.ConnectrpcServerDisabled {
					connectServer := http3.Server{
						Handler: libconnect.AttachPeer(connectInter),
					}
					if err := connectServer.ServeQUICConn(conn); err != nil {
						log.Debug("Error handling connectrpc connection", "err", err)
					}
				}
			}()
		}
	})

	if !globalCfg.RPC.GrpcServerDisabled {
		g.Go(func() error {
			defer log.HandlePanic()
			grpcListener := squic.NewConnListener(grpcConns, sharedStack.Listener.Addr())
			if err := quicServer.Serve(grpcListener); err != nil {
				return serrors.Wrap("serving gRPC/SCION API", err)
			}
			return nil
		})
		cleanup.Add(func() error { quicServer.GracefulStop(); return nil })
	}

	intraProtocols := new(http.Protocols)
	intraProtocols.SetHTTP1(true)
	intraProtocols.SetUnencryptedHTTP2(true)
	intraServer := http.Server{
		Handler:   libconnect.AttachPeer(connectIntra),
		Protocols: intraProtocols,
	}
	g.Go(func() error {
		defer log.HandlePanic()
		tcpListener, err := nc.TCPStack()
		if err != nil {
			return serrors.Wrap("initializing TCP stack", err)
		}
		if err := intraServer.Serve(tcpListener); err != nil {
			return serrors.Wrap("serving connect/TCP API", err)
		}
		return nil
	})
	//nolint:contextcheck // false positive.
	cleanup.Add(func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if err := intraServer.Shutdown(ctx); err != nil && ctx.Err() == nil {
			return err
		}
		return nil
	})

	if globalCfg.API.Addr != "" {
		r := chi.NewRouter()
		r.Use(cors.Handler(cors.Options{
			AllowedOrigins: []string{"*"},
		}))
		r.Get("/", api.ServeSpecInteractive)
		r.Get("/openapi.json", api.ServeSpecJSON)
		server := api.Server{
			SegmentsServer: segapi.Server{
				Segments: pathDB,
			},
			CPPKIServer: cppkiapi.Server{
				TrustDB: trustDB,
			},
			Beacons:  beaconDB,
			CA:       chainBuilder,
			Config:   service.NewConfigStatusPage(globalCfg).Handler,
			Info:     service.NewInfoStatusPage().Handler,
			LogLevel: service.NewLogLevelStatusPage().Handler,
			Signer:   signer,
			Topology: topo.HandleHTTP,
			Healther: &healther{
				Signer:   signer,
				TrustDB:  trustDB,
				ISD:      topo.IA().ISD(),
				CAHealth: caHealthCached,
			},
		}
		log.Info("Exposing API", "addr", globalCfg.API.Addr)
		s := http.Server{
			Addr:    globalCfg.API.Addr,
			Handler: api.HandlerFromMuxWithBaseURL(&server, r, "/api/v1"),
		}
		g.Go(func() error {
			defer log.HandlePanic()
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return serrors.Wrap("serving service management API", err)
			}
			return nil
		})
		cleanup.Add(s.Close)
	}
	err = cs.RegisterHTTPEndpoints(
		globalCfg.General.ID,
		&globalCfg,
		signer,
		chainBuilder,
		topo,
	)
	if err != nil {
		return err
	}

	staticInfo, err := beaconing.ParseStaticInfoCfg(globalCfg.General.StaticInfoConfig())
	if err != nil {
		log.Info("No static info file found. Static info settings disabled.", "err", err)
	}

	var internalErr func(segType string) libmetrics.Counter
	var registered func(
		startIA addr.IA, ingress uint16, segType string, result string,
	) libmetrics.Counter
	if metrics != nil && metrics.BeaconingRegistrarInternalErrorsTotal != nil {
		internalErr = func(segType string) libmetrics.Counter {
			return metrics.BeaconingRegistrarInternalErrorsTotal.With(prometheus.Labels{
				"seg_type": segType,
			})
		}
	}
	if metrics != nil && metrics.BeaconingRegisteredTotal != nil {
		registered = func(
			startIA addr.IA, ingress uint16, segType string, result string,
		) libmetrics.Counter {
			return metrics.BeaconingRegisteredTotal.With(prometheus.Labels{
				"start_isd_as":      startIA.String(),
				"ingress_interface": strconv.Itoa(int(ingress)),
				"seg_type":          segType,
				prom.LabelResult:    result,
			})
		}
	}

	pather := addrutil.Pather{
		NextHopper: topo,
	}
	// initialize the plugins
	localPlugin := &beaconing.LocalSegmentRegistrationPlugin{
		InternalErrors: internalErr,
		Registered:     registered,
		Store:          &seghandler.DefaultStorage{PathDB: pathDB},
	}
	remotePlugin := &beaconing.RemoteSegmentRegistrationPlugin{
		InternalErrors: internalErr,
		Registered:     registered,
		RPC:            multiRPC,
		Pather:         pather,
	}
	var hiddenPathPlugin *hiddenpath.HiddenSegmentRegistrationPlugin
	// Construct the hidden path plugin if the hidden path configuration exists.
	if hpWriterCfg != nil {
		hiddenPathPlugin = &hiddenpath.HiddenSegmentRegistrationPlugin{
			InternalErrors:     internalErr,
			Registered:         registered,
			Pather:             pather,
			RegistrationPolicy: hpWriterCfg.Policy,
			RPC:                hpWriterCfg.RPC,
			AddressResolver: hiddenpath.RegistrationResolver{
				Router:     hpWriterCfg.Router,
				Discoverer: hpWriterCfg.Discoverer,
			},
		}
	}
	ignorePlugin := &segreg.IgnoreSegmentRegistrationPlugin{}
	defaultPlugin := &DefaultSegmentRegistrationPlugin{
		LocalPlugin:  localPlugin,
		RemotePlugin: remotePlugin,
		HiddenPlugin: hiddenPathPlugin,
	}
	// plugins is a list of plugins that can be used to register segments.
	plugins := []segreg.SegmentRegistrationPlugin{
		localPlugin,
		remotePlugin,
		ignorePlugin,
		defaultPlugin,
	}
	if hiddenPathPlugin != nil {
		plugins = append(plugins, hiddenPathPlugin)
	}

	// Register the plugins so that they can be used everywhere.
	for _, plugin := range plugins {
		segreg.RegisterSegmentRegPlugin(plugin)
	}
	taskRunners := make([]*cs.Tasks, 0, len(membershipEnvs))
	// Do the following for each AS membership (public, private):
	// - Define originator and propagator filters
	// - Define a Tasks Config and execute tasks and plugins for each membership individually
	for idx := range membershipEnvs {
		env := membershipEnvs[idx]
		network := membershipNetworks[env.IA]
		propFilter := newPropagationFilter(env.Core, env.IsPrivate, env.PrivateISD)
		origFilter := newOriginationFilter(env.IsPrivate, env.PrivateISD)
		signerRef := env.Signer
		propFilterCopy := propFilter
		origFilterCopy := origFilter

		// derive per-membership MAC generator
		// for private ISDs, derives a unique key to prevent segment substitution
		var membershipMACGen func() hash.Hash
		if env.PrivateISD == 0 {
			membershipMACGen = macGen
		} else {
			var err error
			membershipMACGen, err = membershipKeyDerivation.MACFactory(env.PrivateISD)
			if err != nil {
				return serrors.Wrap("creating MAC generator for private ISD", err,
					"isd", env.PrivateISD, "membership_ia", env.IA)
			}
		}

		tc := cs.TasksConfig{
			IA:            env.IA,
			Core:          env.Core,
			MTU:           topo.MTU(),
			Public:        network.Config.Public,
			AllInterfaces: intfs,
			PropagationInterfaces: func() []*ifstate.Interface {
				return intfs.Filtered(propFilterCopy)
			},
			OriginationInterfaces: func() []*ifstate.Interface {
				return intfs.Filtered(origFilterCopy)
			},
			PrivateISD: env.PrivateISD,
			TrustDB:    trustDB,
			PathDB:     pathDB,
			RevCache:   revCache,
			BeaconSenderFactory: &beaconinghappy.BeaconSenderFactory{
				Connect: &beaconingconnect.BeaconSenderFactory{
					Dialer: network.ConnectDialer,
				},
				Grpc: &beaconinggrpc.BeaconSenderFactory{
					Dialer: network.GRPCDialer,
				},
				RpcConfig: rpcClientConfig,
			},
			SegmentRegister: network.Registrar,
			BeaconStore:     env.Store,
			SignerGen: beaconing.SignerGenFunc(func(ctx context.Context) ([]beaconing.Signer, error) {
				signers, err := signerRef.SignerGen.Generate(ctx)
				if err != nil {
					return nil, err
				}
				if len(signers) == 0 {
					return nil, nil
				}
				r := make([]beaconing.Signer, 0, len(signers))
				for _, s := range signers {
					r = append(r, s)
				}
				return r, nil
			}),
			Inspector:   inspector,
			Metrics:     metrics.TaskMetrics(),
			DRKeyEngine: drkeyEngine,
			MACGen:      membershipMACGen,
			NextHopper:  topo,
			StaticInfo:  func() *beaconing.StaticInfoCfg { return staticInfo },

			DiscoveryInfo: func() *discoveryext.Extension {
				cses := topo.ControlServiceAddresses()
				addrs := make([]netip.AddrPort, 0, len(cses))
				for _, cs := range cses {
					addrs = append(addrs, cs.AddrPort())
				}
				return &discoveryext.Extension{
					ControlServices:   addrs,
					DiscoveryServices: addrs,
				}
			},

			OriginationInterval:       globalCfg.BS.OriginationInterval.Duration,
			PropagationInterval:       globalCfg.BS.PropagationInterval.Duration,
			RegistrationInterval:      globalCfg.BS.RegistrationInterval.Duration,
			DRKeyEpochInterval:        epochDuration,
			HiddenPathRegistrationCfg: hpWriterCfg,
			AllowIsdLoop:              env.AllowIsdLoop,
			EPIC:                      globalCfg.BS.EPIC,
		}
		if err := tc.InitPlugins(beaconing.ContextWithLocalIA(errCtx, env.IA), env.Policies.RegistrationPolicies()); err != nil {
			return serrors.Wrap("initializing tasks plugins", err, "ia", env.IA)
		}
		task, err := cs.StartTasks(tc)
		if err != nil {
			return serrors.Wrap("starting periodic tasks", err, "ia", env.IA)
		}
		taskRunners = append(taskRunners, task)
	}
	defer killTasks(taskRunners)
	log.Info("Started periodic tasks", "memberships", len(taskRunners))

	g.Go(func() error {
		defer log.HandlePanic()
		return globalCfg.Metrics.ServePrometheus(errCtx)
	})

	g.Go(func() error {
		defer log.HandlePanic()
		<-errCtx.Done()
		return cleanup.Do()
	})

	return g.Wait()
}

// loadedPolicies is a struct that holds the loaded policies.
// It can either be core policies or non-core policies, but not both.
type loadedPolicies struct {
	CorePolicies    *beacon.CorePolicies
	NonCorePolicies *beacon.Policies
}

type membershipEnv struct {
	IA           addr.IA
	Core         bool
	Store        cs.Store
	AllowIsdLoop bool
	Policies     loadedPolicies
	IsPrivate    bool
	PrivateISD   addr.ISD
	Signer       cstrust.RenewingSigner
	CertIssuer   addr.IA
}

type membershipNetwork struct {
	Env           *membershipEnv
	Config        infraenv.NetworkConfig
	Stack         *infraenv.QUICStack
	Rewriter      *onehop.AddressRewriter
	GRPCDialer    *libgrpc.QUICDialer
	ConnectDialer libconnect.Dialer
	Registrar     *beaconinghappy.Registrar
}

type iaTLSLoaders struct {
	server    map[addr.IA]cstrust.TLSCertificateLoader
	client    map[addr.IA]cstrust.TLSCertificateLoader
	defaultIA addr.IA
}

func newIALoaders(
	defaultIA addr.IA,
	serverLoaders map[addr.IA]cstrust.TLSCertificateLoader,
	clientLoaders map[addr.IA]cstrust.TLSCertificateLoader,
) iaTLSLoaders {
	return iaTLSLoaders{
		server:    serverLoaders,
		client:    clientLoaders,
		defaultIA: defaultIA,
	}
}

func (l iaTLSLoaders) serverCertificate(ctx context.Context, ia addr.IA) (*tls.Certificate, error) {
	loader, ok := l.server[ia]
	if !ok {
		loader = l.server[l.defaultIA]
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return loader.Get(ctx)
}

func (l iaTLSLoaders) clientCertificate(ctx context.Context, ia addr.IA) (*tls.Certificate, error) {
	loader, ok := l.client[ia]
	if !ok {
		loader = l.client[l.defaultIA]
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return loader.Get(ctx)
}

// Server side cert selection happens with client-provided sni
func (l iaTLSLoaders) GetCertificate(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
	ia, ok := iaFromServerName(info)
	if !ok {
		ia = l.defaultIA
	}
	return l.serverCertificate(info.Context(), ia)
}

// Client side cert selection happens by reading the membership/ia out of the context where it has been written by the writer
func (l iaTLSLoaders) GetClientCertificate(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	ctx := info.Context()
	ia, ok := beaconing.LocalIAFromContext(ctx)
	if !ok {
		ia = l.defaultIA
	}
	return l.clientCertificate(ctx, ia)
}

func iaFromServerName(hello *tls.ClientHelloInfo) (addr.IA, bool) {
	if hello == nil || hello.ServerName == "" {
		return 0, false
	}
	parts := strings.Split(hello.ServerName, ",")
	if len(parts) == 0 {
		return 0, false
	}
	ia, err := addr.ParseIA(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, false
	}
	return ia, true
}

type membershipConnDialer struct {
	base libgrpc.ConnDialer
	ia   addr.IA
}

func (d membershipConnDialer) Dial(ctx context.Context, addr net.Addr) (net.Conn, error) {
	ctx = beaconing.ContextWithLocalIA(ctx, d.ia)
	return d.base.Dial(ctx, addr)
}

func wrapConnDialer(base libgrpc.ConnDialer, ia addr.IA) libgrpc.ConnDialer {
	return membershipConnDialer{base: base, ia: ia}
}

func wrapEarlyDialer(base libconnect.Dialer) libconnect.Dialer {
	return func(addr net.Addr, opts ...squic.EarlyDialerOption) squic.EarlyDialer {
		return base(addr, opts...)
	}
}

type multiRegistrar struct {
	defaultIA  addr.IA
	registrars map[addr.IA]beaconing.RPC
}

func (m multiRegistrar) RegisterSegment(
	ctx context.Context,
	meta seg.Meta,
	remote net.Addr,
) error {
	if ia, ok := beaconing.LocalIAFromContext(ctx); ok {
		if registrar, found := m.registrars[ia]; found {
			return registrar.RegisterSegment(ctx, meta, remote)
		}
	}
	registrar, ok := m.registrars[m.defaultIA]
	if !ok {
		return serrors.New("missing default registrar", "ia", m.defaultIA)
	}
	return registrar.RegisterSegment(beaconing.ContextWithLocalIA(ctx, m.defaultIA), meta, remote)
}

// new lookuper that satisfies interface and allows us to do lookups for matching IA or ISD (AS value could be zero)
// this lookuper can be used for both forward and auth lookup
type membershipLookuper struct {
	defaultIA addr.IA
	byIA      map[addr.IA]segreqgrpc.Lookuper
	byISD     map[addr.ISD]segreqgrpc.Lookuper
}

func newMembershipLookuper(defaultIA addr.IA) *membershipLookuper {
	return &membershipLookuper{
		defaultIA: defaultIA,
		byIA:      make(map[addr.IA]segreqgrpc.Lookuper),
		byISD:     make(map[addr.ISD]segreqgrpc.Lookuper),
	}
}

func (m *membershipLookuper) Add(local addr.IA, lookuper segreqgrpc.Lookuper) {
	if lookuper == nil {
		return
	}
	m.byIA[local] = lookuper
	if _, exists := m.byISD[local.ISD()]; !exists {
		m.byISD[local.ISD()] = lookuper
	}
}

func (m *membershipLookuper) LookupSegments(
	ctx context.Context,
	src, dst addr.IA,
) (segfetcher.Segments, error) {
	if lu := m.lookupByIA(src); lu != nil {
		return lu.LookupSegments(ctx, src, dst)
	}
	// if there is no exact IA match, fall back to ISD-based lookuper
	if lu := m.lookupByISD(src.ISD()); lu != nil {
		return lu.LookupSegments(ctx, src, dst)
	}
	if m.defaultIA != 0 {
		if lu := m.lookupByIA(m.defaultIA); lu != nil {
			return lu.LookupSegments(ctx, src, dst)
		}
	}
	return nil, serrors.JoinNoStack(segfetcher.ErrInvalidRequest, nil,
		"src", src, "dst", dst, "reason", "membership not served")
}

func (m *membershipLookuper) lookupByIA(local addr.IA) segreqgrpc.Lookuper {
	if lu, ok := m.byIA[local]; ok {
		return lu
	}
	return nil
}

func (m *membershipLookuper) lookupByISD(isd addr.ISD) segreqgrpc.Lookuper {
	if lu, ok := m.byISD[isd]; ok {
		return lu
	}
	return nil
}

type sniConnDialer struct {
	transport *quic.Transport
	baseTLS   *tls.Config
	ia        addr.IA
}

func (d sniConnDialer) Dial(ctx context.Context, address net.Addr) (net.Conn, error) {
	ctx = beaconing.ContextWithLocalIA(ctx, d.ia)
	var tlsCfg *tls.Config
	if d.baseTLS != nil {
		t := d.baseTLS.Clone()
		// Set SNI to the destination IA so the server selects the correct cert.
		switch v := address.(type) {
		case *snet.SVCAddr:
			t.ServerName = v.IA.String()
		case *snet.UDPAddr:
			t.ServerName = v.IA.String()
		default:
			t.ServerName = d.ia.String()
		}
		t.NextProtos = []string{"h3", "SCION"}
		tlsCfg = t
	}

	log.Debug("gRPC QUIC dialing target",
		"local_ia", d.ia,
		"target", address.String(),
		"alpn", "SCION",
	)

	dialer := squic.ConnDialer{
		Transport: d.transport,
		TLSConfig: tlsCfg,
	}

	return dialer.Dial(ctx, address)
}

// verifierSelector selects a segment verifier based on membership IA.
type verifierSelector struct {
	def           compat.Verifier
	byISD         map[addr.ISD]compat.Verifier
	boundIA       addr.IA
	boundServer   net.Addr
	boundValidity cppki.Validity
}

func (s verifierSelector) WithServer(server net.Addr) infra.Verifier {
	s.boundServer = server
	return s
}

func (s verifierSelector) WithIA(ia addr.IA) infra.Verifier {
	s.boundIA = ia
	return s
}

func (s verifierSelector) WithValidity(v cppki.Validity) infra.Verifier {
	s.boundValidity = v
	return s
}

func (s verifierSelector) Verify(ctx context.Context, signedMsg *cryptopb.SignedMessage,
	associatedData ...[]byte,
) (*signed.Message, error) {
	v := s.def
	// Prefer ISD explicitly bound via WithIA.
	if !s.boundIA.IsZero() {
		if pv, ok := s.byISD[s.boundIA.ISD()]; ok {
			v = pv
		}
	}
	var iv infra.Verifier = v
	if s.boundServer != nil {
		iv = iv.WithServer(s.boundServer)
	}
	if !s.boundIA.IsZero() {
		iv = iv.WithIA(s.boundIA)
	}
	if s.boundValidity.NotAfter != (time.Time{}) || s.boundValidity.NotBefore != (time.Time{}) {
		iv = iv.WithValidity(s.boundValidity)
	}
	return iv.Verify(ctx, signedMsg, associatedData...)
}

// trustProviderSelector selects a trust.Provider based on the ISD derived from the request (TRCID/ChainQuery)
type trustProviderSelector struct {
	def   trust.Provider
	byISD map[addr.ISD]trust.Provider
}

func (s trustProviderSelector) selectByISD(isd addr.ISD) (trust.Provider, bool) {
	if p, ok := s.byISD[isd]; ok {
		log.Debug("trust provider selector matched (isd)", "isd", isd)
		return p, true
	}
	return nil, false
}

func (s trustProviderSelector) NotifyTRC(ctx context.Context, id cppki.TRCID, opts ...trust.Option) error {
	if p, ok := s.selectByISD(id.ISD); ok {
		return p.NotifyTRC(ctx, id, opts...)
	}
	log.Debug("trust provider selector fallback (NotifyTRC)")
	return s.def.NotifyTRC(ctx, id, opts...)
}

func (s trustProviderSelector) GetChains(ctx context.Context, q trust.ChainQuery, opts ...trust.Option) ([][]*x509.Certificate, error) {
	// Prefer selecting by the ISD of the requested IA if ctx IA is missing.
	if !q.IA.IsWildcard() {
		if p, ok := s.selectByISD(q.IA.ISD()); ok {
			return p.GetChains(ctx, q, opts...)
		}
	}
	log.Debug("trust provider selector fallback (GetChains)")
	return s.def.GetChains(ctx, q, opts...)
}

func (s trustProviderSelector) GetSignedTRC(ctx context.Context, id cppki.TRCID, opts ...trust.Option) (cppki.SignedTRC, error) {
	if p, ok := s.selectByISD(id.ISD); ok {
		return p.GetSignedTRC(ctx, id, opts...)
	}
	log.Debug("trust provider selector fallback (GetSignedTRC)")
	return s.def.GetSignedTRC(ctx, id, opts...)
}

// drkeyFetcherSelector selects a DRKey fetcher based on the request metadata
type drkeyFetcherSelector struct {
	def   drkeyhappy.Fetcher
	byISD map[addr.ISD]drkeyhappy.Fetcher
}

func (s drkeyFetcherSelector) Level1(ctx context.Context, meta libdrkey.Level1Meta) (libdrkey.Level1Key, error) {
	// Choose fetcher by the membership for which we are acting
	if meta.DstIA != 0 {
		if sel, ok := s.byISD[meta.DstIA.ISD()]; ok {
			log.Debug("drkey fetcher selector matched (dst isd)", "isd", meta.DstIA.ISD())
			return sel.Level1(ctx, meta)
		}
	}
	log.Debug("drkey fetcher selector fallback (default)")
	return s.def.Level1(ctx, meta)
}

func newSNIDialer(stack *infraenv.QUICStack, ia addr.IA) libgrpc.ConnDialer {
	return sniConnDialer{
		transport: stack.InsecureDialer.Transport,
		baseTLS:   stack.InsecureDialer.TLSConfig,
		ia:        ia,
	}
}

// RegistrationPolicies returns the policies that are used for segment registration.
func (l loadedPolicies) RegistrationPolicies() []beacon.Policy {
	switch {
	case l.CorePolicies != nil:
		return []beacon.Policy{l.CorePolicies.CoreReg}
	case l.NonCorePolicies != nil:
		return []beacon.Policy{l.NonCorePolicies.UpReg, l.NonCorePolicies.DownReg}
	default:
		return nil
	}
}

func newPropagationFilter(isCore, isPrivate bool, privateISD addr.ISD) func(*ifstate.Interface) bool {
	return func(intf *ifstate.Interface) bool {
		topoInfo := intf.TopoInfo()
		if isPrivate && !interfaceSupportsPrivateISD(topoInfo, privateISD) {
			return false
		}
		if topoInfo.PrivateOnly && !isPrivate {
			return false
		}
		if topoInfo.PrivateOnly && !interfaceAllowedForPrivateISD(topoInfo, privateISD) {
			return false
		}
		if isCore {
			return topoInfo.LinkType == topology.Core
		}
		return topoInfo.LinkType == topology.Child
	}
}

func newOriginationFilter(isPrivate bool, privateISD addr.ISD) func(*ifstate.Interface) bool {
	return func(intf *ifstate.Interface) bool {
		topoInfo := intf.TopoInfo()
		if isPrivate && !interfaceSupportsPrivateISD(topoInfo, privateISD) {
			return false
		}
		if topoInfo.PrivateOnly && !isPrivate {
			return false
		}
		if topoInfo.PrivateOnly && !interfaceAllowedForPrivateISD(topoInfo, privateISD) {
			return false
		}
		return topoInfo.LinkType == topology.Core || topoInfo.LinkType == topology.Child
	}
}

func interfaceSupportsPrivateISD(info ifstate.InterfaceInfo, isd addr.ISD) bool {
	if isd == 0 {
		return true
	}
	for _, candidate := range info.PrivateISDs {
		if candidate == isd {
			return true
		}
	}
	return false
}

func interfaceAllowedForPrivateISD(info ifstate.InterfaceInfo, isd addr.ISD) bool {
	if isd == 0 {
		return false
	}
	if len(info.AllowedPrivate) == 0 {
		// all memberships are allowed, nothing specified
		return true
	}
	for _, a := range info.AllowedPrivate {
		if a == isd {
			return true
		}
	}
	return false
}

type multiBeaconInserter struct {
	db              beacon.DB
	corePolicies    *beacon.CorePolicies
	nonCorePolicies *beacon.Policies
}

func newMultiBeaconInserter(
	db beacon.DB,
	corePolicies *beacon.CorePolicies,
	nonCorePolicies *beacon.Policies,
) *multiBeaconInserter {
	return &multiBeaconInserter{
		db:              db,
		corePolicies:    corePolicies,
		nonCorePolicies: nonCorePolicies,
	}
}

// Prefilter needs to be changed. e.g. an AS is core in one ISD and non-core in another
// This is safe because later on we filter again on read, so we can apply both filters and add bits
func (m *multiBeaconInserter) PreFilter(b beacon.Beacon) error {
	allowed := false
	var errs []error
	if m.nonCorePolicies != nil {
		if err := m.nonCorePolicies.Filter(b); err != nil {
			errs = append(errs, err)
		} else {
			allowed = true
		}
	}
	if m.corePolicies != nil {
		if err := m.corePolicies.Filter(b); err != nil {
			errs = append(errs, err)
		} else {
			allowed = true
		}
	}
	if allowed {
		return nil
	}
	if len(errs) == 0 {
		return serrors.New("no beaconing policies configured")
	}
	return serrors.Wrap("beacon filtered by all policies", errs[0])
}

func (m *multiBeaconInserter) InsertBeacon(ctx context.Context, b beacon.Beacon) (beacon.InsertStats, error) {
	var usage beacon.Usage
	if m.nonCorePolicies != nil {
		usage |= m.nonCorePolicies.Usage(b)
	}
	if m.corePolicies != nil {
		usage |= m.corePolicies.Usage(b)
	}
	if usage.None() {
		return beacon.InsertStats{Filtered: 1}, nil
	}
	return m.db.InsertBeacon(ctx, b, usage)
}

func killTasks(tasks []*cs.Tasks) {
	for _, t := range tasks {
		if t != nil {
			t.Kill()
		}
	}
}

func createBeaconStore(
	policies loadedPolicies,
	db storage.BeaconDB,
	provider beacon.ChainProvider,
	membershipISD addr.ISD,
) (cs.Store, bool, error) {
	switch {
	case policies.CorePolicies != nil:
		policies := policies.CorePolicies
		selectionAlgo := beacon.NewChainsAvailableAlgo(provider, beacon.DefaultSelectionAlgorithm())
		store, err := beacon.NewCoreBeaconStore(*policies, db,
			beacon.WithSelectionAlgorithm(selectionAlgo),
			beacon.WithMembershipISD(membershipISD),
		)
		return store, *policies.Prop.Filter.AllowIsdLoop, err
	case policies.NonCorePolicies != nil:
		policies := policies.NonCorePolicies
		selectionAlgo := beacon.NewChainsAvailableAlgo(provider, beacon.DefaultSelectionAlgorithm())
		store, err := beacon.NewBeaconStore(*policies, db,
			beacon.WithSelectionAlgorithm(selectionAlgo),
			beacon.WithMembershipISD(membershipISD),
		)
		return store, *policies.Prop.Filter.AllowIsdLoop, err
	default:
		return nil, false, serrors.New("no policies loaded")
	}
}

func adaptInterfaceMap(in map[iface.ID]topology.IFInfo) map[uint16]ifstate.InterfaceInfo {
	converted := make(map[uint16]ifstate.InterfaceInfo, len(in))
	for id, info := range in {
		converted[uint16(id)] = ifstate.InterfaceInfo{
			ID:           uint16(info.ID),
			IA:           info.IA,
			LinkType:     info.LinkType,
			InternalAddr: info.InternalAddr,
			RemoteID:     uint16(info.RemoteIfID),
			MTU:          uint16(info.MTU),
			PrivateISDs:  append([]addr.ISD(nil), info.PrivateISDs...),
			PrivateIAs:   buildPrivateIAs(info),
			PrivateOnly:  info.PrivateOnly,
			AllowedPrivate: append([]addr.ISD(nil),
				info.AllowedPriv...),
		}
	}
	return converted
}

func buildPrivateIAs(info topology.IFInfo) map[addr.ISD]addr.IA {
	if len(info.PrivateISDs) == 0 {
		return nil
	}
	privateIAs := make(map[addr.ISD]addr.IA, len(info.PrivateISDs))
	for _, isd := range info.PrivateISDs {
		ia, err := addr.IAFrom(isd, info.IA.AS())
		if err != nil {
			log.Debug("Skipping invalid private IA for interface", "isd", isd, "as", info.IA.AS(), "err", err)
			continue
		}
		privateIAs[isd] = ia
	}
	return privateIAs
}

type cachedCAHealth struct {
	status api.CAHealthStatus
	mtx    sync.Mutex
}

func (c *cachedCAHealth) SetStatus(status api.CAHealthStatus) {
	c.mtx.Lock()
	defer c.mtx.Unlock()

	c.status = status
}

func (c *cachedCAHealth) GetStatus() api.CAHealthStatus {
	c.mtx.Lock()
	defer c.mtx.Unlock()

	return c.status
}

type healther struct {
	Signer   cstrust.RenewingSigner
	TrustDB  storage.TrustDB
	ISD      addr.ISD
	CAHealth *cachedCAHealth
}

func (h *healther) GetSignerHealth(ctx context.Context) api.SignerHealthData {
	signers, err := h.Signer.SignerGen.Generate(ctx)
	if err != nil {
		return api.SignerHealthData{
			SignerMissing:       true,
			SignerMissingDetail: err.Error(),
		}
	}
	now := time.Now()
	signer, err := trust.LastExpiring(signers, cppki.Validity{
		NotBefore: now,
		NotAfter:  now,
	})
	if err != nil {
		return api.SignerHealthData{
			SignerMissing:       true,
			SignerMissingDetail: err.Error(),
		}
	}
	return api.SignerHealthData{
		Expiration: signer.Expiration,
		InGrace:    signer.InGrace,
	}
}

func (h *healther) GetTRCHealth(ctx context.Context) api.TRCHealthData {
	trc, err := h.TrustDB.SignedTRC(ctx, cppki.TRCID{ISD: h.ISD})
	if err != nil {
		return api.TRCHealthData{
			TRCNotFound:       true,
			TRCNotFoundDetail: err.Error(),
		}
	}
	if trc.IsZero() {
		return api.TRCHealthData{
			TRCNotFound: true,
		}
	}
	return api.TRCHealthData{
		TRCID: trc.TRC.ID,
	}
}

func (h *healther) GetCAHealth(ctx context.Context) (api.CAHealthStatus, bool) {
	if h.CAHealth != nil {
		return h.CAHealth.GetStatus(), true
	}
	return api.Unavailable, false
}

func adaptTopology(topo *topology.Loader) snet.Topology {
	start, end := topo.PortRange()
	return snet.Topology{
		LocalIA: topo.IA(),
		PortRange: snet.TopologyPortRange{
			Start: start,
			End:   end,
		},
		Interface: func(ifID uint16) (netip.AddrPort, bool) {
			a := topo.UnderlayNextHop(ifID)
			if a == nil {
				return netip.AddrPort{}, false
			}
			return a.AddrPort(), true
		},
	}
}

func getCAHealth(
	ctx context.Context,
	caClient *caapi.Client,
) (api.CAHealthStatus, error) {
	logger := log.FromCtx(ctx)
	rep, err := caClient.GetHealthcheck(ctx)
	if err != nil {
		logger.Info("Request to CA service failed", "err", err)
		return api.Unavailable, serrors.New(
			"querying CA service health status",
			"err", err,
		)
	}
	defer rep.Body.Close()
	if rep.StatusCode != http.StatusOK {
		return api.Unavailable, serrors.New(
			"Status code of response was not OK",
			"status code", rep.Status,
		)
	}
	var r caapi.HealthCheckStatus
	if err := json.NewDecoder(rep.Body).Decode(&r); err != nil {
		logger.Info("Error reading CA service response", "err", err)
		return api.Unavailable, serrors.New(
			"reading CA service response",
			"err", err,
		)
	}
	return api.CAHealthStatus(r.Status), nil
}

func updateCAHealthMetrics(caHealthGauge *prometheus.GaugeVec, caStatus api.CAHealthStatus) {
	potentialCAStatus := []string{
		"available",
		"unavailable",
		"starting",
		"stopping",
	}
	caHealthGauge.With(prometheus.Labels{"status": string(caStatus)}).Set(1)
	for _, status := range potentialCAStatus {
		if strings.ToLower(string(caStatus)) != status {
			caHealthGauge.With(prometheus.Labels{"status": status}).Set(0)
		}
	}
}

func loadMasterSecret(dir string) (keyconf.Master, error) {
	masterKey, err := keyconf.LoadMaster(filepath.Join(dir, "keys"))
	if err != nil {
		return keyconf.Master{}, serrors.Wrap("error getting master secret", err)
	}
	return masterKey, nil
}
