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

// failover-app is the test application of the path_failover acceptance test.
//
// In server mode, it echoes every packet back to its sender.
//
// In client mode, it sends a numbered packet to the server at a fixed
// interval using a failover.Conn. The path leaving the local AS through
// -primary-ifid is the preferred one, all paths that avoid that interface are
// backups. Each packet carries the first-hop interface of the path it was
// sent on, so the echo shows which path worked. While the client runs, the
// test stops the router behind the primary interface. The client succeeds if:
//
//  1. echoes were received over the primary path,
//  2. a revocation of the primary interface was received via SCMP, and
//  3. echoes were received over a backup path after that revocation.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	daemontypes "github.com/scionproto/scion/pkg/daemon/types"
	"github.com/scionproto/scion/pkg/private/ctrl/path_mgmt"
	"github.com/scionproto/scion/pkg/segment/iface"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/failover"
)

var (
	mode        = flag.String("mode", "", "client or server")
	daemonAddr  = flag.String("daemon", os.Getenv("SCION_DAEMON"), "SCION daemon address")
	localIP     = flag.String("local", os.Getenv("SCION_LOCAL_ADDR"), "local IP address")
	port        = flag.Int("port", 31000, "server: port to listen on")
	remote      = flag.String("remote", "", "client: server address, e.g. 1-ff00:0:112,[ip]:port")
	primaryIfID = flag.Uint64("primary-ifid", 1, "client: local interface of the primary path")
	duration    = flag.Duration("duration", 15*time.Second, "client: how long to send")
	interval    = flag.Duration("interval", 50*time.Millisecond, "client: send interval")
	pathWait    = flag.Duration("path-wait", 30*time.Second,
		"client: how long to wait for a primary and a backup path")
)

func main() {
	flag.Parse()
	var err error
	switch *mode {
	case "server":
		err = runServer()
	case "client":
		err = runClient()
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func setup(ctx context.Context) (daemon.Connector, snet.Topology, net.IP, error) {
	ip := net.ParseIP(*localIP)
	if ip == nil {
		return nil, snet.Topology{}, nil, fmt.Errorf("invalid local IP %q", *localIP)
	}
	sd, err := daemon.NewService(*daemonAddr).Connect(ctx)
	if err != nil {
		return nil, snet.Topology{}, nil, fmt.Errorf("connecting to daemon: %w", err)
	}
	topo, err := daemon.LoadTopology(ctx, sd)
	if err != nil {
		return nil, snet.Topology{}, nil, fmt.Errorf("loading topology: %w", err)
	}
	return sd, topo, ip, nil
}

func runServer() error {
	ctx := context.Background()
	sd, topo, ip, err := setup(ctx)
	if err != nil {
		return err
	}
	defer sd.Close()
	sn := &snet.SCIONNetwork{
		Topology:    topo,
		SCMPHandler: snet.SCMPPropagationStopper{Handler: snet.DefaultSCMPHandler{}},
	}
	conn, err := sn.Listen(ctx, "udp", &net.UDPAddr{IP: ip, Port: *port})
	if err != nil {
		return fmt.Errorf("listening: %w", err)
	}
	defer conn.Close()
	fmt.Println("server listening on", conn.LocalAddr())
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			fmt.Println("read error:", err)
			continue
		}
		if _, err := conn.WriteTo(buf[:n], from); err != nil {
			fmt.Println("write error:", err)
		}
	}
}

// revRecorder records revocations and forwards them to the daemon.
type revRecorder struct {
	next snet.RevocationHandler

	mu    sync.Mutex
	first map[snet.PathInterface]time.Time
}

func (r *revRecorder) Revoke(ctx context.Context, rev *path_mgmt.RevInfo) error {
	intf := snet.PathInterface{IA: rev.IA(), ID: rev.IfID}
	r.mu.Lock()
	if _, ok := r.first[intf]; !ok {
		r.first[intf] = time.Now()
		fmt.Printf("%s revocation received: %s#%d\n", ts(), rev.IA(), rev.IfID)
	}
	r.mu.Unlock()
	return r.next.Revoke(ctx, rev)
}

func (r *revRecorder) revokedAt(intf snet.PathInterface) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.first[intf]
	return t, ok
}

// stats counts echoes per first-hop interface of the path they were sent on.
type stats struct {
	mu   sync.Mutex
	sent map[iface.ID]int
	recv map[iface.ID]int
	// firstRecv is the time of the first echo per interface after since.
	firstRecv map[iface.ID]time.Time
}

func runClient() error {
	ctx := context.Background()
	sd, topo, ip, err := setup(ctx)
	if err != nil {
		return err
	}
	defer sd.Close()
	dst, err := snet.ParseUDPAddr(*remote)
	if err != nil {
		return fmt.Errorf("parsing remote: %w", err)
	}
	primaryIntf := snet.PathInterface{IA: topo.LocalIA, ID: iface.ID(*primaryIfID)}

	paths, err := waitForPaths(ctx, sd, topo.LocalIA, dst.IA, primaryIntf)
	if err != nil {
		return err
	}
	for i, p := range paths {
		fmt.Printf("path %d: %s\n", i, p)
	}

	revs := &revRecorder{
		next:  daemon.RevHandler{Connector: sd},
		first: make(map[snet.PathInterface]time.Time),
	}
	var selector failover.Selector
	selector.Next = revs

	sn := &snet.SCIONNetwork{
		Topology: topo,
		SCMPHandler: snet.SCMPPropagationStopper{
			Handler: snet.DefaultSCMPHandler{RevocationHandler: &selector},
		},
	}
	sconn, err := sn.Listen(ctx, "udp", &net.UDPAddr{IP: ip})
	if err != nil {
		return fmt.Errorf("listening: %w", err)
	}
	conn, rejected := selector.Attach(sconn, dst, paths)
	defer conn.Close()
	fmt.Println("client listening on", conn.LocalAddr())
	// The test needs both paths, so none of them should be rejected.
	if len(rejected) > 0 {
		for _, r := range rejected {
			fmt.Printf("rejected path %s: %v\n", r.Path, r.Reason)
		}
		return fmt.Errorf("%d of %d paths rejected", len(rejected), len(paths))
	}

	st := &stats{
		sent:      make(map[iface.ID]int),
		recv:      make(map[iface.ID]int),
		firstRecv: make(map[iface.ID]time.Time),
	}
	go readEchoes(conn, st, revs, primaryIntf)

	var seq uint64
	end := time.Now().Add(*duration)
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	var lastIfID iface.ID
	for time.Now().Before(end) {
		<-ticker.C
		seq++
		p, err := selector.Current()
		if err != nil {
			fmt.Printf("%s seq=%d no path: %v\n", ts(), seq, err)
			continue
		}
		ifID := firstHop(p)
		if ifID != lastIfID {
			fmt.Printf("%s seq=%d sending over path with first hop #%d\n", ts(), seq, ifID)
			lastIfID = ifID
		}
		st.mu.Lock()
		st.sent[ifID]++
		st.mu.Unlock()
		if _, err := conn.Write(fmt.Appendf(nil, "%d %d", seq, ifID)); err != nil {
			fmt.Printf("%s seq=%d write error: %v\n", ts(), seq, err)
		}
	}
	// Give in-flight echoes a moment to arrive.
	time.Sleep(500 * time.Millisecond)
	return evaluate(st, revs, primaryIntf)
}

// waitForPaths returns one path over the primary interface, followed by all
// paths that avoid it. It retries until both kinds are available.
func waitForPaths(
	ctx context.Context,
	sd daemon.Connector,
	src, dst addr.IA,
	primary snet.PathInterface,
) ([]snet.Path, error) {
	deadline := time.Now().Add(*pathWait)
	for {
		paths, err := sd.Paths(ctx, dst, src, daemontypes.PathReqFlags{Refresh: true})
		if err != nil {
			fmt.Println("path query failed:", err)
		}
		var primaries, backups []snet.Path
		for _, p := range paths {
			md := p.Metadata()
			switch {
			case md == nil || len(md.Interfaces) == 0:
			case md.Interfaces[0] == primary:
				primaries = append(primaries, p)
			case !containsInterface(md.Interfaces, primary):
				backups = append(backups, p)
			}
		}
		if len(primaries) > 0 && len(backups) > 0 {
			return append([]snet.Path{primaries[0]}, backups...), nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("no primary and backup path to %s: got %d primary, %d backup",
				dst, len(primaries), len(backups))
		}
		time.Sleep(time.Second)
	}
}

func readEchoes(
	conn *failover.Conn,
	st *stats,
	revs *revRecorder,
	primary snet.PathInterface,
) {
	buf := make([]byte, 2048)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			fmt.Printf("%s read error: %v\n", ts(), err)
			continue
		}
		fields := strings.Fields(string(buf[:n]))
		if len(fields) != 2 {
			continue
		}
		ifID, err := strconv.ParseUint(fields[1], 10, 16)
		if err != nil {
			continue
		}
		now := time.Now()
		st.mu.Lock()
		st.recv[iface.ID(ifID)]++
		if revokedAt, ok := revs.revokedAt(primary); ok && now.After(revokedAt) {
			if _, ok := st.firstRecv[iface.ID(ifID)]; !ok {
				st.firstRecv[iface.ID(ifID)] = now
			}
		}
		st.mu.Unlock()
	}
}

func evaluate(st *stats, revs *revRecorder, primary snet.PathInterface) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	fmt.Println("sent per first hop:", st.sent)
	fmt.Println("echoes per first hop:", st.recv)

	if st.recv[primary.ID] == 0 {
		return errors.New("no echo received over the primary path")
	}
	revokedAt, ok := revs.revokedAt(primary)
	if !ok {
		return fmt.Errorf("no revocation of the primary interface %s#%d received",
			primary.IA, primary.ID)
	}
	var backupEchoes int
	for ifID, n := range st.recv {
		if ifID != primary.ID {
			backupEchoes += n
		}
	}
	var firstBackup time.Time
	for ifID, t := range st.firstRecv {
		if ifID != primary.ID && (firstBackup.IsZero() || t.Before(firstBackup)) {
			firstBackup = t
		}
	}
	if firstBackup.IsZero() {
		return errors.New("no echo received over a backup path after the revocation")
	}
	fmt.Printf("PASS: failed over to backup path %s after revocation, %d backup echoes\n",
		firstBackup.Sub(revokedAt), backupEchoes)
	return nil
}

func firstHop(p snet.Path) iface.ID {
	md := p.Metadata()
	if md == nil || len(md.Interfaces) == 0 {
		return 0
	}
	return md.Interfaces[0].ID
}

func containsInterface(intfs []snet.PathInterface, intf snet.PathInterface) bool {
	for _, i := range intfs {
		if i == intf {
			return true
		}
	}
	return false
}

func ts() string {
	return time.Now().Format("15:04:05.000")
}
