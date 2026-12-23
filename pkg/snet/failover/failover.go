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

// Package failover switches to another path when an SCMP External Interface
// Down or Internal Connectivity Down message reports a broken link on the
// current path.
//
// A Selector receives these as revocations from snet.DefaultSCMPHandler. It
// must be set up before the connection is opened, then Attach hands it the
// connection and the paths:
//
//	var selector failover.Selector
//	sn := &snet.SCIONNetwork{
//		Topology:    topo,
//		SCMPHandler: snet.DefaultSCMPHandler{RevocationHandler: &selector},
//	}
//	sconn, err := sn.Listen(ctx, "udp", local)
//	...
//	conn, rejected := selector.Attach(sconn, remote, paths)
//	conn.Write(b)                       // over the current path
//
// SCMP messages are only processed while reading from the connection, so an
// application that only sends must still read, e.g., in a goroutine.
package failover

import (
	"context"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/scionproto/scion/pkg/private/ctrl/path_mgmt"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"
)

// ErrNoUsablePath is returned if there is no path, all are expired, or all are
// down and the next retry of all paths is backed off.
var ErrNoUsablePath = serrors.New("no usable path")

// forever marks a path as down until all paths are down.
var forever = time.Unix(1<<62, 0)

// Back-off between rounds of retrying all paths: it doubles from
// retryAllMin up to retryAllMax, and resets after retryAllReset without a round.
const (
	retryAllMin   = time.Second
	retryAllMax   = time.Minute
	retryAllReset = 2 * time.Minute
)

var _ snet.RevocationHandler = (*Selector)(nil)

// Selector holds paths to one destination, ordered by preference, and selects
// the most preferred one that is neither down nor expired. A revocation of an
// interface on the selected path marks all paths over it as down. Down paths are
// retried after RetryAfter, if set. Once all paths are down, all are retried,
// starting with the most preferred one; further rounds are backed off from 1s
// to 1min.
type Selector struct {
	// RetryAfter is how long a path stays down after a revocation. If zero,
	// it stays down until all paths are down.
	RetryAfter time.Duration
	// Next, if set, receives every revocation after the Selector.
	Next snet.RevocationHandler
	// OnSwitch, if set, is called after the selected path changed; to is nil
	// if no path is usable. It is called without locks held, possibly
	// concurrently, and must not block.
	OnSwitch func(from, to snet.Path)

	// setMu serializes SetPaths and guards filter, which is set by Attach.
	setMu  sync.Mutex
	filter func([]snet.Path) ([]snet.Path, []RejectedPath)

	mu    sync.RWMutex
	paths []snet.Path
	// Per path: interfaces, down until (forever without RetryAfter), and
	// expiry (zero if unknown).
	intfs    [][]snet.PathInterface
	downTill []time.Time
	expiry   []time.Time
	// revoked keeps revocations, so that paths set later are marked too.
	revoked map[snet.PathInterface]time.Time

	// cur is the selected path (out of range if none); the choice is valid
	// until validUntil (zero: until the next change).
	cur        int
	validUntil time.Time

	// Last round of retrying all paths, and the number of recent rounds.
	lastRetryAll time.Time
	retryRounds  int

	now func() time.Time // time.Now if nil
}

// NewSelector creates a Selector for paths not used with Attach.
func NewSelector(paths []snet.Path) *Selector {
	s := &Selector{}
	s.SetPaths(paths)
	return s
}

func (s *Selector) clock() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

// SetPaths replaces the paths, ordered by preference. Paths over a revoked
// interface start out as down. If attached, it drops and returns the paths
// that cannot be used on the connection (see Filter).
func (s *Selector) SetPaths(paths []snet.Path) []RejectedPath {
	s.setMu.Lock()
	defer s.setMu.Unlock()
	return s.setPaths(paths)
}

// setPaths must be called with setMu held.
func (s *Selector) setPaths(paths []snet.Path) []RejectedPath {
	var rejected []RejectedPath
	if s.filter != nil {
		paths, rejected = s.filter(paths)
	}
	s.mu.Lock()
	from := s.selectedLocked()
	to := from
	defer func() { s.notify(from, to) }()
	defer s.mu.Unlock()
	now := s.clock()
	for intf, until := range s.revoked {
		if !now.Before(until) {
			delete(s.revoked, intf)
		}
	}
	s.paths = append([]snet.Path(nil), paths...)
	s.intfs = make([][]snet.PathInterface, len(paths))
	s.downTill = make([]time.Time, len(paths))
	s.expiry = make([]time.Time, len(paths))
	for i, p := range s.paths {
		if md := p.Metadata(); md != nil {
			s.intfs[i] = md.Interfaces
			s.expiry[i] = md.Expiry
		}
		for _, intf := range s.intfs[i] {
			if until := s.revoked[intf]; until.After(s.downTill[i]) {
				s.downTill[i] = until
			}
		}
	}
	s.selectOrRetryAllLocked(now)
	to = s.selectedLocked()
	return rejected
}

// Current returns the selected path.
func (s *Selector) Current() (snet.Path, error) {
	now := s.clock()
	s.mu.RLock()
	if s.validAt(now) {
		p, err := s.currentLocked()
		s.mu.RUnlock()
		return p, err
	}
	s.mu.RUnlock()

	s.mu.Lock()
	from := s.selectedLocked()
	if !s.validAt(now) {
		s.selectOrRetryAllLocked(now)
	}
	p, err := s.currentLocked()
	s.mu.Unlock()
	s.notify(from, p)
	return p, err
}

func (s *Selector) validAt(now time.Time) bool {
	return s.validUntil.IsZero() || now.Before(s.validUntil)
}

func (s *Selector) currentLocked() (snet.Path, error) {
	if p := s.selectedLocked(); p != nil {
		return p, nil
	}
	return nil, ErrNoUsablePath
}

// selectedLocked returns the selected path, nil if none.
func (s *Selector) selectedLocked() snet.Path {
	if s.cur < 0 || s.cur >= len(s.paths) {
		return nil
	}
	return s.paths[s.cur]
}

// notify calls OnSwitch if the selection changed. It must be called without
// locks held.
func (s *Selector) notify(from, to snet.Path) {
	if s.OnSwitch != nil && !samePath(from, to) {
		s.OnSwitch(from, to)
	}
}

func samePath(a, b snet.Path) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	fa, _ := fingerprint(a)
	fb, _ := fingerprint(b)
	return fa == fb && a.UnderlayNextHop().String() == b.UnderlayNextHop().String()
}

func fingerprint(p snet.Path) (snet.PathFingerprint, bool) {
	md := p.Metadata()
	if md == nil || len(md.Interfaces) == 0 {
		return "", false
	}
	return md.Fingerprint(), true
}

// selectLocked selects a path, valid until a more preferred one comes back up
// or it expires. It must be called with mu held.
func (s *Selector) selectLocked(now time.Time) {
	s.cur = -1
	s.validUntil = time.Time{}
	for i, until := range s.downTill {
		exp := s.expiry[i]
		if !exp.IsZero() && !now.Before(exp) {
			continue
		}
		if !now.Before(until) {
			s.cur = i
			s.shortenValidity(exp)
			return
		}
		if exp.IsZero() || until.Before(exp) {
			s.shortenValidity(until)
		}
	}
}

// selectOrRetryAllLocked selects a path. If all unexpired paths are down, it
// forgets all revocations, so that all paths are retried, unless this is backed
// off. In that case no path is selected until the back-off ends. It must be
// called with mu held.
func (s *Selector) selectOrRetryAllLocked(now time.Time) {
	s.selectLocked(now)
	if s.cur >= 0 || !s.anyUnexpiredLocked(now) {
		return
	}
	if now.Sub(s.lastRetryAll) > retryAllReset {
		s.retryRounds = 0
	}
	if s.retryRounds > 0 {
		wait := min(retryAllMin<<(s.retryRounds-1), retryAllMax)
		if retryAt := s.lastRetryAll.Add(wait); now.Before(retryAt) {
			s.shortenValidity(retryAt)
			return
		}
	}
	s.lastRetryAll = now
	s.retryRounds++
	clear(s.revoked)
	clear(s.downTill)
	s.selectLocked(now)
}

func (s *Selector) anyUnexpiredLocked(now time.Time) bool {
	for _, exp := range s.expiry {
		if exp.IsZero() || now.Before(exp) {
			return true
		}
	}
	return false
}

// shortenValidity moves validUntil to t if t is set and earlier.
func (s *Selector) shortenValidity(t time.Time) {
	if t.IsZero() {
		return
	}
	if s.validUntil.IsZero() || t.Before(s.validUntil) {
		s.validUntil = t
	}
}

// Revoke marks the paths over the revoked interface as down, if it is on the
// selected path, and forwards the revocation to Next.
//
// The SCMP message behind the revocation is trusted as is, so an off-path
// attacker can forge one and force a path switch.
// TODO: Accept only authenticated SCMP messages (SPAO/DRKey) once snet
// supports them.
func (s *Selector) Revoke(ctx context.Context, rev *path_mgmt.RevInfo) error {
	if rev == nil {
		return nil
	}
	s.markDown(rev)
	if s.Next != nil {
		return s.Next.Revoke(ctx, rev)
	}
	return nil
}

func (s *Selector) markDown(rev *path_mgmt.RevInfo) {
	now := s.clock()
	until := forever
	if s.RetryAfter > 0 {
		until = now.Add(s.RetryAfter)
	}
	revoked := snet.PathInterface{IA: rev.IA(), ID: rev.IfID}

	s.mu.Lock()
	from := s.selectedLocked()
	to := from
	defer func() { s.notify(from, to) }()
	defer s.mu.Unlock()
	if !s.validAt(now) {
		s.selectOrRetryAllLocked(now)
		to = s.selectedLocked()
	}
	// Only routers on the selected path report its failures; this also skips
	// late SCMP messages for paths that were already left.
	if s.selectedLocked() == nil || !slices.Contains(s.intfs[s.cur], revoked) {
		return
	}
	// Skip duplicates from SCMP bursts; they do not extend RetryAfter.
	if s.revoked[revoked].After(now) {
		return
	}
	if s.revoked == nil {
		s.revoked = make(map[snet.PathInterface]time.Time)
	}
	s.revoked[revoked] = until
	for i, intfs := range s.intfs {
		if !until.After(s.downTill[i]) {
			continue
		}
		for _, intf := range intfs {
			if intf == revoked {
				s.downTill[i] = until
				break
			}
		}
	}
	s.selectOrRetryAllLocked(now)
	to = s.selectedLocked()
}

// Conn is a snet.Conn whose writes to the remote AS use the Selector's path.
// To send over a given path instead, use conn.Conn.WriteTo.
type Conn struct {
	*snet.Conn
	remote   *snet.UDPAddr
	selector *Selector
}

// Attach wraps conn to send to remote over the Selector's path and sets the
// paths. It drops and returns the paths that cannot be used on conn, also in
// later SetPaths calls. s must be the revocation handler of conn's network,
// e.g., snet.DefaultSCMPHandler{RevocationHandler: s}. Attaching again
// replaces the previous Conn, which must not be used anymore.
func (s *Selector) Attach(
	conn *snet.Conn,
	remote *snet.UDPAddr,
	paths []snet.Path,
) (*Conn, []RejectedPath) {
	c := &Conn{
		Conn:     conn,
		remote:   remote.Copy(),
		selector: s,
	}
	local := conn.LocalAddr().(*snet.UDPAddr)
	s.setMu.Lock()
	defer s.setMu.Unlock()
	s.filter = func(paths []snet.Path) ([]snet.Path, []RejectedPath) {
		return Filter(local, c.remote.IA, paths)
	}
	return c, s.setPaths(paths)
}

// Write sends b to the remote over the current path.
func (c *Conn) Write(b []byte) (int, error) {
	return c.WriteTo(b, c.remote)
}

// WriteTo sends b to addr. For a *snet.UDPAddr in the remote AS, the current
// path is used instead of addr's path and next hop.
func (c *Conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	a, ok := addr.(*snet.UDPAddr)
	if !ok || a == nil || a.IA != c.remote.IA {
		return c.Conn.WriteTo(b, addr)
	}
	p, err := c.selector.Current()
	if err != nil {
		return 0, err
	}
	// A shallow copy suffices, WriteTo does not modify it.
	dst := *a
	dst.Path = p.Dataplane()
	dst.NextHop = p.UnderlayNextHop()
	return c.Conn.WriteTo(b, &dst)
}

// RemoteAddr returns a copy of the remote address.
func (c *Conn) RemoteAddr() net.Addr {
	return c.remote.Copy()
}
