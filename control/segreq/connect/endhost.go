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
	"errors"
	"time"

	"connectrpc.com/connect"
	"github.com/opentracing/opentracing-go"

	"github.com/scionproto/scion/control/segreq"
	"github.com/scionproto/scion/control/segreq/grpc"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/metrics"
	"github.com/scionproto/scion/pkg/private/prom"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/proto/endhost"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/private/pagination"
	"github.com/scionproto/scion/private/pathdb"
	"github.com/scionproto/scion/private/pathdb/query"
	"github.com/scionproto/scion/private/segment/segfetcher"
	"github.com/scionproto/scion/private/tracing"
	"github.com/scionproto/scion/private/trust"
)

type EndhostServer struct {
	Lookuper     grpc.Lookuper
	Requests     metrics.Counter
	SegmentsSent metrics.Counter
	LocalIA      addr.IA
	IsCore       bool
	Inspector    trust.Inspector
	PathDB       pathdb.DB
	PathStore    *segreq.Store
}

func (s EndhostServer) ListSegments(ctx context.Context,
	req *connect.Request[endhost.ListSegmentsRequest]) (
	*connect.Response[endhost.ListSegmentsResponse], error) {

	res, err := s.listSegments(ctx, req.Msg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(res), nil
}

func setQueryTags(span opentracing.Span, src, dst addr.IA) {
	if span != nil {
		span.SetTag("query.src", src)
		span.SetTag("query.dst", dst)
	}
}

func (s EndhostServer) listSegments(ctx context.Context,
	req *endhost.ListSegmentsRequest) (*endhost.ListSegmentsResponse, error) {

	src, dst := addr.IA(req.SrcIsdAs), addr.IA(req.DstIsdAs)
	logger := log.FromCtx(ctx)
	span := opentracing.SpanFromContext(ctx)
	setQueryTags(span, src, dst)
	logger.Debug("Received ListSegments request", "src", src, "dst", dst,
		"page_size", req.PageSize, "page_token", req.PageToken)
	if err := s.validateRequest(src, dst); err != nil {
		logger.Debug("Invalid ListSegments request", "err", err)
		s.updateMetric(span, prom.ErrInvalidReq, err)
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if src == dst {
		// intra AS path, no segments are returned
		s.updateMetric(span, prom.Success, nil)
		return &endhost.ListSegmentsResponse{}, nil
	}

	res, err := segreq.PageSegments(ctx, req, pathSource{server: s, dst: dst})
	switch {
	case errors.Is(err, pagination.ErrInvalidPageSize),
		errors.Is(err, pagination.ErrInvalidPageToken):
		logger.Debug("Invalid ListSegments request", "err", err)
		s.updateMetric(span, prom.ErrInvalidReq, err)
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, segreq.ErrSegmentsUnavailable):
		logger.Debug("Path segments of page not available", "err", err)
		s.updateMetric(span, prom.ErrNotFound, err)
		return nil, connect.NewError(connect.CodeUnavailable, err)
	case err != nil:
		logger.Debug("Failed to get path segments", "err", err)
		s.updateMetric(span, segfetcher.ErrToMetricsLabel(err), err)
		return nil, connect.NewError(backendErrorCode(err), err)
	}
	sent := len(res.UpSegments) + len(res.CoreSegments) + len(res.DownSegments)
	logger.Debug("Replied with segments", "up", len(res.UpSegments),
		"core", len(res.CoreSegments), "down", len(res.DownSegments),
		"more", res.NextPageToken != "")
	s.updateMetric(span, prom.Success, nil)
	s.incSegmentsSent(sent)
	return res, nil
}

// backendErrorCode returns the code for an error of the path lookup. Apart from
// canceled requests, the backend is unavailable.
func backendErrorCode(err error) connect.Code {
	switch {
	case errors.Is(err, context.Canceled):
		return connect.CodeCanceled
	case errors.Is(err, context.DeadlineExceeded):
		return connect.CodeDeadlineExceeded
	default:
		return connect.CodeUnavailable
	}
}

// validateRequest checks that src is the local AS and dst is not a wildcard.
func (s EndhostServer) validateRequest(src, dst addr.IA) error {
	if src != s.LocalIA {
		return serrors.New("source AS is not served by this server",
			"src", src, "local", s.LocalIA)
	}
	if dst.IsWildcard() {
		return serrors.New("wildcard destination is not allowed", "dst", dst)
	}
	return nil
}

func (s EndhostServer) updateMetric(span opentracing.Span, result string, err error) {
	if s.Requests != nil {
		s.Requests.Add(1)
	}
	if span != nil {
		tracing.ResultLabel(span, result)
		tracing.Error(span, err)
	}
}
func (s EndhostServer) incSegmentsSent(segments int) {
	if s.SegmentsSent != nil {
		s.SegmentsSent.Add(float64(segments))
	}
}

// pathSource provides the paths from the local AS to dst.
type pathSource struct {
	server EndhostServer
	dst    addr.IA
}

// Paths returns the paths from the PathStore. If they are not cached, it looks
// up the segments to dst and combines them into paths.
func (p pathSource) Paths(ctx context.Context) (segreq.SortedPaths, error) {
	return p.server.PathStore.GetOrCompute(ctx, p.dst, func(ctx context.Context) (
		[]segreq.CombinedPath, error) {

		paths, err := p.combine(ctx)
		return paths, err
	})
}

// combine looks up the segments to dst and combines them into paths. If no TRC
// of an ISD that the lookup needs is known, for example because the ISD of dst
// does not exist, there are no paths.
func (p pathSource) combine(ctx context.Context) ([]segreq.CombinedPath, error) {
	paths, err := p.lookupAndCombine(ctx)
	if errors.Is(err, trust.ErrTRCNotFound) {
		log.FromCtx(ctx).Debug("No TRC for path lookup, returning no paths",
			"dst", p.dst, "err", err)
		return nil, nil
	}
	return paths, err
}

func (p pathSource) lookupAndCombine(ctx context.Context) ([]segreq.CombinedPath, error) {
	s, dst := p.server, p.dst
	splitter := segreq.NewSplitter(s.LocalIA, s.IsCore, s.Inspector, s.PathDB)
	reqs, err := splitter.Split(ctx, dst)
	if err != nil {
		return nil, err
	}
	var ups, cores, downs []*seg.PathSegment
	for _, req := range reqs {
		segs, err := s.Lookuper.LookupSegments(ctx, req.Src, req.Dst)
		if err != nil {
			return nil, err
		}
		for _, meta := range segs {
			switch meta.Type {
			case seg.TypeUp:
				ups = append(ups, meta.Segment)
			case seg.TypeCore:
				cores = append(cores, meta.Segment)
			case seg.TypeDown:
				downs = append(downs, meta.Segment)
			}
		}
	}
	validUntil := time.Now().Add(segreq.MinSegmentLifetime)
	return segreq.CombineSegments(s.LocalIA, dst, validUntil, ups, cores, downs), nil
}

// Segments loads the segments with the given IDs from the path DB.
func (p pathSource) Segments(ctx context.Context, ids [][]byte) ([]*seg.PathSegment, error) {
	res, err := p.server.PathDB.Get(ctx, &query.Params{SegIDs: ids})
	if err != nil {
		return nil, err
	}
	return res.Segs(), nil
}
