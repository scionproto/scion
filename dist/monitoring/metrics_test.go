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

package monitoring_test

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/scionproto/scion/control"
	"github.com/scionproto/scion/gateway"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/prom"
	"github.com/scionproto/scion/router"
)

// metricSet maps metric names to label names.
type metricSet map[string][]string

func serviceMetrics(t *testing.T) map[string]metricSet {
	t.Helper()
	common := record(t, func() { prom.ExportElementID("") },
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	// The launcher creates it in an unexported function.
	common["scion_build_info"] = []string{"version"}

	services := map[string]metricSet{
		"router":  record(t, func() { router.NewMetrics() }),
		"control": record(t, func() { control.NewMetrics() }),
		"gateway": record(t, func() { gateway.NewMetrics(addr.MustParseIA("1-ff00:0:110")) }),
	}
	for _, m := range services {
		maps.Copy(m, common)
	}
	return services
}

// record returns the metrics of extra and those that create registers
// with [prometheus.DefaultRegisterer], which promauto uses.
// It replaces that global, so its callers must not run in parallel.
func record(t *testing.T, create func(), extra ...prometheus.Collector) metricSet {
	t.Helper()
	r := &recorder{Registry: prometheus.NewRegistry(), t: t, metrics: metricSet{}}
	orig := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = r
	defer func() { prometheus.DefaultRegisterer = orig }()
	create()
	for _, c := range extra {
		r.describe(c)
	}
	return r.metrics
}

// recorder records the metrics registered with it.
type recorder struct {
	*prometheus.Registry
	t       *testing.T
	metrics metricSet
}

func (r *recorder) Register(c prometheus.Collector) error {
	r.describe(c)
	return r.Registry.Register(c)
}

func (r *recorder) MustRegister(cs ...prometheus.Collector) {
	for _, c := range cs {
		r.describe(c)
	}
	r.Registry.MustRegister(cs...)
}

var (
	// descRE parses [prometheus.Desc.String], the only way to get the labels of a Desc.
	descRE = regexp.MustCompile(
		`^Desc\{fqName: "([^"]+)", .*, constLabels: \{(.*)\}, variableLabels: \{(.*)\}\}$`)
	constLabelRE = regexp.MustCompile(`(?:^|,)(\w+)="`)
)

func (r *recorder) describe(c prometheus.Collector) {
	ch := make(chan *prometheus.Desc)
	go func() {
		c.Describe(ch)
		close(ch)
	}()
	for d := range ch {
		m := descRE.FindStringSubmatch(d.String())
		if m == nil {
			r.t.Errorf("cannot parse metric descriptor %s", d)
			continue
		}
		labels := r.metrics[m[1]]
		for _, l := range constLabelRE.FindAllStringSubmatch(m[2], -1) {
			labels = append(labels, l[1])
		}
		for l := range strings.SplitSeq(m[3], ",") {
			// A constrained label is written as c(name).
			l = strings.TrimSuffix(strings.TrimPrefix(l, "c("), ")")
			if l != "" {
				labels = append(labels, l)
			}
		}
		slices.Sort(labels)
		r.metrics[m[1]] = slices.Compact(labels)
	}
}
