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

// Package monitoring_test checks that the alert rules and dashboards use only metrics
// and labels that the services export. make lint-monitoring checks the PromQL syntax.
package monitoring_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

const (
	alertsFile       = "prometheus/scion-alerts.yml"
	alertsTestFile   = "prometheus/scion-alerts_test.yml"
	dashboardsGlob   = "grafana/*.json"
	monitoringManual = "../../doc/manuals/monitoring.rst"
)

var (
	ruleGroupServices = map[string]string{
		"scion-trust":     "control",
		"scion-router":    "router",
		"scion-beaconing": "control",
	}
	dashboardServices = map[string]string{
		"scion-router.json":  "router",
		"scion-control.json": "control",
		"scion-gateway.json": "gateway",
	}
	targetLabels = []string{"job", "instance"}
)

func TestAlertRules(t *testing.T) {
	services := serviceMetrics(t)
	manual := readFile(t, monitoringManual)
	ruleTests := readFile(t, alertsTestFile)

	var rules struct {
		Groups []struct {
			Name  string `yaml:"name"`
			Rules []struct {
				Alert       string            `yaml:"alert"`
				Expr        string            `yaml:"expr"`
				Labels      map[string]string `yaml:"labels"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(readFile(t, alertsFile)), &rules))
	require.NotEmpty(t, rules.Groups)

	for _, g := range rules.Groups {
		metrics, ok := services[ruleGroupServices[g.Name]]
		if !ok {
			t.Errorf("rule group %s: add it to ruleGroupServices", g.Name)
			continue
		}
		for _, r := range g.Rules {
			where := fmt.Sprintf("%s: %s", g.Name, r.Alert)
			assert.Regexp(t, `^SCION[A-Za-z]+$`, r.Alert, where)
			assert.Contains(t,
				[]string{"warning", "critical"},
				r.Labels["severity"],
				where)
			assert.NotEmpty(t, r.Annotations["summary"], where)
			assert.NotEmpty(t, r.Annotations["description"], where)
			if !strings.Contains(manual, r.Alert) {
				t.Errorf("%s: not documented in %s", where, monitoringManual)
			}
			if !strings.Contains(ruleTests, r.Alert) {
				t.Errorf("%s: not tested in %s", where, alertsTestFile)
			}

			labels, err := checkExpr(r.Expr, metrics)
			if err != nil {
				t.Errorf("%s: %v", where, err)
				continue
			}
			for _, text := range r.Annotations {
				checkLabelRefs(t, where, text, ruleLabelRE, labels)
			}
		}
	}
}

func TestDashboards(t *testing.T) {
	services := serviceMetrics(t)
	manual := readFile(t, monitoringManual)

	files, err := filepath.Glob(dashboardsGlob)
	require.NoError(t, err)
	require.NotEmpty(t, files)
	uids := map[string]string{}
	for _, file := range files {
		name := filepath.Base(file)
		t.Run(name, func(t *testing.T) {
			metrics, ok := services[dashboardServices[name]]
			require.True(t, ok, "add %s to dashboardServices", name)

			var d dashboard
			require.NoError(t, json.Unmarshal([]byte(readFile(t, file)), &d))
			require.NotEmpty(t, d.UID)
			if !strings.Contains(manual, "\n"+d.Title+"\n") {
				t.Errorf("%q is not documented in %s", d.Title, monitoringManual)
			}
			if other, ok := uids[d.UID]; ok {
				t.Errorf("uid %s is also used by %s", d.UID, other)
			}
			uids[d.UID] = name

			vars := map[string]bool{}
			for _, v := range d.Templating.List {
				vars[v.Name] = true
				if v.Type == "query" {
					checkLabelValues(t, v.Name, v.Definition, metrics)
				}
			}
			panelIDs := map[int]bool{}
			for _, p := range d.allPanels() {
				where := fmt.Sprintf("panel %d %q", p.ID, p.Title)
				assert.False(t, panelIDs[p.ID], "%s: duplicate id", where)
				panelIDs[p.ID] = true
				assert.LessOrEqual(t, p.GridPos.X+p.GridPos.W, 24, "%s: too wide", where)
				checkDatasource(t, where, p.Datasource)
				for _, target := range p.Targets {
					checkDatasource(t, where, target.Datasource)
					checkVarRefs(t, where, target.Expr, vars)
					labels, err := checkExpr(target.Expr, metrics)
					if err != nil {
						t.Errorf("%s: %v", where, err)
						continue
					}
					checkLabelRefs(t, where, target.LegendFormat, legendLabelRE, labels)
				}
			}
		})
	}
}

type dashboard struct {
	UID        string  `json:"uid"`
	Title      string  `json:"title"`
	Panels     []panel `json:"panels"`
	Templating struct {
		List []struct {
			Name       string `json:"name"`
			Type       string `json:"type"`
			Definition string `json:"definition"`
		} `json:"list"`
	} `json:"templating"`
}

type panel struct {
	ID         int         `json:"id"`
	Title      string      `json:"title"`
	Datasource *datasource `json:"datasource"`
	GridPos    struct {
		X int `json:"x"`
		W int `json:"w"`
	} `json:"gridPos"`
	Targets []struct {
		Datasource   *datasource `json:"datasource"`
		Expr         string      `json:"expr"`
		LegendFormat string      `json:"legendFormat"`
	} `json:"targets"`
	// Panels is only set in collapsed rows.
	Panels []panel `json:"panels"`
}

type datasource struct {
	Type string `json:"type"`
	UID  string `json:"uid"`
}

func (d dashboard) allPanels() []panel {
	var all []panel
	for _, p := range d.Panels {
		all = append(all, p)
		all = append(all, p.Panels...)
	}
	return all
}

// checkDatasource requires the datasource variable: a fixed datasource UID
// only exists in the Grafana instance that the dashboard was exported from.
func checkDatasource(t *testing.T, where string, ds *datasource) {
	t.Helper()
	if ds == nil {
		return
	}
	assert.Equal(t, datasource{Type: "prometheus", UID: "${datasource}"}, *ds, where)
}

// varRefRE matches the Grafana [variable syntax].
//
// [variable syntax]: https://grafana.com/docs/grafana/latest/dashboards/variables/variable-syntax/
var varRefRE = regexp.MustCompile(
	`\$(\w+)|\$\{(\w+)(?::[^}]*)?\}|\[\[(\w+)(?::[^\]]*)?\]\]`,
)

func checkVarRefs(t *testing.T, where, expr string, vars map[string]bool) {
	t.Helper()
	for _, m := range varRefRE.FindAllStringSubmatch(expr, -1) {
		name := m[1] + m[2] + m[3]
		// Global variables, such as $__rate_interval.
		if !vars[name] && !strings.HasPrefix(name, "__") {
			t.Errorf("%s: undefined variable %s", where, name)
		}
	}
}

var labelValuesRE = regexp.MustCompile(`^label_values\((.+),\s*(\w+)\)$`)

func checkLabelValues(t *testing.T, name, def string, metrics metricSet) {
	t.Helper()
	m := labelValuesRE.FindStringSubmatch(def)
	if m == nil {
		t.Errorf("variable %s: unsupported query %q", name, def)
		return
	}
	labels, err := checkExpr(m[1], metrics)
	if err != nil {
		t.Errorf("variable %s: %v", name, err)
		return
	}
	if !labels[m[2]] {
		t.Errorf("variable %s: no metric has label %s", name, m[2])
	}
}

var (
	legendLabelRE = regexp.MustCompile(`\{\{\s*(\w+)\s*\}\}`)
	ruleLabelRE   = regexp.MustCompile(`\$labels\.(\w+)`)
)

func checkLabelRefs(t *testing.T, where, text string, re *regexp.Regexp,
	labels map[string]bool) {

	t.Helper()
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		if !labels[m[1]] {
			t.Errorf("%s: no metric of the expression has label %s", where, m[1])
		}
	}
}

// checkExpr checks that the metrics in expr exist and have the labels that expr uses.
// It returns the union of their labels.
func checkExpr(expr string, metrics metricSet) (map[string]bool, error) {
	refs, err := parseExpr(expr)
	if err != nil {
		return nil, err
	}
	all := map[string]bool{}
	for _, l := range targetLabels {
		all[l] = true
	}
	var errs []error
	for _, s := range refs.selectors {
		var labels []string
		if s.metric == "" {
			for _, l := range metrics {
				labels = append(labels, l...)
			}
		} else if labels, err = lookupMetric(metrics, s.metric); err != nil {
			errs = append(errs, err)
			continue
		}
		known := map[string]bool{"__name__": true}
		for _, l := range slices.Concat(labels, targetLabels) {
			known[l] = true
			all[l] = true
		}
		for _, l := range s.matchers {
			if !known[l] {
				errs = append(errs, fmt.Errorf("metric %s has no label %s", s.metric, l))
			}
		}
	}
	if len(errs) != 0 {
		return nil, errors.Join(errs...)
	}
	for _, l := range refs.grouping {
		if !all[l] {
			errs = append(errs, fmt.Errorf("no metric of the expression has label %s", l))
		}
	}
	return all, errors.Join(errs...)
}

// lookupMetric also finds the _bucket, _sum and _count series of histograms
// and summaries.
func lookupMetric(metrics metricSet, name string) ([]string, error) {
	if labels, ok := metrics[name]; ok {
		return labels, nil
	}
	if labels, ok := metrics[strings.TrimSuffix(name, "_bucket")]; ok {
		return slices.Concat(labels, []string{"le"}), nil
	}
	for _, suffix := range []string{"_sum", "_count"} {
		if labels, ok := metrics[strings.TrimSuffix(name, suffix)]; ok {
			return labels, nil
		}
	}
	return nil, fmt.Errorf("unknown metric %s", name)
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	require.NoError(t, err)
	return string(b)
}
