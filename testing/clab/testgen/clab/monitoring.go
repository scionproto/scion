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

package clab

import (
	"io/fs"
	"net/netip"
	"path"
	"path/filepath"

	"go.yaml.in/yaml/v4"

	"github.com/scionproto/scion/dist/monitoring"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/testing/clab/testgen/hydrate"
	"github.com/scionproto/scion/testing/clab/testgen/out"
)

const (
	prometheusImage = "prom/prometheus:v3.5.1"
	grafanaImage    = "grafana/grafana:12.3.0"

	grafanaDashboards = "/etc/grafana/dashboards"
)

// The job names of scion.sh topology, see tools/topology/monitoring.py.
const (
	jobRouter  = "BR"
	jobControl = "CS"
	jobDaemon  = "SD"
)

// monitoringAddrs returns .253 and .254 of the management network.
// [hydrate.NewClabAllocator] leaves its first /24 (/120 for IPv6) to Docker,
// which hands out addresses from the bottom.
func monitoringAddrs(mgmt netip.Prefix) (prometheus, grafana netip.Addr) {
	b := mgmt.Masked().Addr().AsSlice()
	b[len(b)-1] = 253
	prometheus, _ = netip.AddrFromSlice(b)
	return prometheus, prometheus.Next()
}

func monitoringNodes(dir out.Dir, opts Options) (prometheus, grafana *node, err error) {
	if !opts.MgmtV4.IsValid() {
		return nil, nil, serrors.New("monitoring needs an IPv4 management network")
	}
	rel, err := filepath.Rel(dir.Base(), dir.Monitoring())
	if err != nil {
		return nil, nil, serrors.Wrap("computing monitoring bind path", err)
	}
	prometheus = &node{
		Image: prometheusImage,
		Binds: []string{filepath.Join(rel, "prometheus") + ":/etc/prometheus:ro"},
	}
	// Mounting all of /etc/grafana/provisioning hides the image's other
	// provisioning directories, and Grafana logs an error for each.
	provisioning := filepath.Join(rel, "grafana", "provisioning")
	grafana = &node{
		Image: grafanaImage,
		Binds: []string{
			filepath.Join(provisioning, "datasources") +
				":/etc/grafana/provisioning/datasources:ro",
			filepath.Join(provisioning, "dashboards") +
				":/etc/grafana/provisioning/dashboards:ro",
			filepath.Join(rel, "grafana", "dashboards") + ":" + grafanaDashboards + ":ro",
		},
		Env: map[string]string{"GF_AUTH_ANONYMOUS_ENABLED": "true"},
	}
	p4, g4 := monitoringAddrs(opts.MgmtV4)
	prometheus.MgmtIPv4, grafana.MgmtIPv4 = p4.String(), g4.String()
	// Prometheus needs an IPv6 address to scrape the IPv6 ASes.
	if opts.MgmtV6.IsValid() {
		p6, g6 := monitoringAddrs(opts.MgmtV6)
		prometheus.MgmtIPv6, grafana.MgmtIPv6 = p6.String(), g6.String()
	}
	return prometheus, grafana, nil
}

// writeMonitoring writes the Prometheus and Grafana configuration,
// including [monitoring.Files].
func writeMonitoring(network *hydrate.Network, dir out.Dir, prometheusAddr netip.Addr) error {
	base := dir.Monitoring()
	files := map[string]any{
		"prometheus/prometheus.yml": prometheusConfig(network),
		"grafana/provisioning/datasources/prometheus.yml": map[string]any{
			"apiVersion": 1,
			"datasources": []map[string]any{{
				"name":      "Prometheus",
				"type":      "prometheus",
				"uid":       "prometheus",
				"url":       "http://" + netip.AddrPortFrom(prometheusAddr, 9090).String(),
				"isDefault": true,
			}},
		},
		"grafana/provisioning/dashboards/scion.yml": map[string]any{
			"apiVersion": 1,
			"providers": []map[string]any{{
				"name":    "SCION",
				"folder":  "SCION",
				"type":    "file",
				"options": map[string]string{"path": grafanaDashboards},
			}},
		},
	}
	for name, v := range files {
		raw, err := yaml.Marshal(v)
		if err != nil {
			return serrors.Wrap("marshaling monitoring config", err, "file", name)
		}
		if err := out.WriteFile(filepath.Join(base, name), raw); err != nil {
			return err
		}
	}

	dashboards, err := fs.Glob(monitoring.Files, "grafana/*.json")
	if err != nil {
		return serrors.Wrap("listing dashboards", err)
	}
	copies := map[string]string{"prometheus/scion-alerts.yml": "prometheus/scion-alerts.yml"}
	for _, d := range dashboards {
		copies[d] = path.Join("grafana/dashboards", path.Base(d))
	}
	for src, dst := range copies {
		raw, err := fs.ReadFile(monitoring.Files, src)
		if err != nil {
			return serrors.Wrap("reading monitoring file", err, "file", src)
		}
		if err := out.WriteFile(filepath.Join(base, dst), raw); err != nil {
			return err
		}
	}
	return nil
}

type prometheusConfigFile struct {
	Global struct {
		ScrapeInterval     string `yaml:"scrape_interval"`
		EvaluationInterval string `yaml:"evaluation_interval"`
	} `yaml:"global"`
	RuleFiles     []string       `yaml:"rule_files"`
	ScrapeConfigs []scrapeConfig `yaml:"scrape_configs"`
}

type scrapeConfig struct {
	JobName       string         `yaml:"job_name"`
	StaticConfigs []staticConfig `yaml:"static_configs"`
}

type staticConfig struct {
	Targets []string          `yaml:"targets"`
	Labels  map[string]string `yaml:"labels"`
}

// prometheusConfig sets the instance label to the node name:
// unlike the address, it's readable and names the container.
func prometheusConfig(network *hydrate.Network) prometheusConfigFile {
	var cfg prometheusConfigFile
	cfg.Global.ScrapeInterval = "15s"
	cfg.Global.EvaluationInterval = "15s"
	cfg.RuleFiles = []string{"scion-alerts.yml"}

	targets := map[string][]staticConfig{}
	add := func(job string, addr netip.AddrPort, node string) {
		targets[job] = append(targets[job], staticConfig{
			Targets: []string{addr.String()},
			Labels:  map[string]string{"instance": node},
		})
	}
	for _, as := range network.ASes {
		for _, h := range as.Hosts {
			node := nodeName(as.IA, h.Name)
			if br := h.BorderRouter; br != nil {
				add(jobRouter, br.MetricsAddr, node)
			}
			if h.Control {
				add(jobControl, as.Control.Metrics, node)
			}
			if h.Daemon {
				add(jobDaemon, as.Daemon.Metrics, node)
			}
		}
	}
	for _, job := range []string{jobRouter, jobControl, jobDaemon} {
		cfg.ScrapeConfigs = append(cfg.ScrapeConfigs,
			scrapeConfig{JobName: job, StaticConfigs: targets[job]})
	}
	return cfg
}
