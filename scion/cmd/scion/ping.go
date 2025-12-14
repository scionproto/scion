// Copyright 2020 Anapaya Systems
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

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v4"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/addrutil"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
	"github.com/scionproto/scion/private/app"
	"github.com/scionproto/scion/private/app/flag"
	"github.com/scionproto/scion/private/app/path"
	"github.com/scionproto/scion/private/path/pathpol"
	"github.com/scionproto/scion/private/tracing"
	"github.com/scionproto/scion/scion/ping"
)

type Result struct {
	Path            Path         `json:"path" yaml:"path"`
	PayloadSize     int          `json:"payload_size" yaml:"payload_size"`
	ScionPacketSize int          `json:"scion_packet_size" yaml:"scion_packet_size"`
	Replies         []PingUpdate `json:"replies" yaml:"replies"`
	Statistics      Stats        `json:"statistics" yaml:"statistics"`
}

type Stats struct {
	ping.Stats `yaml:",inline"`
	Loss       int            `json:"packet_loss" yaml:"packet_loss"`
	Time       durationMillis `json:"time" yaml:"time"`
	MinRTT     durationMillis `json:"min_rtt" yaml:"min_rtt"`
	AvgRTT     durationMillis `json:"avg_rtt" yaml:"avg_rtt"`
	MaxRTT     durationMillis `json:"max_rtt" yaml:"max_rtt"`
	MdevRTT    durationMillis `json:"mdev_rtt" yaml:"mdev_rtt"`
}

type PingUpdate struct {
	Size     int            `json:"scion_packet_size" yaml:"scion_packet_size"`
	Source   string         `json:"source" yaml:"source"`
	Sequence int            `json:"scmp_seq" yaml:"scmp_seq"`
	RTT      durationMillis `json:"round_trip_time" yaml:"round_trip_time"`
	State    string         `json:"state" yaml:"state"`
}

// pathEndpoints returns src/dst IAs for a path, falling back to first/last
// interfaces and the provided defaults if the path does not carry explicit
// endpoints. This keeps SCMP echo headers aligned with the chosen path,
// including private membership IAs.
func pathEndpoints(p snet.Path, defaultSrc, defaultDst addr.IA) (addr.IA, addr.IA) {
	src := p.Source()
	dst := p.Destination()
	if (src == 0 || dst == 0) && p.Metadata() != nil {
		ifaces := p.Metadata().Interfaces
		if len(ifaces) > 0 {
			if src == 0 {
				src = ifaces[0].IA
			}
			if dst == 0 {
				dst = ifaces[len(ifaces)-1].IA
			}
		}
	}
	if src == 0 {
		src = defaultSrc
	}
	if dst == 0 {
		dst = defaultDst
	}
	return src, dst
}

func newPing(pather CommandPather) *cobra.Command {
	var envFlags flag.SCIONEnvironment
	var flags struct {
		count       uint16
		features    []string
		interactive bool
		interval    time.Duration
		logLevel    string
		maxMTU      bool
		noColor     bool
		refresh     bool
		healthyOnly bool
		sequence    string
		size        uint
		pktSize     uint
		timeout     time.Duration
		tracer      string
		epic        bool
		format      string
		isd         uint16
		privateOnly bool
	}

	cmd := &cobra.Command{
		Use:   "ping [flags] <remote>",
		Short: "Test connectivity to a remote SCION host using SCMP echo packets",
		Example: fmt.Sprintf(`  %[1]s ping 1-ff00:0:110,10.0.0.1
  %[1]s ping 1-ff00:0:110,10.0.0.1 -c 5`, pather.CommandPath()),
		Long: fmt.Sprintf(`'ping' test connectivity to a remote SCION host using SCMP echo packets.
Use 'scion address' on the remote SCION host to determine the ISD-AS and pingable IP address.

When the \--count option is set, ping sends the specified number of SCMP echo packets
and reports back the statistics.

When the \--healthy-only option is set, ping first determines healthy paths through probing and
chooses amongst them.

If no reply packet is received at all, ping will exit with code 1.
On other errors, ping will exit with code 2.

%s`, app.SequenceHelp),
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			remote, err := addr.ParseAddr(args[0])
			if err != nil {
				return serrors.Wrap("parsing remote", err)
			}
			if err := app.SetupLog(flags.logLevel); err != nil {
				return serrors.Wrap("setting up logging", err)
			}
			closer, err := setupTracer("ping", flags.tracer)
			if err != nil {
				return serrors.Wrap("setting up tracing", err)
			}
			defer closer()
			printf, err := getPrintf(flags.format, cmd.OutOrStdout())
			if err != nil {
				return serrors.Wrap("get formatting", err)
			}

			cmd.SilenceUsage = true

			if err := envFlags.LoadExternalVars(); err != nil {
				return err
			}
			if err := envFlags.Validate(); err != nil {
				return err
			}

			span, traceCtx := tracing.CtxWith(context.Background(), "run")
			span.SetTag("dst.isd_as", remote.IA)
			span.SetTag("dst.host", remote.Host.IP())
			defer span.Finish()

			sd, err := daemon.NewAutoConnector(traceCtx,
				daemon.WithDaemon(envFlags.Daemon()),
				daemon.WithConfigDir(envFlags.ConfigDir()),
			)
			if err != nil {
				return serrors.Wrap("getting daemon connector", err)
			}

			defer func(sd daemon.Connector) {
				err := sd.Close()
				if err != nil {
					log.Error("Closing SCION Daemon connection", "err", err)
				}
			}(sd)

			localIP := net.IP(envFlags.Local().AsSlice())
			log.Debug("Using local IP", "local", localIP)

			topo, err := daemon.LoadTopology(traceCtx, sd)
			if err != nil {
				return serrors.Wrap("loading topology", err)
			}

			span.SetTag("src.isd_as", topo.LocalIA)

			opts := []path.Option{
				path.WithInteractive(flags.interactive),
				path.WithRefresh(flags.refresh),
				path.WithSequence(flags.sequence),
				path.WithColorScheme(path.DefaultColorScheme(flags.noColor)),
				path.WithEPIC(flags.epic),
			}
			if flags.healthyOnly {
				opts = append(opts, path.WithProbing(&path.ProbeConfig{
					LocalIA: topo.LocalIA,
					LocalIP: localIP,
				}))
			}

			if flags.isd != 0 {
				// Build the local membership IA from the requested private ISD
				// and the local AS. If this IA is not configured on the daemon,
				// the daemon will fall back to default behavior.
				srcIA, err := addr.IAFrom(addr.ISD(flags.isd), topo.LocalIA.AS())
				if err == nil {
					opts = append(opts, path.WithSourceIA(srcIA))
				}
			}
			if flags.privateOnly {
				opts = append(opts, path.WithPrivateOnly(true))
			}
			path, err := path.Choose(traceCtx, sd, remote.IA, opts...)
			if err != nil {
				return err
			}
			nextHop := path.UnderlayNextHop()
			dPath := path.Dataplane()
			// If the EPIC flag is set, use the EPIC-HP path type
			if flags.epic {
				switch s := path.Dataplane().(type) {
				case snetpath.SCION:
					epicPath, err := snetpath.NewEPICDataplanePath(s, path.Metadata().EpicAuths)
					if err != nil {
						return err
					}
					dPath = epicPath
				case snetpath.Empty:
					dPath = s
				default:
					return serrors.New("unsupported path type")
				}
			}

			// Resolve local IP based on underlay next hop
			if localIP == nil {
				target := remote.Host.IP().AsSlice()
				if nextHop != nil {
					target = nextHop.IP
				}
				if localIP, err = addrutil.ResolveLocal(target); err != nil {
					return serrors.Wrap("resolving local address", err)
				}
				printf("Resolved local address:\n  %s\n", localIP)
			}
			printf("Using path:\n  %s\n\n", path)
			span.SetTag("src.host", localIP)
			asNetipAddr, ok := netip.AddrFromSlice(localIP)
			if !ok {
				panic("invalid local IP address: " + localIP.String())
			}
			local := addr.Addr{
				IA:   topo.LocalIA,
				Host: addr.HostIP(asNetipAddr),
			}
			pldSize := int(flags.size)

			if cmd.Flags().Changed("packet-size") {
				overhead, err := ping.Size(local, remote, dPath, 0)
				if err != nil {
					return err
				}
				if overhead > int(flags.pktSize) {
					return serrors.New(
						"desired packet size smaller than header overhead",
						"minimum_packet_size", overhead)
				}
				pldSize = int(flags.pktSize - uint(overhead))
			}
			if flags.maxMTU {
				mtu := int(path.Metadata().MTU)
				pldSize, err = calcMaxPldSize(local, remote, dPath, mtu)
				if err != nil {
					return err
				}
			}
			pktSize, err := ping.Size(local, remote, dPath, pldSize)
			if err != nil {
				return err
			}
			printf("PING %s pld=%dB scion_pkt=%dB\n", remote, pldSize, pktSize)

			start := time.Now()
			ctx := app.WithSignal(traceCtx, os.Interrupt, syscall.SIGTERM)
			count := flags.count
			if count == 0 {
				count = math.MaxUint16
			}

			seq, err := pathpol.GetSequence(path)
			if err != nil {
				return serrors.New("get sequence from used path")
			}
			res := Result{
				ScionPacketSize: pktSize,
				Path: Path{
					Fingerprint: path.Metadata().Fingerprint().String(),
					Hops:        getHops(path),
					Sequence:    seq,
					LocalIP:     localIP,
					NextHop:     nextHop.String(),
				},
				PayloadSize: pldSize,
			}

			src, dst := pathEndpoints(path, local.IA, remote.IA)
			local.IA = src
			remote.IA = dst

			stats, err := ping.Run(ctx, ping.Config{
				Topology:    topo,
				Attempts:    count,
				Interval:    flags.interval,
				Timeout:     flags.timeout,
				Local:       local,
				Remote:      remote,
				Path:        dPath,
				NextHop:     nextHop,
				PayloadSize: pldSize,
				ErrHandler: func(err error) {
					fmt.Fprintf(os.Stderr, "ERROR: %s\n", err)
				},
				UpdateHandler: func(update ping.Update) {
					var additional string
					switch update.State {
					case ping.AfterTimeout:
						additional = " state=After timeout"
					case ping.OutOfOrder:
						additional = " state=Out of Order"
					case ping.Duplicate:
						additional = " state=Duplicate"
					}
					res.Replies = append(res.Replies, PingUpdate{
						Size:     update.Size,
						Source:   update.Source.String(),
						Sequence: update.Sequence,
						RTT:      durationMillis(update.RTT),
						State:    update.State.String(),
					})
					printf("%d bytes from %s,%s: scmp_seq=%d time=%s%s\n",
						update.Size, update.Source.IA, update.Source.Host.IP(), update.Sequence,
						durationMillis(update.RTT), additional)
				},
			})
			if err != nil {
				return err
			}
			res.Statistics = calculateStats(stats, res.Replies, time.Since(start))

			switch flags.format {
			case "human":
				s := res.Statistics.Stats
				printf("\n--- %s,%s statistics ---\n", remote.IA, remote.Host.IP())
				printf("%d packets transmitted, %d received, %d%% packet loss, time %v\n",
					s.Sent, s.Received, res.Statistics.Loss,
					res.Statistics.Time,
				)
				if s.Received != 0 {
					printf("rtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms\n",
						res.Statistics.MinRTT.Millis(),
						res.Statistics.AvgRTT.Millis(),
						res.Statistics.MaxRTT.Millis(),
						res.Statistics.MdevRTT.Millis(),
					)
				}
				if stats.Received == 0 {
					return app.WithExitCode(serrors.New("no reply packet received"), 1)
				}
			case "json":
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				enc.SetEscapeHTML(false)
				return enc.Encode(res)
			case "yaml":
				enc := yaml.NewEncoder(os.Stdout)
				return enc.Encode(res)
			}

			return nil
		},
	}

	envFlags.Register(cmd.Flags())
	cmd.Flags().Uint16Var(&flags.isd, "isd", 0, "Force using the specified ISD for path lookup (optional). If this matches the local public ISD, public paths are used; otherwise, private paths for that ISD are used.")
	cmd.Flags().BoolVar(&flags.privateOnly, "private-only", false, "Use only private paths; error if none available")
	cmd.Flags().BoolVarP(&flags.interactive, "interactive", "i", false, "interactive mode")
	cmd.Flags().BoolVar(&flags.noColor, "no-color", false, "disable colored output")
	cmd.Flags().DurationVar(&flags.timeout, "timeout", time.Second, "timeout per packet")
	cmd.Flags().StringVar(&flags.sequence, "sequence", "", app.SequenceUsage)
	cmd.Flags().BoolVar(&flags.healthyOnly, "healthy-only", false, "only use healthy paths")
	cmd.Flags().BoolVar(&flags.refresh, "refresh", false, "set refresh flag for path request")
	cmd.Flags().DurationVar(&flags.interval, "interval", time.Second, "time between packets")
	cmd.Flags().Uint16VarP(&flags.count, "count", "c", 0, "total number of packets to send")
	cmd.Flags().UintVarP(&flags.size, "payload-size", "s", 0,
		`number of bytes to be sent in addition to the SCION Header and SCMP echo header;
the total size of the packet is still variable size due to the variable size of
the SCION path.`,
	)
	cmd.Flags().UintVar(&flags.pktSize, "packet-size", 0,
		`number of bytes to be sent including the SCION Header and SCMP echo header,
the desired size must provide enough space for the required headers. This flag
overrides the 'payload_size' flag.`,
	)
	cmd.Flags().BoolVar(&flags.maxMTU, "max-mtu", false,
		`choose the payload size such that the sent SCION packet including the SCION Header,
SCMP echo header and payload are equal to the MTU of the path. This flag overrides the
'payload_size' and 'packet_size' flags.`)
	cmd.Flags().StringVar(&flags.logLevel, "log.level", "", app.LogLevelUsage)
	cmd.Flags().StringVar(&flags.tracer, "tracing.agent", "", "Tracing agent address")
	cmd.Flags().BoolVar(&flags.epic, "epic", false, "Enable EPIC for path probing.")
	cmd.Flags().StringVar(&flags.format, "format", "human",
		"Specify the output format (human|json|yaml)")
	return cmd
}

func calcMaxPldSize(local, remote addr.Addr, dPath snet.DataplanePath, mtu int) (int, error) {
	overhead, err := ping.Size(local, remote, dPath, 0)
	if err != nil {
		return 0, err
	}
	return mtu - overhead, nil
}

// calculateStats computes the Stats from the ping stats and updates
func calculateStats(s ping.Stats, replies []PingUpdate, run time.Duration) Stats {
	var loss int
	if s.Sent != 0 {
		loss = 100 - s.Received*100/s.Sent
	}

	stats := Stats{
		Stats: s,
		Loss:  loss,
		Time:  durationMillis(run),
	}

	if len(replies) == 0 {
		return stats
	}
	minRTT := replies[0].RTT
	maxRTT := replies[0].RTT
	var sum durationMillis
	for i := range len(replies) {
		if replies[i].RTT < minRTT {
			minRTT = replies[i].RTT
		}
		if replies[i].RTT > maxRTT {
			maxRTT = replies[i].RTT
		}
		sum += replies[i].RTT
	}
	avgRTT := durationMillis(int(sum) / len(replies))

	// standard deviation
	var sd float64
	for i := range len(replies) {
		sd += math.Pow(float64(replies[i].RTT-avgRTT), 2)
	}
	mdevRTT := math.Sqrt(sd / float64(len(replies)))
	stats.MinRTT = minRTT
	stats.MaxRTT = maxRTT
	stats.AvgRTT = avgRTT
	stats.MdevRTT = durationMillis(mdevRTT)
	return stats
}
