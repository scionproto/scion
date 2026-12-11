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

// Command traffic pings between all ASes of a containerlab topology generated
// by testgen, to give the monitoring dashboards something to show.
// When interrupted, it finishes the current round first.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/scionproto/scion/testing/clab/e2e"
)

var (
	genDir = flag.String("gen", "gen",
		"testgen output directory")
	lab = flag.String("lab", "scion",
		"containerlab lab name")
	dockerCmd = flag.String("docker", "docker",
		`docker command (e.g. "sudo docker")`)
	scionBin = flag.String("scion", "/app/scion",
		"path of the scion CLI inside the node")
	interval = flag.Duration("interval", 10*time.Millisecond,
		"time between packets to an AS")
	round = flag.Duration("round", 10*time.Second,
		"length of a round")
	duration = flag.Duration("duration", 0,
		"stop after this long; 0 runs until interrupted")
)

func main() {
	os.Exit(run())
}

func run() int {
	flag.Parse()
	count := int(*round / max(*interval, 1))
	if count < 1 || count > 65535 {
		fmt.Fprintf(os.Stderr,
			"Error: --round / --interval must be in [1, 65535], is %d\n", count)
		return 1
	}
	eps, err := e2e.LoadEndpoints(*genDir, *lab)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", err)
		return 1
	}
	if len(eps) < 2 {
		fmt.Fprintf(os.Stderr, "Error: need at least 2 ASes, found %d\n", len(eps))
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}
	go func() {
		<-ctx.Done()
		// A second Ctrl-C ends the program at once.
		stop()
		fmt.Println("stopping after this round")
	}()

	pairs := len(eps) * (len(eps) - 1)
	fmt.Printf("lab %q: %d ASes, %d packets per AS pair every %s, Ctrl-C to stop\n",
		*lab, len(eps), count, *round)
	for i := 1; ctx.Err() == nil; i++ {
		failed := sendRound(eps, count)
		line := fmt.Sprintf("round %d: %d/%d AS pairs ok", i, pairs-len(failed), pairs)
		if len(failed) > 0 {
			line += ", no reply: " + strings.Join(failed, ", ")
		}
		fmt.Println(line)
	}
	return 0
}

// sendRound returns the AS pairs that got no reply.
func sendRound(eps []e2e.Endpoint, count int) []string {
	var (
		mu     sync.Mutex
		failed []string
		wg     sync.WaitGroup
	)
	for _, src := range eps {
		wg.Go(func() {
			f := pingAll(src, eps, count)
			mu.Lock()
			defer mu.Unlock()
			failed = append(failed, f...)
		})
	}
	wg.Wait()
	slices.Sort(failed)
	return failed
}

// pingAll returns the pairs from src that got no reply.
func pingAll(src e2e.Endpoint, eps []e2e.Endpoint, count int) []string {
	var script strings.Builder
	var dsts []string
	for _, dst := range eps {
		if dst.IA == src.IA {
			continue
		}
		dsts = append(dsts, dst.IA)
		// --refresh gives the control service and daemon dashboards path lookups to show.
		ping := shellJoin(*scionBin, "ping", dst.SCIONAddr(),
			"--sciond", src.SciondAddr(),
			"-c", strconv.Itoa(count),
			"--interval", interval.String(),
			"--max-mtu",
			"--refresh")
		fmt.Fprintf(&script,
			"(%s >/dev/null 2>&1 || echo %s) &\n", ping, shellQuote(dst.IA))
	}
	script.WriteString("wait\n")

	ctx, cancel := context.WithTimeout(context.Background(), *round+time.Minute)
	defer cancel()
	name, argv := e2e.Docker{Cmd: *dockerCmd}.
		Exec(src.Container, "sh", "-c", script.String())
	cmd := exec.CommandContext(ctx, name, argv...)
	// The terminal sends Ctrl-C to the whole process group. Keep docker exec
	// out of it, so that the round can finish.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.Output()
	if err != nil {
		out = []byte(strings.Join(dsts, "\n"))
	}
	var failed []string
	for _, dst := range strings.Fields(string(out)) {
		failed = append(failed, src.IA+" → "+dst)
	}
	return failed
}

func shellJoin(args ...string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuote(a)
	}
	return strings.Join(quoted, " ")
}

// shellQuote quotes s for sh, which would otherwise expand the brackets of
// IPv6 SCION addresses as a pattern.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
