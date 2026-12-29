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

//go:build linux && (amd64 || arm64)

package afxdp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKernelMemory(t *testing.T) {
	var conf SocketConfig
	require.NoError(t, conf.ValidateAndSetDefaults())
	const rings = 2048 * (3*16 + 2*8)
	assert.EqualValues(t, rings, conf.KernelMemory(0))
	assert.EqualValues(t, 4096*152+rings, conf.KernelMemory(4096))
}

func TestAvailableMemory(t *testing.T) {
	const meminfo = "MemTotal:       63481572 kB\n" +
		"MemFree:         1290556 kB\n" +
		"MemAvailable:   55477932 kB\n"
	testCases := map[string]struct {
		meminfo, free, reserved string // Files that don't exist if empty.
		memory, hugepages       uint64
		wantErr                 bool
	}{
		"hugepages": {
			meminfo: meminfo, free: "200\n", reserved: "4\n",
			memory: 55477932 << 10, hugepages: 196 * HugepageSize,
		},
		"all hugepages reserved": {
			meminfo: meminfo, free: "4\n", reserved: "4\n",
			memory: 55477932 << 10,
		},
		"kernel without hugepages": {
			meminfo: meminfo,
			memory:  55477932 << 10,
		},
		"no MemAvailable": {
			meminfo: "MemTotal:       63481572 kB\n",
			wantErr: true,
		},
		"no meminfo": {
			wantErr: true,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			proc, sys := t.TempDir(), t.TempDir()
			dir := filepath.Join(sys, "kernel/mm/hugepages/hugepages-2048kB")
			require.NoError(t, os.MkdirAll(dir, 0o755))
			for path, content := range map[string]string{
				filepath.Join(proc, "meminfo"):       tc.meminfo,
				filepath.Join(dir, "free_hugepages"): tc.free,
				filepath.Join(dir, "resv_hugepages"): tc.reserved,
			} {
				if content != "" {
					require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
				}
			}
			memory, hugepages, err := availableMemory(proc, sys)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.memory, memory)
			assert.Equal(t, tc.hugepages, hugepages)
		})
	}

	memory, _, err := AvailableMemory()
	require.NoError(t, err)
	assert.NotZero(t, memory)
}
