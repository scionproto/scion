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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/prometheus/procfs"
)

// KernelMemory estimates how many bytes the kernel needs for a socket
// whose [UMEM] has umemFrames frames in total.
// That's on top of the UMEM, and rather too much than too little.
//
// Every socket has its own [table] of all frames,
// so if n sockets share a UMEM and each one adds frames to it, the tables grow with n².
//
// [table]: https://github.com/torvalds/linux/blob/v6.18/net/xdp/xsk_buff_pool.c#L70
func (c *SocketConfig) KernelMemory(umemFrames uint64) uint64 {
	// struct xdp_buff_xsk and a DMA address. Linux 6.6 to 6.12 need the most.
	const perFrame = 144 + 8
	// The kernel has a second copy of the TX ring.
	const descLen, addrLen = 16, 8
	rings := descLen*(uint64(c.RxSize)+2*uint64(c.TxSize)) +
		addrLen*(uint64(c.RxSize)+uint64(c.CqSize))
	return perFrame*umemFrames + rings
}

// AvailableMemory returns how many bytes the system can give to new programs,
// and how many more in free hugepages of [HugepageSize].
func AvailableMemory() (memory, hugepages uint64, err error) {
	return availableMemory("/proc", "/sys")
}

func availableMemory(proc, sys string) (memory, hugepages uint64, err error) {
	fs, err := procfs.NewFS(proc)
	if err != nil {
		return 0, 0, err
	}
	info, err := fs.Meminfo()
	if err != nil {
		return 0, 0, fmt.Errorf("reading meminfo: %w", err)
	}
	if info.MemAvailableBytes == nil {
		return 0, 0, errors.New("meminfo has no MemAvailable")
	}

	// Kernels without hugepage support lack these files.
	dir := filepath.Join(sys, "kernel/mm/hugepages/hugepages-2048kB")
	free, _ := readUint(filepath.Join(dir, "free_hugepages"))
	reserved, _ := readUint(filepath.Join(dir, "resv_hugepages"))
	return *info.MemAvailableBytes, (free - min(free, reserved)) * HugepageSize, nil
}

func readUint(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}
