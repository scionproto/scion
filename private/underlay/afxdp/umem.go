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
	"math/bits"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// maxSharedUMEMLen avoids [CVE-2025-21997] (Linux 5.16 to 6.13.8),
// which aliases frames beyond 4 GiB.
//
// [CVE-2025-21997]: https://www.cve.org/CVERecord?id=CVE-2025-21997
const maxSharedUMEMLen = 4 << 30

// MaxSocketsPerUMEM returns how many sockets can share a [UMEM],
// given the size of each one's frames in total. 1 means that they can't share.
// See [SocketConfig.KernelMemory] for what sharing costs.
func MaxSocketsPerUMEM(bytesPerSocket uint64) int {
	return int(max(1, maxSharedUMEMLen/max(1, bytesPerSocket)))
}

// checkKernel returns an error if the kernel isn't supported.
// release is what uname -r prints.
//
// Before Linux 5.13, packets that reach the end of their frame, as SCMP errors often do,
// get lost along with the frame.
// From 5.16 to 5.19.7, sharing a [UMEM] corrupts packets ([CVE-2022-49972]).
// Some 5.14 kernels of distributions have that bug as well.
// RHEL 9 fixed it in 5.14.0-234, but the versions of others don't tell.
// The remaining kernels before 6.0 work, but are no longer maintained.
//
// [CVE-2022-49972]: https://www.cve.org/CVERecord?id=CVE-2022-49972
func checkKernel(release string) error {
	var major, minor int
	_, _ = fmt.Sscanf(release, "%d.%d", &major, &minor)
	if major >= 6 || major == 5 && minor == 15 || isFixedRHEL9(release) {
		return nil
	}
	return fmt.Errorf("AF_XDP requires Linux 5.15, Linux 6.0 or later, "+
		"or RHEL 9.2 or later, but this is %q", release)
}

// isFixedRHEL9 reports whether release is a kernel of RHEL 9 or a derivative
// without CVE-2022-49972, such as 5.14.0-284.11.1.el9_2.x86_64.
func isFixedRHEL9(release string) bool {
	build, ok := strings.CutPrefix(release, "5.14.0-")
	build, _, _ = strings.Cut(build, ".")
	n, err := strconv.Atoi(build)
	return ok && err == nil && n >= 234 && strings.Contains(release, ".el9")
}

// kernelRelease returns what uname -r prints, or "" if that fails.
func kernelRelease() string {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return ""
	}
	return unix.ByteSliceToString(uts.Release[:])
}

// CanLock reports whether RLIMIT_MEMLOCK allows for length bytes of UMEM in total.
// It doesn't account for what the user's other processes have locked.
func CanLock(length uint64) bool {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit); err == nil &&
		limit.Cur >= length {
		return true
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	err := unix.Capget(&header, &data[0])
	return err == nil && data[0].Effective&(1<<unix.CAP_IPC_LOCK) != 0
}

// UMEM is a memory region divided into equally sized frames.
// Sockets that share it can send each other's packets without copying them.
// Check [MaxSocketsPerUMEM] before sharing.
//
// The kernel makes all sockets of a UMEM use the mode of the first one.
// So that NICs with and without zero-copy can share frames,
// the region is registered up to twice, once per mode.
type UMEM struct {
	mem       []byte
	mapped    []byte // mem, padded to whole hugepages.
	frameSize uint32
	hugepages bool

	// zerocopyFD and copyFD are the sockets that own the registration
	// for each mode, 0 if none.
	zerocopyFD, copyFD int
	// hasTxMetadata is set if the kernel supports TX metadata,
	// which checksum offload needs.
	hasTxMetadata bool
	// unregistered is when a failed open last dropped a registration.
	// See [UMEM.register].
	unregistered time.Time
}

// NewUMEM allocates a UMEM. It isn't registered with the kernel until [UMEM.Open].
func NewUMEM(numFrames, frameSize uint32, preferHugepages bool) (*UMEM, error) {
	length := uintptr(numFrames) * uintptr(frameSize)
	mapped, hugepages, err := mmapUMEM(length, preferHugepages)
	if err != nil {
		return nil, fmt.Errorf("mmap UMEM: %w", err)
	}
	return &UMEM{
		mem:       mapped[:length:length],
		mapped:    mapped,
		frameSize: frameSize,
		hugepages: hugepages,
	}, nil
}

// Bytes returns the whole region. Frame addresses are offsets into it.
func (u *UMEM) Bytes() []byte { return u.mem }

// IsHugepages reports whether the region was mmapped via hugepages.
func (u *UMEM) IsHugepages() bool { return u.hugepages }

// Close unmaps the region. Close all sockets first.
func (u *UMEM) Close() error {
	if u.mapped == nil {
		return nil
	}
	mapped := u.mapped
	u.mem, u.mapped = nil, nil
	if err := unix.Munmap(mapped); err != nil {
		return fmt.Errorf("munmap UMEM: %w", err)
	}
	return nil
}

// Open binds an AF_XDP socket to the target NIC queue, in copy mode if zero-copy
// is unavailable or not preferred. fill are up to conf.RxSize frames to receive into.
// Unless conf.TxOnly is set, it also registers the socket in xsks_map.
// iface must have an attached XDP program. Open isn't safe for concurrent use.
func (u *UMEM) Open(
	conf SocketConfig, iface *Interface, preferZerocopy bool, fill []uint64,
) (*Socket, error) {
	conf.FrameSize = u.frameSize
	if err := conf.ValidateAndSetDefaults(); err != nil {
		return nil, err
	}
	if !preferZerocopy {
		return u.open(conf, iface, false, fill)
	}
	reason := iface.noZerocopy
	if reason == nil {
		s, err := u.open(conf, iface, true, fill)
		if err == nil || errors.Is(err, unix.EBUSY) {
			return s, err // EBUSY: the queue is taken.
		}
		reason = err
		// The driver has no zero-copy support, so don't bother with its other queues.
		// veth returns EOPNOTSUPP because it lacks ndo_xsk_wakeup.
		// Other errors, such as EINVAL from virtio_net, can have all sorts of reasons.
		if errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP) {
			iface.noZerocopy = err
		}
	}
	s, err := u.open(conf, iface, false, fill)
	if err != nil {
		return nil, fmt.Errorf("%w (with zero-copy: %w)", err, reason)
	}
	s.copyReason = reason
	return s, nil
}

// open opens a socket in the given mode. Don't reuse the socket to try another mode:
// a driver that failed to set up zero-copy may already have taken frames
// from the fill ring.
func (u *UMEM) open(
	conf SocketConfig, iface *Interface, zerocopy bool, fill []uint64,
) (_ *Socket, err error) {
	fd, err := unix.Socket(unix.AF_XDP, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, fmt.Errorf("opening AF_XDP socket: %w", err)
	}
	s := &Socket{
		conf:        conf,
		umem:        u,
		isZerocopy:  zerocopy,
		maxInFlight: conf.maxInFlight(zerocopy),
		fd:          fd,
		wakeup:      wakeupTxQueue,
		filled:      u.newFrameSet(),
		inFlight:    u.newFrameSet(),
		ifaceName:   iface.Name(),
	}
	registered := false
	defer func() {
		if err != nil {
			_ = s.Close()
			if registered {
				u.unregistered = time.Now()
			}
		}
	}()

	// XDP_USE_NEED_WAKEUP lets [Socket.FlushTx] skip sendto while the TX flag is clear.
	sa := unix.RawSockaddrXDP{
		Family:   unix.AF_XDP,
		Flags:    unix.XDP_COPY | unix.XDP_USE_NEED_WAKEUP,
		Ifindex:  uint32(iface.ifIndex),
		Queue_id: conf.QueueID,
	}
	ownerFD := &u.copyFD
	if zerocopy {
		ownerFD = &u.zerocopyFD
		sa.Flags = unix.XDP_ZEROCOPY | unix.XDP_USE_NEED_WAKEUP
	}
	if *ownerFD != 0 {
		// The kernel takes the other flags from the owner and rejects them here.
		sa.Flags = unix.XDP_SHARED_UMEM
		sa.Shared_umem_fd = uint32(*ownerFD)
	} else {
		if err := u.register(fd); err != nil {
			return nil, err
		}
		registered = true
	}

	if err := s.openRings(); err != nil {
		return nil, err
	}
	// Before bind, because that's when drivers take their first frames.
	s.Fill(fill)

	if err := rawBind(fd, &sa); err != nil {
		return nil, fmt.Errorf("binding socket: %w", err)
	}

	// TX-only sockets receive no redirected packets.
	// An Interface from [NewTxInterface] has no xsks_map either.
	if !conf.TxOnly {
		if err := registerXSK(iface, fd, conf.QueueID); err != nil {
			return nil, fmt.Errorf("registering XSK: %w", err)
		}
	}

	// Enable offload only if metadata was accepted, the device advertises AF_XDP
	// tx-checksum, and this queue uses zero-copy.
	if u.hasTxMetadata && zerocopy {
		// If support cannot be verified, disable offload rather than risk sending
		// partial checksums that the NIC does not complete.
		offload, err := queryTxChecksumOffload(iface.ifIndex)
		s.isCsumOffload = err == nil && offload
	}
	if registered {
		*ownerFD = fd
	}
	return s, nil
}

// register registers the region with the kernel, which pins it.
// Each registration counts against RLIMIT_MEMLOCK.
func (u *UMEM) register(fd int) error {
	for {
		// Request TX metadata for checksum offload; retry without it if unsupported.
		reg := unix.XDPUmemReg{
			Addr:            uint64(uintptr(unsafe.Pointer(&u.mem[0]))),
			Len:             uint64(len(u.mem)),
			Size:            u.frameSize,
			Headroom:        0,
			Flags:           unix.XDP_UMEM_TX_METADATA_LEN,
			Tx_metadata_len: TxMetadataLen,
		}
		err := setsockopt(
			fd, unix.SOL_XDP, unix.XDP_UMEM_REG,
			unsafe.Pointer(&reg), unsafe.Sizeof(reg),
		)
		u.hasTxMetadata = err == nil
		if err != nil && err != unix.ENOBUFS {
			reg.Flags = 0
			reg.Tx_metadata_len = 0
			err = setsockopt(
				fd, unix.SOL_XDP, unix.XDP_UMEM_REG,
				unsafe.Pointer(&reg), unsafe.Sizeof(reg),
			)
		}
		if err == nil {
			return nil
		}
		if err != unix.ENOBUFS {
			return fmt.Errorf("setsockopt XDP_UMEM_REG: %w", err)
		}
		// The kernel unpins asynchronously, so a registration
		// that we just dropped may still count.
		if time.Since(u.unregistered) > time.Second {
			return fmt.Errorf(
				"setsockopt XDP_UMEM_REG: RLIMIT_MEMLOCK is too low: %w", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// forget keeps new sockets from joining fd, which is about to be closed.
func (u *UMEM) forget(fd int) {
	if u.zerocopyFD == fd {
		u.zerocopyFD = 0
	}
	if u.copyFD == fd {
		u.copyFD = 0
	}
}

// frameSet is a bitmap of UMEM frames. Any address within a frame stands for the frame.
type frameSet struct {
	bits           []uint64
	frameSizeShift uint8
}

func (u *UMEM) newFrameSet() frameSet {
	numFrames := len(u.mem) / int(u.frameSize)
	return frameSet{
		bits:           make([]uint64, (numFrames+63)/64),
		frameSizeShift: uint8(bits.TrailingZeros32(u.frameSize)),
	}
}

func (f *frameSet) add(addr uint64) {
	i := addr >> (f.frameSizeShift % 64) // % 64 elides the shift check.
	f.bits[i/64] |= 1 << (i % 64)
}

// remove returns false if the frame wasn't in the set.
func (f *frameSet) remove(addr uint64) bool {
	i := addr >> (f.frameSizeShift % 64)
	word, bit := &f.bits[i/64], uint64(1)<<(i%64)
	if *word&bit == 0 {
		return false
	}
	*word &^= bit
	return true
}
