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
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/private/underlay/ebpf"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

var (
	ErrRXRegionIsEmpty   = errors.New("rx region is empty")
	ErrTXRegionIsEmpty   = errors.New("tx region is empty")
	ErrCQRegionIsEmpty   = errors.New("cq region is empty")
	ErrNumFramesTooSmall = errors.New("NumFrames must be >= TxSize + RxSize")
)

// Interface owns the XDP program and eBPF maps attached to a network interface.
type Interface struct {
	ifIndex int
	iface   *net.Interface
	spec    *ciliumebpf.CollectionSpec
	coll    *ciliumebpf.Collection
	xdpLink link.Link
	// txProg is [NewTxInterface]'s standalone XDP_PASS program;
	// [NewInterface] leaves it nil.
	txProg *ciliumebpf.Program
	// noZerocopy is set if zero-copy is known not to work on this interface.
	noZerocopy error
}

// NewInterface attaches an XDP program to the named network interface.
// The program redirects packets matching address/port filters to AF_XDP sockets.
func NewInterface(ifaceName string) (*Interface, error) {
	if err := checkKernel(kernelRelease()); err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("fetching interface by name: %w", err)
	}

	spec, err := ebpf.LoadSockfilterSpec()
	if err != nil {
		return nil, fmt.Errorf("loading sockfilter spec: %w", err)
	}

	coll, err := ciliumebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("creating eBPF collection: %w", err)
	}

	// Keep in sync with ebpf.DropReasonNames.
	if dc := coll.Maps["drop_counters"]; dc == nil {
		coll.Close()
		return nil, fmt.Errorf("no map named drop_counters found")
	} else if got, want := dc.MaxEntries(), uint32(len(ebpf.DropReasonNames)); got != want {
		coll.Close()
		return nil, fmt.Errorf(
			"drop_counters has %d entries, but ebpf.DropReasonNames has %d", got, want)
	}

	prog := coll.Programs["bpf_sock_filter"]
	if prog == nil {
		coll.Close()
		return nil, fmt.Errorf("no program named bpf_sock_filter found")
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: iface.Index,
	})
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("attaching XDP program: %w", err)
	}

	return &Interface{
		ifIndex:    iface.Index,
		iface:      iface,
		spec:       spec,
		coll:       coll,
		xdpLink:    xdpLink,
		noZerocopy: checkZerocopy(iface.Name),
	}, nil
}

// NewTxInterface prepares a netdevice for TX-only AF_XDP. It attaches XDP_PASS
// but no sockfilter, RX redirection, or drop counters. The program is required
// because drivers such as mlx5 allocate XSK queues only in XDP mode and reject
// bind with EINVAL otherwise. XDP_PASS leaves RX traffic on the normal stack.
// This supports packet generators such as the router benchmark's brload.
// Every socket opened on the returned Interface must set [SocketConfig.TxOnly].
func NewTxInterface(ifaceName string) (*Interface, error) {
	if err := checkKernel(kernelRelease()); err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("fetching interface by name: %w", err)
	}

	// Build the XDP_PASS program in code to avoid an .o artifact.
	// It uses no helpers, so the "GPL" license string is a formality.
	prog, err := ciliumebpf.NewProgram(&ciliumebpf.ProgramSpec{
		Name:    "afxdp_txpass",
		Type:    ciliumebpf.XDP,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 2), // XDP_PASS
			asm.Return(),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("creating XDP_PASS program: %w", err)
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   prog,
		Interface: iface.Index,
	})
	if err != nil {
		prog.Close()
		return nil, fmt.Errorf("attaching XDP_PASS program: %w", err)
	}

	return &Interface{
		ifIndex: iface.Index,
		iface:   iface,
		xdpLink: xdpLink,
		txProg:  prog,
	}, nil
}

// Close detaches the XDP program and releases all eBPF resources.
func (i *Interface) Close() error {
	var errs []error
	if i.xdpLink != nil {
		if err := i.xdpLink.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing XDP link: %w", err))
		}
		i.xdpLink = nil
	}
	if i.coll != nil {
		i.coll.Close()
		i.coll = nil
	}
	if i.txProg != nil {
		if err := i.txProg.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing XDP_PASS program: %w", err))
		}
		i.txProg = nil
	}
	return errors.Join(errs...)
}

// Name returns the underlying netdevice name (for example, "eth0")
// used as a metric label.
func (i *Interface) Name() string {
	return i.iface.Name
}

// ReadDropCounters returns the current per-reason XDP_DROP totals summed across
// all possible CPUs. Indices align with [ebpf.DropReasonNames].
func (i *Interface) ReadDropCounters() ([len(ebpf.DropReasonNames)]uint64, error) {
	var totals [len(ebpf.DropReasonNames)]uint64
	m := i.coll.Maps["drop_counters"]
	if m == nil {
		return totals, errors.New("no map named drop_counters found")
	}
	// PERCPU_ARRAY lookups return one uint64 per possible CPU.
	for reason := range len(ebpf.DropReasonNames) {
		var perCPU []uint64
		if err := m.Lookup(uint32(reason), &perCPU); err != nil {
			return totals, fmt.Errorf("reading drop_counters[%d]: %w", reason, err)
		}
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		totals[reason] = sum
	}
	return totals, nil
}

// AddAddrPort adds an address/port filter to the sockfilter map.
// Packets matching the filter are redirected to AF_XDP sockets.
func (i *Interface) AddAddrPort(addrPort netip.AddrPort) error {
	sockMapFlt := i.coll.Maps["sock_map_flt"]
	if sockMapFlt == nil {
		return fmt.Errorf("no map named sock_map_flt found")
	}

	// Build the key matching the sockfilter addrPort structure.
	var key [20]byte
	addr := addrPort.Addr()
	if addr.Is4() || addr.Is4In6() {
		addrBytes := addr.As4()
		copy(key[0:4], addrBytes[0:4])
		key[18] = byte(4) // type = IPv4
	} else {
		addrBytes := addr.As16()
		copy(key[0:16], addrBytes[0:16])
		key[18] = byte(6) // type = IPv6
	}
	binary.BigEndian.PutUint16(key[16:18], addrPort.Port())

	b := uint8(0) // value is unused
	if err := sockMapFlt.Put(key, b); err != nil {
		return fmt.Errorf("adding address/port to sockfilter map: %w", err)
	}
	return nil
}

type SocketConfig struct {
	// QueueID identifies the NIC RX/TX queue to bind to.
	QueueID uint32
	// NumFrames is this socket's share of the UMEM: RxSize frames for receiving
	// the rest caps the packets in flight.
	NumFrames uint32
	// FrameSize defines the size of each UMEM frame in bytes. Ignored by [UMEM.Open].
	FrameSize uint32
	// RxSize sets the number of descriptors in the RX ring.
	RxSize uint32
	// TxSize sets the number of descriptors in the TX ring.
	TxSize uint32
	// CqSize sets the number of entries in the completion ring.
	CqSize uint32
	// BatchSize caps how many completions are reclaimed at once.
	// It's clamped to 256.
	BatchSize uint32
	// TxOnly disables RX and XDP redirection. A TX-only socket's fill ring is
	// registered but left empty, and RxSize is forced to 0.
	// Requires an Interface from [NewTxInterface].
	TxOnly bool
}

func (c *SocketConfig) ValidateAndSetDefaults() error {
	if c.NumFrames == 0 {
		c.NumFrames = DefaultNumFrames
	}
	if c.FrameSize == 0 {
		c.FrameSize = DefaultFrameSize
	}
	if c.TxOnly {
		// RxSize 0 gives TX the entire UMEM and reduces the minimum to
		// NumFrames >= TxSize.
		c.RxSize = 0
	} else if c.RxSize == 0 {
		c.RxSize = DefaultRxQueueSize
	}
	if c.TxSize == 0 {
		c.TxSize = DefaultTxQueueSize
	}
	if c.CqSize == 0 {
		c.CqSize = DefaultCompletionRingSize
	}
	if c.BatchSize == 0 {
		c.BatchSize = DefaultBatchSize
	}
	// Larger batches cause latency spikes in copy mode.
	if c.BatchSize > 256 {
		c.BatchSize = 256
	}
	if pageSize := uint32(os.Getpagesize()); c.FrameSize > pageSize {
		return fmt.Errorf("frame_size %d exceeds system page size (%d)",
			c.FrameSize, pageSize)
	}
	if c.NumFrames < c.TxSize+c.RxSize {
		return ErrNumFramesTooSmall
	}
	return nil
}

func (c *SocketConfig) maxInFlight(zerocopy bool) uint32 {
	n := c.NumFrames - c.RxSize
	if !zerocopy {
		// sendto is a silent no-op while the completion ring is full.
		n = min(n, c.CqSize)
	}
	return n
}

const (
	DefaultNumFrames          = 4096
	DefaultFrameSize          = 2048
	DefaultTxQueueSize        = 2048
	DefaultRxQueueSize        = DefaultTxQueueSize
	DefaultCompletionRingSize = 2048
	DefaultBatchSize          = 64 // Completions reclaimed per poll

	// TxMetadataLen is the headroom in front of each TX packet for struct
	// xsk_tx_metadata (linux/if_xdp.h), enough for XDP_TXMD_FLAGS_CHECKSUM.
	// Once registered, the kernel insists on it, with or without checksum offload.
	TxMetadataLen = 16

	// HugepageSize is the size of the pages that [NewUMEM] prefers.
	HugepageSize = 2 << 20
)

type queuePtrs struct {
	// cachedProd caches the producer index. RX and completion rings reload *prod
	// only after cached entries run out, avoiding atomic loads.
	// On TX it advances ahead of *prod until [Socket.FlushTx] stores it.
	cachedProd uint32

	// cachedCons caches the consumer index. Userspace advances it per RX/completion
	// entry and stores it to *cons once per batch. On TX it holds *cons + size,
	// the bound for cachedProd.
	cachedCons uint32

	// mask is size-1. AF_XDP requires ring sizes to be powers of two.
	mask uint32

	// size is the number of entries in the ring.
	size uint32

	// prod points to the shared mmap producer index, updated by the kernel for
	// completion rings and by userspace for fill rings.
	prod *uint32

	// cons points to the shared mmap consumer index, advanced by userspace for
	// completion rings and by the kernel for fill rings.
	cons *uint32

	// flags points to the shared ring flags. With XDP_USE_NEED_WAKEUP, the kernel sets
	// XDP_RING_NEED_WAKEUP when it needs a kick (sendto for TX). Some zero-copy drivers
	// clear it on TX while they poll, letting the busy TX path skip sendto.
	flags *uint32
}

// xdpUQueue is an RX/TX ring of unix.XDPDesc entries into UMEM.
// It's indexed like [xdpUMemQueue], whose entries are bare uint64 UMEM addresses.
type xdpUQueue struct {
	queuePtrs
	descs []unix.XDPDesc
}

// xdpUMemQueue is a fill or completion ring of raw UMEM offsets
// shared by the kernel and userspace.
//
// See [AF_XDP rings].
//
// [AF_XDP rings]: https://www.kernel.org/doc/html/latest/networking/af_xdp.html#rings
type xdpUMemQueue struct {
	queuePtrs
	// addrs is the power-of-two-sized ring of raw UMEM addresses.
	// Completion entries echo the TX descriptor addresses.
	addrs []uint64
}

func rawBind(fd int, sa *unix.RawSockaddrXDP) error {
	_, _, e := unix.Syscall(unix.SYS_BIND,
		uintptr(fd),
		uintptr(unsafe.Pointer(sa)),
		unsafe.Sizeof(*sa),
	)
	if e != 0 {
		return e
	}
	return nil
}

func setsockopt(fd, level, name int, val unsafe.Pointer, vallen uintptr) error {
	_, _, e := unix.Syscall6(unix.SYS_SETSOCKOPT,
		uintptr(fd), uintptr(level), uintptr(name),
		uintptr(val), vallen, 0)
	if e != 0 {
		return e
	}
	return nil
}

func getsockopt(fd, level, name int, val unsafe.Pointer, vallen uintptr) error {
	l := uint32(vallen) // socklen_t
	_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT,
		uintptr(fd),
		uintptr(level),
		uintptr(name),
		uintptr(val),
		uintptr(unsafe.Pointer(&l)),
		0,
	)
	if e != 0 {
		return e
	}
	return nil
}

// mmapRegion maps RX/TX/FQ/CQ rings on the AF_XDP socket.
func mmapRegion(fd int, length uintptr, offset uintptr) ([]byte, error) {
	return unix.Mmap(fd, int64(offset), int(length),
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_SHARED|unix.MAP_POPULATE)
}

// mmapUMEM maps anonymous, page-backed UMEM.
// It prefers 2 MB huge pages for fewer TLB misses and falls back to normal pages.
// With huge pages, buf can be longer than length.
func mmapUMEM(
	length uintptr, preferHugepages bool,
) (buf []byte, hugepages bool, err error) {
	if preferHugepages {
		// MAP_HUGETLB reduces TLB misses for large UMEM regions.
		// Unlike mmap, munmap rejects lengths that aren't
		// a multiple of the huge page size.
		rounded := (length + HugepageSize - 1) &^ (HugepageSize - 1)
		buf, err = unix.Mmap(-1, 0, int(rounded),
			unix.PROT_READ|unix.PROT_WRITE,
			unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_HUGETLB|unix.MAP_HUGE_2MB)
		if err == nil {
			return buf, true, nil
		}
	}
	buf, err = unix.Mmap(-1, 0, int(length),
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_POPULATE)
	return buf, false, err
}

// makeQueue builds an RX/TX descriptor queue from an mmap region and offsets.
func makeQueue(
	region []byte, off unix.XDPRingOffset, size uint32, isTx bool,
) (*xdpUQueue, error) {
	if len(region) == 0 {
		if isTx {
			return nil, ErrTXRegionIsEmpty
		}
		return nil, ErrRXRegionIsEmpty
	}
	base := unsafe.Pointer(&region[0])

	prod := (*uint32)(unsafe.Add(base, off.Producer))
	cons := (*uint32)(unsafe.Add(base, off.Consumer))
	flags := (*uint32)(unsafe.Add(base, off.Flags))

	descPtr := unsafe.Add(base, off.Desc)
	descs := unsafe.Slice((*unix.XDPDesc)(descPtr), size)

	cachedCons := uint32(0)
	if isTx {
		cachedCons = size
	}

	return &xdpUQueue{
		queuePtrs: queuePtrs{
			mask:       size - 1,
			size:       size,
			prod:       prod,
			cons:       cons,
			flags:      flags,
			cachedProd: 0,
			cachedCons: cachedCons,
		},
		descs: descs,
	}, nil
}

// makeUMemQueue builds a UMEM fill/completion queue from an mmap region and offsets.
func makeUMemQueue(
	region []byte, off unix.XDPRingOffset, size uint32,
) (*xdpUMemQueue, error) {
	if len(region) == 0 {
		return nil, ErrCQRegionIsEmpty
	}
	base := unsafe.Pointer(&region[0])

	prod := (*uint32)(unsafe.Add(base, off.Producer))
	cons := (*uint32)(unsafe.Add(base, off.Consumer))
	flags := (*uint32)(unsafe.Add(base, off.Flags))

	addrPtr := unsafe.Add(base, off.Desc)
	addrs := unsafe.Slice((*uint64)(addrPtr), size)

	return &xdpUMemQueue{
		queuePtrs: queuePtrs{
			flags:      flags,
			mask:       size - 1,
			size:       size,
			prod:       prod,
			cons:       cons,
			cachedProd: 0,
			cachedCons: 0,
		},
		addrs: addrs,
	}, nil
}

// rxAvailable returns the number of RX descriptors available to consume.
func rxAvailable(q *xdpUQueue) uint32 {
	avail := q.cachedProd - q.cachedCons
	if avail > 0 {
		return avail
	}

	q.cachedProd = atomic.LoadUint32(q.prod)
	return q.cachedProd - q.cachedCons
}

// reserveTx reserves nDescs TX descriptors starting at *idx and returns nDescs.
// It returns 0 if fewer than nDescs descriptors are free.
func reserveTx(q *xdpUQueue, nDescs uint32, idx *uint32) int {
	free := q.cachedCons - q.cachedProd
	if free < nDescs {
		cons := atomic.LoadUint32(q.cons)
		q.cachedCons = cons + q.size
		if q.cachedCons-q.cachedProd < nDescs {
			return 0
		}
	}

	*idx = q.cachedProd
	q.cachedProd += nDescs
	return int(nDescs)
}

// umemNbAvail returns the number of UMEM entries available to consume, capped by nb.
func umemNbAvail(q *xdpUMemQueue, nb uint32) uint32 {
	entries := q.cachedProd - q.cachedCons
	if entries == 0 {
		prod := atomic.LoadUint32(q.prod)
		q.cachedProd = prod
		entries = q.cachedProd - q.cachedCons
	}
	if entries > nb {
		return nb
	}
	return entries
}

// umemCompleteFromKernel copies completed UMEM addresses into
// dst and advances the consumer index.
func umemCompleteFromKernel(q *xdpUMemQueue, dst []uint64, nb uint32) uint32 {
	entries := umemNbAvail(q, nb)
	for i := range entries {
		idx := q.cachedCons & q.mask
		dst[i] = q.addrs[idx]
		q.cachedCons++
	}
	if entries > 0 {
		atomic.StoreUint32(q.cons, q.cachedCons)
	}
	return entries
}

// wakeupTxQueue uses zero-length sendto to notify the kernel/NIC of new TX descriptors.
// In copy mode, this is what actually sends the packets.
//
// It's a RawSyscall because sendto never blocks here.
// [unix.Sendto] would let the scheduler take our P, and with few CPUs,
// we'd have to queue for a new one after every call.
func wakeupTxQueue(fd int) error {
	_, _, errno := unix.RawSyscall6(
		unix.SYS_SENDTO, uintptr(fd), 0, 0, unix.MSG_DONTWAIT, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// ignoreBackpressure drops errors that just mean the device is busy.
func ignoreBackpressure(err error) error {
	if err == unix.EAGAIN || err == unix.EBUSY || err == unix.ENOBUFS {
		return nil
	}
	return err
}

// registerXSK adds an AF_XDP socket to xsks_map for XDP redirection.
func registerXSK(iface *Interface, fd int, queueID uint32) error {
	xsksMap := iface.coll.Maps["xsks_map"]
	if xsksMap == nil {
		return fmt.Errorf("no map named xsks_map found")
	}

	if err := xsksMap.Put(queueID, uint32(fd)); err != nil {
		return fmt.Errorf("registering socket in xsks_map: %w", err)
	}
	return nil
}

// copyTxBatch is the kernel's TX_BATCH_SIZE,
// the most packets that one sendto sends in copy mode.
const copyTxBatch = 32

// Socket is an AF_XDP socket bound to one NIC queue.
// Its packets live in a [UMEM] that it may share with other sockets.
//
// The caller manages the frames: [Socket.Fill] and [Socket.Submit] hand them
// to the kernel, [Socket.Receive] and [Socket.Completed] get them back.
//
// One goroutine may receive while another sends.
// Other than that, a Socket isn't safe for concurrent use.
type Socket struct {
	conf          SocketConfig
	umem          *UMEM
	isZerocopy    bool
	copyReason    error
	isCsumOffload bool
	// unsent is how many packets may be left on the TX ring in copy mode.
	// See [Socket.FlushTx].
	unsent uint32
	// txBusy is set if the device was busy at the last flush.
	txBusy bool
	// maxInFlight keeps the socket from hogging a shared UMEM.
	maxInFlight uint32
	fd          int
	wakeup      func(fd int) error // Replaced in tests.

	// filled and inFlight track the frames that the kernel holds for RX and TX.
	filled, inFlight frameSet
	// received and completed count the frames that came back.
	received, completed uint32
	ifaceName           string    // For logs.
	driverBug           sync.Once // To log it only once.

	// tx is the TX descriptor ring. Userspace produces descriptors here;
	// the kernel/NIC consumes them to transmit packets.
	tx *xdpUQueue

	// cq is the UMEM completion ring. The kernel produces frame addresses
	// here when TX packets have been sent and their buffers can be reused.
	cq *xdpUMemQueue

	// rx is the RX descriptor ring. The kernel/NIC produces
	// descriptors here; userspace consumes them via Receive.
	rx *xdpUQueue

	// fq is the UMEM fill ring. Userspace produces frame addresses here
	// to supply fresh buffers for RX; the kernel consumes them.
	fq *xdpUMemQueue

	// txRegion and rxRegion back their ring metadata and descriptor arrays.
	txRegion, rxRegion []byte

	// cqRegion and fqRegion back the completion and fill rings.
	cqRegion, fqRegion []byte
}

// openRings creates and maps the rings.
// TX-only sockets get a fill ring too, even though it stays empty:
// bind fails with EINVAL without one.
func (s *Socket) openRings() error {
	fillSize := s.conf.RxSize
	if s.conf.TxOnly {
		fillSize = s.conf.CqSize
	}
	for _, ring := range []struct {
		name string
		opt  int
		size uint32
	}{
		{"XDP_UMEM_FILL_RING", unix.XDP_UMEM_FILL_RING, fillSize},
		{"XDP_UMEM_COMPLETION_RING", unix.XDP_UMEM_COMPLETION_RING, s.conf.CqSize},
		{"XDP_TX_RING", unix.XDP_TX_RING, s.conf.TxSize},
		{"XDP_RX_RING", unix.XDP_RX_RING, s.conf.RxSize}, // 0 if TX-only.
	} {
		if ring.size == 0 {
			continue
		}
		if err := setsockopt(
			s.fd, unix.SOL_XDP, ring.opt,
			unsafe.Pointer(&ring.size), unsafe.Sizeof(ring.size),
		); err != nil {
			return fmt.Errorf("setsockopt %s: %w", ring.name, err)
		}
	}

	var offs unix.XDPMmapOffsets
	if err := getsockopt(
		s.fd, unix.SOL_XDP, unix.XDP_MMAP_OFFSETS,
		unsafe.Pointer(&offs), unsafe.Sizeof(offs),
	); err != nil {
		return fmt.Errorf("getsockopt XDP_MMAP_OFFSETS: %w", err)
	}

	var err error
	const descLen, addrLen = unsafe.Sizeof(unix.XDPDesc{}), unsafe.Sizeof(uint64(0))

	s.txRegion, err = mmapRegion(s.fd,
		uintptr(offs.Tx.Desc)+uintptr(s.conf.TxSize)*descLen, unix.XDP_PGOFF_TX_RING)
	if err != nil {
		return fmt.Errorf("mmap TX ring: %w", err)
	}
	if s.tx, err = makeQueue(s.txRegion, offs.Tx, s.conf.TxSize, true); err != nil {
		return fmt.Errorf("making TX queue: %w", err)
	}

	s.cqRegion, err = mmapRegion(s.fd,
		uintptr(offs.Cr.Desc)+uintptr(s.conf.CqSize)*addrLen,
		unix.XDP_UMEM_PGOFF_COMPLETION_RING)
	if err != nil {
		return fmt.Errorf("mmap CQ ring: %w", err)
	}
	if s.cq, err = makeUMemQueue(s.cqRegion, offs.Cr, s.conf.CqSize); err != nil {
		return fmt.Errorf("making CQ queue: %w", err)
	}

	s.fqRegion, err = mmapRegion(s.fd,
		uintptr(offs.Fr.Desc)+uintptr(fillSize)*addrLen, unix.XDP_UMEM_PGOFF_FILL_RING)
	if err != nil {
		return fmt.Errorf("mmap FQ ring: %w", err)
	}
	if s.fq, err = makeUMemQueue(s.fqRegion, offs.Fr, fillSize); err != nil {
		return fmt.Errorf("making FQ queue: %w", err)
	}

	if s.conf.TxOnly {
		return nil
	}
	s.rxRegion, err = mmapRegion(s.fd,
		uintptr(offs.Rx.Desc)+uintptr(s.conf.RxSize)*descLen, unix.XDP_PGOFF_RX_RING)
	if err != nil {
		return fmt.Errorf("mmap RX ring: %w", err)
	}
	if s.rx, err = makeQueue(s.rxRegion, offs.Rx, s.conf.RxSize, false); err != nil {
		return fmt.Errorf("making RX queue: %w", err)
	}
	return nil
}

// IsZerocopy reports whether the socket uses zero-copy. When preferZerocopy is true,
// [UMEM.Open] falls back to XDP_COPY if XDP_ZEROCOPY isn't available.
func (s *Socket) IsZerocopy() bool { return s.isZerocopy }

// CopyReason returns why the socket fell back to copy mode, or nil if it didn't.
func (s *Socket) CopyReason() error { return s.copyReason }

// IsCsumOffload reports XDP_TXMD_FLAGS_CHECKSUM support.
// When true, use [Socket.SubmitCsumOffload] for hardware checksum computation.
func (s *Socket) IsCsumOffload() bool { return s.isCsumOffload }

// SocketStats mirrors the kernel's struct xdp_statistics.
// All counters are monotonic totals since socket creation.
//
// See the XDP_STATISTICS section of the AF_XDP [docs].
//
// [docs]: https://www.kernel.org/doc/html/latest/networking/af_xdp.html#xdp-statistics-getsockopt
type SocketStats struct {
	RxDropped            uint64 // Other drops, e.g. an empty fill ring in copy mode.
	RxInvalidDescs       uint64 // RX descriptors with invalid address/length.
	TxInvalidDescs       uint64 // TX descriptors with invalid address/length.
	RxRingFull           uint64 // Packets dropped because RX ring was full.
	RxFillRingEmptyDescs uint64 // Times the kernel found the fill ring empty.
	TxRingEmptyDescs     uint64 // Times the kernel found the TX ring empty.
}

// Stats reads the kernel's AF_XDP socket statistics via
// getsockopt(SOL_XDP, XDP_STATISTICS).
func (s *Socket) Stats() (SocketStats, error) {
	var raw unix.XDPStatistics
	if err := getsockopt(s.fd, unix.SOL_XDP, unix.XDP_STATISTICS,
		unsafe.Pointer(&raw), unsafe.Sizeof(raw)); err != nil {
		return SocketStats{}, fmt.Errorf("getsockopt(XDP_STATISTICS): %w", err)
	}
	return SocketStats{
		RxDropped:            raw.Rx_dropped,
		RxInvalidDescs:       raw.Rx_invalid_descs,
		TxInvalidDescs:       raw.Tx_invalid_descs,
		RxRingFull:           raw.Rx_ring_full,
		RxFillRingEmptyDescs: raw.Rx_fill_ring_empty_descs,
		TxRingEmptyDescs:     raw.Tx_ring_empty_descs,
	}, nil
}

// Close releases the socket and its rings, but not the UMEM.
func (s *Socket) Close() error {
	var errs []error

	if s.fd != 0 {
		s.umem.forget(s.fd)
		if err := unix.Close(s.fd); err != nil {
			errs = append(errs, fmt.Errorf("closing fd: %w", err))
		}
		s.fd = 0
	}

	// The queue stays busy until all rings are unmapped.
	if s.txRegion != nil {
		if err := unix.Munmap(s.txRegion); err != nil {
			errs = append(errs, fmt.Errorf("munmap TX ring: %w", err))
		}
		s.txRegion = nil
	}
	if s.rxRegion != nil {
		if err := unix.Munmap(s.rxRegion); err != nil {
			errs = append(errs, fmt.Errorf("munmap RX ring: %w", err))
		}
		s.rxRegion = nil
	}
	if s.cqRegion != nil {
		if err := unix.Munmap(s.cqRegion); err != nil {
			errs = append(errs, fmt.Errorf("munmap CQ ring: %w", err))
		}
		s.cqRegion = nil
	}
	if s.fqRegion != nil {
		if err := unix.Munmap(s.fqRegion); err != nil {
			errs = append(errs, fmt.Errorf("munmap FQ ring: %w", err))
		}
		s.fqRegion = nil
	}

	return errors.Join(errs...)
}

// Wait blocks until the socket is readable or the timeout expires,
// returning an error only for system call failures.
func (s *Socket) Wait(timeoutMS int) error {
	if rxAvailable(s.rx) > 0 && !s.isPollDue() {
		return nil
	}
	for {
		_, err := unix.Poll([]unix.PollFd{{
			Fd:     int32(s.fd),
			Events: unix.POLLIN,
		}}, timeoutMS)

		if err == nil {
			return nil
		}

		// Signals interrupt poll with EINTR, e.g. the Go runtime's SIGURG preemption,
		// profilers and SIGCHLD.
		if err == unix.EINTR {
			continue
		}

		return err
	}
}

// isPollDue reports whether [Socket.Wait] must call poll
// even if there are packets to receive.
func (s *Socket) isPollDue() bool {
	// The driver ran out of frames and needs a kick to pick up new ones.
	if atomic.LoadUint32(s.fq.flags)&unix.XDP_RING_NEED_WAKEUP != 0 {
		return true
	}
	if s.isZerocopy {
		return false
	}
	// In copy mode, poll also transmits, and nobody receives in the meantime.
	// That's only worth it if the sender is falling behind.
	cons := atomic.LoadUint32(s.tx.cons) // Before prod, or it could be ahead.
	return atomic.LoadUint32(s.tx.prod)-cons > s.tx.size/4
}

// Desc locates a packet in a [UMEM].
type Desc struct {
	Addr uint64
	Len  uint32
}

// Receive fills descs with received packets and returns the part it used.
// The caller owns their frames from then on.
func (s *Socket) Receive(descs []Desc) []Desc {
	avail := min(uint32(len(descs)), rxAvailable(s.rx))
	if avail == 0 {
		return nil
	}
	n := 0
	for range avail {
		d := &s.rx.descs[s.rx.cachedCons&s.rx.mask]
		s.rx.cachedCons++
		if !s.filled.remove(d.Addr) {
			s.logDriverBug()
			continue
		}
		descs[n] = Desc{Addr: d.Addr, Len: d.Len}
		n++
	}
	atomic.StoreUint32(s.rx.cons, s.rx.cachedCons)
	s.received += uint32(n)
	return descs[:n]
}

// FillRoom returns how many more frames [Socket.Fill] can take.
func (s *Socket) FillRoom() int {
	return int(s.fq.size - (s.fq.cachedProd - s.received))
}

// Fill hands the kernel up to [Socket.FillRoom] frames to receive into.
// Any address within a frame will do.
func (s *Socket) Fill(addrs []uint64) {
	for _, addr := range addrs {
		s.filled.add(addr)
		s.fq.addrs[s.fq.cachedProd&s.fq.mask] = addr
		s.fq.cachedProd++
	}
	atomic.StoreUint32(s.fq.prod, s.fq.cachedProd)
}

// Submit queues a packet for the next [Socket.FlushTx]. The kernel owns its frame until
// [Socket.Completed] returns it.
// If Submit returns false, there's no room, and the caller keeps the frame.
//
// The first [TxMetadataLen] bytes of the frame are reserved.
func (s *Socket) Submit(addr uint64, length uint32) bool {
	return s.submit(unix.XDPDesc{Addr: addr, Len: length})
}

// SubmitCsumOffload is like [Socket.Submit], but has the NIC fill in a checksum.
// It requires [Socket.IsCsumOffload].
//
// csumStart is the packet-relative checksum start, usually the UDP header;
// csumOffset locates the checksum field from there (6 for UDP).
func (s *Socket) SubmitCsumOffload(
	addr uint64, length uint32, csumStart, csumOffset uint16,
) bool {
	// xsk_tx_metadata: flags(8) + csum_start(2) + csum_offset(2) + pad(4).
	md := s.umem.mem[addr-TxMetadataLen : addr]
	binary.LittleEndian.PutUint64(md, unix.XDP_TXMD_FLAGS_CHECKSUM)
	binary.LittleEndian.PutUint16(md[8:], csumStart)
	binary.LittleEndian.PutUint16(md[10:], csumOffset)
	// bytes 12-15 are padding, leave as-is.

	return s.submit(unix.XDPDesc{Addr: addr, Len: length, Options: unix.XDP_TX_METADATA})
}

func (s *Socket) submit(desc unix.XDPDesc) bool {
	var idx uint32
	if s.InFlight() >= s.maxInFlight || reserveTx(s.tx, 1, &idx) == 0 {
		return false
	}
	s.tx.descs[idx&s.tx.mask] = desc
	s.inFlight.add(desc.Addr)
	return true
}

// FlushTx passes submitted packets to the kernel.
// If some are left on the TX ring, call it again:
// right away if [Socket.TxPending], or after a while if [Socket.TxBusy].
func (s *Socket) FlushTx() error {
	submitted := s.tx.cachedProd - *s.tx.prod
	atomic.StoreUint32(s.tx.prod, s.tx.cachedProd)

	if s.isZerocopy {
		// A clear NEED_WAKEUP means the driver is draining TX, so skip sendto.
		// Only some zero-copy drivers ever clear it.
		if atomic.LoadUint32(s.tx.flags)&unix.XDP_RING_NEED_WAKEUP == 0 {
			s.txBusy = false
			return nil
		}
		err := s.wakeup(s.fd)
		s.txBusy = err != nil
		return ignoreBackpressure(err)
	}

	// One sendto sends up to copyTxBatch packets and returns EAGAIN if there are more,
	// but also if the device is busy. Most kernels update the consumer index too lazily
	// to tell which, so count: EAGAIN with no more than one batch left means busy.
	//
	// We could publish one batch at a time instead, but the receiver's poll calls would
	// then find nothing to send and only get in the way.
	s.unsent += submitted
	if s.unsent == 0 {
		return nil
	}
	err := s.wakeup(s.fd)
	switch {
	case err == nil:
		s.unsent = 0
		s.txBusy = false
	case err == unix.EAGAIN && s.unsent > copyTxBatch:
		s.unsent -= copyTxBatch
		s.txBusy = false
	default:
		s.unsent = *s.tx.prod - atomic.LoadUint32(s.tx.cons)
		s.txBusy = s.unsent > 0
	}
	return ignoreBackpressure(err)
}

// TxPending reports whether another [Socket.FlushTx] could send more right away.
func (s *Socket) TxPending() bool {
	return !s.txBusy && (s.unsent > 0 || *s.tx.prod != s.tx.cachedProd)
}

// TxBusy reports whether the device was too busy to take everything
// at the last [Socket.FlushTx].
func (s *Socket) TxBusy() bool { return s.txBusy }

// InFlight returns how many submitted packets [Socket.Completed] has yet to return.
func (s *Socket) InFlight() uint32 {
	return s.tx.cachedProd - s.completed
}

// Completed fills addrs with packets that the kernel is done with
// and returns how many it got. The caller owns their frames again.
func (s *Socket) Completed(addrs []uint64) int {
	n := 0
	for _, addr := range addrs[:umemCompleteFromKernel(s.cq, addrs, uint32(len(addrs)))] {
		if !s.inFlight.remove(addr) {
			s.logDriverBug()
			continue
		}
		addrs[n] = addr
		n++
	}
	s.completed += uint32(n)
	return n
}

// logDriverBug complains about a frame that the driver returned twice.
// We can't detect that if the kernel already has the frame again,
// so packets may still get corrupted.
func (s *Socket) logDriverBug() {
	s.driverBug.Do(func() {
		log.Error("The network driver has a bug that can corrupt packets: "+
			"it returned a frame twice. If this link uses zero-copy, disable it",
			"interface", s.ifaceName, "queue", s.conf.QueueID, "zerocopy", s.isZerocopy)
	})
}
