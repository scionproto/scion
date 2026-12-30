# AF_XDP Underlay

This package implements the `udpip` underlay with
[AF_XDP](https://docs.kernel.org/networking/af_xdp.html) sockets, which bypass the kernel's network
stack. The [manual](../../../doc/manuals/router.rst) explains how to enable and configure it, and
what it needs.

## Packet Flow

Each NIC queue in use has a connection: an AF_XDP socket with a receiver and a sender goroutine.

```mermaid
flowchart TB
    A[NIC queue] --> B[XDP program]
    B -->|ARP, NDP, other| K[Kernel network stack]
    B -->|SCION| C
    B --> X1([Drop: malformed,<br>fragment, RX ring full])
    K -.->|neighbor updates| N
    subgraph router [Router process]
        N[Neighbor cache] -.->|next hop's MAC| D
        C[Receiver] --> D[Processor] --> E[Sender]
        C --> X2([Drop: invalid,<br>queue full])
        D -->|needs SCMP reply| S[Slow path] --> E
        D & S --> X3([Drop: invalid,<br>queue full, no MAC])
        E --> X4([Drop: TX ring full])
    end
    E ---> F[NIC queue]

    classDef scion stroke:#2a78d6,stroke-width:2px
    classDef neigh stroke:#1f9d74,stroke-width:2px
    classDef drop stroke:#cf222e,stroke-width:2px
    style router fill:none,stroke:#888
    class C,D,S,E,F scion
    class K,N neigh
    class X1,X2,X3,X4 drop
    linkStyle 2,6,7,9,10,14 stroke:#2a78d6,stroke-width:2px
    linkStyle 1,4,5 stroke:#1f9d74,stroke-width:2px
    linkStyle 3,8,11,12,13 stroke:#cf222e,stroke-width:2px
```

1. The [XDP program](../../../private/underlay/ebpf/sockfilter.c) redirects UDP packets for the
   router's addresses to the socket of the queue they arrived on. It drops malformed packets and
   [fragments](#limitations), and passes everything else to the kernel, such as ARP and NDP.
2. The [receiver](udp_connection.go) finds the link by address. The link hashes the flow ID and the
   SCION addresses to pick a processor.
3. The processor passes the packet to the outgoing link, which uses the same hash to pick a
   connection, so flows stay in order. The link prepends the Ethernet, IP and UDP headers. If it
   doesn't know the next hop's MAC address yet, the packet waits in the
   [neighbor cache](neighbors.go), which learns addresses from the kernel over
   [rtnetlink](https://manpages.debian.org/bookworm/manpages/rtnetlink.7.en.html).
4. The [sender](udp_connection.go) puts packets on the TX ring in batches. It only copies those that
   aren't in its socket's memory yet.

SCMP messages are forwarded like any other SCION packet. If the router has to send one itself, such
as an error or a traceroute reply, the processor hands the packet to the
[slow path](../../../doc/dev/design/BorderRouter.rst#slow-path). The reply leaves through the link
that the packet came from.

There are two types of links. A [`linkPTP`](link_ptp.go) leads to a single router, in a neighboring
AS or the same one, so it can cache the headers. The [`linkInternal`](link_internal.go) leads to
all hosts of the local AS, so it fills in the destination for each packet.

## Shared UMEM

A socket can only send packets from its own memory (UMEM). So connections share theirs, and packets
can leave from the same frame that they arrived in.

But for every socket, the kernel allocates a
[`struct xdp_buff_xsk`](https://github.com/torvalds/linux/blob/v6.18/include/net/xsk_buff_pool.h#L25-L32)
for [each frame](https://github.com/torvalds/linux/blob/v6.18/net/xdp/xsk_buff_pool.c#L70) of the
UMEM. Every socket also adds frames, so this memory grows with the square of the number of sockets.
If it's more than `router.afxdp.max_memory` allows, [`groupConnections`](sockets.go) splits the
connections into groups with a UMEM each. Packets that change groups are copied, so it makes as few
groups as possible.

- Each group gets queues of every NIC that has enough, and links prefer TX queues in the packet's
  group. That avoids most copies, except on the way to local hosts: the internal link only uses
  queue 0.
- A [`router.FramePool`](../../framepool.go) manages the frames of a group. The rest of the router
  treats packets in it like any others.
- Receivers leave a few free frames for packets that have to be copied, such as BFD messages.
  Otherwise, sessions could go down under load.
- If `RLIMIT_MEMLOCK` is too low, each connection is a group of its own. See *AF_XDP Memory* in the
  manual.

## Overload

With few CPUs, the router could spend most of its time on packets that it has to drop later. So
whoever finds the next queue full yields the CPU, and receivers take fewer packets at once until
the queue has room again.

In copy mode, packets are sent during the system call, at most 32 at a time. If a TX ring fills up,
the receiver of the same socket helps to send.

## Checksums

- **IPv4** packets have no UDP checksum, since it's
  [optional](https://www.rfc-editor.org/rfc/rfc768). The header checksum is computed in software.
- **IPv6** [requires](https://www.rfc-editor.org/rfc/rfc8200#section-8.1) a UDP checksum. The NIC
  computes it if the queue uses zero-copy and both kernel and driver support
  [TX metadata](https://docs.kernel.org/networking/xsk-tx-metadata.html). A link can have queues
  with and without this offload.

## Limitations

- **No fragments.** We set DF, and drop fragments or leave them to the kernel, which discards them.
  SCION paths include the MTU, so fragments are a sign of a misconfigured sender.
- **No jumbo frames.** A packet has to fit into a UMEM frame, see `frame_size` in the manual.
- **Ethernet only.** Use the `inet` underlay for anything else.

## Metrics

Packets that are dropped before the router receives them only show up here:

- `router_xdp_drops_total{nic, reason}`: malformed packets and fragments that the XDP program
  dropped.
- `router_afxdp_socket_drops_total{nic, queue, stat}`: the kernel's
  [statistics](https://docs.kernel.org/networking/af_xdp.html#xdp-statistics-getsockopt) for each
  socket. Despite the name, `rx_fill_ring_empty_descs` and `tx_ring_empty_descs` count how often a
  ring was empty, not packets.

## Golden Files

`testdata` has packets that Linux itself sent over a veth pair. The tests compare ours with them,
byte by byte. To regenerate them, run this as root:

```bash
go run ./router/underlayproviders/afxdpudpip/cmd/packetgolden
```
