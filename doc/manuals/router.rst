******
Router
******

:program:`router` is the SCION border router. It forwards SCION packets between
interfaces using an underlay network. Two underlay implementations are available
for the UDP/IP underlay protocol:

* **Inet** (``inet``): The default. Uses ordinary AF_INET UDP sockets. Portable to all
  platforms supported by Go and requires no special privileges.

* **AF_XDP** (``afxdp``): Opt-in, Linux only. Uses
  `AF_XDP sockets <https://docs.kernel.org/networking/af_xdp.html>`_ to bypass the kernel
  network stack, delivering packets directly to userspace achieving higher performance.
  Supports multi-queue NICs, but each link receives on only one queue.
  Requires Linux 5.15, Linux 6.0 or later, or RHEL 9.2 or later, and capabilities
  ``CAP_NET_ADMIN``, ``CAP_NET_RAW``, and ``CAP_BPF``. See :ref:`router-afxdp-prerequisites`.

The router uses ``afxdp`` only if
:option:`router.preferred_underlays.udpip <router-conf-toml udpip>` asks for it.
If the preferred implementation is not part of the build, the router uses ``inet``.

.. TODO
   add reference to dataplane section

Command Line Reference
======================

.. program:: router

Synopsis
--------

:program:`router` [:option:`--config \<config.toml\> <router --config>` | :option:`help <router help>` | :option:`version <router version>`]

Options
-------

.. option:: --config <config.toml>

   Specifies the :ref:`configuration file <router-conf-toml>` and starts the router.

.. option:: help, -h, --help [subcommand]

   Display help text for subcommand.

.. option:: version

   Display version information.

.. option:: sample [file]

   Display sample files.

   .. option:: config

      Display a configuration file sample.

.. option:: completion [shell]

   Generate the autocompletion script for :program:`router` for the specified shell.

   Run :option:`router help completion <router help>` for a list of the available shells.

   Run :option:`router help completion [shell] <router help>` for usage information on the
   autocomplete script for a particular shell.

.. _router-envvars:

Environment Variables
---------------------

.. object:: SCION_TESTING_DRKEY_EPOCH_DURATION

   For **testing only**.
   This option relates :option:`features.experimental_scmp_authentication <router-conf-toml features.experimental_scmp_authentication>`.

   Override the global duration for :doc:`/cryptography/drkey` epochs.

   Also applies to the :ref:`control service <control-envvars>`.

   :Type: :ref:`duration <common-conf-duration>`
   :Default: ``24h``

.. envvar:: SCION_TESTING_ACCEPTANCE_WINDOW

   For **testing only**.
   This option relates :option:`features.experimental_scmp_authentication <router-conf-toml features.experimental_scmp_authentication>`.

   Defines the length of the window around the current time for which SCMP authentication timestamps
   are accepted. See :ref:`SPAO specification <spao-absTime>`.

   :Type: :ref:`duration <common-conf-duration>`
   :Default: ``5m``

.. envvar:: GOMAXPROCS

   Specified by the GO runtime. The Go runtime starts a number kernel threads such that the number
   of non-sleeping threads never exceeds ``GOMAXPROCS``. By default ``GOMAXPROCS`` is equal to the
   number of cores in the host. That value can be changed via the ``GOMAXPROCS`` environment
   variable (or programmatically by the application code). See
   `the go runtime documentation <https://pkg.go.dev/runtime#hdr-Environment_Variables>`_
   for more information. One reason to change this is running multiple routers on the same host.
   In such a case, it is best to split the available cores among the routers, lest Go's default
   assumptions causes them to compete for cores and incur futile context switching. This precaution
   is especially useful in performance testing situations.

   :Type: unsigned integer
   :Default: ``all cores``

Configuration
=============

The :program:`router` is configured by two main files.
First, the :ref:`.toml <router-conf-toml>` configures common features like logging and metrics and
specifies the **configuration directory** from which all other configuration files are read.
The second one is :ref:`topology.json <router-conf-topo>`, which contains all the AS information
that the router uses to forward packets.

.. _router-conf-toml:

Router Configuration
--------------------

In addition to the :ref:`common .toml configuration options <common-conf-toml>`, the router
considers the following options.

.. program:: router-conf-toml

.. object:: general

   .. option:: general.id = <string> (Required)

      Identifier for this router.

      This is used to identify which parts of the :ref:`router-conf-topo` file refer to self.
      Thus, ``id`` must match a key in the :ref:`router-conf-topo` files' ``border_routers`` section.

   .. option:: general.config_dir = <string> (Required)

      Path to a directory for loading AS :ref:`topology.json <router-conf-topo>` and :ref:`keys
      <router-conf-keys>`.

      If this is a relative path, it is interpreted as relative to the current working directory of the
      program (i.e. **not** relative to the location of this .toml configuration file).

.. object:: features

   Features is a container for generic, boolean feature flags (usually for experimental or
   transitional features).

   .. option:: features.experimental_scmp_authentication = <bool> (Default: false)

      Enable the :doc:`DRKey-based authentication of SCMPs </dev/design/scmp-authentication>` in the
      router, which is **experimental** and currently **incomplete**.

      When enabled, the router inserts the :ref:`authenticator-option` for SCMP messages.
      For now, the MAC is computed based on a dummy key, and consequently is not practically useful.

.. object:: router

   .. option:: router.receive_buffer_size = <int> (Default: 0)

      The receive buffer size in bytes. 0 means use system default.
      Only the ``inet`` underlay uses it.

   .. option:: router.send_buffer_size = <int> (Default: 0)

      The send buffer size in bytes. 0 means use system default.
      Only the ``inet`` underlay uses it.

   .. option:: router.num_processors = <int> (Default: GOMAXPROCS)

      Number of goroutines started for SCION packets processing.

      These goroutines make the routing decision for the SCION packets by inspecting, validating and
      updating the path information in the packet header. Packets are processed asynchronously from the
      corresponding read/write operations on the individual interface sockets.

      `Goroutines <https://en.wikipedia.org/wiki/Go_(programming_language)#Concurrency:_goroutines_and_channels>`_
      are the Go programming language's light-weight user-space concurrency primitives. Go's runtime
      schedules goroutines on top of a smaller number of kernel threads. The default is to use as
      many packet processors as there are kernel threads started by Go, letting other goroutines
      displace them sporadically. Whether more or fewer processors are preferable is to be determined
      experimentally.

      The number of kernel threads that go creates depends on the number of usable cores, which is
      controlled by the environment variable ``GOMAXPROCS``. See :envvar:`GOMAXPROCS`.

   .. option:: router.num_slow_processors = <int> (Default: 1)

      Number of goroutines started for the slow-path processing which includes all SCMP traffic and
      traceroutes. A minimum of 1 slow-path processor is required.

   .. option:: router.batch_size = <int> (Default: 256)

      The batch size used by the receiver and forwarder to
      read or write from / to the network socket.
      ``afxdp`` uses it only for sending, and receives at most 64 packets at a time.

   .. object:: bfd

      .. option:: disable = <bool> (Default: false)

         Set whether the :term:`BFD` feature is disabled by default.

         This setting applies to BFD sessions to all neighboring routers, including sibling routers
         (other routers in the same AS).

         Can be overridden for specific inter-AS BFD
         sessions with :option:`bfd.disable <topology-json disable>`.

      .. option:: detect_mult = <uint8>, default 3

         Set the :term:`BFD` detection time multiplier.

         After ``detect_mult`` consecutively missing control packets, the BFD session is
         considered "down" and is reset.

         Can be overridden for specific inter-AS BFD sessions with
         :option:`bfd.detect_mult <topology-json detect_mult>`.

      .. option:: desired_min_tx_interval = <duration>, default 200ms

         Defines the frequency at which this router should send :term:`BFD` control messages.
         The effective interval is the result of negotiating with the remote router during
         session establishment;
         the value will be ``max(desired_min_tx_interval, remote.required_min_rx_interval)``.

         Can be overridden for specific inter-AS BFD sessions with
         :option:`bfd.desired_min_tx_interval <topology-json desired_min_tx_interval>`.

      .. option:: required_min_rx_interval = <duration>, default 200ms

         Defines an upper bound for the frequency at which this router wants to receive
         :term:`BFD` control messages.
         The effective interval at which the remote router will send control messages is the
         result of negotiating with the remote router during session establishment;
         the value will be ``max(remote.desired_min_tx_interval, required_min_rx_interval)``

         Can be overridden for specific inter-AS BFD sessions with
         :option:`bfd.required_min_rx_interval <topology-json required_min_rx_interval>`.

   .. object:: preferred_underlays

      .. option:: udpip = <string>, default = "inet"

         Selects an implementation for the "udpip" underlay protocol. If the preferred
         implementation is not part of the build then "inet" is selected.
         As of this writing, two implementations exist for the "udpip" underlay protocol:

         * "inet": An implementation based on AF_INET sockets and portable to many Unix-like
           platforms.
         * "afxdp": An implementation based on AF_XDP sockets and eBPF filtering, which
           is less portable and requires Linux 5.15, Linux 6.0 or later, or RHEL 9.2 or later.
           See :ref:`router-afxdp-prerequisites`.

         "afxdp" is opt-in. The router uses it only if it is preferred here:

         .. code-block:: toml

            [router.preferred_underlays]
            udpip = "afxdp"

      .. option:: <underlay_protocol> = <string>

         Sets the given string as the preferred implementation for the given underlay protocol.
         The ``preferred_underlays`` section is handled as a map, so any key may be used (to
         designate future underlay protocols). Entries for nonexistent underlay protocols are
         silently ignored.

   .. object:: afxdp

      Settings for the ``afxdp`` underlay. Others ignore them.

      .. option:: max_memory = <size>|"auto" (Default: "auto")

         The most memory that the router may use, for example ``"300MB"`` or ``"1.5GiB"``
         (see :ref:`common-conf-size`). ``"auto"`` means as much as it needs and is available.
         With more memory, the router has to copy fewer packets. See :ref:`router-afxdp-memory`.

         The router doesn't start if this is less than it needs, or more than the available memory.
         The error message says what the minimum is, and how much would be optimal.

      .. object:: neighbor

         Limits for the packets a router keeps while it looks up a neighbor's MAC address.
         With the ``inet`` underlay, the kernel does the lookup and its own settings apply.

         The lookup takes a few milliseconds. Packets sent to unresolved neighbors wait
         in a queue for that time instead of being dropped. Without the queue, the first
         packets sent to a neighbor are always lost. That costs a beacon interval at
         every hop while a topology comes up, and it breaks anything that sends once and
         waits, such as ``scion ping -c 1``, since nothing sends those packets again.

         The router follows what the Linux neighbor subsystem does, and takes its
         defaults from the kernel it runs on. It differs in four places:

         * The kernel measures its queue in bytes and allocates memory as it goes.
           The router counts packets and takes them from a pool it allocated at startup,
           which is why ``queue_len`` and ``queue_total`` exist.
         * The kernel ages unused entries out of its table.
           The router only enforces ``cache_max``.
         * The router sends no ARP or NDP itself. It sends one UDP packet to the discard
           port of the address, which makes the kernel do the lookup.
         * The kernel answers the sender with an ICMP error when it gives up on an address.
           The router says nothing, it just counts the packets it drops and leaves
           the sender to time out.

         .. option:: queue_len = <int> (Default: 3)

            How many packets are kept for one neighbor.
            They are sent in the order they arrived.
            When the queue is full, the oldest one is dropped to make room for the newest.
            :rfc:`1122`, section 2.3.2.2 asks for at least one.

         .. option:: queue_total = <int> (Default: 64)

            How many packets a link keeps for all of its neighbors together.
            This puts a ceiling on the buffers that someone sending to addresses that
            never answer can tie up.

         .. option:: cache_max = <int> (Default: net.ipv4.neigh.default.gc_thresh3)

            How many neighbors a link remembers. When the table is full, an arbitrary entry
            is dropped. Dropping a resolved neighbor costs a kernel lookup on next use, and
            dropping an unresolved one loses its queued packets.

            The default is read once at startup from
            ``/proc/sys/net/ipv4/neigh/default/gc_thresh3``, or ``1024`` when that file cannot
            be read. The IPv6 value is ignored, since the kernel's default is the same for both.

         .. option:: probe_interval = <duration> (Default: net.ipv4.neigh.default.retrans_time_ms)

            How long to wait before asking again for an address that has not answered.

            The default is read once at startup from
            ``/proc/sys/net/ipv4/neigh/default/retrans_time_ms``,
            or ``1s`` when that file cannot be read.

         .. option:: probe_attempts = <int> (Default: net.ipv4.neigh.default.mcast_solicit)

            How many times an address is asked for before the router gives up and drops the
            packets waiting for it. With ``probe_interval`` this sets the longest a packet
            can wait. A packet that arrives after its sender gave up is of no use,
            and it holds a buffer until then.

            The default is read once at startup from
            ``/proc/sys/net/ipv4/neigh/default/mcast_solicit``,
            or ``3`` when that file cannot be read.

.. _router-afxdp-prerequisites:

AF_XDP Prerequisites
--------------------

The ``afxdp`` underlay implementation requires:

* **Linux 5.15, Linux 6.0 or later, or RHEL 9.2 or later**: We recommend a current `longterm kernel
  <https://www.kernel.org/category/releases.html>`_. The router doesn't start on older kernels or on
  5.16 to 5.19, because most of them lose packets or corrupt them (`CVE-2022-49972
  <https://www.cve.org/CVERecord?id=CVE-2022-49972>`_).

  Only router builds for Linux on amd64 and arm64 include the ``afxdp`` implementation. Other
  builds use ``inet`` even if ``afxdp`` is preferred.

* **Linux capabilities**: The following capabilities must be granted to the router process:

  - ``CAP_NET_ADMIN`` -- required for attaching the XDP program to network interfaces.
  - ``CAP_NET_RAW`` -- required for creating AF_XDP sockets.
  - ``CAP_BPF`` -- required for loading the eBPF program.

  The provided systemd unit file doesn't grant these capabilities by default.
  When using ``afxdp``, grant them to the router instance with a systemd override
  (replace ``br-1`` with the instance name):

  .. code-block:: console

     $ sudo systemctl edit scion-router@br-1.service

  Add the following override and restart the service:

  .. code-block:: systemd

     [Service]
     AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF

  On OpenWrt, grant the capabilities to the installed executable before starting the router:

  .. code-block:: console

     # setcap "cap_bpf=ep cap_net_admin=ep cap_net_raw=ep" /usr/bin/scion-router

  Repeat the ``setcap`` command after upgrading or replacing the executable.

* **Locked memory**: The router needs 8 MiB of locked memory for each NIC queue in use, and is
  faster if it can have twice as much. Grant ``CAP_IPC_LOCK`` or raise the limit, e.g. with
  ``LimitMEMLOCK``. See :ref:`router-afxdp-memory`.

* **Neighbors on the same link**: The ``afxdp`` underlay resolves each destination's MAC
  address itself and never sends through a gateway. Remote routers and internal end hosts
  must be on the router's layer-2 network. Packets for other hosts are dropped after
  ``probe_attempts`` probes.

* **NIC queues**: The NIC picks each packet's RX queue, and the router doesn't configure it.
  A link's addresses and ports are fixed, so all its incoming traffic arrives on one queue.
  A link receives on every queue the NIC has at startup, or on those in
  :option:`rx_queues <router-afxdp-options rx_queues>`. Its packets on other queues are
  dropped, and if no link uses the queue, no router metric counts them.

  - The internal interface uses only queue 0. Give its NIC a single queue with
    ``ethtool -L <interface> combined 1``, or steer its traffic to queue 0 with an ntuple
    rule (``ethtool -N``).
  - Restart the router after changing the channel count with ``ethtool -L``. Removing
    channels fails while the router uses them.

* **NIC driver support**: Zero-copy mode (``XDP_ZEROCOPY``) requires driver support.
  If the driver does not support zero-copy, the implementation falls back to
  copy mode (``XDP_COPY``) and logs it. Copy mode works with any NIC driver that supports XDP
  but achieves lower performance due to the additional data copy between kernel and userspace.
  The router always uses copy mode for NICs with the ``igb`` driver. That has supported zero-copy
  since Linux 6.14, but corrupts packets under load.

  From Linux 6.11 on, NICs in zero-copy mode can also compute the UDP checksums of IPv6 packets, if
  their driver supports it.

* **Hugepages** (optional): For best performance, 2 MB hugepages should be available for UMEM
  allocation, 4 for each NIC queue in use. If there are too few, the router uses normal pages.

If the kernel or capability requirements are not met, the router does not fall back to the
``inet`` underlay. It fails to start instead.

.. _router-afxdp-memory:

AF_XDP Memory
-------------

Each NIC queue in use gets an AF_XDP socket with ``num_frames * frame_size`` bytes of memory for
packets (UMEM), 8 MiB by default.

The sockets share their memory, so that a packet can leave through another one without being copied.
But for each socket, the kernel needs up to 152 bytes per frame of the memory that it shares. With
twice as many sockets, that's four times as much memory.

If this exceeds :option:`router.afxdp.max_memory <router-conf-toml max_memory>` or the available
memory, the router divides the sockets into groups that don't share memory with each other. It makes
as few groups as possible. Packets that go from one group to another are copied once. That mostly
affects packets to local end hosts, since they all leave through one queue. Otherwise, each group
usually has queues of all NICs.

For example, this is what a router with 49 sockets needs: 24 each for two external NICs, and one for
the internal interface.

.. list-table::
   :header-rows: 1

   * - Groups
     - Memory
   * - 1 (optimal)
     - 2.1 GB
   * - 2
     - 1.4 GB
   * - 4
     - 1.0 GB
   * - 49 (minimum)
     - 0.7 GB

When the router starts, it logs the number of groups and how much memory it expects to need at most.
That covers packets, sockets and the router itself, but not what NIC drivers need.
With ``"auto"``, the router uses as much of the available memory as it can benefit from. So set a
limit if other programs on the machine may need more later.

If the router needs too much memory, use fewer NIC queues (``ethtool -L``, or the options
``rx_queues`` and ``tx_queues``), or decrease ``num_frames``.

A group never has more than 4 GiB for packets. Otherwise, some kernels before Linux 6.14 would
corrupt them (`CVE-2025-21997 <https://www.cve.org/CVERecord?id=CVE-2025-21997>`_).

Unless the router has ``CAP_IPC_LOCK``, UMEM counts against ``RLIMIT_MEMLOCK``. If the limit is
lower than what all sockets need together, the router doesn't start. If it is less than twice as
high, they don't share memory, because the kernel locks shared memory twice if only some of the
sockets use zero-copy. Everything still works, but the router copies all packets that leave through
another socket than they came from, and logs what limit it would take. The limit applies to all
processes of a user together.

.. _router-afxdp-options:

AF_XDP Per-Link Options
-----------------------

With the ``afxdp`` underlay, the ``underlay`` object of an interface in ``topology.json`` can
have an ``options`` field. It's a string that holds an escaped JSON object:

.. code-block:: json
   :caption: Part of an interface entry with AF_XDP options.

   {
      "underlay": {
         "local": "192.0.2.1:50000",
         "remote": "192.0.2.2:50000",
         "options": "{\"tx_queues\": [0, 1], \"prefer_hugepages\": false}"
      }
   }

All fields are optional, and unknown fields are rejected. This example uses every field:

.. code-block:: json
   :caption: Example AF_XDP options object.

   {
      "rx_queues": [0, 1, 2, 3],
      "tx_queues": [0, 1],
      "prefer_zerocopy": true,
      "prefer_hugepages": true,
      "num_frames": 4096,
      "frame_size": 2048,
      "rx_size": 2048,
      "tx_size": 2048,
      "cq_size": 2048,
      "batch_size": 64
   }

Only ``rx_queues`` and ``tx_queues`` are per link. The other fields apply to every socket
that a link adds from then on, so later links inherit them unless they set their own. Links that
share a NIC queue share its socket, which keeps the settings of the first one. The internal
interface is configured first, with the defaults.

.. program:: router-afxdp-options

.. option:: rx_queues = [<uint32>, ...]

   Explicit list of NIC queue IDs to use for receiving packets. Each listed
   queue gets an AF_XDP socket with a receiver goroutine, and incoming packets
   on that queue are dispatched to the appropriate link.

   Use a subset of the NIC's queues only if the RSS table (``ethtool -X``) or an ntuple rule
   (``ethtool -N``) keeps this link's traffic on it, since packets on other queues are dropped.
   Queue IDs must be below 64, including auto-detected ones.

   Can be combined with ``tx_queues`` to configure RX and TX independently
   (e.g. when a NIC has more RX queues than TX queues).

   If omitted, RX queues are auto-detected from
   ``/sys/class/net/<interface>/queues/rx-*``.

.. option:: tx_queues = [<uint32>, ...]

   Explicit list of NIC queue IDs to use for sending packets. Outgoing packets
   are distributed across these queues via a flow hash to prevent reordering.
   Queue IDs must be below 64, including auto-detected ones.

   Can be combined with ``rx_queues`` to configure RX and TX independently.

   If omitted, TX queues are auto-detected from
   ``/sys/class/net/<interface>/queues/tx-*``.

.. option:: prefer_zerocopy = <bool> (Default: true)

   Prefer ``XDP_ZEROCOPY`` mode, which avoids copying packet data between
   kernel and userspace. Falls back to ``XDP_COPY`` if the NIC driver does
   not support zero-copy.

   Setting this to ``false`` forces copy mode, which is only useful for
   debugging or benchmarking.

.. option:: prefer_hugepages = <bool> (Default: true)

   Prefer 2 MB hugepages for UMEM allocation. Falls back to normal pages if
   hugepages are not available.

   Sockets that :ref:`share memory <router-afxdp-memory>` get either hugepages for all of it or
   none, and none if any of them has this set to ``false``.

.. option:: num_frames = <uint32> (Default: 4096)

   Number of UMEM frames per socket. Must be a power of two and at least
   ``rx_size + tx_size``.

   Each frame holds one packet. The total UMEM memory
   consumed per queue is ``num_frames * frame_size`` bytes. Increasing this
   value allows more packets to be in-flight simultaneously, which helps
   absorb traffic bursts at the cost of higher memory usage.

.. option:: frame_size = <uint32> (Default: 2048)

   Size of each UMEM frame in bytes. Must be a power of two, at least 2048,
   and at most the system page size (typically 4096).

   Each frame must be large enough to hold a full SCION packet including the
   underlay (Ethernet, IP, and UDP) headers. The default of 2048 is sufficient for
   standard MTU traffic.

   If sockets that :ref:`share memory <router-afxdp-memory>` have different frame sizes, all of
   them use the largest.

.. option:: rx_size = <uint32> (Default: 2048)

   Number of descriptors in the RX ring. Must be a power of two.

   A larger ring absorbs incoming traffic bursts without dropping packets when the
   application is temporarily slow to consume them. Requires more UMEM frames
   to be available (see ``num_frames``).

.. option:: tx_size = <uint32> (Default: 2048)

   Number of descriptors in the TX ring. Must be a power of two.

   A larger ring allows more outgoing packets to be queued before the NIC completes
   transmission, reducing backpressure to the packet processors under
   bursty forwarding loads. Requires more UMEM frames to be available (see
   ``num_frames``).

.. option:: cq_size = <uint32> (Default: 2048)

   Number of descriptors in the completion ring. Must be a power of two.

   The completion ring returns transmitted frame addresses back to userspace.
   A larger ring prevents TX stalls when the NIC takes longer to complete
   transmissions, at the cost of additional kernel memory. Should generally
   match ``tx_size``.

.. option:: batch_size = <uint32> (Default: 64)

   Maximum number of TX completions reclaimed at a time. Must be non-zero.
   Values above 256 are capped to 256. Send batches use
   :option:`router.batch_size <router-conf-toml router.batch_size>` instead.

.. _router-conf-topo:

topology.json
-------------

The :program:`router` reads the ``border_routers`` section of the :ref:`topology.json <common-conf-topo>` file.

It uses the entry referring to its own :option:`general.id <router-conf-toml general.id>`
to determine the intra-AS links that this router instance is responsible for.
The other router entries ("sibling routers") define which router is responsible for which
interface. This mapping is consulted during packet forwarding to determine the
sibling router to which a packet transiting the AS needs to forwarded to.

Additionally, the :program:`router` considers the ``control_service`` and ``discovery_service``
entries. These entries define the underlay addresses that the router uses to resolves
anycast or multicast service addresses.

.. _router-conf-keys:

Keys
----

The :program:`router` loads the forwarding secret keys ``master0.key``/``master1.key`` from :option:`<config_dir>/keys <router-conf-toml general.config_dir>`.

The key files contain a base64-encoded high-entropy random string.
The keys should be exactly 16 bytes long (corresponding to a base64 encoding of 24 bytes with two trailing pad bytes ``==``).
These keys must be identical to the :ref:`corresponding keys used by the control service <control-conf-keys>`.

.. note::
   The :program:`router` and :doc:`control` currently use these keys as input for PBKDF2 to generate
   the actual forwarding key. Consequently, keys of any size can currently be used. This may be changed
   to only accept high-entropy 16 byte keys directly in the future.

Port table
==========

.. include:: ./router/port-table.rst

Metrics
=======

.. include:: ./router/metrics.rst

HTTP API
========

.. include:: ./router/http-api.rst
