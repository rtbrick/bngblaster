.. _evpn:

EVPN
----

The BNG Blaster can be used to test BGP EVPN services of a device under
test (DUT), where the BNG Blaster emulates the remote provider edge
router (PE) and the customer edge router (CE) at the same time.

* Learn all EVPN routes received from the DUT (route types 1 to 5)
* Advertise EVPN routes of the emulated PE using :ref:`RAW update files <bgp>`
  generated with ``bgpupdate`` (EVPN VPWS, E-LAN and IP prefix routes)
* Send traffic streams with labels or VNIs dynamically resolved from the
  EVPN routes of the DUT (L3 EVPN, EVPN VPWS and E-LAN)
* Verify the traffic received from the DUT including the labels or VNIs
  advertised by the BNG Blaster
* Reply to ARP, IPv6 neighbor solicitation and ICMP echo requests
  of a real CE within EVPN VPWS and E-LAN services
* MPLS and VXLAN encapsulation (:rfc:`8365`), see :ref:`EVPN VXLAN <evpn-vxlan>`

The following services are supported for MPLS and VXLAN encapsulation.

+---------------+-------------------------------+-----------------------------+---------------------------+
| Service       | DUT route used by streams     | Routes of the emulated PE   | Stream options            |
+===============+===============================+=============================+===========================+
| EVPN VPWS     | Ethernet A-D per EVI          | ``bgpupdate --evpn-vpws``   | ``bgp-evpn-rd``           |
| (E-LINE)      | (type 1), Ethernet tag is     | Ethernet A-D per EVI        | ``bgp-evpn-ethernet-tag`` |
|               | the DUT local service ID      | (type 1)                    |                           |
+---------------+-------------------------------+-----------------------------+---------------------------+
| EVPN E-LAN    | MAC/IP advertisement (type 2) | ``bgpupdate --evpn-elan``   | ``bgp-evpn-rd``           |
|               | of the CE MAC, otherwise      | IMET (type 3) and           | ``bgp-evpn-elan``         |
|               | IMET (type 3) ingress         | MAC/IP advertisement        | ``destination-mac``       |
|               | replication label             | (type 2)                    |                           |
+---------------+-------------------------------+-----------------------------+---------------------------+
| L3 EVPN       | MAC/IP advertisement          | ``bgpupdate --evpn-prefix`` | ``bgp-evpn-rd``           |
| (IRB, IP-VRF) | (type 2) label2 or            | IP prefix (type 5)          | ``bgp-evpn-mac``          |
|               | IP prefix (type 5)            |                             | ``bgp-evpn-prefix``       |
+---------------+-------------------------------+-----------------------------+---------------------------+

Test Setup
~~~~~~~~~~

In a typical setup, the BNG Blaster is connected with two network interfaces
to the DUT. The first network interface emulates the remote PE with an
internal BGP session (family ``evpn``) and MPLS encapsulated traffic. The second
network interface emulates the CE connected to the attachment circuits of the
EVPN services of the DUT, usually with one VLAN per service.

.. code-block:: none

    +----------------------------------+                         +-------------------+
    |           BNG Blaster            |                         |        DUT        |
    |                                  |                         |       (PE)        |
    |  remote PE    eth1  10.0.1.2/24  |--- BGP EVPN + MPLS -----| 10.0.1.1          |
    |               02:00:00:00:00:01  |                         |                   |
    |                                  |                         |                   |
    |  CE           eth2  VLAN 100     |--- E-LINE (VLAN 100) ---| AC                |
    |               02:00:00:00:00:02  |--- E-LAN (VLAN 200) ----| AC                |
    +----------------------------------+                         +-------------------+

Traffic is tested in both directions:

* **PE to CE** streams are sent from the emulated PE interface with the
  label resolved from the EVPN route of the DUT. The DUT forwards the
  customer frames to the attachment circuit where the streams are received
  by the CE interface.
* **CE to PE** streams are sent from the CE interface to the MAC address of
  the emulated PE interface (``gateway-mac``). The DUT forwards those frames
  with the label advertised by the BNG Blaster, which can be verified with
  ``rx-label1`` (``rx-label2`` with transport label).

The DUT must be able to resolve the BGP next-hop of the emulated PE to an MPLS
path, for example using :ref:`LDP <ldp>`, ISIS segment routing or a static
route. If the DUT is directly connected and pops the transport label (implicit
null), the EVPN label is the only label in both directions. Otherwise, the
transport label towards the DUT can be set with ``tx-label1`` or resolved
with ``ldp-ipv4-lookup-address``.

The emulated PE requires a BGP session with ``learn-routes`` and the family
``evpn``. The routes of the emulated PE are sent with the ``raw-update-file``
as soon as the session is established.

.. code-block:: json

    {
        "bgp": [
            {
                "network-interface": "eth1",
                "local-address": "10.0.1.2",
                "peer-address": "10.0.1.1",
                "local-as": 65000,
                "peer-as": 65000,
                "learn-routes": true,
                "family": [ "evpn" ],
                "raw-update-file": "evpn.bgp"
            }
        ]
    }

CE Sessions
~~~~~~~~~~~

The streams of EVPN VPWS, E-LAN and :ref:`BGP L2VPN <l2vpn>` services are
usually RAW streams with the CE emulated by a second network interface.
As an alternative, the CE can be emulated by sessions on :ref:`access interfaces <access-interface>`,
for example static :ref:`IPoE <ipoe>` sessions with one session per attachment circuit,
which allows testing many services without one network interface per service.

In this case, the streams are bound to the CE sessions with the
``stream-group-id`` of the access configuration and support the directions
``upstream``, ``downstream`` and ``both``:

* **PE to CE** (downstream) is sent from the emulated PE interface
  (``network-interface``) as Ethernet over MPLS with the label resolved from
  the BGP route, as for RAW streams, and verified by the session receiving it.
  The destination IP address is the session address. The customer
  destination MAC must be the MAC address of the session, which is learned
  with ``vpws-arp`` from the ARP or neighbor solicitation requests of the
  session for its gateway (``network-ipv4-address``) or set with
  ``destination-mac``.
* **CE to PE** (upstream) is sent by the session to its gateway, which is the
  ``network-ipv4-address`` of the stream answered by ``vpws-arp``, and received
  by the emulated PE interface as Ethernet over MPLS. Use ``rx-control-word``
  if the DUT adds the control word, and ``rx-label1`` to verify the label
  advertised by the BNG Blaster.

All options that change the encapsulation of the PE to CE traffic
(``bgp-*``, ``vpws-*``, ``tx-control-word`` and ``tx-label*``) apply to the
downstream direction only. The customer VLAN priority of the upstream
direction is set with ``vlan-priority`` and of the downstream direction with
``vpws-vlan-priority``.

RAW streams can also be received by CE sessions, which are then shown
as ``rx-session-id`` in the stream output. The downstream direction of
streams bound to CE sessions is verified to be received by the bound session.

.. code-block:: json

    {
        "interfaces": {
            "network": [
                {
                    "interface": "eth1",
                    "address": "10.0.1.2/24",
                    "gateway": "10.0.1.1"
                }
            ],
            "access": [
                {
                    "interface": "eth2",
                    "type": "ipoe",
                    "outer-vlan": 100,
                    "address": "192.0.2.2",
                    "gateway": "192.0.2.1",
                    "ipv6": false,
                    "dhcp": false,
                    "dhcpv6": false,
                    "stream-group-id": 1,
                    "network-interface": "eth1"
                }
            ]
        },
        "streams": [
            {
                "name": "E-LINE",
                "stream-group-id": 1,
                "type": "ipv4",
                "direction": "both",
                "pps": 100,
                "network-interface": "eth1",
                "network-ipv4-address": "192.0.2.1",
                "bgp-evpn-rd": "10.0.0.1:100",
                "bgp-evpn-ethernet-tag": 100,
                "vpws-arp": true,
                "rx-control-word": true
            }
        ]
    }

EVPN Routes
~~~~~~~~~~~

With ``learn-routes`` enabled, the BNG Blaster learns all EVPN routes
(:rfc:`7432`, :rfc:`9136`) received from the peer. This includes Ethernet
auto-discovery (type 1), MAC/IP advertisement (type 2), inclusive multicast
Ethernet tag (type 3), Ethernet segment (type 4) and IP prefix routes (type 5)
together with the route targets, encapsulation, PMSI tunnel, router's MAC,
MAC mobility, ESI label and EVPN Layer 2 attributes. Other route types are
ignored.

Labels are decoded as 20 bit MPLS labels unless the encapsulation extended
community signals a VNI based encapsulation like VXLAN (:rfc:`8365`).

EVPN routes are stored per session (Adj-RIB-In), like IPv4 and IPv6 routes,
and can be displayed with the ``bgp-evpn-routes`` :ref:`command <api>`.
Withdrawn routes and routes of sessions which went down are kept as
inactive entries.

``$ sudo bngblaster-cli run.sock bgp-evpn-routes route-type 2``

Streams wait until a matching active route with an MPLS label is learned
and are rebuilt automatically if the label changes. If the same route is
received from multiple sessions (e.g. redundant route reflectors), streams
use the route of the first session in configuration order and keep using it
as long as it is active. If this route is withdrawn or the session goes down,
streams switch to the same route of the next session.

The ``stream-info`` :ref:`command <api>` shows for EVPN streams if the route
is resolved (``evpn-resolved``), the resolved label (``evpn-label``) and the
type of the used route (``evpn-route-type``). The route is resolved when the
stream is scheduled for sending, so stopped streams show ``evpn-resolved`` false.

L3 EVPN
~~~~~~~

Traffic streams can dynamically resolve the inner (VPN) label of IP traffic
from learned EVPN routes. The label2 of a MAC/IP advertisement route (symmetric IRB)
is used if ``bgp-evpn-mac`` is set, or the label of an IP prefix route
if ``bgp-evpn-prefix`` is set. The outer transport label can be set
statically with ``tx-label1`` or resolved via LDP. Without outer label,
the EVPN label is sent as the only label.

.. code-block:: json

    {
        "streams": [
            {
                "name": "EVPN-T2",
                "type": "ipv4",
                "direction": "downstream",
                "pps": 1000,
                "network-interface": "eth1",
                "destination-ipv4-address": "10.1.1.10",
                "tx-label1": 100,
                "bgp-evpn-rd": "65001:100",
                "bgp-evpn-mac": "00:11:22:33:44:55",
                "bgp-evpn-ip": "10.1.1.10"
            },
            {
                "name": "EVPN-T5",
                "type": "ipv4",
                "direction": "downstream",
                "pps": 1000,
                "network-interface": "eth1",
                "destination-ipv4-address": "192.168.10.1",
                "tx-label1": 100,
                "bgp-evpn-rd": "65001:100",
                "bgp-evpn-prefix": "192.168.10.0/24"
            }
        ]
    }

EVPN VPWS (E-LINE)
~~~~~~~~~~~~~~~~~~

EVPN VPWS (:rfc:`8214`) services are signaled with per-EVI Ethernet
auto-discovery routes (type 1) with the local VPWS service identifier
as Ethernet tag, the VPWS label and the EVPN Layer 2 Attributes extended
community (control word, primary and backup flags and L2 MTU).

The routes of the emulated PE are generated with ``bgpupdate --evpn-vpws``.
The Ethernet tag advertised by the BNG Blaster (``--service-id``) is the
remote service identifier configured on the DUT and the stream uses the route
of the DUT with its local service identifier (``--stream-evpn-service-id``).

Traffic streams with ``bgp-evpn-rd`` and ``bgp-evpn-ethernet-tag`` (optionally
``bgp-evpn-esi``) but without ``bgp-evpn-mac`` or ``bgp-evpn-prefix`` resolve
the VPWS label of the DUT and send the stream packets as Ethernet frames
over MPLS to the ``destination-mac`` of the CE. The control word is added if
requested by the DUT or enabled with ``tx-control-word``. Customer VLAN tags
within the VPWS service can be added with ``vpws-vlan`` and ``vpws-inner-vlan``.

Received Ethernet over MPLS traffic is accepted on network interfaces with and
without control word, where ``rx-label1`` or ``rx-label2`` can be used to verify
the advertised VPWS label. Streams expecting a control word (control word flag
advertised by the BNG Blaster) should enable ``rx-control-word``. This is
required to decode frames correctly where the presence of the control word is
ambiguous (e.g. VLAN tagged frames with destination MAC address 00:...).

With ``vpws-arp`` enabled, the BNG Blaster replies to ARP, IPv6 neighbor
solicitation and ICMP/ICMPv6 echo requests for the ``network-ipv4-address``
or ``network-ipv6-address`` of the stream, received within the VPWS service
with the customer VLAN tags of the stream. This allows a real CE router to
resolve and ping the emulated PE side. Replies are sent with the labels,
control word and customer VLAN tags of the stream and the MAC address of
the network interface. If ``destination-mac`` is not configured, the stream
learns the CE MAC address from those requests and starts sending once the
MAC address is learned (``vpws-mac`` in ``stream-info``, ``null`` until learned).

.. code-block:: json

    {
        "name": "VPWS-1000-PE-CE",
        "type": "ipv4",
        "direction": "downstream",
        "network-interface": "eth1",
        "network-ipv4-address": "192.0.2.1",
        "destination-ipv4-address": "192.0.2.2",
        "bgp-evpn-rd": "10.0.0.1:100",
        "bgp-evpn-ethernet-tag": 1000,
        "vpws-arp": true
    }

Without control word, CE frames with a destination MAC address starting
with 4 or 6 in the first nibble can be misinterpreted as IPv4 or IPv6 over
MPLS. The control word should be used if the network interface MAC address
starts with such a nibble.

The RAW update file and streams can be generated with ``bgpupdate``, where
``--stream-evpn-rd`` is the route distinguisher of the DUT routes. The generated
streams are named ``vpws-<service-id>-pe-ce`` and ``vpws-<service-id>-ce-pe``.
The ``--stream-direction`` selects PE to CE (downstream, default), CE to PE
(upstream) or both streams.

.. code-block:: none

    bgpupdate --evpn-vpws -n 10.0.1.2 -l 100 --rd 10.0.1.2:100 --rt 65001:100 \
        --service-id 1000 -m 5000 --mtu 1500 --primary --end-of-rib -f vpws.bgp \
        -s streams.json --stream-direction both --stream-pps 1000 \
        --stream-interface eth1 --stream-tx-label 16001 \
        --stream-ce-interface eth2 --stream-ce-vlan 100 \
        --stream-evpn-rd 10.0.0.1:100 --stream-destination-mac 02:00:00:00:00:02 \
        --stream-pe-address 192.0.2.1 --stream-ce-address 192.0.2.2

Multiple services are generated with ``--service-num`` where the service
identifier, CE VLAN (``--stream-ce-vlan``) and customer VLAN within the VPWS
service (``--stream-vpws-vlan``) are incremented per service. Different labels per
service require ``-M`` (label count), different route distinguishers and
route targets per service ``--rd-increment`` and ``--rt-increment``.
The option ``--stream-vpws-arp`` enables ``vpws-arp`` for the PE to CE
streams, where ``--stream-destination-mac`` becomes optional. Withdraw
updates (``--withdraw``) require only ``--rd`` besides the
mandatory ``--next-hop-base``.

EVPN E-LAN
~~~~~~~~~~

EVPN E-LAN (:rfc:`7432`) services with MPLS encapsulation are signaled
with inclusive multicast Ethernet tag routes (IMET, type 3) with a PMSI
tunnel attribute of type ingress replication for broadcast, unknown
unicast and multicast (BUM) traffic and MAC/IP advertisement routes
(type 2) for known unicast traffic.

The routes of the emulated PE are generated with ``bgpupdate --evpn-elan``,
which includes an IMET route and MAC/IP routes for all MAC addresses
given with ``--mac`` (e.g. the MAC address of the PE network interface)
per EVI with the same label for unicast and BUM traffic. The DUT learns the
MAC address of the emulated PE from those routes and forwards CE to PE
traffic as known unicast.

Traffic streams with ``bgp-evpn-elan``, ``bgp-evpn-rd`` and ``destination-mac``
(optionally ``bgp-evpn-ethernet-tag``) send the stream packets as Ethernet
frames over MPLS to the CE. The label1 of the MAC/IP route of the DUT for the
``destination-mac`` (known unicast) is used if learned, otherwise the ingress
replication label of the IMET route of the DUT with the same route distinguisher
and Ethernet tag (unknown unicast flooded by the DUT). Streams switch automatically
between both labels if the MAC/IP route is learned or withdrawn, where
``evpn-route-type`` in ``stream-info`` shows the used route type
(2 for known unicast, 3 for unknown unicast).

The control word is not signaled for EVPN E-LAN and must be enabled with
``tx-control-word`` and ``rx-control-word`` if used by the DUT. The options
``vpws-vlan``, ``vpws-inner-vlan``, ``vpws-qinq`` and ``vpws-arp`` are
supported as for EVPN VPWS, where ``vpws-arp`` replies to requests received
with the ingress replication label (e.g. ARP broadcast) using the labels of
the stream. EVPN E-LAN streams require ``destination-mac``.

.. code-block:: json

    {
        "name": "ELAN-PE-CE",
        "type": "ipv4",
        "direction": "downstream",
        "network-interface": "eth1",
        "network-ipv4-address": "198.51.100.1",
        "destination-ipv4-address": "198.51.100.2",
        "destination-mac": "02:00:00:00:00:02",
        "bgp-evpn-rd": "10.0.0.1:200",
        "bgp-evpn-elan": true,
        "tx-control-word": true
    }

The RAW update file and streams can be generated with ``bgpupdate``
similar to EVPN VPWS, where the streams are named ``elan-<n>-pe-ce`` and
``elan-<n>-ce-pe``. The option ``--control-word`` adds ``tx-control-word`` to the
PE to CE streams and ``rx-control-word`` to the CE to PE streams. The Ethernet
tag can be set with ``--ethernet-tag`` (default 0 for VLAN-based services).

.. code-block:: none

    bgpupdate --evpn-elan -n 10.0.1.2 -l 100 --rd 10.0.1.2:200 --rt 65001:200 \
        -m 6000 --mac 02:00:00:00:00:01 --control-word --end-of-rib -f elan.bgp \
        -s streams.json --stream-direction both --stream-pps 1000 \
        --stream-interface eth1 --stream-tx-label 16001 \
        --stream-ce-interface eth2 --stream-ce-vlan 200 \
        --stream-evpn-rd 10.0.0.1:200 --stream-destination-mac 02:00:00:00:00:02 \
        --stream-pe-address 198.51.100.1 --stream-ce-address 198.51.100.2

.. _evpn-vxlan:

EVPN VXLAN
~~~~~~~~~~

EVPN services with VXLAN encapsulation (:rfc:`8365`) are supported for
EVPN E-LAN, EVPN VPWS and L3 EVPN, where the BNG Blaster emulates a remote
VXLAN tunnel endpoint (VTEP). The stream options are the same as for MPLS
encapsulation, the encapsulation is selected by the resolved route of the DUT.

Routes with the encapsulation extended community of type VXLAN carry a 24 bit
VXLAN network identifier (VNI) instead of an MPLS label in the label fields and
the PMSI tunnel attribute. The remote VTEP is the BGP next-hop of the route or
the tunnel identifier of the PMSI tunnel attribute for IMET routes. Only IPv4
VTEPs are supported. Routes without encapsulation extended community are
considered as MPLS routes, other VNI based encapsulations like NVGRE or Geneve
are learned and displayed, but not used for traffic streams.

Stream packets are sent from the network interface to the remote VTEP as
follows:

* Outer Ethernet header from the network interface MAC address to the gateway
  MAC address, including the VLAN tags of the network interface
* Outer IPv4 header from ``vxlan-source-address`` (default: local address of the
  BGP session which learned the route) to the remote VTEP with TTL 64
* UDP header with destination port 4789, a constant source port per stream
  (49152 + flow-id modulo 16384) and zero checksum
* VXLAN header with the VNI of the route
* Inner Ethernet frame: the customer frame to ``destination-mac`` with the
  ``vpws-*`` VLAN tags for EVPN E-LAN and VPWS, or the IP packet to the router's
  MAC address of the route for L3 EVPN (IP prefix or MAC/IP routes with label2,
  routes without router's MAC extended community are not used)

The stream ``length`` is the length of the inner IP packet, VXLAN adds 50 bytes
(plus the inner VLAN tags) which must fit into the MTU of the network interface
and the DUT. The transport labels (``tx-label1``, ``ldp-ipv4-lookup-address``) and
the control word are not used for VXLAN. The BNG Blaster does not route the underlay, the
remote VTEP must be reachable through the gateway of the network interface and
the DUT must be able to reach the BGP next-hop of the routes of the emulated
PE, which is usually the address of the network interface. VXLAN packets are
accepted with any destination address on the network interface, so a loopback
VTEP address can be used with a static route on the DUT and ``vxlan-source-address``.

Received VXLAN packets are decapsulated on network interfaces, where ``rx-vni``
verifies the VNI advertised by the BNG Blaster. The ``stream-info``
:ref:`command <api>` shows the received VNI (``rx-vni``), the encapsulation
(``evpn-encapsulation``), the VNI (``evpn-label``) and the remote VTEP
(``evpn-vtep``) of the resolved route. The option ``vpws-arp`` replies to requests
received within VXLAN using the VNI and VTEP of the stream.

The routes and streams of the emulated PE are generated with ``bgpupdate`` and
the option ``--vni``, which replaces the MPLS label (``-m``) and is incremented
per service. The generated CE to PE streams verify the VNI (``rx-vni``) and the
PE to CE streams use the next-hop (``-n``) as ``vxlan-source-address``.
IP prefix routes (type 5) of one IP-VRF are generated for the prefixes
``-p``/``-P`` with ``--evpn-prefix``, where VXLAN requires the router's MAC address
(``--router-mac``), usually the MAC address of the network interface.

The following example generates an E-LAN with VNI 10100 and an IP prefix route
for ``10.99.0.0/24`` with VNI 10200 of the emulated PE ``10.0.1.2``, connected to
a DUT with the VTEP address ``10.255.0.1``.

.. code-block:: none

    bgpupdate -l 100 -n 10.0.1.2 -f evpn.bgp -s streams.json --evpn-elan \
        --rd 10.0.1.2:100 --rt 65000:100 --vni 10100 --mac 02:00:00:00:00:01 \
        --stream-vpws-arp --stream-evpn-rd 10.255.0.1:100 \
        --stream-destination-mac 02:00:00:00:00:02 \
        --stream-interface eth1 --stream-ce-interface eth2 --stream-ce-vlan 100 \
        --stream-pe-address 198.51.100.1 --stream-ce-address 198.51.100.2 \
        --stream-direction both --stream-pps 1000

    bgpupdate -l 100 -n 10.0.1.2 -f evpn.bgp -s streams.json --append --stream-append \
        --evpn-prefix --rd 10.0.1.2:200 --rt 65000:200 --vni 10200 \
        --router-mac 02:00:00:00:00:01 -p 10.99.0.0/24 \
        --stream-ce-interface eth2 --stream-ce-vlan 200 --stream-direction upstream \
        --stream-pps 1000 --end-of-rib

The L3 stream from the emulated PE to the CE network ``192.168.200.0/24`` of the
DUT IP-VRF resolves the IP prefix route of the DUT.

.. code-block:: json

    {
        "name": "l3-pe-ce",
        "type": "ipv4",
        "direction": "downstream",
        "pps": 1000,
        "network-interface": "eth1",
        "network-ipv4-address": "10.99.0.1",
        "destination-ipv4-address": "192.168.200.2",
        "bgp-evpn-rd": "10.255.0.1:200",
        "bgp-evpn-prefix": "192.168.200.0/24"
    }

Some implementations use the loopback (VTEP) address as source of internal BGP
sessions, so a BGP session to the network interface address of the BNG Blaster
requires the local address to be set explicitly on the DUT. Others advertise the
local address of the BGP session as next-hop of EVPN routes, so the session must
be established from the VTEP address of the DUT as ``peer-address`` of the
BNG Blaster.

Testing EVPN Services
~~~~~~~~~~~~~~~~~~~~~

The following steps describe how to test EVPN VPWS and E-LAN services
of a DUT. The example tests one E-LINE and one E-LAN service against a
directly connected DUT with the setup shown above.

+---------------+-------------------------------+-------------------------------+
|               | E-LINE                        | E-LAN                         |
+===============+===============================+===============================+
| DUT           | RD 10.0.0.1:100,              | RD 10.0.0.1:200,              |
|               | RT 65000:100,                 | RT 65000:200,                 |
|               | local service ID 1000,        | VLAN-based service,           |
|               | remote service ID 2000,       | AC VLAN 200                   |
|               | AC VLAN 100                   |                               |
+---------------+-------------------------------+-------------------------------+
| BNG Blaster   | RD 10.0.1.2:100,              | RD 10.0.1.2:200,              |
| (remote PE)   | service ID 2000, label 5000   | label 6000,                   |
|               |                               | MAC 02:00:00:00:00:01         |
+---------------+-------------------------------+-------------------------------+
| BNG Blaster   | 192.0.2.2/24 (VLAN 100)       | 198.51.100.2/24 (VLAN 200)    |
| (CE)          |                               |                               |
+---------------+-------------------------------+-------------------------------+

**Step 1: Configure the DUT**

Configure the following on the DUT with the parameters shown in the
table above.

* Internal BGP session to the emulated PE (``10.0.1.2``) with family EVPN
* MPLS on the interface to the emulated PE and an MPLS path to the BGP next-hop
  of the emulated PE (e.g. LDP, segment routing or a static route)
* EVPN VPWS service with the attachment circuit on VLAN 100 of the CE interface
* VLAN-based EVPN E-LAN service with MPLS encapsulation and the attachment
  circuit on VLAN 200 of the CE interface

**Step 2: Generate the routes and streams of the emulated PE**

The RAW update file ``evpn.bgp`` and the streams are generated with
``bgpupdate``, where the second call appends the E-LAN routes and streams
(``--append`` and ``--stream-append``). Only the last call should add the
end-of-RIB marker.

.. code-block:: none

    bgpupdate -l 100 -f evpn.bgp -s streams.json -n 10.0.1.2 --evpn-vpws \
        --rd 10.0.1.2:100 --rt 65000:100 -m 5000 --service-id 2000 --control-word \
        --stream-evpn-rd 10.0.0.1:100 --stream-evpn-service-id 1000 \
        --stream-destination-mac 02:00:00:00:00:02 --stream-vpws-vlan 100 \
        --stream-interface eth1 --stream-ce-interface eth2 --stream-ce-vlan 100 \
        --stream-direction both --stream-pps 1000

    bgpupdate -l 100 -f evpn.bgp -s streams.json --append --stream-append \
        -n 10.0.1.2 --evpn-elan --rd 10.0.1.2:200 --rt 65000:200 -m 6000 \
        --mac 02:00:00:00:00:01 --control-word --stream-vpws-arp \
        --stream-evpn-rd 10.0.0.1:200 --stream-destination-mac 02:00:00:00:00:02 \
        --stream-interface eth1 --stream-ce-interface eth2 --stream-ce-vlan 200 \
        --stream-pe-address 198.51.100.1 --stream-ce-address 198.51.100.2 \
        --stream-direction both --stream-pps 1000 --end-of-rib

**Step 3: Configure the BNG Blaster**

The generated streams are added to the BNG Blaster configuration. The E-LINE
CE interface uses the MAC address of the emulated PE interface as
``gateway-mac``. The E-LAN CE interface resolves the gateway address
``198.51.100.1`` of the emulated PE via ARP through the E-LAN service,
which is answered by the BNG Blaster (``vpws-arp``). The option
``gateway-resolve-wait`` must be disabled for both CE interfaces because the
gateway is only reachable after the BGP session is established.

.. code-block:: json

    {
        "interfaces": {
            "network": [
                {
                    "interface": "eth1",
                    "address": "10.0.1.2/24",
                    "gateway": "10.0.1.1"
                },
                {
                    "interface": "eth2",
                    "vlan": 100,
                    "address": "192.0.2.2/24",
                    "gateway": "192.0.2.1",
                    "gateway-mac": "02:00:00:00:00:01",
                    "gateway-resolve-wait": false
                },
                {
                    "interface": "eth2",
                    "vlan": 200,
                    "address": "198.51.100.2/24",
                    "gateway": "198.51.100.1",
                    "gateway-resolve-wait": false
                }
            ]
        },
        "bgp": [
            {
                "network-interface": "eth1",
                "local-address": "10.0.1.2",
                "peer-address": "10.0.1.1",
                "local-as": 65000,
                "peer-as": 65000,
                "learn-routes": true,
                "family": [ "evpn" ],
                "raw-update-file": "evpn.bgp"
            }
        ],
        "streams": [
            {
                "name": "vpws-2000-pe-ce",
                "type": "ipv4",
                "direction": "downstream",
                "pps": 1000,
                "network-interface": "eth1",
                "destination-ipv4-address": "192.0.2.2",
                "network-ipv4-address": "192.0.2.1",
                "destination-mac": "02:00:00:00:00:02",
                "bgp-evpn-rd": "10.0.0.1:100",
                "bgp-evpn-ethernet-tag": 1000,
                "vpws-vlan": 100
            },
            {
                "name": "vpws-2000-ce-pe",
                "type": "ipv4",
                "direction": "downstream",
                "pps": 1000,
                "network-interface": "eth2:100",
                "destination-ipv4-address": "192.0.2.1",
                "network-ipv4-address": "192.0.2.2",
                "rx-label1": 5000,
                "rx-control-word": true
            },
            {
                "name": "elan-1-pe-ce",
                "type": "ipv4",
                "direction": "downstream",
                "pps": 1000,
                "network-interface": "eth1",
                "destination-ipv4-address": "198.51.100.2",
                "network-ipv4-address": "198.51.100.1",
                "destination-mac": "02:00:00:00:00:02",
                "bgp-evpn-rd": "10.0.0.1:200",
                "bgp-evpn-ethernet-tag": 0,
                "bgp-evpn-elan": true,
                "tx-control-word": true,
                "vpws-arp": true
            },
            {
                "name": "elan-1-ce-pe",
                "type": "ipv4",
                "direction": "downstream",
                "pps": 1000,
                "network-interface": "eth2:200",
                "destination-ipv4-address": "198.51.100.1",
                "network-ipv4-address": "198.51.100.2",
                "rx-label1": 6000,
                "rx-control-word": true
            }
        ]
    }

**Step 4: Verify the control plane**

Start the BNG Blaster and verify that the BGP session is established
and the EVPN routes of the DUT are learned. The DUT advertises the
Ethernet A-D route of the E-LINE service with its local service ID as
Ethernet tag, the IMET route of the E-LAN service and, as soon as the CE
MAC address is learned on the attachment circuit, the MAC/IP routes.

.. code-block:: none

    $ sudo bngblaster -C evpn.json -S run.sock -I
    $ sudo bngblaster-cli run.sock bgp-sessions
    $ sudo bngblaster-cli run.sock bgp-evpn-routes route-type 1
    $ sudo bngblaster-cli run.sock bgp-evpn-routes route-type 3

On the DUT, the routes of the emulated PE must be active with a resolved
next-hop. A route hidden by the DUT is often caused by a missing attribute
(e.g. local preference) or an unresolved BGP next-hop.

**Step 5: Verify the traffic**

The ``stream-info`` :ref:`command <api>` shows if the PE to CE streams are resolved
and which label and route type are used.

.. code-block:: none

    $ sudo bngblaster-cli run.sock stream-info flow-id 3
    {
        "status": "ok",
        "code": 200,
        "stream-info": {
            "name": "elan-1-pe-ce",
            ...
            "tx-packets": 100,
            "rx-packets": 100,
            "rx-loss": 0,
            ...
            "evpn-resolved": true,
            "evpn-label": 17,
            "evpn-route-type": 2
        }
    }

All streams should be received without loss. The CE to PE streams verify the
labels advertised by the BNG Blaster (``rx-label1``). For a lossless measurement,
reset the stream counters after the services are established.

.. code-block:: none

    $ sudo bngblaster-cli run.sock traffic-stop
    $ sudo bngblaster-cli run.sock stream-reset
    $ sudo bngblaster-cli run.sock traffic-start
    $ sudo bngblaster-cli run.sock stream-summary

Further tests can be built on this setup, for example withdrawing the routes of
the emulated PE with a RAW update file generated with ``--withdraw`` (``bgp-raw-update``
:ref:`command <api>`) to verify that the DUT stops forwarding, scaling the number
of services with ``--service-num``, or measuring the convergence of the DUT.

Troubleshooting
~~~~~~~~~~~~~~~

+------------------------------------+-----------------------------------------------------------------+
| Problem                            | Possible Cause and Solution                                     |
+====================================+=================================================================+
| Routes of the BNG Blaster are      | Internal BGP sessions require the local preference, generate    |
| hidden by the DUT as malformed     | the routes with ``bgpupdate -l 100``.                           |
+------------------------------------+-----------------------------------------------------------------+
| Routes of the BNG Blaster are      | The DUT can't resolve the BGP next-hop of the emulated PE to an |
| hidden by the DUT as unusable      | MPLS path (e.g. missing LDP label or inet.3 route).             |
+------------------------------------+-----------------------------------------------------------------+
| Stream ``evpn-resolved`` is false  | The ``bgp-evpn-rd`` must be the route distinguisher of the DUT  |
|                                    | and ``bgp-evpn-ethernet-tag`` the local service ID of the DUT   |
|                                    | (E-LINE). Check the learned routes with ``bgp-evpn-routes``.    |
|                                    | VXLAN routes need an IPv4 next-hop, VXLAN IP prefix and L3      |
|                                    | MAC/IP routes the router's MAC extended community.              |
+------------------------------------+-----------------------------------------------------------------+
| PE to CE frames are received by    | Control word mismatch. Some implementations use                 |
| the CE with 4 additional bytes or  | the control word for EVPN VPWS only if both PEs set the         |
| are dropped by the DUT             | control word flag (``bgpupdate --control-word``). EVPN E-LAN    |
|                                    | requires ``tx-control-word`` and ``rx-control-word`` if the     |
|                                    | DUT uses the control word.                                      |
+------------------------------------+-----------------------------------------------------------------+
| E-LINE PE to CE frames are dropped | The DUT may expect the customer VLAN within the service         |
| by the DUT                         | (VLAN based service), add ``vpws-vlan``.                        |
+------------------------------------+-----------------------------------------------------------------+
| VXLAN PE to CE traffic is dropped  | The BGP next-hop of the DUT routes is not the VTEP address of   |
| by the DUT                         | the DUT (``evpn-vtep`` in ``stream-info``), e.g. with a BGP     |
|                                    | session from the interface address. Establish the session from  |
|                                    | the VTEP (loopback) address of the DUT.                         |
+------------------------------------+-----------------------------------------------------------------+
| E-LAN stream uses route type 3     | The DUT has not learned the CE MAC address yet (no traffic      |
| instead of 2                       | from the CE). Start the CE to PE stream or enable ``vpws-arp``. |
+------------------------------------+-----------------------------------------------------------------+
| E-LAN stream to an unknown MAC     | Flooded frames are only counted by the CE interface if the      |
| address is not received            | ``destination-mac`` is the MAC address of this interface.       |
+------------------------------------+-----------------------------------------------------------------+
| DUT originates no E-LAN routes     | The attachment circuit is down in the EVPN instance of the DUT. |
|                                    | Some platforms require a switching (bridge) family instead of a |
|                                    | VLAN bridge encapsulation for the attachment circuit.           |
+------------------------------------+-----------------------------------------------------------------+
| BNG Blaster does not start traffic | The CE interfaces wait for the gateway, which is only reachable |
| (resolve network interfaces)       | through the EVPN service. Disable ``gateway-resolve-wait``.     |
+------------------------------------+-----------------------------------------------------------------+
| Frames received over MPLS are      | Without control word, frames with a MAC address starting with 4 |
| decoded as IPv4 or IPv6            | or 6 are ambiguous. Use the control word or other MAC addresses.|
+------------------------------------+-----------------------------------------------------------------+
