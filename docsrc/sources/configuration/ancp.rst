ANCP adjacencies are configured under **ancp-sessions**. Each adjacency uses a
network interface with a static IPv4 address and connects to an ANCP peer over TCP
(default port 6068). For a VLAN sub-interface, use the generated interface name
``<interface>:<vlan>`` (for example, ``eth0:16``).

.. list-table:: ANCP session attributes
    :header-rows: 1
    :widths: 25 75

    * - Attribute
      - Description
    * - **ancp-session-id**
      - Mandatory unique adjacency identifier, range 1 - 65535.
    * - **network-interface**
      - Mandatory network interface name, including the VLAN suffix if used.
    * - **peer-address**
      - Mandatory peer IPv4 address.
    * - **source-address**
      - Local IPv4 address. Defaults to the network interface address.
    * - **port**
      - Peer TCP port, range 1 - 65535. Default: 6068.
    * - **port-up-trigger**
      - ``adjacency`` (default), ``established``, ``all-established``,
        ``count`` or ``delay``; see below.
    * - **port-up-count**
      - Established subscriber threshold, range 1 - 4294967295. Required for
        ``count``; must not exceed the number of sessions bound to this adjacency.
    * - **port-up-delay**
      - Seconds after adjacency establishment for ``delay``, range 0 - 86400.
        Default: 0.

.. code-block:: json

    {
        "interfaces": {
            "network": [
                { "interface": "eth0", "vlan": 16, "address": "192.0.2.2/30",
                  "mac": "02:00:00:00:00:16" },
                { "interface": "eth0", "vlan": 17, "address": "192.0.2.6/30",
                  "mac": "02:00:00:00:00:17" }
            ]
        },
        "ancp-sessions": [
            {
                "ancp-session-id": 1,
                "network-interface": "eth0:16",
                "peer-address": "192.0.2.1"
            },
            {
                "ancp-session-id": 2,
                "network-interface": "eth0:17",
                "peer-address": "192.0.2.5"
            }
        ],
        "access-line-profiles": [
            {
                "access-line-profile-id": 1,
                "dsl-type": 5,
                "act-up": 2000,
                "act-down": 16000
            },
            {
                "access-line-profile-id": 2,
                "dsl-type": 5,
                "act-up": 4000,
                "act-down": 32000
            }
        ]
    }

The MAC address of the network interface is sent as ANCP Sender Name. Per
RFC 6320 section 3.5.2.1, adjacencies with the same Sender Name belong to one
access node, which would require Adjacency Update messages that are not
implemented. Set a unique **mac** per network interface, as shown above, to
emulate separate access nodes on VLANs of the same link; a shared Sender Name
produces a startup warning.

An IPoE or PPPoE access entry selects an adjacency with **ancp-session-id** and
its attributes with **ancp-access-line-profile-id**:

.. code-block:: json

    {
        "interfaces": {
            "access": [{
                "interface": "eth1",
                "type": "ipoe",
                "outer-vlan": 100,
                "address": "10.0.1.1",
                "gateway": "10.0.0.1",
                "agent-circuit-id": "ANCP-{session-global}",
                "access-line-profile-id": 2,
                "ancp-session-id": 1,
                "ancp-access-line-profile-id": 1
            }]
        }
    }

The access entry's rendered **agent-circuit-id** is sent unchanged as the ANCP
Access-Loop-Circuit-ID; no separate ANCP circuit identifier is configured.
**Bound access sessions do not start at all while their ANCP adjacency is down,
regardless of the Port-Up trigger.** Unbound sessions are unaffected. Already
established subscribers are not disconnected by an adjacency failure, but their
next reconnect waits for the adjacency again.
**port-up-trigger** in **ancp-sessions** selects when Port-Up
is sent for the bound sessions:

``adjacency`` (default)
    Port-Up for all bound sessions directly after adjacency up; each session
    starts (e.g. PPPoE PADI) only after its Port-Up was sent.
``established``
    Port-Up per session when it is established, Port-Down when it leaves that
    state.
``all-established``
    Port-Up for all bound sessions once all of them are established.
``count``
    Port-Up for all bound sessions once **port-up-count** of them are established.
``delay``
    Port-Up for all bound sessions **port-up-delay** seconds after adjacency up.

Except for ``established``, a port stays up if its session is terminated and
reconnects. On graceful teardown, Port-Down is sent for all ports that are up,
followed by RSTACK and TCP close. Teardown is limited to 10 seconds per adjacency;
if the peer stops acknowledging data, the connection is reset even if not all
Port-Downs could be sent. If the adjacency fails, all ports are considered down;
after the adjacency is up
again, the trigger is evaluated again.

The subscriber IP may be assigned dynamically by
RADIUS; ANCP uses the configured Circuit-ID and line profile, not a static
access IP. Multiple access entries can select different adjacencies, including
adjacencies on different VLANs of the same physical interface.

Both **access-line-profile-id** and **ancp-access-line-profile-id** on an access
entry reference the single **access-line-profiles** list. The former selects
attributes for PPPoE/Intermediate Agent encoding, unchanged; the latter selects
attributes for ANCP Port-Up/Down. They may reference the same or different
profiles. ANCP uses the selected profile's values independently of subscriber
rates inherited from the PPPoE/IA profile.

Every profile is defined with **access-line-profile-id**.
Duplicate rendered **agent-circuit-id** values among ANCP-bound
subscribers produce a startup warning, including duplicates across adjacencies.

The access node also advertises RFC 6320 capability **0x0004** for DSL remote
loopback. A Port Management request using function **9** is matched to a reported-up
access line by its Access-Loop-Circuit-ID and ANCP session. A
successful response is simulated locally and explicitly states that no physical
loopback was performed; the OAM-Loopback-Test-Parameters TLV is removed as
required by RFC 6320. Requests for an unknown circuit ID or invalid loop count
receive the corresponding failure response. Mandatory TLV missing (0x54) and
invalid TLV contents (0x55) failures include a Status-Info TLV with the
affected TLV; requests with inconsistent TLV framing are answered with malformed
message (0x53). Reserved fields are ignored. A request with Result Nack
receives a response only on failure. The response always reports DSL
showtime; PON-specific OAM is not emulated. For interoperability with
some ANCP peers, OAM requests also accept these wire encodings: a zero-valued
repeated Port Management message-type subfield, a general-header length of 12,
and zero alignment padding counted in the Access-Loop-Circuit-ID and
OAM-Loopback-Test-Parameters TLV lengths.

Adjacency Update messages, partitions, the DSL line configuration capability
and the multicast extensions of RFC 7256 are not implemented.
