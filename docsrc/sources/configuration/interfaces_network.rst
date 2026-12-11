.. code-block:: json

    { "interfaces": { "network": [] } }

+-----------------------------------+----------------------------------------------------------------------+
| Attribute                         | Description                                                          |
+===================================+======================================================================+
| **interface**                     | | Parent interface/link name (e.g. eth0, ...).                       |
+-----------------------------------+----------------------------------------------------------------------+
| **address**                       | | Local IPv4 address (e.g. 10.0.0.1/24).                             |
+-----------------------------------+----------------------------------------------------------------------+
| **gateway**                       | | Default gateway IPv4 address.                                      |
+-----------------------------------+----------------------------------------------------------------------+
| **address-ipv6**                  | | Local IPv6 address (e.g. fc66::1/64).                              |
+-----------------------------------+----------------------------------------------------------------------+
| **gateway-ipv6**                  | | Default gateway IPv6 address.                                      |
+-----------------------------------+----------------------------------------------------------------------+
| **ipv6-router-advertisement**     | | Send IPv6 router advertisements (ICMPv6 RA).                       |
|                                   | | Default: true                                                      |
+-----------------------------------+----------------------------------------------------------------------+
| **mtu**                           | | MTU size.                                                          |
|                                   | | Values above 4000 require ``jumbo-frames``.                        |
|                                   | | DPDK is limited to 2026.                                           |
|                                   | | Default: 1500 Range: 64 - 12000                                    |
+-----------------------------------+----------------------------------------------------------------------+
| **vlan**                          | | Network interface VLAN.                                            |
|                                   | | Default: 0 (untagged)                                              |
+-----------------------------------+----------------------------------------------------------------------+
| **inner-vlan**                    | | Network interface inner VLAN.                                      |
| **inner-vlan**                    | | Requires **vlan**.                                                 |
|                                   | | Network interfaces on the same link can share the outer **vlan**   |
|                                   | | with different inner VLANs (:ref:`network-interface`).             |
|                                   | | Default: 0 (single/untagged)                                       |
+-----------------------------------+----------------------------------------------------------------------+
| **qinq**                          | | Set outer VLAN ethertype to QinQ (0x88a8).                         |
| **qinq**                          | | Requires **inner-vlan**.                                           |
|                                   | | Default: false                                                     |
+-----------------------------------+----------------------------------------------------------------------+
| **gateway-mac**                   | | Optional set default gateway MAC address manually. Per default     |
|                                   | | this MAC address is resolved via ARP/ND.                           |
+-----------------------------------+----------------------------------------------------------------------+
| **mac**                           | | Optional MAC address of this network interface, e.g. to use        |
|                                   | | different MAC addresses on VLANs of the same link.                 |
|                                   | | Default: MAC address of the link                                   |
+-----------------------------------+----------------------------------------------------------------------+
| **gateway-resolve-wait**          | | Sessions and protocols will not start until gateways are resolved. |
|                                   | | Default: true                                                      |
+-----------------------------------+----------------------------------------------------------------------+
| **gratuitous-arp**                | | Announce the IPv4 address and all secondary IPv4 addresses         |
|                                   | | with gratuitous ARP (ARP request with sender and target IP set to  |
|                                   | | the announced address) on start.                                   |
|                                   | | Default: false                                                     |
+-----------------------------------+----------------------------------------------------------------------+
| **unsolicited-na**                | | Announce the IPv6 address and all secondary IPv6 addresses         |
|                                   | | with unsolicited neighbor advertisements (ICMPv6 NA with override  |
|                                   | | flag to ff02::1) on start.                                         |
|                                   | | Default: false                                                     |
+-----------------------------------+----------------------------------------------------------------------+
| **announce-interval**             | | Repeat the announcements of **gratuitous-arp** and                 |
|                                   | | **unsolicited-na** every N seconds, with 0 announcing on start     |
|                                   | | only.                                                              |
|                                   | | Default: 0 Range: 0 - 65535                                        |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-instance-id**              | | Assign the interface to an ISIS instance.                          |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-level**                    | | ISIS interface level.                                              |
|                                   | | Default: 3 Range: 1 - 3                                            |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-p2p**                      | | ISIS P2P interface.                                                |
|                                   | | Default: true                                                      |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-l1-metric**                | | ISIS level 1 interface metric.                                     |
|                                   | | Default: 10 Range: 0 - 16777215                                    |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-l2-metric**                | | ISIS level 2 interface metric.                                     |
|                                   | | Default: 10 Range: 0 - 16777215                                    |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-l1-priority**              | | ISIS level 1 interface priority.                                   |
|                                   | | Default: 10                                                        |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-l2-priority**              | | ISIS level 2 interface priority.                                   |
|                                   | | Default: 10                                                        |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-te-metric**                | | ISIS Flex-Algo TE metric.                                          |
|                                   | | Default: 0 (disabled) Range: 0 - 16777215                          |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-delay**                    | | ISIS Flex-Algo min/max link delay in microseconds.                 |
|                                   | | Default: 0 (disabled) Range: 0 - 16777215                          |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-admin-group**              | | ISIS Flex-Algo admin group (32 bit mask).                          |
|                                   | | Default: 0 (disabled)                                              |
+-----------------------------------+----------------------------------------------------------------------+
| **isis-bfd-profile-id**           | | Enable BFD for ISIS adjacencies with this BFD profile.             |
|                                   | | Single-hop to the IPv4 interface address and to the                |
|                                   | | IPv6 link-local address of the neighbor.                           |
+-----------------------------------+----------------------------------------------------------------------+
| **ospfv2-instance-id**            | | Assign the interface to an OSPFv2 instance.                        |
+-----------------------------------+----------------------------------------------------------------------+
| **ospfv2-type**                   | | OSPFv2 interface type (p2p or broadcast).                          |
|                                   | | Default: broadcast                                                 |
+-----------------------------------+----------------------------------------------------------------------+
| **ospfv2-metric**                 | | OSPFv2 interface metric.                                           |
|                                   | | Default: 1 Range: 0 - 65535                                        |
+-----------------------------------+----------------------------------------------------------------------+
| **ospfv2-bfd-profile-id**         | | Enable BFD for OSPFv2 neighbors with this BFD profile.             |
|                                   | | Single-hop to the interface address of the neighbor.               |
+-----------------------------------+----------------------------------------------------------------------+
| **ospfv3-instance-id**            | | Assign the interface to an OSPFv3 instance.                        |
+-----------------------------------+----------------------------------------------------------------------+
| **ospfv3-type**                   | | OSPFv3 interface type (p2p or broadcast).                          |
|                                   | | Default: broadcast                                                 |
+-----------------------------------+----------------------------------------------------------------------+
| **ospfv3-metric**                 | | OSPFv3 interface metric.                                           |
|                                   | | Default: 1 Range: 0 - 65535                                        |
+-----------------------------------+----------------------------------------------------------------------+
| **ospfv3-bfd-profile-id**         | | Enable BFD for OSPFv3 neighbors with this BFD profile.             |
|                                   | | Single-hop to the link-local address of the neighbor.              |
+-----------------------------------+----------------------------------------------------------------------+
| **ldp-instance-id**               | | Assign the interface to a LDP instance.                            |
+-----------------------------------+----------------------------------------------------------------------+
| **ldp-bfd-profile-id**            | | Enable BFD for link LDP sessions with this BFD profile.            |
|                                   | | Single-hop to the hello source address of the peer.                |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-cc**                        | | Enable EOAM CFM CC.                                                |
|                                   | | Default: false                                                     |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-level**                     | | Set EOAM CFM maintenance domain level.                             |
|                                   | | Default: 0 Range: 0 - 7                                            |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-interval**                  | | Set EOAM CFM CCM interval (IEEE 802.1Q encoding).                  |
|                                   | | Values: `3.33ms`, `10ms`, `100ms`, `1s`, `10s`, `1min`, `10min`    |
|                                   | | Default: `1s`                                                      |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-md-name**                   | | Set EOAM CFM maintenance domain name (string).                     |
| **cfm-md-name**                   | | Mandatory unless **cfm-md-name-format** is `NONE`.                 |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-md-name-format**            | | Set EOAM CFM MD name format.                                       |
|                                   | | Default: ``NONE``                                                  |
|                                   | | Values:                                                            |
|                                   | |  ``NONE`` (1) NONE                                                 |
|                                   | |  ``DNS`` (2) STRING                                                |
|                                   | |  ``MAC_INT`` (3) ``aa:bb:cc:dd:ee:ff/123``                         |
|                                   | |  ``STRING`` (4) STRING                                             |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-ma-id**                     | | Set EOAM CFM maintenance association identifier.                   |
|                                   | | Default: 0 Range: 0 - 65535                                        |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-ma-name**                   | | Set EOAM CFM maintenance association short name (string).          |
| **cfm-ma-name**                   | | Mandatory if **cfm-cc** is enabled.                                |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-ma-name-format**            | | Set EOAM CFM MA name format.                                       |
|                                   | | Default: ``STRING``                                                |
|                                   | | Values:                                                            |
|                                   | |  ``VLAN`` (1) VLAN                                                 |
|                                   | |  ``STRING`` (2) STRING                                             |
|                                   | |  ``UINT16`` (3) Number                                             |
|                                   | |  ``VPN_ID`` (4) 14 hex digits                                      |
|                                   | |  ``ICC`` (32) 13 ASCII chars                                       |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-seq**                       | | Enable EOAM CFM CC sequence numbers.                               |
|                                   | | Default: true                                                      |
+-----------------------------------+----------------------------------------------------------------------+
| **cfm-vlan-priority**             | | Set EOAM CFM CC VLAN priority (PCP).                               |
|                                   | | Default: 0 Range: 0 - 7                                            |
+-----------------------------------+----------------------------------------------------------------------+
| **a10nsp**                        | | Enable A10NSP switch emulation (experimental).                     |
|                                   | | Default: false                                                     |
+-----------------------------------+----------------------------------------------------------------------+
| **a10nsp-tx-label**               | | Transport label used for A10NSP services in downstream direction.  |
|                                   | | Default: 0                                                         |
+-----------------------------------+----------------------------------------------------------------------+
