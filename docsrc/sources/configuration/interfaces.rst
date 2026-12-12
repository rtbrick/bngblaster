.. code-block:: json

    { "interfaces": {} }

+-----------------------------------+----------------------------------------------------------------------+
| Attribute                         | Description                                                          |
+===================================+======================================================================+
| **io-mode**                       | | IO mode.                                                           |
|                                   | | The supported IO modes are listed with ``bngblaster -v``           |
|                                   | | but except ``packet_mmap_raw`` all other modes are currently       |
|                                   | | considered experimental. In the default mode (``packet_mmap_raw``) |
|                                   | | all packets are received in a Packet MMAP ring buffer and sent     |
|                                   | | directly through RAW packet sockets.                               |
|                                   | | Default: packet_mmap_raw                                           |
+-----------------------------------+----------------------------------------------------------------------+
| **io-slots**                      | | IO slots (ring size).                                              |
|                                   | | It might be also needed to increase the **io-slots** to            |
|                                   | | reach the desired throughput. The actual meaning of IO slots       |
|                                   | | depends on the selected IO mode. For Packet MMAP, it defines the   |
|                                   | | maximum number of packets in the ring buffer.                      |
|                                   | | Default: 4096 Range: 32 - 65535                                    |
+-----------------------------------+----------------------------------------------------------------------+
| **io-burst**                      | | IO burst (packets).                                                |
|                                   | | Default: 256 Range: 1 to 65535                                     |
+-----------------------------------+----------------------------------------------------------------------+
| **qdisc-bypass**                  | | Bypass the kernel's qdisc layer.                                   |
|                                   | | It's currently not recommended to change the default (issue #206)! |
|                                   | | Default: true                                                      |
+-----------------------------------+----------------------------------------------------------------------+
| **tx-interval**                   | | TX polling interval in milliseconds.                               |
|                                   | | Default: 0.1                                                       |
+-----------------------------------+----------------------------------------------------------------------+
| **rx-interval**                   | | RX polling interval in milliseconds.                               |
|                                   | | Default: 0.1                                                       |
+-----------------------------------+----------------------------------------------------------------------+
| **tx-threads**                    | | Number of TX threads per interface link.                           |
|                                   | | Default: 0 (main thread)                                           |
+-----------------------------------+----------------------------------------------------------------------+
| **rx-threads**                    | | Number of RX threads per interface link.                           |
|                                   | | Default: 0 (main thread)                                           |
+-----------------------------------+----------------------------------------------------------------------+
| **tx-auto-cpuset**                | | Automatically pin TX threads to CPUs local to the interface.       |
|                                   | | Default: false                                                     |
|                                   | | Uses only CPUs allowed for the process (e.g. taskset) and avoids   |
|                                   | | CPUs used by other instances, see                                  |
|                                   | | :ref:`CPU pinning <cpu-pinning>`.                                  |
+-----------------------------------+----------------------------------------------------------------------+
| **rx-auto-cpuset**                | | Automatically pin RX threads to CPUs local to the interface.       |
|                                   | | Default: false                                                     |
|                                   | | Uses only CPUs allowed for the process (e.g. taskset) and avoids   |
|                                   | | CPUs used by other instances, see                                  |
|                                   | | :ref:`CPU pinning <cpu-pinning>`.                                  |
+-----------------------------------+----------------------------------------------------------------------+
| **irq-auto-affinity**             | | Pin the interrupts of the NIC queues of each RX thread             |
|                                   | | and AF_XDP TX thread                                               |
|                                   | | to a free CPU sharing the L3 cache with the thread, but            |
|                                   | | not its core, and keep them there (irqbalance).                    |
|                                   | | Applies to threads pinned with rx-cpuset, tx-cpuset,               |
|                                   | | rx-auto-cpuset or tx-auto-cpuset.                                  |
|                                   | | Default: false                                                     |
|                                   | | Requires root, see :ref:`Interrupts <interrupts>`.                 |
+-----------------------------------+----------------------------------------------------------------------+
| **capture-include-streams**       | | Include traffic streams in the capture.                            |
|                                   | | With TX/RX threads, stream packets are copied to per thread        |
|                                   | | queues (size of io-slots) and written by the main thread,          |
|                                   | | which adds CPU, memory and disk load and can limit the             |
|                                   | | throughput. Packets lost in the capture (queue full) are           |
|                                   | | logged as incomplete stream capture. TX captures show packets      |
|                                   | | submitted to the NIC, which does not prove the transmission.       |
|                                   | | Default: false                                                     |
+-----------------------------------+----------------------------------------------------------------------+
| **mac-modifier**                  | | Third byte of access session MAC address (0-255). This option      |
|                                   | | allows running multiple BNG Blaster instances with disjoint session|
|                                   | | MAC addresses.                                                     |
|                                   | | Default: 0                                                         |
+-----------------------------------+----------------------------------------------------------------------+
| **tun-name**                      | | TUN interface name prefix (`<tun-name><session-id>`).              |
|                                   | | Maximum length is 10 characters.                                   |
|                                   | | Default: bbl (bbl1, bbl2, ...)                                     |
+-----------------------------------+----------------------------------------------------------------------+
| **a10nsp-dynamic**                | | Move streams to dynamically learned A10NSP interface.              |
|                                   | | This feature is only supported without threading enabled           |
|                                   | | Default: false                                                     |
+-----------------------------------+----------------------------------------------------------------------+
| **jumbo-frames**                  | | Enable support for jumbo-frames.                                   |
|                                   | | Default: false                                                     |
+-----------------------------------+----------------------------------------------------------------------+
