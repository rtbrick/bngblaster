"""
BNG Blaster double-tagged network interfaces sharing an outer VLAN

Network interfaces on the same link may use the same outer VLAN with
different inner VLANs. They are named <interface>:<outer>:<inner> and
received by outer and inner VLAN, while network interfaces with a unique
outer VLAN keep the name <interface>:<outer> and accept any inner VLAN.
Those can be referenced by <interface>:<outer>:<inner> as well.

Copyright (C) 2020-2026, RtBrick, Inc.
SPDX-License-Identifier: BSD-3-Clause
"""
import os
import subprocess

import pytest

import helpers
from helpers import BNGBLASTER_BIN, BngBlaster, wait_until

EXIT_TIMEOUT = 30

# (outer, inner, third octet of 10.1.x.0/24), inner None is single-tagged
VLANS = [(100, 10, 10), (100, 20, 20), (100, 4094, 94), (101, None, 101), (102, 7, 102)]


def has_af_xdp():
    version = subprocess.run([str(BNGBLASTER_BIN), "-v"], capture_output=True, text=True).stdout
    return "af_xdp" in version


def name(ifname, outer, inner):
    """Network interface name, with inner VLAN only for a shared outer VLAN."""
    shared = sum(1 for o, _, _ in VLANS if o == outer) > 1
    return "%s:%d:%d" % (ifname, outer, inner) if shared else "%s:%d" % (ifname, outer)


def full_name(ifname, outer, inner):
    """Name or alias <interface>:<outer>:<inner> of double-tagged network interfaces."""
    return "%s:%d:%d" % (ifname, outer, inner) if inner else name(ifname, outer, inner)


def network(ifname, host, peer, qinq=False):
    result = []
    for outer, inner, net in VLANS:
        n = {"interface": ifname, "vlan": outer,
             "address": "10.1.%d.%d/24" % (net, host), "gateway": "10.1.%d.%d" % (net, peer)}
        if inner:
            n["inner-vlan"] = inner
            if qinq:
                n["qinq"] = True
        result.append(n)
    return result


def ping(ns, address, ifname=None, count=3):
    extra = ["-I", ifname] if ifname else []
    out = helpers.run(ns.cmd(["ping", "-n", "-c", str(count), "-i", "0.2", "-W", "1"] + extra + [address]), check=False)
    for part in out.split(","):
        if "received" in part:
            return int(part.split()[0]), out
    return 0, out


def kernel_vlan(ns, parent, name, vlan, proto="802.1Q"):
    ns.exec(["ip", "link", "add", "link", parent, "name", name, "type", "vlan", "proto", proto, "id", str(vlan)])
    ns.exec(["ip", "link", "set", name, "up"])


@pytest.mark.parametrize("qinq", [False, True], ids=["dot1q", "qinq"])
@pytest.mark.parametrize("io_mode, rx_threads", [("packet_mmap", 0), ("packet_mmap", 1), ("raw", 0), ("raw", 1)])
def test_shared_outer_vlan_kernel(topology, processes, tmp_path, io_mode, rx_threads, qinq):
    """ARP and ICMP with the Linux kernel over VLAN sub-interfaces: each
    network interface answers only on its own outer and inner VLAN."""
    b, if_b = topology.b, topology.if_b
    outer_proto = "802.1ad" if qinq else "802.1Q"
    parents = {}
    for outer, inner, net in VLANS:
        if inner is None:
            kernel_vlan(b, if_b, "v%d" % outer, outer)
            helpers.kernel_address(b, "v%d" % outer, "10.1.%d.1/24" % net)
            continue
        if outer not in parents:
            parents[outer] = "v%d" % outer
            kernel_vlan(b, if_b, parents[outer], outer, outer_proto)
        kernel_vlan(b, parents[outer], "v%d.%d" % (outer, inner), inner)
        helpers.kernel_address(b, "v%d.%d" % (outer, inner), "10.1.%d.1/24" % net)
    # Unknown inner VLAN 30 of the shared outer VLAN 100, with an address
    # in the subnet of 100:10, must not reach the network interface 100:10.
    kernel_vlan(b, "v100", "v100.30", 30)
    helpers.kernel_address(b, "v100.30", "10.1.10.3/24")

    link = {"interface": topology.if_a, "io-mode": io_mode}
    if rx_threads:
        link["rx-threads"] = rx_threads
    instance = BngBlaster(topology.a, tmp_path).start({
        "interfaces": {"links": [link], "network": network(topology.if_a, 2, 1, qinq)}})
    processes.append(instance)

    names = {i["name"] for i in instance.ctrl("network-interfaces")["network-interfaces"]}
    assert names == {name(topology.if_a, o, i) for o, i, _ in VLANS}, names

    for outer, inner, net in VLANS:
        received, out = ping(b, "10.1.%d.2" % net)
        assert received == 3, (outer, inner, out)

    def stats():
        return {i["name"]: i for i in instance.ctrl("network-interfaces")["network-interfaces"]}

    for outer, inner, _ in VLANS:
        assert stats()[name(topology.if_a, outer, inner)]["rx-packets"] >= 3, stats()

    # ICMP requests to the MAC of 100:10 with inner VLAN 30. A reply of
    # 100:10 would be sent with inner VLAN 10 and dropped by the kernel,
    # therefore the received packets of 100:10 are checked, which may
    # increase by background ARP of the kernel on inner VLAN 10 only.
    bbl_mac = b.exec(["ip", "neigh", "show", "10.1.10.2", "dev", "v100.10"]).split("lladdr")[1].split()[0]
    b.exec(["ip", "neigh", "replace", "10.1.10.2", "dev", "v100.30", "lladdr", bbl_mac, "nud", "permanent"])
    rx_before = stats()[name(topology.if_a, 100, 10)]["rx-packets"]
    received, out = ping(b, "10.1.10.2", "v100.30", count=20)
    assert received == 0, out
    assert stats()[name(topology.if_a, 100, 10)]["rx-packets"] - rx_before <= 2, stats()
    assert instance.terminate(EXIT_TIMEOUT) == 0


IO_MODES = [("packet_mmap", 0, 0), ("packet_mmap", 1, 1), ("raw", 1, 1)]
if has_af_xdp():
    IO_MODES += [("af_xdp", 0, 0)]


@pytest.mark.parametrize("qinq", [False, True], ids=["dot1q", "qinq"])
@pytest.mark.parametrize("io_mode, rx_threads, tx_threads", IO_MODES)
def test_shared_outer_vlan_streams(local_veth, processes, tmp_path, io_mode, rx_threads, tx_threads, qinq):
    """Streams between both ends of a veth pair are received by the
    network interface of the same outer and inner VLAN. Streams of the
    first end reference double-tagged network interfaces by
    <interface>:<outer>:<inner>, also with a unique outer VLAN."""
    if1, if2 = local_veth.if1, local_veth.if2
    link = {"io-mode": io_mode}
    if rx_threads:
        link["rx-threads"] = rx_threads
    if tx_threads:
        link["tx-threads"] = tx_threads
    streams = []
    expected = {}
    for outer, inner, net in VLANS:
        for src, dst, peer in ((if1, if2, 2), (if2, if1, 1)):
            stream_name = "S-%s-%d-%s" % (src[-1], outer, inner)
            streams.append({"name": stream_name, "type": "ipv4", "direction": "downstream", "pps": 100,
                            "network-interface": (full_name if src == if1 else name)(src, outer, inner),
                            "destination-ipv4-address": "10.1.%d.%d" % (net, peer)})
            # tx-interface is the link, rx-interface the network interface.
            expected[stream_name] = (src, name(dst, outer, inner))
    instance = BngBlaster(local_veth.ns, tmp_path).start({
        "interfaces": {"links": [dict({"interface": i}, **link) for i in (if1, if2)],
                       "network": network(if1, 1, 2, qinq) + network(if2, 2, 1, qinq)},
        "traffic": {"autostart": True},
        "streams": streams})
    processes.append(instance)

    def summary():
        return instance.ctrl("stream-summary")["stream-summary"]

    wait_until(lambda: all(s["rx-packets"] >= 200 for s in summary()), 30, 0.5, message="streams received")
    for s in summary():
        info = instance.ctrl("stream-info", **{"flow-id": s["flow-id"]})["stream-info"]
        assert (info["tx-interface"], info["rx-interface"]) == expected[info["name"]], info
        assert info["rx-loss"] == 0 and info["rx-wrong-order"] == 0, info
    assert instance.terminate(EXIT_TIMEOUT) == 0


@pytest.mark.parametrize("vlans, message", [
    ([(100, 10), (100, None)], "outer VLAN 100 is shared, inner VLAN required"),
    ([(100, None), (100, 10)], "outer VLAN 100 is shared, inner VLAN required"),
    ([(100, 10), (100, 10)], "duplicate"),
], ids=["single-after-double", "single-before-double", "duplicate-inner"])
def test_shared_outer_vlan_invalid(topology, tmp_path, vlans, message):
    """A shared outer VLAN requires a different inner VLAN on each network interface."""
    network = []
    for i, (outer, inner) in enumerate(vlans):
        n = {"interface": topology.if_a, "vlan": outer, "address": "10.1.%d.2/24" % i, "gateway": "10.1.%d.1" % i}
        if inner:
            n["inner-vlan"] = inner
        network.append(n)
    instance = BngBlaster(topology.a, tmp_path)
    with pytest.raises(RuntimeError, match="exited on start"):
        instance.start({"interfaces": {"links": [{"interface": topology.if_a}], "network": network}})
    with open(instance.path("stdout")) as f:
        out = f.read()
    if os.path.exists(instance.path("log")):
        with open(instance.path("log")) as f:
            out += f.read()
    assert message in out, out


def test_unique_outer_vlan_alias(topology, processes, tmp_path):
    """A double-tagged network interface with a unique outer VLAN is named
    <interface>:<outer> and referenced by <interface>:<outer>:<inner> as
    well (ICMP client, HTTP server and network-announce)."""
    b, if_a, if_b = topology.b, topology.if_a, topology.if_b
    kernel_vlan(b, if_b, "v102", 102)
    kernel_vlan(b, "v102", "v102.7", 7)
    helpers.kernel_address(b, "v102.7", "10.1.102.1/24")
    alias = "%s:102:7" % if_a
    instance = BngBlaster(topology.a, tmp_path).start({
        "interfaces": {"network": [{"interface": if_a, "vlan": 102, "inner-vlan": 7,
                                    "address": "10.1.102.2/24", "gateway": "10.1.102.1"}]},
        "icmp-client": [{"network-interface": alias, "destination-address": "10.1.102.1",
                         "interval": 0.2, "count": 3}],
        "http-server": [{"name": "SRV", "network-interface": alias, "ipv4-address": "10.1.102.50"}]},
        logging=("info", "http"))
    processes.append(instance)

    names = [i["name"] for i in instance.ctrl("network-interfaces")["network-interfaces"]]
    assert names == ["%s:102" % if_a], names
    wait_until(lambda: instance.ctrl("icmp-clients")["icmp-clients"][0]["received"] == 3, 15,
               message="ICMP echo replies")
    out = helpers.run(b.cmd(["curl", "-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}",
                             "http://10.1.102.50/"]), check=False)
    assert out.strip() == "200", out
    assert instance.ctrl("network-announce", interface=alias)["status"] == "ok"
    assert instance.terminate(EXIT_TIMEOUT) == 0
