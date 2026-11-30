"""
BNG Blaster LAG over loopback links

Two LAG interfaces with two members each, connected by loopback links,
which require neither network namespaces nor real interfaces. With
LACP, both LAG interfaces of the same instance negotiate with each
other like two BNG Blaster instances.
The LAG interfaces have no link configuration of their own, which the
I/O setup of all I/O modes must handle (e.g. the automatic CPU
placement, which crashed for LAG interfaces).

Copyright (C) 2020-2026, RtBrick, Inc.
SPDX-License-Identifier: BSD-3-Clause
"""
import time

import pytest

from helpers import BngBlaster, if_id, wait_until

EXIT_TIMEOUT = 30
STREAMS = 10


class Host:
    """Run the BNG Blaster on the host instead of a network namespace."""
    name = "host"

    def cmd(self, cmd):
        return cmd


@pytest.fixture
def lol():
    """Member names A1, A2 (lagA) and B1, B2 (lagB), unique on the host."""
    n = if_id()
    return {member: "lol%d%s" % (n, member) for member in ("A1", "A2", "B1", "B2")}


def lag_config(lol, rx_threads, lacp, max_active_links=None, tx_threads=0, streams=STREAMS, pps=100):
    links = [
        {"interface": lol["A1"], "loopback-peer": lol["B1"], "lag-interface": "lagA"},
        {"interface": lol["A2"], "loopback-peer": lol["B2"], "lag-interface": "lagA"},
        {"interface": lol["B1"], "lag-interface": "lagB"},
        {"interface": lol["B2"], "lag-interface": "lagB"}
    ]
    if rx_threads:
        for link in links:
            link.update({"rx-threads": rx_threads, "rx-auto-cpuset": True})
    if tx_threads:
        for link in links:
            link.update({"tx-threads": tx_threads})
    return {
        "interfaces": {
            "io-mode": "loopback",
            "lag": [dict({"interface": lag, "lacp": lacp, "lacp-timeout-short": True},
                         **({"lacp-max-active-links": max_active_links} if max_active_links else {}))
                    for lag in ("lagA", "lagB")],
            "links": links,
            "network": [
                {"interface": "lagA", "address": "10.0.0.1/24", "gateway": "10.0.0.2"},
                {"interface": "lagB", "address": "10.0.0.2/24", "gateway": "10.0.0.1"}
            ]
        },
        "traffic": {"autostart": True},
        "streams": [
            {"name": "A", "type": "ipv4", "direction": "downstream", "network-interface": "lagA",
             "destination-ipv4-address": "10.0.0.2", "count": streams, "pps": pps,
             "source-port": 10000, "source-port-step": 1},
            {"name": "B", "type": "ipv4", "direction": "downstream", "network-interface": "lagB",
             "destination-ipv4-address": "10.0.0.1", "count": streams, "pps": pps,
             "source-port": 10000, "source-port-step": 1}
        ]
    }


def lags_up(instance):
    for lag in instance.ctrl("lag-info")["lag-info"]:
        if lag["state"] != "Up" or [m["state"] for m in lag["members"]] != ["Up", "Up"]:
            return False
    return True


@pytest.mark.parametrize("lacp", [False, True], ids=["static", "lacp"])
@pytest.mark.parametrize("rx_threads,tx_threads", [(0, 0), (1, 0), (0, 2), (1, 2)],
                         ids=["main-loop", "rx-threads", "tx-threads", "rx-tx-threads"])
def test_lag_traffic(lol, tmp_path, processes, rx_threads, tx_threads, lacp):
    instance = BngBlaster(Host(), tmp_path, "bbl").start(
        lag_config(lol, rx_threads, lacp, tx_threads=tx_threads))
    processes.append(instance)
    # LACP converges within a few PDUs, as state changes are sent immediately.
    wait_until(lambda: lags_up(instance), 5, 0.1, message="LAG interfaces up")

    def stream_rx():
        return {i["name"]: i["rx-packets-streams"]
                for i in instance.ctrl("network-interfaces")["network-interfaces"]}
    wait_until(lambda: all(rx > 10 * STREAMS for rx in stream_rx().values()), 15,
               message="stream traffic over both LAG interfaces")

    # Streams are distributed over both members of each LAG.
    links = {i["name"]: i for i in instance.ctrl("interfaces")["interfaces"]}
    for member in lol.values():
        assert links[member]["tx-packets"] > 0, links[member]

    assert instance.terminate(EXIT_TIMEOUT) == 0
    for interface in instance.report()["report"]["network-interfaces"]:
        assert interface["rx-stream-packets-loss"] == 0, interface


def stream_tx(instance):
    return {s["flow-id"]: s for s in instance.ctrl("stream-summary")["stream-summary"]}


def stream_io(instance, flow_id):
    """TX member and TX IO handle (thread) of a LAG stream."""
    info = instance.ctrl("stream-info", **{"flow-id": flow_id, "debug": True})["stream-info"]
    return info.get("lag-member-interface"), info.get("debug-tx-io-id"), info.get("debug-tx-io-thread")


def check_lag_streams(instance, streams, pps):
    """All streams of both LAG interfaces are assigned to exactly one TX IO
    handle of an active member and are sent with their configured rate."""
    for lag in instance.ctrl("lag-info")["lag-info"]:
        assert lag["state"] == "Up", lag
        assert lag["stream-count"] == streams, lag
        assert sum(m["stream-count"] for m in lag["members"]) == streams, lag
        assert all(m["state"] == "Up" or m["stream-count"] == 0 for m in lag["members"]), lag
    before = stream_tx(instance)
    start = time.monotonic()
    time.sleep(2)
    after = stream_tx(instance)
    elapsed = time.monotonic() - start
    for flow_id, stream in after.items():
        sent = stream["tx-packets"] - before[flow_id]["tx-packets"]
        # Neither lost (not sent) nor duplicated (sent twice) streams.
        assert 0.7 * pps * elapsed < sent < 1.3 * pps * elapsed, (stream, sent, elapsed)


@pytest.mark.parametrize("lacp", [False, True], ids=["static", "lacp"])
def test_lag_tx_threads_flap(lol, tmp_path, processes, lacp):
    """The streams of a LAG are moved between the TX threads of the members
    on every member change, while the TX threads are sending. Members of
    lagA are flapped quickly, which must neither lose nor duplicate streams
    of the TX threads, and streams are spread over all TX threads."""
    streams, pps = 100, 1000
    config = lag_config(lol, 1, lacp, tx_threads=2, streams=streams, pps=pps)
    instance = BngBlaster(Host(), tmp_path, "bbl").start(config)
    processes.append(instance)
    wait_until(lambda: lags_up(instance), 5, 0.1, message="LAG interfaces up")
    wait_until(lambda: all(s["tx-packets"] > 0 for s in stream_tx(instance).values()), 10,
               message="all streams sending")

    for _ in range(50):
        for member in (lol["A1"], lol["A2"]):
            assert instance.ctrl("interface-disable", interface=member)["code"] == 200
            time.sleep(0.005)
            assert instance.ctrl("interface-enable", interface=member)["code"] == 200
            time.sleep(0.005)
    assert instance.alive()
    wait_until(lambda: lags_up(instance), 10, 0.1, message="LAG interfaces up after flapping")
    check_lag_streams(instance, streams, pps)

    # Streams are spread over both TX threads of both members.
    used = {stream_io(instance, flow_id) for flow_id, s in stream_tx(instance).items()
            if s["interface"] == "lagA"}
    assert used == {(m, i, True) for m in (lol["A1"], lol["A2"]) for i in (0, 1)}, used
    assert instance.terminate(EXIT_TIMEOUT) == 0


IN_SYNC = 0x08
COLLECTING = 0x10
DISTRIBUTING = 0x20


def members(instance):
    """Map member interface to (state, own LACP state) of all LAG interfaces."""
    return {m["interface"]: (m["state"], m["lacp"]["actor-state"])
            for lag in instance.ctrl("lag-info")["lag-info"] for m in lag["members"]}


def tx_packets(instance):
    return {i["name"]: i["tx-packets"] for i in instance.ctrl("interfaces")["interfaces"]}


def test_lacp_standby(lol, tmp_path, processes):
    """With lacp-max-active-links 1, the second member of each LAG is
    standby, which is not in sync (IEEE 802.1AX), so that neither side
    uses it, and takes over if the active member fails."""
    instance = BngBlaster(Host(), tmp_path, "bbl").start(lag_config(lol, False, True, 1))
    processes.append(instance)
    expected = {lol["A1"]: "Up", lol["A2"]: "Standby", lol["B1"]: "Up", lol["B2"]: "Standby"}
    wait_until(lambda: {i: m[0] for i, m in members(instance).items()} == expected, 5, 0.1,
               message="one active and one standby member per LAG")
    for interface, (state, actor_state) in members(instance).items():
        if state == "Standby":
            assert not actor_state & (IN_SYNC | COLLECTING | DISTRIBUTING), (interface, actor_state)
        else:
            assert actor_state & (IN_SYNC | COLLECTING | DISTRIBUTING) == \
                IN_SYNC | COLLECTING | DISTRIBUTING, (interface, actor_state)

    # Only the active members send stream traffic (standby only LACP).
    before = tx_packets(instance)
    wait_until(lambda: tx_packets(instance)[lol["A1"]] - before[lol["A1"]] > 10 * STREAMS, 10,
               message="stream traffic on active member")
    after = tx_packets(instance)
    for standby in (lol["A2"], lol["B2"]):
        assert after[standby] - before[standby] < 10, (standby, before, after)

    # The standby members take over if the active member of lagA fails,
    # lagB once LACP of the disabled member expired.
    assert instance.ctrl("interface-disable", interface=lol["A1"])["code"] == 200
    wait_until(lambda: (members(instance)[lol["A2"]][0], members(instance)[lol["B2"]][0]) == ("Up", "Up"),
               10, 0.1, message="standby members up after failure of active member")
    before = tx_packets(instance)
    wait_until(lambda: tx_packets(instance)[lol["A2"]] - before[lol["A2"]] > 10 * STREAMS, 10,
               message="stream traffic on former standby member")

    assert instance.terminate(EXIT_TIMEOUT) == 0


ACTIVE = 0x01


def test_lacp_timeout_long(lol, tmp_path, processes):
    """The first LACP PDU is sent at startup, so that the LAG comes up
    without waiting for the periodic interval (30s with long timeout)."""
    config = lag_config(lol, False, True)
    for lag in config["interfaces"]["lag"]:
        lag["lacp-timeout-short"] = False
    instance = BngBlaster(Host(), tmp_path, "bbl").start(config)
    processes.append(instance)
    wait_until(lambda: lags_up(instance), 5, 0.1, message="LAG interfaces up")
    assert instance.terminate(EXIT_TIMEOUT) == 0


def lacp_tx(instance):
    return {m["interface"]: m["lacp"]["bpdu-tx"]
            for lag in instance.ctrl("lag-info")["lag-info"] for m in lag["members"]}


def test_lacp_passive(lol, tmp_path, processes):
    """A passive LAG (lagB) does not signal LACP activity but follows the
    active partner (lagA) and sends its state changes immediately, so that
    the LAG comes up without waiting for the periodic LACP PDU of the
    passive side (long timeout)."""
    config = lag_config(lol, False, True)
    config["interfaces"]["lag"][1].update({"lacp-passive": True, "lacp-timeout-short": False})
    instance = BngBlaster(Host(), tmp_path, "bbl").start(config)
    processes.append(instance)
    wait_until(lambda: lags_up(instance), 5, 0.1, message="LAG interfaces up")
    for interface, (state, actor_state) in members(instance).items():
        assert bool(actor_state & ACTIVE) == (interface in (lol["A1"], lol["A2"])), (interface, actor_state)
    assert instance.terminate(EXIT_TIMEOUT) == 0


def test_lacp_passive_both(lol, tmp_path, processes):
    """Two passive partners send no LACP PDUs, so the LAG stays down."""
    config = lag_config(lol, False, True)
    for lag in config["interfaces"]["lag"]:
        lag["lacp-passive"] = True
    instance = BngBlaster(Host(), tmp_path, "bbl").start(config)
    processes.append(instance)
    wait_until(lambda: instance.ctrl("lag-info")["code"] == 200, 5, 0.1, message="started")
    # Wait longer than a few periodic intervals (short timeout 1s).
    time.sleep(3)
    assert all(tx == 0 for tx in lacp_tx(instance).values()), lacp_tx(instance)
    assert all(l["state"] != "Up" for l in instance.ctrl("lag-info")["lag-info"])
    assert instance.terminate(EXIT_TIMEOUT) == 0


def test_stream_update_lacp_down(lol, tmp_path, processes):
    """Streams of a LACP LAG interface, which is not up as the peer
    does not run LACP, have no IO assigned yet. Updating their rate
    must not crash and the new rate is used once the LAG comes up."""
    config = lag_config(lol, False, True)
    config["interfaces"]["lag"][1]["lacp"] = False
    instance = BngBlaster(Host(), tmp_path, "bbl").start(config)
    processes.append(instance)
    wait_until(lambda: instance.ctrl("stream-stats")["code"] == 200, 5, 0.1, message="started")
    lag = {l["interface"]: l["state"] for l in instance.ctrl("lag-info")["lag-info"]}
    assert lag["lagA"] != "Up"

    assert instance.ctrl("stream-update", pps=200)["code"] == 200
    assert instance.ctrl("stream-update", pps=-1)["code"] == 400
    assert instance.ctrl("stream-update", pps="fast")["code"] == 400
    assert instance.ctrl("stream-update", flows=[-1, 1e12, 1], pps=300)["code"] == 200
    assert instance.terminate(EXIT_TIMEOUT) == 0


@pytest.mark.full
def test_lacp_timeout_mixed(lol, tmp_path, processes):
    """The periodic rate follows the timeout of the partner (IEEE 802.1AX):
    lagB with long timeout sends every second to lagA with short timeout,
    so that lagA does not expire, while lagA sends only every 30 seconds."""
    config = lag_config(lol, False, True)
    config["interfaces"]["lag"][1]["lacp-timeout-short"] = False
    instance = BngBlaster(Host(), tmp_path, "bbl").start(config)
    processes.append(instance)
    wait_until(lambda: lags_up(instance), 5, 0.1, message="LAG interfaces up")

    def transitions():
        return {m["interface"]: m["state-transitions"]
                for lag in instance.ctrl("lag-info")["lag-info"] for m in lag["members"]}

    before, transitions_before = lacp_tx(instance), transitions()
    # Longer than the short timeout (3s) of lagA, without flapping.
    time.sleep(8)
    assert transitions() == transitions_before, (transitions_before, transitions())
    assert lags_up(instance)
    after = lacp_tx(instance)
    for member in (lol["B1"], lol["B2"]):
        assert after[member] - before[member] >= 6, (member, before, after)
    for member in (lol["A1"], lol["A2"]):
        assert after[member] - before[member] <= 1, (member, before, after)
    assert instance.terminate(EXIT_TIMEOUT) == 0
