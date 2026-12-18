"""
BNG Blaster BFD against a scripted peer requesting demand mode (bfd_peer.py)

The BNG Blaster never requests demand mode, but must stop the periodic
transmission of control packets while demand mode is active on the remote
system and no poll sequence is in progress (RFC 5880 6.6, 6.8.7). Polls of
the peer are still answered with final and own poll sequences are sent.

Copyright (C) 2020-2026, RtBrick, Inc.
SPDX-License-Identifier: BSD-3-Clause
"""
import time

import pytest

from bfd_peer import STATE_UP, BfdPeer
from helpers import BngBlaster, wait_until

IP_BBL, IP_PEER = "10.0.0.1", "10.0.0.2"
INTERVAL_MS = 100


def config(ifname):
    return {
        "interfaces": {"network": [{"interface": ifname, "address": IP_BBL + "/24",
                                    "gateway": IP_PEER}]},
        "bfd": [{"bfd-profile-id": 1, "tx-interval": INTERVAL_MS,
                 "rx-interval": INTERVAL_MS, "multiplier": 3}],
        "bfd-sessions": [{"network-interface": ifname, "peer-ipv4-address": IP_PEER,
                          "bfd-profile-id": 1}],
    }


@pytest.fixture
def setup(topology, processes, tmp_path):
    """BNG Blaster in namespace A with a static session to the scripted
    peer in namespace B, started with demand mode requested or not."""
    peers = []

    def start(demand=False):
        peer = BfdPeer(topology.b, topology.if_b, IP_PEER, IP_BBL, interval_us=INTERVAL_MS * 1000)
        peer.demand = demand
        peers.append(peer)
        peer.start()
        bbl = BngBlaster(topology.a, tmp_path).start(config(topology.if_a), logging=("info", "bfd"))
        processes.append(bbl)
        return bbl, peer
    yield start
    for peer in peers:
        peer.close()


def session(bbl):
    result = bbl.ctrl("bfd-sessions")["bfd-sessions"]
    assert len(result) == 1, result
    return result[0]


def negotiated(bbl, peer):
    s = session(bbl)
    return s["state"] == "Up" and not s["poll"] and s["tx-interval-us"] == INTERVAL_MS * 1000 \
        and peer.state == STATE_UP


def received(peer, seconds):
    """Packets sent by the BNG Blaster within the next seconds."""
    start = time.monotonic()
    time.sleep(seconds)
    return peer.packets(start)


def periodic(packets):
    return [p for p in packets if not ("P" in p.flags or "F" in p.flags)]


def test_bfd_remote_demand(setup):
    """Periodic packets stop while the peer sets the demand bit and resume
    when it clears it. Polls of the peer are answered with final only and a
    poll sequence of the BNG Blaster (bfd-session-update) is sent and
    terminated in demand mode, without restarting periodic packets."""
    bbl, peer = setup()
    wait_until(lambda: negotiated(bbl, peer), 10, 0.1, message="session negotiated")
    assert len(periodic(received(peer, 2))) >= 15

    peer.demand = True
    time.sleep(0.5)
    assert received(peer, 2) == []
    assert session(bbl)["state"] == "Up"

    # Poll of the peer: answered with final, no periodic packets.
    start = time.monotonic()
    peer.poll = True
    wait_until(lambda: not peer.poll, 2, 0.05, message="final of the BNG Blaster")
    time.sleep(1)
    packets = peer.packets(start)
    assert packets and all("F" in p.flags and "P" not in p.flags for p in packets)

    # Poll sequence of the BNG Blaster: poll packets until final, then silence.
    polls = session(bbl)["stats"]["poll-sequences"]
    start = time.monotonic()
    bbl.ctrl("bfd-session-update", **{"tx-interval": INTERVAL_MS})
    wait_until(lambda: session(bbl)["stats"]["poll-sequences"] == polls + 1, 3, 0.05,
               message="poll sequence terminated")
    packets = peer.packets(start)
    assert packets and all("P" in p.flags for p in packets)
    time.sleep(0.5)
    assert received(peer, 2) == []

    peer.demand = False
    time.sleep(0.5)
    packets = received(peer, 2)
    assert len(periodic(packets)) >= 15 and len(periodic(packets)) == len(packets)
    s = session(bbl)
    assert s["state"] == "Up" and s["stats"]["down"] == 0


def test_bfd_remote_demand_from_start(setup):
    """The demand bit is ignored until both systems are up, so the session
    comes up if the peer requests demand mode from the start. Afterwards the
    BNG Blaster stops sending and keeps the session up with the packets of
    the peer."""
    bbl, peer = setup(demand=True)
    wait_until(lambda: negotiated(bbl, peer), 10, 0.1, message="session negotiated")
    time.sleep(0.5)
    assert received(peer, 3) == []
    s = session(bbl)
    assert s["state"] == "Up" and s["stats"]["down"] == 0
