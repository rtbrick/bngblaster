"""
BGP RAW update generator (bgpupdate) output

Decodes the generated update files without a BGP peer.

Copyright (C) 2020-2026, RtBrick, Inc.
SPDX-License-Identifier: BSD-3-Clause
"""
import bz2
import gzip
import ipaddress
import json
import struct
import subprocess
import sys

import pytest

import helpers
from helpers import bgpupdate

ATTR_ORIGIN, ATTR_AS_PATH, ATTR_NEXT_HOP, ATTR_MED, ATTR_LOCAL_PREF = 1, 2, 3, 4, 5
ATTR_MP_REACH, ATTR_MP_UNREACH, ATTR_EXT_COMMUNITIES = 14, 15, 16


def decode_labeled(data):
    """Return (label field, prefix length) of labeled NLRI."""
    routes = []
    while data:
        plen = data[0] - 24
        routes.append((int.from_bytes(data[1:4], "big"), plen))
        data = data[4 + (plen + 7) // 8:]
    return routes


def decode(path):
    """Return a list of updates, each a dict with the path attributes
    in order as (type, value) and the withdrawn and NLRI bytes."""
    with open(path, "rb") as f:
        data = f.read()
    updates = []
    while data:
        assert data[:16] == b"\xff" * 16
        length, msg_type = struct.unpack("!HB", data[16:19])
        assert msg_type == 2 and length <= 4096
        body, data = data[19:length], data[length:]
        withdrawn_len = struct.unpack("!H", body[:2])[0]
        withdrawn, body = body[2:2 + withdrawn_len], body[2 + withdrawn_len:]
        attr_len = struct.unpack("!H", body[:2])[0]
        attrs, nlri = body[2:2 + attr_len], body[2 + attr_len:]
        update = {"attrs": [], "withdrawn": withdrawn, "nlri": nlri}
        while attrs:
            flags, code = attrs[0], attrs[1]
            if flags & 0x10:
                value_len, hdr = struct.unpack("!H", attrs[2:4])[0], 4
            else:
                value_len, hdr = attrs[2], 3
            update["attrs"].append((code, attrs[hdr:hdr + value_len]))
            attrs = attrs[hdr + value_len:]
        updates.append(update)
    return updates


def codes(update):
    return [code for code, _ in update["attrs"]]


def attr(update, code):
    return next(value for c, value in update["attrs"] if c == code)


def end_of_rib(update, afi=None, safi=None):
    """IPv4 unicast End-of-RIB is an empty update, other families use
    an empty MP_UNREACH_NLRI (RFC 4724 section 2)."""
    if afi is None:
        return update == {"attrs": [], "withdrawn": b"", "nlri": b""}
    return update["attrs"] == [(ATTR_MP_UNREACH, struct.pack("!HB", afi, safi))] and not update["nlri"]


@pytest.mark.parametrize("args, order", [
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24"],
     [ATTR_ORIGIN, ATTR_AS_PATH, ATTR_NEXT_HOP, ATTR_MED, ATTR_LOCAL_PREF]),
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24", "-m", "100"],
     [ATTR_MP_REACH, ATTR_ORIGIN, ATTR_AS_PATH, ATTR_MED, ATTR_LOCAL_PREF]),
    (["-n", "fc00::1", "-p", "fc00:1::/64"],
     [ATTR_MP_REACH, ATTR_ORIGIN, ATTR_AS_PATH, ATTR_MED, ATTR_LOCAL_PREF]),
    (["-n", "10.0.0.1", "--l2vpn", "--rd", "1:1", "--rt", "1:1", "--label-base", "100"],
     [ATTR_MP_REACH, ATTR_ORIGIN, ATTR_AS_PATH, ATTR_MED, ATTR_LOCAL_PREF, ATTR_EXT_COMMUNITIES]),
], ids=["ipv4", "ipv4-labeled", "ipv6", "l2vpn"])
def test_attribute_order(tmp_path, args, order):
    """MP_REACH_NLRI first (RFC 7606 section 5.1), the others ordered
    by type code (RFC 4271 section 5)."""
    path = str(tmp_path / "update.bgp")
    bgpupdate(["-f", path, "-a", "65001", "-l", "100", "--med", "10"] + args)
    updates = decode(path)
    assert len(updates) == 1
    assert codes(updates[0]) == order


def test_as_path_empty(tmp_path):
    """Without -a the AS_PATH is empty instead of an empty segment."""
    path = str(tmp_path / "update.bgp")
    bgpupdate(["-f", path, "-n", "10.0.0.1", "-p", "10.0.0.0/24", "-P", "2"])
    assert attr(decode(path)[0], ATTR_AS_PATH) == b""
    bgpupdate(["-f", path, "-a", "65001", "-a", "65002", "-n", "10.0.0.1", "-p", "10.0.0.0/24"])
    assert attr(decode(path)[0], ATTR_AS_PATH) == struct.pack("!BBII", 2, 2, 65001, 65002)


@pytest.mark.parametrize("args, family", [
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24"], (None, None)),
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24", "-m", "100"], (1, 4)),
    (["-n", "fc00::1", "-p", "fc00:1::/64"], (2, 1)),
    (["-n", "fc00::1", "-p", "fc00:1::/64", "-m", "100"], (2, 4)),
], ids=["ipv4", "ipv4-labeled", "ipv6", "ipv6-labeled"])
def test_end_of_rib(tmp_path, args, family):
    path = str(tmp_path / "update.bgp")
    bgpupdate(["-f", path, "-a", "65001", "-P", "10", "--end-of-rib"] + args)
    updates = decode(path)
    assert len(updates) == 2
    assert not end_of_rib(updates[0], *family)
    assert end_of_rib(updates[1], *family)


@pytest.mark.parametrize("args, afi, plen, count", [
    (["-n", "10.0.0.1", "-p", "10.0.0.0/32"], 1, 32, 3000),
    (["-n", "fc00::1", "-p", "fc00:1::/128"], 2, 128, 3000),
], ids=["ipv4", "ipv6"])
def test_labeled_withdraw(tmp_path, args, afi, plen, count):
    """Labeled withdrawn routes carry the compatibility label 0x800000
    (RFC 8277 section 2.4) and are packed into as few updates as fit."""
    path = str(tmp_path / "withdraw.bgp")
    bgpupdate(["-f", path, "-a", "65001", "-P", str(count), "-m", "100", "-M", "10", "-w"] + args)
    updates = decode(path)
    routes = []
    for update in updates:
        assert codes(update) == [ATTR_MP_UNREACH]
        value = attr(update, ATTR_MP_UNREACH)
        assert struct.unpack("!HB", value[:3]) == (afi, 4)
        routes += decode_labeled(value[3:])
    assert routes == [(0x800000, plen)] * count
    nlri_len = 4 + plen // 8
    assert len(updates) <= -(-count * nlri_len // 3900)


def test_l2vpn_route_too_large(tmp_path):
    """A label block whose circuit status vector does not fit into one
    update is rejected without writing any file (it hung before)."""
    path, streams = tmp_path / "update.bgp", tmp_path / "streams.json"
    cmd = ["-f", str(path), "-s", str(streams), "-a", "65001", "-n", "10.0.0.1",
           "--l2vpn", "--rd", "1:1", "--rt", "1:1", "--label-base", "100",
           "--stream-l2vpn-ce-id", "2", "--stream-ce-interface", "eth1"]
    result = subprocess.run([sys.executable, helpers.BGPUPDATE_BIN] + cmd + ["--label-block-size", "40000"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20)
    assert result.returncode == 1
    assert "does not fit into a BGP update message" in result.stdout
    assert not path.exists() and not streams.exists()

    bgpupdate(cmd + ["--label-block-size", "30000"], timeout=20)
    updates = decode(str(path))
    assert codes(updates[0])[0] == ATTR_MP_REACH
    assert streams.exists()


@pytest.mark.parametrize("asn_num", [64, 255])
def test_as_path_long(tmp_path, asn_num):
    """AS_PATH of 64 or more ASNs (more than 255 bytes) is encoded with
    the extended length flag and the updates do not exceed 4096 bytes."""
    path = str(tmp_path / "update.bgp")
    asns = list(range(65001, 65001 + asn_num))
    bgpupdate(["-f", path, "-n", "10.0.0.1", "-p", "10.0.0.0/32", "-P", "3000"] +
              [a for asn in asns for a in ("-a", str(asn))])
    updates = decode(path)
    as_path = struct.pack("!BB", 2, asn_num) + b"".join(struct.pack("!I", a) for a in asns)
    assert all(attr(update, ATTR_AS_PATH) == as_path for update in updates)
    assert sum(len(update["nlri"]) for update in updates) == 3000 * 5


def run_bgpupdate(args):
    return subprocess.run([sys.executable, helpers.BGPUPDATE_BIN] + args,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)


@pytest.mark.parametrize("args, message", [
    (["-n", "10.0.0.1", "-p", "255.255.255.0/24", "-P", "3"], "prefix base and count out of range"),
    (["-n", "fc00::1", "-p", "ffff:ffff:ffff:ffff::/64", "-P", "2"], "prefix base and count out of range"),
    (["-n", "255.255.255.255", "-p", "10.0.0.0/24", "-N", "2"], "next-hop base and count out of range"),
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24"] + ["-a", "1"] * 256, "more than 255 ASNs"),
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24", "-N", "0"], "out of range"),
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24", "-m", "100", "-M", "0"], "out of range"),
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24", "-a", "4294967296"], "out of range"),
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24", "-l", "-1"], "out of range"),
    (["-n", "10.0.0.1", "-p", "10.0.0.0/24", "--med", "4294967296"], "out of range"),
    (["-p", "10.0.0.0/24"], "next-hop (-n) is required"),
], ids=["prefix-range-ipv4", "prefix-range-ipv6", "next-hop-range", "asn-num", "next-hop-num", "label-num",
        "asn", "local-pref", "med", "next-hop"])
def test_invalid_arguments(tmp_path, args, message):
    """Invalid arguments are rejected with an error message and without
    writing a file (traceback or fewer prefixes written with exit code 0
    before)."""
    path = tmp_path / "update.bgp"
    result = run_bgpupdate(["-f", str(path)] + args)
    assert result.returncode != 0, result.stdout
    assert message in result.stdout
    assert "Traceback" not in result.stdout
    assert not path.exists()


def test_output_file_error(tmp_path):
    result = run_bgpupdate(["-f", str(tmp_path / "missing" / "update.bgp"), "-n", "10.0.0.1", "-p", "10.0.0.0/24"])
    assert result.returncode == 1
    assert "No such file or directory" in result.stdout
    assert "Traceback" not in result.stdout


# MRT TABLE_DUMP_V2 RIB dumps (RFC 6396)

ATTR_COMMUNITIES, ATTR_ORIGINATOR_ID, ATTR_LARGE_COMMUNITIES = 8, 9, 32


def mrt_attr(flags, code, value):
    return struct.pack("!BBB", flags, code, len(value)) + value


def mrt_path(asns, med=None, local_pref=None, communities=(), large=(), originator=None, next_hop6=None,
             as_set=()):
    """RIB entry attributes as stored by route collectors, with
    4-octet AS_PATH and abbreviated MP_REACH_NLRI (RFC 6396 4.3.4)."""
    as_path = struct.pack("!BB%dI" % len(asns), 2, len(asns), *asns)
    if as_set:
        as_path += struct.pack("!BB%dI" % len(as_set), 1, len(as_set), *as_set)
    attrs = mrt_attr(0x40, ATTR_ORIGIN, b"\x00")
    attrs += mrt_attr(0x40, ATTR_AS_PATH, as_path)
    if next_hop6:
        attrs += mrt_attr(0x80, ATTR_MP_REACH, b"\x10" + ipaddress.IPv6Address(next_hop6).packed)
    else:
        attrs += mrt_attr(0x40, ATTR_NEXT_HOP, ipaddress.IPv4Address("80.81.192.1").packed)
    if med is not None:
        attrs += mrt_attr(0x80, ATTR_MED, struct.pack("!I", med))
    if local_pref is not None:
        attrs += mrt_attr(0x40, ATTR_LOCAL_PREF, struct.pack("!I", local_pref))
    if communities:
        attrs += mrt_attr(0xc0, ATTR_COMMUNITIES, b"".join(struct.pack("!I", c) for c in communities))
    if originator:
        attrs += mrt_attr(0x80, ATTR_ORIGINATOR_ID, ipaddress.IPv4Address(originator).packed)
    if large:
        attrs += mrt_attr(0xc0, ATTR_LARGE_COMMUNITIES, b"".join(struct.pack("!III", *c) for c in large))
    return attrs


def mrt_record(subtype, body):
    return struct.pack("!IHHI", 0, 13, subtype, len(body)) + body


def mrt_write(path, peers, ribs, addpath=False, compress=None):
    """Write TABLE_DUMP_V2 file with peers [(address, asn)] and RIB
    records [(prefix, [(peer index, attributes)])]."""
    body = struct.pack("!IH", 0x01020304, 0) + struct.pack("!H", len(peers))
    for address, asn in peers:
        address = ipaddress.ip_address(address)
        peer_type = (0x01 if address.version == 6 else 0) | 0x02
        body += struct.pack("!BI", peer_type, 0) + address.packed + struct.pack("!I", asn)
    data = mrt_record(1, body)
    for seq, (prefix, entries) in enumerate(ribs):
        prefix = ipaddress.ip_network(prefix)
        subtype = (2 if prefix.version == 4 else 4) + (6 if addpath else 0)
        body = struct.pack("!IB", seq, prefix.prefixlen) + prefix.network_address.packed[:(prefix.prefixlen + 7) // 8]
        body += struct.pack("!H", len(entries))
        for peer_index, attrs in entries:
            body += struct.pack("!HI", peer_index, 0)
            if addpath:
                body += struct.pack("!I", 1)
            body += struct.pack("!H", len(attrs)) + attrs
        data += mrt_record(subtype, body)
    if compress == "gzip":
        data = gzip.compress(data)
    elif compress == "bzip2":
        data = bz2.compress(data)
    with open(path, "wb") as f:
        f.write(data)


def decode_prefixes(data, version=4):
    """Return the prefixes of encoded NLRI."""
    size = 4 if version == 4 else 16
    prefixes = []
    while data:
        plen, n = data[0], (data[0] + 7) // 8
        prefixes.append(str(ipaddress.ip_network((data[1:1 + n] + bytes(size - n), plen))))
        data = data[1 + n:]
    return prefixes


MRT_PEERS = [("80.81.192.10", 64500), ("80.81.192.20", 64501), ("2001:7f8::1", 64500), ("80.81.192.30", 64501)]


def mrt_ribs():
    a = mrt_path([64500, 15169], med=10, local_pref=200, communities=[0xfde80001], originator="1.1.1.1",
                 large=[(64500, 1, 2)])
    b = mrt_path([64500, 3356, 174])
    other = mrt_path([64501, 1299])
    return [
        ("8.8.8.0/24", [(1, other), (0, a)]),
        ("8.8.4.0/24", [(0, a), (3, other)]),
        ("1.0.0.0/24", [(0, b)]),
        ("1.1.1.0/24", [(1, other)]),
        ("10.0.0.0/25", [(0, b)]),
        ("2001:4860::/32", [(2, mrt_path([64500, 15169], next_hop6="2001:7f8::1"))]),
    ]


def test_mrt_list_peers(tmp_path):
    path = str(tmp_path / "rib.mrt")
    mrt_write(path, MRT_PEERS, mrt_ribs())
    result = run_bgpupdate(["--mrt", path, "--mrt-list-peers"])
    assert result.returncode == 0, result.stdout
    lines = [line.split() for line in result.stdout.splitlines()[1:]]
    assert lines == [["0", "80.81.192.10", "64500", "4", "0"], ["1", "80.81.192.20", "64501", "2", "0"],
                     ["2", "2001:7f8::1", "64500", "0", "1"], ["3", "80.81.192.30", "64501", "1", "0"]]


@pytest.mark.parametrize("compress", [None, "gzip", "bzip2"])
@pytest.mark.parametrize("addpath", [False, True], ids=["rib", "addpath"])
def test_mrt_peer_routes(tmp_path, compress, addpath):
    """Only the routes of the selected peer are used, prefixes with the
    same path attributes are packed into one update in order of the dump.
    NEXT_HOP is replaced, the AS path prepended, LOCAL_PREF, MED and route
    reflection attributes removed, communities kept."""
    path = str(tmp_path / "rib.mrt")
    out = str(tmp_path / "update.bgp")
    mrt_write(path, MRT_PEERS, mrt_ribs(), addpath=addpath, compress=compress)
    bgpupdate(["--mrt", path, "--mrt-peer-ip", "80.81.192.10", "-n", "10.0.0.1", "-a", "65001", "-f", out])
    updates = decode(out)
    assert [decode_prefixes(u["nlri"]) for u in updates] == [["8.8.8.0/24", "8.8.4.0/24"],
                                                             ["1.0.0.0/24", "10.0.0.0/25"]]
    first = updates[0]
    assert codes(first) == [ATTR_ORIGIN, ATTR_AS_PATH, ATTR_NEXT_HOP, ATTR_COMMUNITIES, ATTR_LARGE_COMMUNITIES]
    assert attr(first, ATTR_AS_PATH) == struct.pack("!BBIII", 2, 3, 65001, 64500, 15169)
    assert attr(first, ATTR_NEXT_HOP) == ipaddress.IPv4Address("10.0.0.1").packed
    assert attr(first, ATTR_COMMUNITIES) == struct.pack("!I", 0xfde80001)
    assert attr(updates[1], ATTR_AS_PATH) == struct.pack("!BBIIII", 2, 4, 65001, 64500, 3356, 174)


def test_mrt_ipv6(tmp_path):
    """IPv6 routes are sent with MP_REACH_NLRI rebuilt from the next-hop
    (first attribute), End-of-RIB per address family."""
    path = str(tmp_path / "rib.mrt")
    out = str(tmp_path / "update.bgp")
    mrt_write(path, MRT_PEERS, mrt_ribs())
    bgpupdate(["--mrt", path, "--mrt-peer-index", "2", "--mrt-afi", "both", "-n", "10.0.0.1",
               "--mrt-next-hop-ipv6", "fc00::1", "-f", out, "--end-of-rib"])
    updates = decode(out)
    assert len(updates) == 3
    assert end_of_rib(updates[0])
    assert codes(updates[1]) == [ATTR_MP_REACH, ATTR_ORIGIN, ATTR_AS_PATH]
    mp = attr(updates[1], ATTR_MP_REACH)
    assert mp[:4] == struct.pack("!HBB", 2, 1, 16)
    assert mp[4:20] == ipaddress.IPv6Address("fc00::1").packed
    assert decode_prefixes(mp[21:], 6) == ["2001:4860::/32"]
    assert attr(updates[1], ATTR_AS_PATH) == struct.pack("!BBII", 2, 2, 64500, 15169)
    assert end_of_rib(updates[2], 2, 1)


def test_mrt_options(tmp_path):
    """-l and --med are set, communities stripped, prefixes filtered by
    length and count."""
    path = str(tmp_path / "rib.mrt")
    out = str(tmp_path / "update.bgp")
    mrt_write(path, MRT_PEERS, mrt_ribs())
    bgpupdate(["--mrt", path, "--mrt-peer-index", "0", "-n", "10.0.0.1", "-l", "100", "--med", "5",
               "--mrt-strip-communities", "--mrt-ipv4-max-length", "24", "--mrt-max-prefixes", "2", "-f", out])
    updates = decode(out)
    assert [decode_prefixes(u["nlri"]) for u in updates] == [["8.8.8.0/24", "8.8.4.0/24"]]
    assert codes(updates[0]) == [ATTR_ORIGIN, ATTR_AS_PATH, ATTR_NEXT_HOP, ATTR_MED, ATTR_LOCAL_PREF]
    assert attr(updates[0], ATTR_MED) == struct.pack("!I", 5)
    assert attr(updates[0], ATTR_LOCAL_PREF) == struct.pack("!I", 100)
    bgpupdate(["--mrt", path, "--mrt-peer-index", "0", "-n", "10.0.0.1", "-w", "-f", out])
    updates = decode(out)
    assert [(u["attrs"], decode_prefixes(u["withdrawn"])) for u in updates] == [
        ([], ["8.8.8.0/24", "8.8.4.0/24"]), ([], ["1.0.0.0/24", "10.0.0.0/25"])]


@pytest.mark.parametrize("version", [4, 6])
def test_mrt_packing(tmp_path, version):
    """Updates are filled up to the maximum message size."""
    path = str(tmp_path / "rib.mrt")
    out = str(tmp_path / "update.bgp")
    count = 3000
    if version == 4:
        attrs = mrt_path([64500])
        ribs = [("%s/32" % ipaddress.IPv4Address(0x0a000000 + i), [(0, attrs)]) for i in range(count)]
        args = ["-n", "10.0.0.1"]
    else:
        attrs = mrt_path([64500], next_hop6="2001:7f8::1")
        ribs = [("%s/128" % ipaddress.IPv6Address((0xfc00 << 112) + i), [(2, attrs)]) for i in range(count)]
        args = ["-n", "fc00::1", "--mrt-afi", "ipv6"]
    mrt_write(path, MRT_PEERS, ribs)
    bgpupdate(["--mrt", path, "--mrt-peer-index", "0" if version == 4 else "2", "-f", out] + args)
    with open(out, "rb") as f:
        data = f.read()
    updates = decode(out)
    if version == 4:
        prefixes = [p for u in updates for p in decode_prefixes(u["nlri"])]
    else:
        prefixes = [p for u in updates for p in decode_prefixes(attr(u, ATTR_MP_REACH)[21:], 6)]
    assert prefixes == [r[0] for r in ribs]
    # 43 (IPv4) or 61 (IPv6) bytes without NLRI, 5 or 17 bytes per prefix
    assert len(updates) == (4 if version == 4 else 13)
    sizes = []
    while data:
        sizes.append(struct.unpack("!H", data[16:18])[0])
        data = data[sizes[-1]:]
    assert max(sizes) <= 4096 and min(sizes[:-1]) > 4096 - (5 if version == 4 else 17)


@pytest.mark.parametrize("pack, expected", [
    ("attributes", [["1.0.0.0/24", "1.0.1.0/24", "1.0.3.0/24"], ["1.0.2.0/24"]]),
    ("adjacent", [["1.0.0.0/24", "1.0.1.0/24"], ["1.0.2.0/24"], ["1.0.3.0/24"]]),
    ("none", [["1.0.0.0/24"], ["1.0.1.0/24"], ["1.0.2.0/24"], ["1.0.3.0/24"]]),
])
def test_mrt_pack(tmp_path, pack, expected):
    """Prefixes with the same path attributes after the rewrite are packed
    (MED removed), only if adjacent in the dump or not at all."""
    path = str(tmp_path / "rib.mrt")
    out = str(tmp_path / "update.bgp")
    a, b = mrt_path([64500, 1]), mrt_path([64500, 2])
    ribs = [("1.0.0.0/24", [(0, a)]), ("1.0.1.0/24", [(0, mrt_path([64500, 1], med=10))]),
            ("1.0.2.0/24", [(0, b)]), ("1.0.3.0/24", [(0, a)])]
    mrt_write(path, MRT_PEERS, ribs)
    bgpupdate(["--mrt", path, "--mrt-peer-index", "0", "-n", "10.0.0.1", "-f", out, "--mrt-pack", pack])
    assert [decode_prefixes(u["nlri"]) for u in decode(out)] == expected


def test_mrt_skip_as_set(tmp_path):
    """Routes with AS_SET are kept unless --mrt-skip-as-set is set."""
    path = str(tmp_path / "rib.mrt")
    out = str(tmp_path / "update.bgp")
    as_set = mrt_path([64500, 64510], as_set=[64520])
    mrt_write(path, MRT_PEERS, [("8.8.8.0/24", [(0, as_set)]), ("1.0.0.0/24", [(0, mrt_path([64500]))])])
    bgpupdate(["--mrt", path, "--mrt-peer-index", "0", "-n", "10.0.0.1", "-f", out])
    updates = decode(out)
    assert [decode_prefixes(u["nlri"]) for u in updates] == [["8.8.8.0/24"], ["1.0.0.0/24"]]
    assert attr(updates[0], ATTR_AS_PATH) == struct.pack("!BBIIBBI", 2, 2, 64500, 64510, 1, 1, 64520)
    bgpupdate(["--mrt", path, "--mrt-peer-index", "0", "-n", "10.0.0.1", "-f", out, "--mrt-skip-as-set"])
    assert [decode_prefixes(u["nlri"]) for u in decode(out)] == [["1.0.0.0/24"]]


def test_mrt_streams(tmp_path):
    path = str(tmp_path / "rib.mrt")
    streams = tmp_path / "streams.json"
    mrt_write(path, MRT_PEERS, mrt_ribs())
    bgpupdate(["--mrt", path, "--mrt-peer-index", "0", "-n", "10.0.0.1", "-f", str(tmp_path / "update.bgp"),
               "-s", str(streams), "--mrt-stream-num", "2", "--stream-interface", "eth1"])
    data = json.loads(streams.read_text())["streams"]
    assert [(s["name"], s["destination-ipv4-address"], s["network-interface"]) for s in data] == [
        ("8.8.8.0/24", "8.8.8.1", "eth1"), ("1.0.0.0/24", "1.0.0.1", "eth1")]


@pytest.mark.parametrize("args, message", [
    (["--mrt-peer-asn", "64501"], "multiple peers with AS64501"),
    (["--mrt-peer-asn", "1"], "peer not found"),
    ([], "select a peer"),
    (["--mrt-peer-index", "0", "--mrt-afi", "ipv4", "-n", "fc00::1"], "IPv4 routes require an IPv4 next-hop"),
], ids=["ambiguous", "not-found", "no-peer", "next-hop"])
def test_mrt_invalid_arguments(tmp_path, args, message):
    path = str(tmp_path / "rib.mrt")
    out = tmp_path / "update.bgp"
    mrt_write(path, MRT_PEERS, mrt_ribs())
    if "-n" not in args:
        args = args + ["-n", "10.0.0.1"]
    result = run_bgpupdate(["--mrt", path, "-f", str(out)] + args)
    assert result.returncode == 1, result.stdout
    assert message in result.stdout
    assert "Traceback" not in result.stdout
    assert not out.exists()


@pytest.mark.parametrize("data", [b"", b"\x00" * 11, b"\x00\x00\x00\x00\x00\x10\x00\x04\x00\x00\x00\x00"],
                         ids=["empty", "truncated", "no-peer-index"])
def test_mrt_invalid_file(tmp_path, data):
    path = tmp_path / "rib.mrt"
    path.write_bytes(data)
    result = run_bgpupdate(["--mrt", str(path), "--mrt-peer-index", "0", "-n", "10.0.0.1",
                            "-f", str(tmp_path / "update.bgp")])
    assert result.returncode == 1, result.stdout
    assert "invalid MRT file" in result.stdout
    assert "Traceback" not in result.stdout
