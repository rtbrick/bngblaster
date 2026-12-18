"""
Scripted BFD peer for protocol tests

Single-hop IPv4 BFD peer (RFC 5880, RFC 5881) on an interface of a network
namespace, built with scapy. It answers ARP, runs the session state machine,
sends periodic control packets, answers polls with final and can request
demand mode or start a poll sequence, which other BFD implementations used
by the tests (FRR, BIRD) do not support.

Copyright (C) 2020-2026, RtBrick, Inc.
SPDX-License-Identifier: BSD-3-Clause
"""
import os
import random
import select
import socket
import threading
import time

from scapy.all import ARP, IP, UDP, Ether, raw
from scapy.contrib.bfd import BFD

STATE_ADMIN_DOWN, STATE_DOWN, STATE_INIT, STATE_UP = range(4)


class BfdPeer(threading.Thread):
    """BFD peer with address local on interface ifname of namespace ns,
    for a BNG Blaster session to address peer."""

    def __init__(self, ns, ifname, local, peer, mac="02:00:00:00:00:fd",
                 interval_us=100000, multiplier=3, discr=0x1234):
        super().__init__(daemon=True)
        self.local, self.peer, self.mac = local, peer, mac
        self.interval_us, self.multiplier, self.discr = interval_us, multiplier, discr
        self.state = STATE_DOWN
        self.remote_discr = 0
        self.remote_state = STATE_DOWN
        self.peer_mac = None
        self.demand = False
        self.poll = False
        self.received = []  # (monotonic time, BFD) of all packets of the peer
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        own = os.open("/proc/self/ns/net", os.O_RDONLY)
        target = os.open("/run/netns/%s" % ns.name, os.O_RDONLY)
        try:
            os.setns(target, os.CLONE_NEWNET)
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            self.sock.bind((ifname, 0))
        finally:
            os.setns(own, os.CLONE_NEWNET)
            os.close(own)
            os.close(target)

    def close(self):
        self.stopped.set()
        self.join(5)
        self.sock.close()

    def send(self, final=False):
        if not self.peer_mac:
            return
        flags = ""
        if final:
            flags += "F"
        elif self.poll:
            flags += "P"
        if self.demand:
            flags += "D"
        bfd = BFD(sta=self.state, flags=flags, detect_mult=self.multiplier,
                  my_discriminator=self.discr, your_discriminator=self.remote_discr,
                  min_tx_interval=self.interval_us, min_rx_interval=self.interval_us,
                  echo_rx_interval=0)
        frame = Ether(src=self.mac, dst=self.peer_mac) / \
            IP(src=self.local, dst=self.peer, ttl=255) / UDP(sport=49152, dport=3784) / bfd
        self.sock.send(raw(frame))

    def receive(self, data):
        frame = Ether(data)
        if frame.src == self.mac:
            return
        if ARP in frame and frame[ARP].op == 1 and frame[ARP].pdst == self.local:
            self.peer_mac = frame.src
            reply = Ether(src=self.mac, dst=frame.src) / \
                ARP(op=2, hwsrc=self.mac, psrc=self.local, hwdst=frame.src, pdst=frame[ARP].psrc)
            self.sock.send(raw(reply))
            return
        if not (IP in frame and UDP in frame and frame[UDP].dport == 3784 and frame[IP].dst == self.local):
            return
        self.peer_mac = frame.src
        bfd = BFD(raw(frame[UDP].payload))
        with self.lock:
            self.received.append((time.monotonic(), bfd))
            self.remote_discr = bfd.my_discriminator
            self.remote_state = bfd.sta
            if "F" in bfd.flags:
                self.poll = False
            # State machine (RFC 5880 6.8.6).
            if bfd.sta == STATE_ADMIN_DOWN:
                self.state = STATE_DOWN
            elif self.state == STATE_DOWN:
                if bfd.sta == STATE_DOWN:
                    self.state = STATE_INIT
                elif bfd.sta == STATE_INIT:
                    self.state = STATE_UP
            elif self.state == STATE_INIT:
                if bfd.sta in (STATE_INIT, STATE_UP):
                    self.state = STATE_UP
            elif bfd.sta == STATE_DOWN:
                self.state = STATE_DOWN
            if "P" in bfd.flags:
                self.send(final=True)

    def run(self):
        next_tx = 0
        while not self.stopped.is_set():
            now = time.monotonic()
            if now >= next_tx:
                with self.lock:
                    self.send()
                next_tx = now + self.interval_us / 1e6 * random.uniform(0.75, 0.9)
            r, _, _ = select.select([self.sock], [], [], max(0, min(0.05, next_tx - time.monotonic())))
            if r:
                self.receive(self.sock.recv(65535))

    def packets(self, since=0):
        """BFD packets of the peer received after monotonic time since."""
        with self.lock:
            return [b for t, b in self.received if t >= since]
