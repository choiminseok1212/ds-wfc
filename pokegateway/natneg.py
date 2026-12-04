"""GameSpy NAT negotiation (natneg1/2/3.gs.nintendowifi.net, UDP 27901).

Two peers that want to connect both send INIT packets carrying the same
cookie (session id). Once both sides (client index 0 and 1) are known, each
is told the other's public address with a CONNECT packet.

Packet layout: magic(6) version(1) type(1) cookie(4) ...

Relay mode
----------
Phone emulators (melonDS/Delta) hide the emulated DS behind the emulator's
internal NAT (libslirp), and mobile carriers add a symmetric carrier-grade
NAT on top. Two such consoles can almost never punch a direct peer-to-peer
hole, so the battle/trade link fails even though matchmaking succeeds.

When relay mode is on, instead of telling each peer the *other* console's
address, the server hands both peers the address of a dedicated relay UDP
port it owns. Each console then sends its game traffic to the server, which
forwards every datagram to the other console. The consoles never need to
reach each other directly, so any NAT combination works.
"""

import asyncio
import logging
import socket
import struct
import time

log = logging.getLogger("natneg")

MAGIC = b"\xfd\xfc\x1e\x66\x6a\xb2"

NN_INIT, NN_INITACK, NN_ERTTEST, NN_ERTACK = 0x00, 0x01, 0x02, 0x03
NN_CONNECT, NN_CONNECT_ACK, NN_CONNECT_PING = 0x05, 0x06, 0x07
NN_BACKUP_TEST, NN_BACKUP_ACK = 0x08, 0x09
NN_ADDRESS_CHECK, NN_ADDRESS_REPLY = 0x0A, 0x0B
NN_NATIFY_REQUEST, NN_REPORT, NN_REPORT_ACK = 0x0C, 0x0D, 0x0E


# ---------------------------------------------------------------------------
# UDP relay
# ---------------------------------------------------------------------------

class RelayPort(asyncio.DatagramProtocol):
    """One dedicated UDP port that ferries datagrams between two consoles.

    The two consoles are identified purely by the source address their first
    packets arrive from, so the relay works regardless of what external port
    a symmetric NAT assigns (which is exactly where direct hole-punching
    breaks down)."""

    def __init__(self, port):
        self.port = port
        self.transport = None
        self.cookie = None          # session that owns this port, or None if free
        self.peers = []             # learned source addresses, at most 2
        self.last_seen = 0.0

    def connection_made(self, transport):
        self.transport = transport

    def reset(self):
        self.cookie = None
        self.peers = []
        self.last_seen = 0.0

    def datagram_received(self, data, addr):
        self.last_seen = time.time()
        if addr not in self.peers:
            if len(self.peers) >= 2:
                return                      # stray/third party - ignore
            self.peers.append(addr)
            log.info("relay:%d learned peer %s:%d (%d/2)",
                     self.port, addr[0], addr[1], len(self.peers))
        # Forward to the other known peer. Until both sides are known there is
        # nothing to forward yet; the console retransmits, so early loss is fine.
        for other in self.peers:
            if other != addr:
                self.transport.sendto(data, other)


class RelayPool:
    def __init__(self, ports):
        self.ports = ports          # list[RelayPort]

    def acquire(self, cookie):
        """Return the relay port for this session, reusing or allocating one."""
        for rp in self.ports:
            if rp.cookie == cookie:
                rp.last_seen = time.time()
                return rp
        for rp in self.ports:
            if rp.cookie is None:
                rp.reset()
                rp.cookie = cookie
                rp.last_seen = time.time()
                return rp
        # Everything busy: reclaim the least recently used port.
        oldest = min(self.ports, key=lambda r: r.last_seen)
        log.warning("relay pool exhausted; reclaiming port %d", oldest.port)
        oldest.reset()
        oldest.cookie = cookie
        oldest.last_seen = time.time()
        return oldest

    def prune(self, timeout=120):
        now = time.time()
        for rp in self.ports:
            if rp.cookie is not None and now - rp.last_seen > timeout:
                log.info("relay:%d released (idle)", rp.port)
                rp.reset()


# ---------------------------------------------------------------------------
# NAT negotiation
# ---------------------------------------------------------------------------

class Peer:
    def __init__(self):
        self.addrs = {}         # port type -> (ip, port)
        self.local = None       # (ip, port) from the packet
        self.connected = False


class NatNegProtocol(asyncio.DatagramProtocol):
    def __init__(self, relay=None, public_ip=None):
        self.transport = None
        self.relay = relay              # RelayPool or None
        self.public_ip = public_ip
        self.sessions = {}      # cookie -> {"peers": {index: Peer}, "time": t}

    def connection_made(self, transport):
        self.transport = transport

    def send(self, data, addr):
        self.transport.sendto(bytes(data), addr)

    def datagram_received(self, data, addr):
        if len(data) < 12 or not data.startswith(MAGIC):
            return
        try:
            self.handle(data, addr)
        except Exception:
            log.exception("natneg packet error")

    def prune(self):
        now = time.time()
        for cookie, s in list(self.sessions.items()):
            if now - s["time"] > 60:
                del self.sessions[cookie]
        if self.relay is not None:
            self.relay.prune()

    def handle(self, data, addr):
        rtype = data[7]
        cookie = data[8:12]
        if rtype == NN_INIT and len(data) >= 21:
            self.init(data, cookie, addr)
        elif rtype == NN_CONNECT_ACK and len(data) >= 14:
            s = self.sessions.get(cookie)
            if s and data[13] in s["peers"]:
                s["peers"][data[13]].connected = True
        elif rtype == NN_ADDRESS_CHECK and len(data) >= 15:
            out = bytearray(data[:15]) + socket.inet_aton(addr[0]) + struct.pack(">H", addr[1])
            out[7] = NN_ADDRESS_REPLY
            self.send(out, addr)
        elif rtype == NN_NATIFY_REQUEST:
            out = bytearray(data)
            out[7] = NN_ERTTEST
            self.send(out, addr)
        elif rtype == NN_BACKUP_TEST:
            out = bytearray(data)
            out[7] = NN_BACKUP_ACK
            self.send(out, addr)
        elif rtype == NN_REPORT and len(data) >= 21:
            out = bytearray(data[:21])
            out[7] = NN_REPORT_ACK
            out[14] = 0
            self.send(out, addr)
        elif rtype in (NN_ERTACK, NN_CONNECT_PING):
            pass
        else:
            log.debug("natneg: unhandled type %02x", rtype)

    def init(self, data, cookie, addr):
        port_type, index = data[12], data[13]
        local_ip = socket.inet_ntoa(data[15:19])
        local_port = struct.unpack(">H", data[19:21])[0]

        ack = bytearray(data[:14]) + b"\xff\xff\x6d\x16\xb5\x7d\xea"
        ack[7] = NN_INITACK
        self.send(ack, addr)

        self.prune()
        s = self.sessions.setdefault(cookie, {"peers": {}, "time": time.time()})
        peer = s["peers"].setdefault(index, Peer())
        peer.addrs[port_type] = addr
        peer.local = (local_ip, local_port)

        if len(s["peers"]) < 2:
            return

        # Both peers present. Pick the target address each console should send
        # its game traffic to: the shared relay port if relay mode is on,
        # otherwise the other console's public address (direct hole punch).
        relay_target = None
        if self.relay is not None and self.public_ip:
            rp = self.relay.acquire(cookie)
            relay_target = (self.public_ip, rp.port)

        # (Re)send CONNECT to every peer that hasn't acknowledged yet; later
        # INITs may carry a better (game socket) address.
        for idx, me in s["peers"].items():
            if me.connected:
                continue
            dest = me.addrs.get(1) or me.addrs.get(0) or next(iter(me.addrs.values()))
            if relay_target is not None:
                target = relay_target
            else:
                other = next(o for oi, o in s["peers"].items() if oi != idx)
                target = self._game_addr(other)
            pkt = bytearray(data[:12]) + socket.inet_aton(target[0]) + \
                struct.pack(">H", target[1]) + b"\x42\x00"
            pkt[7] = NN_CONNECT
            self.send(pkt, dest)
            how = "relay" if relay_target is not None else "direct"
            log.info("natneg: cookie %s peer %d -> %s:%d (%s)",
                     cookie.hex(), idx, target[0], target[1], how)

    @staticmethod
    def _game_addr(peer):
        """Best guess of the address the other side should punch to: the
        public IP seen on the game socket (port types 1-3), falling back to
        the reported local port."""
        for pt in (1, 2, 3):
            if pt in peer.addrs:
                return peer.addrs[pt]
        ip, port = next(iter(peer.addrs.values()))
        if peer.local and peer.local[1]:
            port = peer.local[1]
        return ip, port


async def start(config, public_ip):
    loop = asyncio.get_running_loop()

    relay = None
    if getattr(config, "natneg_relay", True):
        base = getattr(config, "relay_port_base", 27910)
        count = getattr(config, "relay_port_count", 16)
        ports = []
        for p in range(base, base + count):
            try:
                _, rp = await loop.create_datagram_endpoint(
                    lambda p=p: RelayPort(p), local_addr=(config.bind, p))
                ports.append(rp)
            except OSError as exc:
                log.warning("relay port %d unavailable: %s", p, exc)
        if ports:
            relay = RelayPool(ports)
            log.info("NATNEG relay on udp %s:%d-%d (%d ports)",
                     config.bind, base, base + count - 1, len(ports))
        else:
            log.warning("NATNEG relay requested but no relay ports could bind; "
                        "falling back to direct mode")

    _, proto = await loop.create_datagram_endpoint(
        lambda: NatNegProtocol(relay, public_ip),
        local_addr=(config.bind, config.natneg_port))
    log.info("NATNEG listening on udp %s:%d", config.bind, config.natneg_port)
    return proto
