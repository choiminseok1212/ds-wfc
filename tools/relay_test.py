"""End-to-end check of the NATNEG relay with two fake consoles.

Starts the real NatNegProtocol + relay pool, has two UDP peers do the INIT
handshake, confirms both are handed the same relay address, then confirms a
datagram sent by each peer to that relay port reaches the other peer.

Run: python tools/relay_test.py   (from the repo root)
"""
import asyncio
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pokegateway import natneg  # noqa: E402

MAGIC = natneg.MAGIC
COOKIE = b"\xDE\xAD\xBE\xEF"
NAT_PORT = 37901
RELAY_BASE = 37910


class Cfg:
    bind = "127.0.0.1"
    natneg_port = NAT_PORT
    natneg_relay = True
    relay_port_base = RELAY_BASE
    relay_port_count = 4


def init_packet(index, port_type=0, local_port=5000):
    return (MAGIC + b"\x00" + bytes([natneg.NN_INIT]) + COOKIE
            + bytes([port_type, index, 0])
            + socket.inet_aton("127.0.0.1") + struct.pack(">H", local_port))


class Peer(asyncio.DatagramProtocol):
    def __init__(self):
        self.transport = None
        self.rx = asyncio.Queue()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.rx.put_nowait((data, addr))


async def recv_type(peer, rtype, timeout=2.0):
    """Wait for a natneg packet of a given type; return it."""
    while True:
        data, _ = await asyncio.wait_for(peer.rx.get(), timeout)
        if data.startswith(MAGIC) and data[7] == rtype:
            return data


async def recv_raw(peer, timeout=2.0):
    data, _ = await asyncio.wait_for(peer.rx.get(), timeout)
    return data


async def main():
    loop = asyncio.get_running_loop()
    await natneg.start(Cfg, "127.0.0.1")

    server_addr = ("127.0.0.1", NAT_PORT)
    (ta, a) = await loop.create_datagram_endpoint(Peer, local_addr=("127.0.0.1", 0))
    (tb, b) = await loop.create_datagram_endpoint(Peer, local_addr=("127.0.0.1", 0))

    # 1. Both peers send INIT with the same cookie, different client index.
    ta.sendto(init_packet(0), server_addr)
    await recv_type(a, natneg.NN_INITACK)
    tb.sendto(init_packet(1), server_addr)
    await recv_type(b, natneg.NN_INITACK)

    # 2. Each peer must receive a CONNECT pointing at the relay.
    ca = await recv_type(a, natneg.NN_CONNECT)
    cb = await recv_type(b, natneg.NN_CONNECT)

    def connect_target(pkt):
        ip = socket.inet_ntoa(pkt[12:16])
        port = struct.unpack(">H", pkt[16:18])[0]
        return ip, port

    ta_ip, ta_port = connect_target(ca)
    tb_ip, tb_port = connect_target(cb)
    print("peer A told to connect to %s:%d" % (ta_ip, ta_port))
    print("peer B told to connect to %s:%d" % (tb_ip, tb_port))

    assert ta_ip == "127.0.0.1" and tb_ip == "127.0.0.1", "relay IP wrong"
    assert ta_port == tb_port, "both peers must share one relay port"
    assert RELAY_BASE <= ta_port < RELAY_BASE + 4, "relay port out of pool range"
    relay_addr = ("127.0.0.1", ta_port)

    # 3. Prime the relay: it only forwards once it has learned BOTH source
    # addresses, so the first packets while one side is still unknown are
    # dropped - exactly as on real hardware, where each console retransmits.
    def drain(peer):
        while not peer.rx.empty():
            peer.rx.get_nowait()

    for _ in range(3):
        ta.sendto(b"prime", relay_addr)
        tb.sendto(b"prime", relay_addr)
        await asyncio.sleep(0.05)
    await asyncio.sleep(0.1)
    drain(a)
    drain(b)

    # 4. Both source addresses are now known: every datagram one peer sends to
    # the relay must reach the other, both directions.
    for i in range(5):
        ta.sendto(b"ping%d" % i, relay_addr)
        assert (await recv_raw(b)) == b"ping%d" % i, "B missed ping%d" % i
        tb.sendto(b"pong%d" % i, relay_addr)
        assert (await recv_raw(a)) == b"pong%d" % i, "A missed pong%d" % i
    print("5x bidirectional round-trips through the relay OK")

    print("\nRELAY TEST PASSED")


if __name__ == "__main__":
    asyncio.run(main())
