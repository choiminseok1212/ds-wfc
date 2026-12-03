"""Two GameSpy-peerchat clients against a running PokeGateway peerchat server.

Reproduces what Gen 4 Pokemon does in the Wi-Fi Club: CRYPT handshake, USER/NICK
registration, JOIN a shared room, exchange SETCKEY broadcast keys (how the DS
publishes its matchmaking/room info), and a PRIVMSG. Verifies both sides see
each other.

Usage: python3 pc_e2e.py <host> <port>
"""
import socket
import sys
import time

sys.path.insert(0, "/home/claude/src/PokeGateway")
from pokegateway.peerchat import PeerchatCipher

HOST, PORT = sys.argv[1], int(sys.argv[2])
GAMEKEY = b"IIup73"  # pokemonplatds; DP uses pokemondpds (1vTlwb) but any works

OK, FAIL = "\033[32m✔\033[0m", "\033[31m✘\033[0m"
fails = 0


def check(cond, label):
    global fails
    print(" ", OK if cond else FAIL, label)
    if not cond:
        fails += 1


class Conn:
    def __init__(self, nick):
        self.nick = nick
        self.s = socket.create_connection((HOST, PORT), timeout=5)
        self.cin = None
        self.cout = None
        self.buf = ""
        # CRYPT first, in the clear
        self.send_raw("CRYPT 1 1 pokemonplatds")
        line = self.read_one_clear()  # :s 705 * <cc> <sc>
        parts = line.split()
        cc, sc = parts[3], parts[4]
        # server encrypts outgoing with sc -> client decrypts incoming with sc
        self.cin = PeerchatCipher(sc.encode(), GAMEKEY)
        # client encrypts outgoing with cc -> server decrypts with cc
        self.cout = PeerchatCipher(cc.encode(), GAMEKEY)

    def send_raw(self, line):
        self.s.sendall((line + "\r\n").encode())

    def send(self, line):
        data = (line + "\r\n").encode()
        self.s.sendall(self.cout.process(data))

    def read_one_clear(self):
        data = b""
        while b"\n" not in data:
            data += self.s.recv(1)
        return data.decode("latin-1").strip()

    def pump(self, wait=0.6):
        self.s.settimeout(wait)
        try:
            while True:
                chunk = self.s.recv(4096)
                if not chunk:
                    break
                self.buf += self.cin.process(chunk).decode("latin-1")
        except socket.timeout:
            pass
        lines = self.buf.split("\r\n")
        self.buf = lines[-1]
        return [l for l in lines[:-1] if l]

    def register(self):
        self.send("USRIP")
        self.send("NICK %s" % self.nick)
        self.send("USER %s|0 127.0.0.1 peerchat.gamespy.com :%s" % (self.nick, self.nick))
        return self.pump()


def main():
    a = Conn("Palkia")
    b = Conn("Dialga")
    ra = a.register()
    rb = b.register()
    check(any(" 001 " in l for l in ra), "A registered (001 welcome)")
    check(any(" 001 " in l for l in rb), "B registered (001 welcome)")

    chan = "#GPG!pokemondpds!test"
    a.send("JOIN %s" % chan)
    ja = a.pump()
    check(any("JOIN" in l and "Palkia" in l for l in ja), "A joined room")
    check(any(" 366 " in l for l in ja), "A got end-of-names")

    b.send("JOIN %s" % chan)
    jb = b.pump()
    seen_a = a.pump()
    check(any("JOIN" in l and "Dialga" in l for l in jb), "B joined room")
    check(any("JOIN" in l and "Dialga" in l for l in seen_a), "A was told B joined")

    # B publishes broadcast keys (what the DS does to advertise its session)
    b.send("SETCKEY %s Dialga :\\b_stats\\abcd\\b_rk\\1" % chan)
    ka = a.pump()
    check(any(" 702 " in l and "b_stats" in l and "abcd" in l for l in ka),
          "A received B's broadcast keys (702)")

    # A reads B's keys explicitly
    a.send("GETCKEY %s Dialga 5 0 :\\b_stats\\b_rk" % chan)
    ga = a.pump()
    check(any(" 702 " in l and "abcd" in l for l in ga), "A GETCKEY returns B's values")
    check(any(" 703 " in l for l in ga), "A GETCKEY end marker")

    # direct message
    a.send("UTM Dialga :\\final\\")
    mb = b.pump()
    check(any("UTM" in l and "Palkia" in l for l in mb), "B received A's UTM")

    print("\n%s" % ("ALL PASSED" if fails == 0 else "%d FAILED" % fails))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
