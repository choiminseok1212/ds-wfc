"""Network-level end-to-end test that plays two Pokemon Diamond (Korean, ADAK)
consoles against a running PokeGateway, over real sockets:

  DNS -> conntest -> NAS acctcreate/login over SSLv3/RC4 -> GPCM login ->
  mutual friend registration -> QR host heartbeat (Wi-Fi Club) ->
  server-browser friend search -> connect request forwarded ->
  NATNEG pairing -> svcloc + Mystery Gift download over SSLv3.

Usage: python3 e2e_dp.py <connect_ip> <pokegateway_src_dir> [expected_dns_ip]
(On the server itself: connect_ip=127.0.0.1, expected_dns_ip=<public IP>.)
"""
import base64
import hashlib
import random
import socket
import struct
import sys
import time

SERVER = sys.argv[1]
PUBLIC = sys.argv[3] if len(sys.argv) > 3 else SERVER
sys.path.insert(0, sys.argv[2])
from pokegateway import enctypex  # noqa: E402
from tlslite import HandshakeSettings, TLSConnection  # noqa: E402

OK, FAIL = "\033[32m✔\033[0m", "\033[31m✘\033[0m"
failures = 0


def check(cond, label):
    global failures
    print(" ", OK if cond else FAIL, label)
    if not cond:
        failures += 1
    return cond


STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
DWC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-*"


def enc(v):
    return base64.b64encode(v.encode()).decode().translate(str.maketrans(STD, DWC))


def dec(v):
    return base64.b64decode(v.translate(str.maketrans(DWC, STD))).decode("latin-1")


# ---------------------------------------------------------------- DNS
def dns(name):
    q = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(q, (SERVER, 53))
    r = s.recv(512)
    rcode = r[3] & 0x0F
    an = struct.unpack(">H", r[6:8])[0]
    ip = socket.inet_ntoa(r[-4:]) if an else None
    return rcode, ip


# ---------------------------------------------------------------- HTTPS (SSLv3/RC4)
def https_post(host, path, fields):
    body = "&".join("%s=%s" % (k, enc(v)) for k, v in fields.items()).encode()
    raw = socket.create_connection((SERVER, 443), timeout=5)
    conn = TLSConnection(raw)
    st = HandshakeSettings()
    st.minVersion = st.maxVersion = (3, 0)        # SSLv3, like the DS
    st.cipherNames = ["rc4"]
    st.macNames = ["sha", "md5"]
    conn.handshakeClientCert(settings=st)
    ver = conn.version
    req = ("POST %s HTTP/1.0\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\n"
           "Content-Length: %d\r\n\r\n" % (path, host, len(body))).encode() + body
    conn.write(req)
    data = b""
    try:
        while True:
            chunk = conn.read()
            if not chunk:
                break
            data += chunk
    except Exception:
        pass
    head, _, payload = data.partition(b"\r\n\r\n")
    return ver, head.decode("latin-1"), payload


def nas(fields):
    _, head, payload = https_post("nas.nintendowifi.net", "/ac", fields)
    out = {}
    for kv in payload.decode("latin-1").split("&"):
        if "=" in kv:
            k, v = kv.split("=", 1)
            out[k] = dec(v) if v else ""
    return head, out


# ---------------------------------------------------------------- GPCM
def md5(s):
    return hashlib.md5(s.encode("latin-1")).hexdigest()


class GPCM:
    def __init__(self, token, nas_chal):
        self.s = socket.create_connection((SERVER, 29900), timeout=5)
        self.buf = ""
        first = self.recv_msgs()[0]
        sc = first.split("\\challenge\\")[1].split("\\")[0]
        cc = "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(32))
        h = md5(nas_chal)
        resp = md5(h + " " * 48 + token + cc + sc + h)
        self.send("\\login\\\\challenge\\%s\\authtoken\\%s\\partnerid\\11\\response\\%s"
                  "\\firewall\\1\\port\\0\\productid\\10727\\gamename\\pokemondpds"
                  "\\namespaceid\\16\\sdkrevision\\3\\quiet\\0\\id\\1\\final\\" % (cc, token, resp))
        msgs = self.recv_msgs()
        lc = [m for m in msgs if m.startswith("\\lc\\2")]
        self.pid = int(lc[0].split("\\profileid\\")[1].split("\\")[0]) if lc else None
        self.proof_ok = bool(lc) and (md5(h + " " * 48 + token + sc + cc + h) in lc[0])

    def send(self, s):
        self.s.sendall(s.encode("latin-1"))

    def recv_msgs(self, wait=1.0):
        self.s.settimeout(wait)
        try:
            while True:
                d = self.s.recv(4096)
                if not d:
                    break
                self.buf += d.decode("latin-1")
                if "\\final\\" in self.buf:
                    self.s.settimeout(0.3)
        except socket.timeout:
            pass
        parts = self.buf.split("\\final\\")
        self.buf = parts[-1]
        return [p for p in parts[:-1] if p]


def player(name, mac):
    print("\n[%s]" % name)
    head, r = nas({"action": "acctcreate", "gamecd": "ADAK", "gsbrcd": "ADAKjp", "macadr": mac,
                   "ingamesn": name, "devname": name, "sdkver": "001000", "unitcd": "0",
                   "lang": "08", "makercd": "01", "passwd": "x"})
    check("HTTP/1.1 200" in head and r.get("returncd") == "002", "NAS acctcreate (SSLv3) -> userid %s" % r.get("userid"))
    userid = r.get("userid", "")
    head, r = nas({"action": "login", "gamecd": "ADAK", "gsbrcd": "ADAKjp", "userid": userid,
                   "macadr": mac, "ingamesn": name, "devname": name, "sdkver": "001000",
                   "unitcd": "0", "lang": "08", "makercd": "01", "passwd": "x",
                   "devtime": time.strftime("%y%m%d%H%M%S")})
    check(r.get("returncd") == "001" and r.get("token"), "NAS login -> token")
    g = GPCM(r["token"], r["challenge"])
    check(g.pid is not None and g.proof_ok, "GPCM login -> profileid %s (proof verified)" % g.pid)
    return userid, g


def main():
    print("[DNS]")
    for h in ("conntest.nintendowifi.net", "nas.nintendowifi.net", "gpcm.gs.nintendowifi.net",
              "pokemondpds.master.gs.nintendowifi.net", "pokemondpds.ms3.gs.nintendowifi.net",
              "natneg1.gs.nintendowifi.net", "dls1.nintendowifi.net"):
        rc, ip = dns(h)
        check(rc == 0 and ip == PUBLIC, "%s -> %s" % (h, ip))
    rc, ip = dns("google.com")
    check(rc == 5, "google.com -> REFUSED (rcode %d, not an open resolver)" % rc)

    print("\n[conntest]")
    s = socket.create_connection((SERVER, 80), timeout=3)
    s.sendall(b"GET / HTTP/1.0\r\nHost: conntest.nintendowifi.net\r\n\r\n")
    data = s.recv(4096)
    check(b"200" in data.split(b"\r\n")[0] and b"test.html" in data, "conntest page")

    ua, A = player("DIAMOND_A", "0009bf111111")
    ub, B = player("DIAMOND_B", "0009bf222222")
    check(A.pid != B.pid, "two distinct profiles")

    print("\n[friends]")
    A.send("\\addbuddy\\\\sesskey\\1\\newprofileid\\%d\\reason\\\\final\\" % B.pid)
    time.sleep(0.3)
    B.send("\\addbuddy\\\\sesskey\\1\\newprofileid\\%d\\reason\\\\final\\" % A.pid)
    mb = B.recv_msgs()
    ma = A.recv_msgs()
    check(any(m.startswith("\\bm\\4") for m in mb + ma), "mutual friend registration (bm 4)")
    B.send("\\status\\1\\sesskey\\1\\statstring\\WiFiClub\\locstring\\\\final\\")
    ma = A.recv_msgs()
    check(any("WiFiClub" in m for m in ma), "A sees B's presence change")

    print("\n[Wi-Fi Club: B hosts, A searches]")
    qr = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    qr.settimeout(2)
    qr.sendto(b"\x09\x00\x00\x00\x00pokemondpds\x00", (SERVER, 27900))
    check(qr.recv(64)[:3] == b"\xfe\xfd\x09", "QR availability check")
    sid = b"\x01\x02\x03\x04"
    host_port = qr.getsockname()[1]
    kv = {"localip0": "192.168.0.20", "localport": str(host_port), "natneg": "1",
          "gamename": "pokemondpds", "publicip": "0", "publicport": "0",
          "dwc_pid": str(B.pid), "dwc_mtype": "3", "dwc_mresv": "0", "dwc_mver": "3",
          "dwc_eval": "0", "numplayers": "1", "maxplayers": "2", "dwc_hoststate": "2"}
    payload = b"".join(k.encode() + b"\x00" + v.encode() + b"\x00" for k, v in kv.items())
    qr.sendto(b"\x03" + sid + payload + b"\x00\x00", (SERVER, 27900))
    ch = qr.recv(128)
    check(ch[:7] == b"\xfe\xfd\x01" + sid, "QR heartbeat -> challenge")
    qr.sendto(b"\x01" + sid + b"response\x00", (SERVER, 27900))
    check(qr.recv(64) == b"\xfe\xfd\x0a" + sid, "QR registered (B is hosting)")

    challenge = b"abcdefgh"
    filt = ("dwc_mver = 3 and dwc_pid != %d and maxplayers = 2 and numplayers < 2 and "
            "dwc_mtype = 3 and dwc_mresv != dwc_pid and (dwc_pid = %d)" % (A.pid, B.pid)).encode()
    req = (b"\x00\x01\x03\x00\x00\x00\x00" + b"pokemondpds\x00pokemondpds\x00" + challenge +
           filt + b"\x00" + b"\\dwc_pid\\numplayers\\maxplayers\x00" + b"\x00\x00\x00\x00")
    sb = socket.create_connection((SERVER, 28910), timeout=3)
    sb.sendall(struct.pack(">H", len(req) + 2) + req)
    time.sleep(0.5)
    out = sb.recv(8192)
    plain = enctypex.decrypt("1vTlwb", challenge, out)
    check(("\xff%d\x00" % B.pid).encode("latin-1") in plain,
          "server browser (pokemondpds key) lists friend B's room")

    seen_ip = SERVER  # client and server share this host in the test
    msg = b"\x02" + socket.inet_aton(seen_ip) + struct.pack(">H", host_port) + b"JOINREQ"
    sb.sendall(struct.pack(">H", len(msg) + 2) + msg)
    try:
        fwd = qr.recv(128)
    except socket.timeout:
        fwd = b""
    check(fwd.startswith(b"\xfe\xfd\x06" + sid) and fwd.endswith(b"JOINREQ"),
          "A's join request forwarded to B over QR")

    print("\n[NAT negotiation]")
    MAGIC = b"\xfd\xfc\x1e\x66\x6a\xb2"
    cookie = b"\x00\x00\x30\x39"
    na = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); na.settimeout(2)
    nb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); nb.settimeout(2)
    for sock, idx in ((na, 0), (nb, 1)):
        for pt in (0, 1):
            pkt = MAGIC + b"\x03\x00" + cookie + bytes([pt, idx, 0]) + socket.inet_aton("192.168.0.5") \
                + struct.pack(">H", 1234) + b"pokemondpds\x00"
            sock.sendto(pkt, (SERVER, 27901))
    got = {}
    for sock, name in ((na, "A"), (nb, "B")):
        t_end = time.time() + 2
        while time.time() < t_end:
            try:
                d = sock.recv(128)
            except socket.timeout:
                break
            if d[7] == 0x05:
                got[name] = True
    check(got.get("A") and got.get("B"), "both peers received CONNECT (P2P addresses exchanged)")

    print("\n[Mystery Gift]")
    _, r = nas({"action": "svcloc", "gamecd": "ADAK", "svc": "9000", "userid": ua,
                "devtime": time.strftime("%y%m%d%H%M%S"), "macadr": "0009bf111111"})
    check(r.get("returncd") == "007" and r.get("svchost") and r.get("token"),
          "svcloc (Gen 4 format) -> svchost %s" % r.get("svchost"))
    token = r.get("token", "")
    base = {"gamecd": "ADAK", "rhgamecd": "ADAK", "token": token, "userid": ua, "passwd": "x",
            "macadr": "0009bf111111"}
    _, _, c = https_post("dls1.nintendowifi.net", "/download", {**base, "action": "count"})
    check(c.strip() == b"1", "DLS count = %r" % c)
    _, _, l = https_post("dls1.nintendowifi.net", "/download", {**base, "action": "list"})
    name = l.decode("latin-1").split("\t")[0].strip()
    check(name.endswith(".myg"), "DLS list -> %s" % name)
    _, _, f = https_post("dls1.nintendowifi.net", "/download", {**base, "action": "contents", "contents": name})
    check(len(f) == 936, "DLS contents -> %d bytes" % len(f))

    print("\n%s" % ("ALL PASSED" if failures == 0 else "%d FAILED" % failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
