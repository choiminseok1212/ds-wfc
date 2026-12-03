"""GameSpy Peerchat (IRC + GameSpy stream cipher), TCP 6667.

Korean Pokemon Diamond/Pearl (and Pt/HGSS) talk to
<game>.peerchat.gs.nintendowifi.net from the Wi-Fi Club; without it the game
fails with error 42003. This is a small in-memory IRC server that speaks the
GameSpy dialect (CRYPT, USRIP, GETCKEY/SETCKEY, GETCHANKEY/SETCHANKEY,
UTM/ATM, b_ broadcast keys). Reply formats follow OpenSpy's peerchat server.

Cipher: Luigi Auriemma's gs_peerchat (RC4 variant keyed by a 16-byte
challenge XOR the game's secret key). Incoming data uses the client
challenge, outgoing the server challenge.
"""

import asyncio
import logging
import random
import string
import time

log = logging.getLogger("peerchat")

SERVER = "s"
CHALLENGE_CHARS = string.ascii_letters + string.digits


# --------------------------------------------------------------------------- cipher
class PeerchatCipher:
    def __init__(self, challenge: bytes, gamekey: bytes):
        chall = bytes(challenge[i] ^ gamekey[i % len(gamekey)] for i in range(16))
        crypt = list(range(255, -1, -1))
        t1 = 0
        for i in range(256):
            t1 = (t1 + chall[i % 16] + crypt[i]) & 0xFF
            crypt[t1], crypt[i] = crypt[i], crypt[t1]
        self.crypt = crypt
        self.n1 = 0
        self.n2 = 0

    def process(self, data: bytes) -> bytes:
        crypt, n1, n2 = self.crypt, self.n1, self.n2
        out = bytearray(data)
        for i in range(len(out)):
            n1 = (n1 + 1) & 0xFF
            t = crypt[n1]
            n2 = (n2 + t) & 0xFF
            crypt[n1] = crypt[n2]
            crypt[n2] = t
            t = (t + crypt[n1]) & 0xFF
            out[i] ^= crypt[t]
        self.n1, self.n2 = n1, n2
        return bytes(out)


# --------------------------------------------------------------------------- kv helpers
def parse_kv(s: str) -> dict:
    parts = s.split("\\")
    if parts and parts[0] == "":
        parts = parts[1:]
    out = {}
    for i in range(0, len(parts) - 1, 2):
        out[parts[i]] = parts[i + 1]
    return out


def kv_keys(s: str) -> list:
    return [k for k in s.split("\\") if k]


def kv_string(d: dict) -> str:
    return "".join("\\%s\\%s" % (k, v) for k, v in d.items())


def kv_values(d: dict, keys: list) -> str:
    return "".join("\\%s" % d.get(k, "") for k in keys)


# --------------------------------------------------------------------------- state
class Channel:
    def __init__(self, name):
        self.name = name
        self.members = {}        # nick(lower) -> Client
        self.ops = set()
        self.topic = ""
        self.topic_by = ""
        self.topic_time = 0
        self.modes = ""
        self.limit = 0
        self.password = ""
        self.created = int(time.time())
        self.keys = {}           # channel keys
        self.user_keys = {}      # nick(lower) -> {k: v}


class Hub:
    def __init__(self, game_keys):
        self.game_keys = game_keys
        self.clients = {}        # nick(lower) -> Client
        self.channels = {}       # name(lower) -> Channel

    def channel(self, name, create=False):
        c = self.channels.get(name.lower())
        if c is None and create:
            c = self.channels[name.lower()] = Channel(name)
        return c


class Client:
    def __init__(self, hub, reader, writer):
        self.hub = hub
        self.reader = reader
        self.writer = writer
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        self.ip = peer[0]
        self.nick = ""
        self.user = ""
        self.realname = ""
        self.registered = False
        self.cin = None
        self.cout = None
        self.keys = {}
        self.channels = set()    # lower names
        self.gamename = ""

    # ---------------------------------------------------------------- io
    def mask(self):
        return "%s!%s@*" % (self.nick, self.user or "*")

    def raw(self, line: str):
        log.debug("%s <<< %s", self.nick or self.ip, line)
        data = (line + "\r\n").encode("latin-1", "replace")
        if self.cout is not None:
            data = self.cout.process(data)
        try:
            self.writer.write(data)
        except Exception:
            pass

    def numeric(self, num, text, colon=True, target=None, name=None):
        if name is None:
            name = self.nick or "*"
            if target:
                name = "%s %s" % (name, target)
        self.raw(":%s %03d %s %s%s" % (SERVER, num, name, ":" if colon else "", text))

    def from_line(self, src, cmd, *params, trailing=None):
        line = ":%s %s" % (src, cmd)
        if params:
            line += " " + " ".join(params)
        if trailing is not None:
            line += " :" + trailing
        self.raw(line)

    # ---------------------------------------------------------------- loop
    async def run(self):
        buf = b""
        try:
            while True:
                chunk = await asyncio.wait_for(self.reader.read(4096), 300)
                if not chunk:
                    break
                if self.cin is not None:
                    chunk = self.cin.process(chunk)
                buf += chunk
                if len(buf) > 65536:
                    break
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.rstrip(b"\r").decode("latin-1")
                    if line:
                        self.handle(line)
                await self.writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        except Exception:
            log.exception("peerchat client error")
        finally:
            self.quit("Connection closed")
            try:
                self.writer.close()
            except Exception:
                pass

    @staticmethod
    def split(line):
        if " :" in line:
            head, trail = line.split(" :", 1)
            parts = head.split()
            parts.append(trail)
            return parts, True
        if line.startswith(":"):
            return [line[1:]], True
        return line.split(), False

    def handle(self, line):
        log.debug("%s >>> %s", self.nick or self.ip, line)
        parts, _ = self.split(line)
        if not parts:
            return
        cmd = parts[0].upper()
        args = parts[1:]
        fn = getattr(self, "cmd_" + cmd, None)
        if fn is None:
            log.info("peerchat: unhandled %s from %s", cmd, self.nick or self.ip)
            if self.registered:
                self.numeric(421, "Unknown command", target=cmd)
            return
        try:
            fn(args)
        except IndexError:
            self.numeric(461, "Not enough parameters", target=cmd)

    # ---------------------------------------------------------------- connection
    def cmd_CRYPT(self, a):
        gamename = a[2] if len(a) >= 3 else ""
        key = self.hub.game_keys.get(gamename)
        if not key:
            log.warning("peerchat: CRYPT for unknown game %r", gamename)
            self.raw("ERROR :Invalid gamename")
            self.writer.close()
            return
        cc = "".join(random.choice(CHALLENGE_CHARS) for _ in range(16))
        sc = "".join(random.choice(CHALLENGE_CHARS) for _ in range(16))
        self.raw(":%s 705 * %s %s" % (SERVER, cc, sc))          # sent in clear
        self.cin = PeerchatCipher(cc.encode(), key.encode())
        self.cout = PeerchatCipher(sc.encode(), key.encode())
        self.gamename = gamename
        log.info("peerchat: %s CRYPT %s", self.ip, gamename)

    def cmd_USRIP(self, a):
        self.raw(":%s 302  :%s=+%s@%s" % (SERVER, self.nick, self.user, self.ip))

    cmd_USERHOST = cmd_USRIP

    def cmd_USER(self, a):
        self.user = a[0]
        self.realname = a[3] if len(a) > 3 else a[-1]
        self.maybe_register()

    def cmd_NICK(self, a):
        nick = a[0].lstrip(":")
        low = nick.lower()
        other = self.hub.clients.get(low)
        if other is not None and other is not self:
            self.numeric(433, "Nickname is already in use", target=nick)
            return
        if self.nick and self.registered:
            old = self.nick
            self.hub.clients.pop(old.lower(), None)
            self.hub.clients[low] = self
            seen = {self}
            for cn in self.channels:
                ch = self.hub.channel(cn)
                if ch is None:
                    continue
                ch.members.pop(old.lower(), None)
                ch.members[low] = self
                if old.lower() in ch.ops:
                    ch.ops.discard(old.lower())
                    ch.ops.add(low)
                ch.user_keys[low] = ch.user_keys.pop(old.lower(), {})
                for m in ch.members.values():
                    seen.add(m)
            src = "%s!%s@*" % (old, self.user)
            for m in seen:
                m.from_line(src, "NICK", trailing=nick)
            self.nick = nick
            return
        self.nick = nick
        self.hub.clients[low] = self
        self.maybe_register()

    def maybe_register(self):
        if self.registered or not self.nick or not self.user:
            return
        self.registered = True
        self.numeric(1, "Welcome to the Matrix %s" % self.nick)
        self.numeric(2, "Your host is %s, running version 1.0" % SERVER)
        self.numeric(3, "This server was created Fri Oct 19 1979 at 21:50:00 PDT")
        self.numeric(4, "s 1.0 iq biklmnopqustvhe", colon=False)
        self.numeric(375, "- (M) Message of the day - ")
        self.numeric(372, "- Welcome to GameSpy")
        self.numeric(376, "End of MOTD command")
        log.info("peerchat: %s registered as %s (%s)", self.ip, self.nick, self.gamename)

    def cmd_PING(self, a):
        self.from_line(SERVER, "PONG", SERVER, trailing=a[0] if a else "")

    def cmd_PONG(self, a):
        pass

    def cmd_CDKEY(self, a):
        self.numeric(706, "Authenticated", target="1")

    def cmd_QUIT(self, a):
        self.quit(a[0] if a else "Quit")
        try:
            self.writer.close()
        except Exception:
            pass

    def quit(self, reason):
        if not self.nick:
            return
        if self.hub.clients.get(self.nick.lower()) is self:
            del self.hub.clients[self.nick.lower()]
        told = set()
        for cn in list(self.channels):
            ch = self.hub.channel(cn)
            if ch is None:
                continue
            ch.members.pop(self.nick.lower(), None)
            ch.ops.discard(self.nick.lower())
            ch.user_keys.pop(self.nick.lower(), None)
            for m in ch.members.values():
                if m not in told:
                    m.from_line(self.mask(), "QUIT", trailing=reason)
                    told.add(m)
            if not ch.members:
                self.hub.channels.pop(cn, None)
        self.channels.clear()
        log.info("peerchat: %s quit (%s)", self.nick, reason)
        self.nick = ""

    # ---------------------------------------------------------------- channels
    def cmd_JOIN(self, a):
        password = a[1] if len(a) > 1 else ""
        for name in a[0].split(","):
            if not name.startswith("#"):
                self.numeric(476, "Bad channel name", target=name)
                continue
            ch = self.hub.channel(name, create=True)
            low = self.nick.lower()
            if low in ch.members:
                continue
            if ch.password and ch.password != password:
                self.numeric(475, "Cannot join channel (+k)", target=ch.name)
                continue
            if ch.limit and len(ch.members) >= ch.limit:
                self.numeric(471, "Cannot join channel (+l)", target=ch.name)
                continue
            if not ch.members:
                ch.ops.add(low)
            ch.members[low] = self
            self.channels.add(ch.name.lower())
            for m in ch.members.values():
                m.from_line(self.mask(), "JOIN", ch.name)
            self.send_topic(ch)
            self.send_names(ch)
            log.info("peerchat: %s joined %s (%d members)", self.nick, ch.name, len(ch.members))

    def cmd_PART(self, a):
        reason = a[1] if len(a) > 1 else ""
        for name in a[0].split(","):
            ch = self.hub.channel(name)
            if ch is None or self.nick.lower() not in ch.members:
                self.numeric(442, "You're not on that channel", target=name)
                continue
            for m in ch.members.values():
                m.from_line(self.mask(), "PART", ch.name, trailing=reason)
            ch.members.pop(self.nick.lower(), None)
            ch.ops.discard(self.nick.lower())
            ch.user_keys.pop(self.nick.lower(), None)
            self.channels.discard(ch.name.lower())
            if not ch.members:
                self.hub.channels.pop(ch.name.lower(), None)

    def cmd_KICK(self, a):
        ch = self.hub.channel(a[0])
        target = ch.members.get(a[1].lower()) if ch else None
        if ch is None or target is None:
            self.numeric(401, "No such nick/channel", target=a[1] if len(a) > 1 else a[0])
            return
        reason = a[2] if len(a) > 2 else ""
        for m in ch.members.values():
            m.from_line(self.mask(), "KICK", ch.name, target.nick, trailing=reason)
        ch.members.pop(target.nick.lower(), None)
        ch.user_keys.pop(target.nick.lower(), None)
        target.channels.discard(ch.name.lower())

    def send_topic(self, ch):
        if not ch.topic_time:
            self.numeric(331, "No topic set", target=ch.name)
        else:
            self.numeric(332, ch.topic, target=ch.name)
            self.numeric(333, "%s %d" % (ch.topic_by, ch.topic_time), colon=False, target=ch.name)

    def send_names(self, ch):
        names = " ".join(("@" if low in ch.ops else "") + c.nick for low, c in ch.members.items())
        self.numeric(353, names + " ", target="= " + ch.name)
        self.numeric(366, "End of /NAMES list.", target=ch.name)

    def cmd_NAMES(self, a):
        ch = self.hub.channel(a[0])
        if ch is None:
            self.numeric(366, "End of /NAMES list.", target=a[0])
            return
        self.send_names(ch)

    def cmd_TOPIC(self, a):
        ch = self.hub.channel(a[0])
        if ch is None:
            self.numeric(403, "No such channel", target=a[0])
            return
        if len(a) == 1:
            self.send_topic(ch)
            return
        ch.topic, ch.topic_by, ch.topic_time = a[1], self.nick, int(time.time())
        for m in ch.members.values():
            m.from_line(self.mask(), "TOPIC", ch.name, trailing=ch.topic)

    def cmd_MODE(self, a):
        target = a[0]
        if not target.startswith("#"):
            self.numeric(221, "+", colon=False)
            return
        ch = self.hub.channel(target)
        if ch is None:
            self.numeric(403, "No such channel", target=target)
            return
        if len(a) == 1:
            flags = "+" + ch.modes + ("k" if ch.password else "") + ("l" if ch.limit else "")
            extra = (" " + ch.password if ch.password else "") + (" %d" % ch.limit if ch.limit else "")
            self.numeric(324, "%s %s%s" % (ch.name, flags, extra), colon=False)
            self.numeric(329, "%s %d" % (ch.name, ch.created), colon=False)
            return
        modestr, params = a[1], list(a[2:])
        sign = "+"
        for c in modestr:
            if c in "+-":
                sign = c
            elif c == "l":
                if sign == "+" and params:
                    try:
                        ch.limit = int(params.pop(0))
                    except ValueError:
                        pass
                else:
                    ch.limit = 0
            elif c == "k":
                if sign == "+" and params:
                    ch.password = params.pop(0)
                else:
                    if params:
                        params.pop(0)
                    ch.password = ""
            elif c in "ovh":
                if params:
                    who = params.pop(0).lower()
                    if sign == "+":
                        ch.ops.add(who)
                    else:
                        ch.ops.discard(who)
            elif c == "b":
                if params:
                    params.pop(0)
            else:
                if sign == "+" and c not in ch.modes:
                    ch.modes += c
                elif sign == "-":
                    ch.modes = ch.modes.replace(c, "")
        for m in ch.members.values():
            m.from_line(self.mask(), "MODE", *a)

    def cmd_WHO(self, a):
        target = a[0] if a else ""
        if target.startswith("#"):
            ch = self.hub.channel(target)
            if ch:
                for low, c in ch.members.items():
                    self.numeric(352, "%s * %s %s H%s :0 %s" % (
                        c.user, SERVER, c.nick, "@" if low in ch.ops else "", c.realname),
                        colon=False, target=ch.name)
        else:
            c = self.hub.clients.get(target.lower())
            if c:
                self.numeric(352, "%s * %s %s H :0 %s" % (c.user, SERVER, c.nick, c.realname),
                             colon=False, target=c.nick)
        self.numeric(315, "End of /WHO list.", target=target)

    def cmd_WHOIS(self, a):
        c = self.hub.clients.get(a[-1].lower())
        if c is None:
            self.numeric(401, "No such nick/channel", target=a[-1])
            return
        self.numeric(311, "%s * * :%s" % (c.user, c.realname), colon=False, target=c.nick)
        chans = " ".join(self.hub.channels[cn].name for cn in c.channels if cn in self.hub.channels)
        if chans:
            self.numeric(319, chans, target=c.nick)
        self.numeric(318, "End of /WHOIS list.", target=c.nick)

    def cmd_LIST(self, a):
        self.numeric(321, "Channel :Users  Name", colon=False)
        for ch in self.hub.channels.values():
            self.numeric(322, "%s %d :%s" % (ch.name, len(ch.members), ch.topic), colon=False)
        self.numeric(323, "End of /LIST")

    def cmd_LISTLIMIT(self, a):
        self.cmd_LIST(a)

    # ---------------------------------------------------------------- messages
    def _message(self, kind, a):
        text = a[1] if len(a) > 1 else ""
        for target in a[0].split(","):
            if target.startswith("#"):
                ch = self.hub.channel(target)
                if ch is None:
                    self.numeric(401, "No such nick/channel", target=target)
                    continue
                for low, m in ch.members.items():
                    if m is not self:
                        m.from_line(self.mask(), kind, ch.name, trailing=text)
            else:
                c = self.hub.clients.get(target.lower())
                if c is None:
                    self.numeric(401, "No such nick/channel", target=target)
                    continue
                c.from_line(self.mask(), kind, c.nick, trailing=text)

    def cmd_PRIVMSG(self, a):
        self._message("PRIVMSG", a)

    def cmd_NOTICE(self, a):
        self._message("NOTICE", a)

    def cmd_UTM(self, a):
        self._message("UTM", a)

    def cmd_ATM(self, a):
        self._message("ATM", a)

    # ---------------------------------------------------------------- GameSpy keys
    def cmd_SETKEY(self, a):
        self.keys.update(parse_kv(a[-1]))

    def cmd_GETKEY(self, a):
        # GETKEY <nick> <id> 0 :\k1\k2
        c = self.hub.clients.get(a[0].lower())
        keys = kv_keys(a[-1])
        if c is not None:
            self.numeric(700, "%s %s :%s" % (c.nick, a[1], kv_values(c.keys, keys)), colon=False)
        self.numeric(701, "%s %s :End of GETKEY" % (a[0], a[1]), colon=False)

    def cmd_SETCKEY(self, a):
        # SETCKEY <chan> <nick> :\k\v...
        ch = self.hub.channel(a[0])
        if ch is None:
            self.numeric(401, "No such nick/channel", target=a[0])
            return
        who = a[1].lower()
        if who not in ch.members:
            self.numeric(401, "No such nick/channel", target=a[1])
            return
        kv = parse_kv(a[-1])
        ch.user_keys.setdefault(who, {}).update(kv)
        bcast = {k: v for k, v in kv.items() if k.startswith("b_")}
        if bcast:
            nick = ch.members[who].nick
            for m in ch.members.values():
                m.numeric(702, "%s %s BCAST :%s" % (ch.name, nick, kv_string(bcast)),
                          colon=False, name=ch.name)

    def cmd_GETCKEY(self, a):
        # GETCKEY <chan> <nick|*> <id> 0 :\k1\k2
        ch = self.hub.channel(a[0])
        rid = a[2] if len(a) > 2 else "0"
        keys = kv_keys(a[-1])
        if ch is not None:
            if a[1] == "*":
                members = list(ch.members.items())
            else:
                m = ch.members.get(a[1].lower())
                members = [(a[1].lower(), m)] if m else []
            for low, m in members:
                vals = ch.user_keys.get(low, {})
                values = []
                for k in keys:
                    if k == "username":
                        values.append("\\" + m.user)
                    else:
                        values.append("\\" + vals.get(k, ""))
                self.numeric(702, "%s %s :%s" % (m.nick, rid, "".join(values)),
                             colon=False, target=ch.name)
        self.numeric(703, "%s :End of GETCKEY" % rid, colon=False, target=a[0])

    def cmd_SETCHANKEY(self, a):
        ch = self.hub.channel(a[0])
        if ch is None:
            self.numeric(401, "No such nick/channel", target=a[0])
            return
        kv = parse_kv(a[-1])
        ch.keys.update(kv)
        bcast = {k: v for k, v in kv.items() if k.startswith("b_")}
        if bcast:
            for m in ch.members.values():
                m.numeric(704, "%s BCAST :%s" % (ch.name, kv_string(bcast)), colon=False, name=ch.name)

    def cmd_GETCHANKEY(self, a):
        # GETCHANKEY <chan> <id> 0 :\k1\k2
        ch = self.hub.channel(a[0])
        rid = a[1] if len(a) > 1 else "0"
        keys = kv_keys(a[-1])
        vals = ch.keys if ch else {}
        self.numeric(704, "%s %s :%s" % (a[0], rid, kv_values(vals, keys)), colon=False)


async def start(config):
    hub = Hub(config.game_keys)
    srv = await asyncio.start_server(
        lambda r, w: Client(hub, r, w).run(), config.bind, config.peerchat_port)
    log.info("Peerchat listening on %s:%d", config.bind, config.peerchat_port)
    return srv
