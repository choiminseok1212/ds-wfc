"""Web admin panel (/admin).

A small, token-gated control panel served on the normal HTTP port so it can
be reached from a phone browser:

  * server status - version, who's online, matchmaking/relay activity, DB counts
  * Mystery Gift - choose which gift each game hands out (or date-rotation / off)
  * players - ban / unban

Security: the panel is disabled unless ``admin_token`` is set in config.ini.
Login posts the token once; a signed HttpOnly cookie carries the session after
that. The token is compared in constant time. Note the browser talks plain
HTTP here (the server's 443 is SSLv3/RC4 for the DS, unusable by browsers), so
treat the token as a secret and prefer a trusted network; put it behind a real
TLS front (e.g. a tunnel) if it needs to live on the open internet.
"""

import hashlib
import hmac
import html
import importlib.util
import logging
import os

from . import __version__, giftgen
from .http_server import Response

log = logging.getLogger("admin")

COOKIE = "pgadmin"
DATE = "__date__"       # form value: hand out by DS-date rotation
NONE = "__none__"       # form value: distribute nothing

# Folders these apply to (Gen 4 games share the DP-style item gift format).
GEN4_PREFIXES = ("ADA", "APA", "CPU", "IPG", "IPK")
# Curated, verified-safe custom items (Gen-4 game index). Grow this list as
# each item is confirmed to redeem correctly on hardware.
STARTER_ITEM_IDS = [1, 2, 3, 4, 5, 6]   # Poke Balls (Master .. Net)


def _page(title, body, headers=None):
    h = {"Content-Type": "text/html; charset=utf-8"}
    if headers:
        h.update(headers)
    doc = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title>
<style>
body{font-family:system-ui,sans-serif;max-width:820px;margin:1.5em auto;padding:0 14px;color:#1a1a1a}
h1{font-size:1.4em}h2{margin-top:1.6em;border-bottom:2px solid #eee;padding-bottom:4px}
h3{margin:1.1em 0 .3em}
table{border-collapse:collapse;width:100%%;font-size:14px}
td,th{border-bottom:1px solid #ddd;padding:6px 4px;text-align:left}
tr.cur{background:#e8f5e9}
button{padding:5px 10px;border:1px solid #bbb;border-radius:6px;background:#fafafa;cursor:pointer;font-size:13px}
button.p{background:#1976d2;color:#fff;border-color:#1976d2}
button.d{background:#fff;color:#c62828;border-color:#e0a0a0}
form{display:inline;margin:0}
ul.kv{list-style:none;padding:0}ul.kv li{padding:3px 0}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;background:#eee;font-size:12px}
.on{background:#c8e6c9}.off{background:#ffcdd2}
.top{display:flex;justify-content:space-between;align-items:center}
code{background:#f3f3f3;padding:1px 4px;border-radius:4px}
</style></head><body>%s</body></html>""" % (html.escape(title), body)
    return Response(200, doc.encode("utf-8"), h)


class Admin:
    def __init__(self, config, db, state, dls1):
        self.config = config
        self.db = db
        self.state = state
        self.dls1 = dls1
        self.token = (getattr(config, "admin_token", "") or "").strip()
        self._gi = None                 # gift_info module, loaded lazily
        self._gi_data = ({}, {})        # (species, items) name maps
        self._gi_loaded = False

    # ------------------------------------------------------------------ auth
    def _sig(self):
        return hmac.new(self.token.encode(), b"pokegateway-admin",
                        hashlib.sha256).hexdigest()

    def _authed(self, req):
        if not self.token:
            return False
        want = self._sig()
        for part in req.headers.get("cookie", "").split(";"):
            part = part.strip()
            if part.startswith(COOKIE + "="):
                return hmac.compare_digest(part[len(COOKIE) + 1:], want)
        return False

    def handle(self, req):
        if not self.token:
            return Response(404, b"Not found")
        path = req.path
        if path == "/admin/login" and req.method == "POST":
            return self._login(req)
        if path == "/admin/logout":
            return _page("logout", "<p>Logged out. <a href='/admin'>Back</a></p>",
                         {"Set-Cookie": "%s=; Path=/admin; Max-Age=0" % COOKIE})
        if not self._authed(req):
            return self._login_page()
        if path == "/admin/gift" and req.method == "POST":
            self._set_gift(req)
            return self._dashboard()
        if path == "/admin/item" and req.method == "POST":
            self._make_item(req)
            return self._dashboard()
        if path == "/admin/ban" and req.method == "POST":
            self._ban(req)
            return self._dashboard()
        return self._dashboard()

    def _login(self, req):
        given = req.form().get("token", "")
        if self.token and hmac.compare_digest(given, self.token):
            log.info("admin login OK from %s", req.client_ip)
            resp = self._dashboard()
            resp.headers["Set-Cookie"] = (
                "%s=%s; HttpOnly; Path=/admin; Max-Age=86400; SameSite=Lax"
                % (COOKIE, self._sig()))
            return resp
        log.warning("admin login FAILED from %s", req.client_ip)
        return self._login_page(error=True)

    def _login_page(self, error=False):
        msg = "<p style='color:#c62828'>Wrong token.</p>" if error else ""
        return _page("admin login", """<h1>PokeGateway admin</h1>%s
<form method="post" action="/admin/login">
<p><input name="token" type="password" placeholder="admin token" autofocus
   style="padding:8px;width:220px;border:1px solid #bbb;border-radius:6px"></p>
<p><button class="p" type="submit">Log in</button></p></form>""" % msg)

    # -------------------------------------------------------------- gift mgmt
    def _load_gift_info(self):
        if self._gi_loaded:
            return
        self._gi_loaded = True
        try:
            root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            spec = importlib.util.spec_from_file_location(
                "gift_info", os.path.join(root, "tools", "gift_info.py"))
            gi = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(gi)
            self._gi = gi
            self._gi_data = gi.load_names(os.path.join(root, "tools", "data"))
        except Exception as exc:                        # pragma: no cover
            log.info("gift descriptions unavailable: %s", exc)
            self._gi = None

    def _describe(self, game, fname):
        self._load_gift_info()
        if self._gi is None:
            return fname
        try:
            species, items = self._gi_data
            return self._gi.describe(os.path.join(self.dls1.root, game, fname),
                                     species, items)
        except Exception:
            return fname

    def _games(self):
        root = self.dls1.root
        if not os.path.isdir(root):
            return []
        return sorted(d for d in os.listdir(root)
                      if os.path.isdir(os.path.join(root, d)) and not d.startswith("_"))

    def _gifts(self, game):
        path = os.path.join(self.dls1.root, game)
        return sorted(f for f in os.listdir(path)
                      if not f.startswith(("_", ".")) and os.path.isfile(os.path.join(path, f)))

    def _current(self, game):
        cur = os.path.join(self.dls1.root, game, "_current.txt")
        if os.path.isfile(cur):
            with open(cur, "r", encoding="latin-1") as fh:
                return fh.read().strip()
        return None     # None -> date rotation

    def _set_gift(self, req):
        f = req.form()
        game = os.path.basename(f.get("game", ""))
        gift = f.get("gift", "")
        if not game or game not in self._games():
            log.warning("admin gift: bad game %r", game)
            return
        cur = os.path.join(self.dls1.root, game, "_current.txt")
        if gift == DATE:
            if os.path.isfile(cur):
                os.remove(cur)
            log.info("admin: %s -> date rotation", game)
        elif gift == NONE:
            with open(cur, "w", encoding="latin-1") as fh:
                fh.write("none")
            log.info("admin: %s -> OFF", game)
        elif gift in self._gifts(game):
            with open(cur, "w", encoding="latin-1") as fh:
                fh.write(gift)
            log.info("admin: %s -> %s", game, gift)
        else:
            log.warning("admin gift: unknown file %r for %s", gift, game)

    def _item_name(self, item_id):
        self._load_gift_info()
        items = self._gi_data[1] if self._gi_data else {}
        return items.get(item_id, "아이템 #%d" % item_id)

    def _make_item(self, req):
        f = req.form()
        game = os.path.basename(f.get("game", ""))
        try:
            item_id = int(f.get("item", ""))
        except ValueError:
            return
        if game not in self._games() or game[:3] not in GEN4_PREFIXES:
            log.warning("admin item: bad game %r", game)
            return
        if item_id not in STARTER_ITEM_IDS:
            log.warning("admin item: item %r not in allowed list", item_id)
            return
        fname = "custom_%d.myg" % item_id
        folder = os.path.join(self.dls1.root, game)
        try:
            data = giftgen.make_item(item_id)
            with open(os.path.join(folder, fname), "wb") as fh:
                fh.write(data)
            with open(os.path.join(folder, "_current.txt"), "w", encoding="latin-1") as fh:
                fh.write(fname)
            log.info("admin: generated+distributing %s (%s) for %s",
                     fname, self._item_name(item_id), game)
        except Exception as exc:
            log.warning("admin item: generate failed: %s", exc)

    def _item_form(self, game):
        opts = "".join("<option value='%d'>%s</option>" % (i, html.escape(self._item_name(i)))
                       for i in STARTER_ITEM_IDS)
        return ("""<form method="post" action="/admin/item" style="margin-top:8px">
<input type="hidden" name="game" value="%s">
<label>커스텀 아이템 (실험적): <select name="item">%s</select></label>
<button class="p" type="submit">생성·배포</button></form>
<p style="font-size:12px;color:#777">선택한 아이템이 담긴 소포를 즉석에서 만들어 바로 배포해.
앨범에 보이는 제목은 아직 템플릿(하늘피리)이지만 실제로 받는 건 선택한 아이템이야.</p>"""
                % (html.escape(game), opts))

    # --------------------------------------------------------------- players
    def _ban(self, req):
        f = req.form()
        try:
            pid = int(f.get("profileid", ""))
        except ValueError:
            return
        banned = f.get("action") == "ban"
        if self.db.get_profile(pid):
            self.db.set_banned(pid, banned)
            log.info("admin: profile %d %s", pid, "banned" if banned else "unbanned")

    # ------------------------------------------------------------- rendering
    @staticmethod
    def _gift_row(game, label, value, is_current):
        return ("<tr%s><td>%s</td><td><code>%s</code></td><td>"
                "<form method='post' action='/admin/gift'>"
                "<input type='hidden' name='game' value='%s'>"
                "<input type='hidden' name='gift' value='%s'>"
                "<button class='p' type='submit'>적용</button></form></td></tr>"
                % (" class='cur'" if is_current else "", label,
                   html.escape(value if value not in (DATE, NONE) else "-"),
                   html.escape(game), html.escape(value)))

    def _dashboard(self):
        c = self.db.counts()
        gpcm = self.state.get("gpcm")
        registry = self.state.get("registry")
        natneg = self.state.get("natneg")
        online_ids = set(gpcm.sessions) if gpcm else set()
        hosting = len([s for s in registry.sessions.values() if s.registered]) if registry else 0
        relays = 0
        if natneg is not None and getattr(natneg, "relay", None):
            relays = len([p for p in natneg.relay.ports if p.cookie is not None])

        status = ("""<div class="top"><h1>PokeGateway admin</h1>
<a href="/admin/logout"><button>Log out</button></a></div>
<ul class="kv">
<li>Version <code>%s</code> &middot; relay sessions active: <b>%d</b></li>
<li>Online now: <b>%d</b> &middot; hosting (matchmaking): <b>%d</b></li>
<li>Profiles: %d &middot; GTS listed: G4 %d / G5 %d &middot; trades: %d</li>
</ul>""" % (__version__, relays, len(online_ids), hosting,
            c["users"], c["gts4"], c["gts5"], c["trades"]))

        gift_html = "<h2>이상한 소포 (Mystery Gift)</h2>"
        games = self._games()
        if not games:
            gift_html += "<p>No gift folders under <code>dlc/</code>.</p>"
        for game in games:
            cur = self._current(game)
            mode = ("배포 중지 (off)" if cur == "none"
                    else "DS 날짜 순환" if cur is None else cur)
            gift_html += "<h3>%s <span class='badge'>현재: %s</span></h3>" % (
                html.escape(game), html.escape(mode))
            gift_html += "<table><tr><th>소포</th><th>파일</th><th></th></tr>"
            gift_html += self._gift_row(game, "🔁 DS 날짜 순환", DATE, cur is None)
            gift_html += self._gift_row(game, "⛔ 배포 중지", NONE, cur == "none")
            for fname in self._gifts(game):
                desc = html.escape(self._describe(game, fname))
                gift_html += self._gift_row(game, desc, fname, cur == fname)
            gift_html += "</table>"
            if game[:3] in GEN4_PREFIXES:
                gift_html += self._item_form(game)

        players = self.db.list_users()
        prows = ""
        for u in players:
            pid = u["profileid"]
            name = html.escape(u.get("ingamesn") or u.get("uniquenick") or "")
            game = html.escape(u.get("gameid") or "")
            on = "<span class='badge on'>online</span>" if pid in online_ids else ""
            if u.get("banned"):
                badge = "<span class='badge off'>banned</span>"
                act = "unban"
                cls = ""
            else:
                badge = ""
                act = "ban"
                cls = "d"
            action = ("<form method='post' action='/admin/ban'>"
                      "<input type='hidden' name='profileid' value='%d'>"
                      "<input type='hidden' name='action' value='%s'>"
                      "<button class='%s' type='submit'>%s</button></form>"
                      % (pid, act, cls, act))
            prows += "<tr><td>#%d</td><td>%s</td><td>%s</td><td>%s %s</td><td>%s</td></tr>" % (
                pid, name, game, on, badge, action)
        players_html = ("<h2>Players</h2><table>"
                        "<tr><th>ID</th><th>Name</th><th>Game</th><th>Status</th><th></th></tr>"
                        "%s</table>" % (prows or "<tr><td colspan='5'>No players yet.</td></tr>"))

        return _page("PokeGateway admin", status + gift_html + players_html)
