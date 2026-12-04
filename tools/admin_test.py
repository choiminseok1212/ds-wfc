"""Local check of the /admin panel: auth gating, cookie, gift control, render.

Run: python tools/admin_test.py   (from the repo root)
"""
import asyncio
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pokegateway.app import WebApp          # noqa: E402
from pokegateway.config import Config       # noqa: E402
from pokegateway.db import Database         # noqa: E402
from pokegateway.http_server import Request  # noqa: E402

TOKEN = "s3cr3t-admin-token-123456"


def req(method, path, body=b"", cookie=""):
    headers = {"host": "129.0.0.1"}
    if cookie:
        headers["cookie"] = cookie
    return Request(method, path, {}, headers, body, "203.0.113.9")


def cookie_from(resp):
    sc = resp.headers.get("Set-Cookie", "")
    return sc.split(";")[0] if sc else ""


async def main():
    tmp = tempfile.mkdtemp()
    try:
        # temp dlc with one fake game folder + two fake gift files
        dlc = os.path.join(tmp, "dlc", "TESTG")
        os.makedirs(dlc)
        open(os.path.join(dlc, "gift_a.myg"), "wb").write(b"\x00" * 936)
        open(os.path.join(dlc, "gift_b.myg"), "wb").write(b"\x11" * 936)

        cfg = Config()
        cfg.admin_token = TOKEN
        cfg.dls1_dir = os.path.join(tmp, "dlc")
        db = Database(os.path.join(tmp, "t.db"))
        app = WebApp(cfg, db, {})       # empty state: gpcm/registry/natneg absent

        # 1. no cookie -> login page, not the dashboard
        r = await app(req("GET", "/admin"))
        assert r.status == 200 and b"admin token" in r.body and b"Players" not in r.body, "should gate"
        print("gate without cookie: OK")

        # 2. wrong token -> still login page, no cookie
        r = await app(req("POST", "/admin/login", b"token=nope"))
        assert b"Wrong token" in r.body and "Set-Cookie" not in r.headers, "wrong token must fail"
        print("wrong token rejected: OK")

        # 3. right token -> dashboard + Set-Cookie
        r = await app(req("POST", "/admin/login", b"token=" + TOKEN.encode()))
        assert b"PokeGateway admin" in r.body and b"TESTG" in r.body, "dashboard expected"
        ck = cookie_from(r)
        assert ck.startswith("pgadmin="), "login must set cookie"
        print("login + cookie: OK")

        # 4. cookie alone reaches the dashboard
        r = await app(req("GET", "/admin", cookie=ck))
        assert b"Mystery Gift" in r.body and b"gift_a.myg" in r.body, "gifts listed"
        print("authed dashboard: OK")

        # 5. a forged cookie is rejected
        r = await app(req("GET", "/admin", cookie="pgadmin=deadbeef"))
        assert b"admin token" in r.body, "forged cookie must fail"
        print("forged cookie rejected: OK")

        cur = os.path.join(dlc, "_current.txt")

        # 6. set a specific gift
        r = await app(req("POST", "/admin/gift",
                          b"game=TESTG&gift=gift_b.myg", cookie=ck))
        assert open(cur).read().strip() == "gift_b.myg", "gift not set"
        print("set gift: OK")

        # 7. turn off
        await app(req("POST", "/admin/gift", b"game=TESTG&gift=__none__", cookie=ck))
        assert open(cur).read().strip() == "none", "off not set"
        print("set OFF: OK")

        # 8. back to date rotation removes the file
        await app(req("POST", "/admin/gift", b"game=TESTG&gift=__date__", cookie=ck))
        assert not os.path.exists(cur), "date rotation should remove _current.txt"
        print("date rotation: OK")

        # 9. path-traversal / bogus inputs are ignored (no file written, no crash)
        await app(req("POST", "/admin/gift", b"game=../../etc&gift=passwd", cookie=ck))
        await app(req("POST", "/admin/gift", b"game=TESTG&gift=../../x", cookie=ck))
        assert not os.path.exists(cur), "bad input must not write"
        print("bad input rejected: OK")

        # 10. panel disabled when no token
        cfg2 = Config(); cfg2.dls1_dir = cfg.dls1_dir
        app2 = WebApp(cfg2, db, {})
        r = await app2(req("GET", "/admin"))
        assert r.status == 404, "no token -> panel disabled"
        print("disabled without token: OK")

        print("\nADMIN PANEL TEST PASSED")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
