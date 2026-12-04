"""Check that generated item .myg files parse back to the right item.

Run: python tools/giftgen_test.py   (from the repo root)
"""
import importlib.util
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pokegateway import giftgen  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("gi", os.path.join(ROOT, "tools", "gift_info.py"))
gi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gi)

species, items = gi.load_names(os.path.join(ROOT, "tools", "data"))
tmp = tempfile.mkdtemp()

for item_id, want in [(1, "마스터볼"), (2, "하이퍼볼"), (4, "몬스터볼")]:
    data = giftgen.make_item(item_id)
    assert len(data) == 936, "wrong size"
    assert data[0x50] == giftgen.TYPE_ITEM, "type not item"
    assert struct.unpack_from("<H", data, 0x58)[0] == item_id, "item id wrong"
    cid = struct.unpack_from("<H", data, 0x4C)[0]
    assert cid == struct.unpack_from("<H", data, 0x1A0)[0] == giftgen.card_id_for(item_id)
    path = os.path.join(tmp, "g%d.myg" % item_id)
    open(path, "wb").write(data)
    desc = gi.describe(path, species, items)
    assert "도구" in desc and want in desc, "describe mismatch: " + desc
    print("item %d -> %s (card_id=%d)" % (item_id, desc.split(": ", 1)[1], cid))

print("\nGIFTGEN TEST PASSED")
