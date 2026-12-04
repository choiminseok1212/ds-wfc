"""Generate Gen 4 Wi-Fi Mystery Gift (.myg) files for arbitrary items.

A Gen 4 Wi-Fi gift is a 936-byte DLS-wrapped PCD. The gift itself is a PGT at
file offset 0x50: byte 0x50 is the gift type (3 = bag item) and a little-endian
u16 at 0x58 is the item's Gen-4 game index. The wondercard number ("card id")
is stored at 0x4C and echoed in the card metadata at 0x1A0; the game uses it to
remember which cards a save has already received, so each distinct gift needs
its own id. Gen 4 cards carry no signature, so a hand-built card is accepted.

We start from a known-good single-item template (the Azure Flute card, whose
PGT is empty apart from the type byte) and overwrite only the gift type, item
index and card id. The displayed card title stays the template's until we also
re-encode the on-card text, so the album entry is cosmetic for now while the
item delivered is correct.
"""

import os
import struct

TEMPLATE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tools", "data", "item_template.myg")

PGT_OFF = 0x50          # start of the PGT (gift) inside the file
PGT_END = 0x154         # PGT is 0x104 bytes
TYPE_OFF = 0x50         # gift type byte
ITEM_OFF = 0x58         # u16 item game-index
CARD_ID_OFFSETS = (0x4C, 0x1A0)   # wondercard number, kept in sync in both places

TYPE_ITEM = 3
CARD_ID_BASE = 220      # custom cards start above the real distributions (max 207)


def card_id_for(item_id: int) -> int:
    return CARD_ID_BASE + item_id


def make_item(item_id: int, card_id: int = None, template: bytes = None) -> bytes:
    """Return a 936-byte .myg that hands out item ``item_id`` (Gen-4 index)."""
    if card_id is None:
        card_id = card_id_for(item_id)
    if template is None:
        with open(TEMPLATE, "rb") as fh:
            template = fh.read()
    if len(template) != 936:
        raise ValueError("template must be 936 bytes, got %d" % len(template))

    b = bytearray(template)
    # Rewrite the PGT as a plain item gift.
    b[PGT_OFF:PGT_END] = b"\x00" * (PGT_END - PGT_OFF)
    b[TYPE_OFF] = TYPE_ITEM
    struct.pack_into("<H", b, ITEM_OFF, item_id & 0xFFFF)
    # Give it its own card number everywhere the template stored one.
    for off in CARD_ID_OFFSETS:
        struct.pack_into("<H", b, off, card_id & 0xFFFF)
    return bytes(b)
