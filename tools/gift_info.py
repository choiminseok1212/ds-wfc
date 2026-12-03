"""Describe Gen 4 Mystery Gift (.myg, DLS-wrapped PCD) files: type + Pokemon/item name in Korean.
Usage: python3 gift_info.py <data_dir_with_csvs> <file.myg>...
"""
import csv
import os
import struct
import sys

KO = "3"  # PokeAPI local_language_id for Korean
TYPES = {1: "포켓몬", 2: "포켓몬 알", 3: "도구", 4: "규칙", 5: "씰", 6: "액세서리",
         7: "맨션 장식", 8: "멤버카드", 9: "오박사의 편지", 10: "하늘피리", 11: "포켓치 앱",
         12: "비밀열쇠", 13: "Pokémon Ranger 알", 14: "레드체인", 15: "포켓몬 사진"}
SHUFFLE = ["ABCD", "ABDC", "ACBD", "ACDB", "ADBC", "ADCB", "BACD", "BADC", "BCAD", "BCDA",
           "BDAC", "BDCA", "CABD", "CADB", "CBAD", "CBDA", "CDAB", "CDBA", "DABC", "DACB",
           "DBAC", "DBCA", "DCAB", "DCBA"]


def load_names(data_dir):
    species, items = {}, {}
    with open(os.path.join(data_dir, "species_names.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["local_language_id"] == KO:
                species[int(r["pokemon_species_id"])] = r["name"]
    item_id_by_g4 = {}
    with open(os.path.join(data_dir, "item_game_indices.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["generation_id"] == "4":
                item_id_by_g4[int(r["game_index"])] = int(r["item_id"])
    names = {}
    with open(os.path.join(data_dir, "item_names.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["local_language_id"] == KO:
                names[int(r["item_id"])] = r["name"]
    for g4, iid in item_id_by_g4.items():
        if iid in names:
            items[g4] = names[iid]
    return species, items


def decrypt_pk4(pk):
    pid, _, chk = struct.unpack_from("<IHH", pk, 0)
    words = list(struct.unpack_from("<64H", pk, 8))
    seed = chk
    for i in range(64):
        seed = (seed * 0x41C64E6D + 0x6073) & 0xFFFFFFFF
        words[i] ^= seed >> 16
    data = struct.pack("<64H", *words)
    order = SHUFFLE[((pid & 0x3E000) >> 0xD) % 24]
    blocks = {order[i]: data[i * 32:(i + 1) * 32] for i in range(4)}
    return pid, blocks


def describe(path, species, items):
    b = open(path, "rb").read()
    if len(b) != 936:
        return f"{os.path.basename(path)}: 알 수 없는 형식 ({len(b)} bytes)"
    pgt = b[0x50:0x50 + 0x104]
    gtype = struct.unpack_from("<H", pgt, 0)[0]
    label = TYPES.get(gtype, f"type {gtype}")
    detail = ""
    if gtype in (1, 2):
        pid, blocks = decrypt_pk4(pgt[8:8 + 236])
        sp, item = struct.unpack_from("<HH", blocks["A"], 0)
        detail = species.get(sp, f"#{sp}")
        if item:
            detail += f" (지닌 도구: {items.get(item, item)})"
    elif gtype == 3:
        iid = struct.unpack_from("<H", pgt, 8)[0]
        detail = items.get(iid, f"도구 #{iid}")
    return f"{os.path.basename(path)}: {label} {detail}".rstrip()


def main():
    species, items = load_names(sys.argv[1])
    for p in sys.argv[2:]:
        print(describe(p, species, items))


if __name__ == "__main__":
    main()
