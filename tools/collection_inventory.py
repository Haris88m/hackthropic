#!/usr/bin/env python3
"""Build the complete collection inventory (what umber-finch reads from the machine).

Reads only committed data (data/field-map.tsv, data/asks-observed.json,
data/watchlist-config.json) plus the annotation tables below (which restate
findings from docs/07-field-ids and docs/08-single-letter), and writes:

  data/field-inventory.tsv   158 field IDs -> baseline value, source asks,
                             single-letter consumer, internal name, status
  data/ask-inventory.tsv     146 observed asks -> spec, argument, prefix,
                             the report fields it changes, error fields it clears

Run:  python3 -B tools/collection_inventory.py
"""

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

# 27 IDs that materialise internal field-name strings (docs/07-field-ids/README.md).
INTERNAL_NAME = {
    "cc47b9ac": "host_name",
    "300d5d89": "fonts_id",
    "e1187106": "servers",
    "b0b3de8d": "servers",
    "596cae42": "chrome",
    "5237b699": "kept_id",
    "703e0296": "machine_id",
    "e1367d21": "serial_id",
    "ac03ec89": "volume_id",
    "0738869a": "client,server_core",
    "9717e2b2": "tpm_ek_id",
    "e18e6625": "uefi",
    "71c9a5ba": "board_id",
    "0e5e2770": "rdp",
    "589cae71": "workplace",
    "d4d39952": "tpm_srk_id",
    "1d7b5c00": "absent",
    "b2b07fcd": "domain,nosync,nt5ds",
    "054a4e62": "sqm_id",
    "fa65fe59": "profile_id",
    "31833f7b": "tenant_id",
    "b77bc7b5": "msix,msix_store,squirrel",
    "54c9f9a2": "zoneinfo/",
    "e37e64ab": "OEM",
    "28ffb772": "system_id",
    "f9fca09c": "smbios_id",
    "de6219b6": "user_id",
}

# Single-letter ask -> report fields it feeds (docs/08-single-letter/README.md).
LETTER_FIELDS = {
    "b": ["8e391068"],
    "i": ["0f8c09dc", "2a73b002"],
    "j": ["a41716b4"],
    "m": ["275f79c4", "47bb2f76", "b1f9b890"],
    "n": ["22972ea1"],
    "o": ["2d647c9f"],
    "r": ["7b00de5c"],
    "s": ["ac03ec89"],
    "u": ["de6219b6"],
    "y": ["0f62b19b"],
    "M": ["d0c98dcf"],
    "P": ["fa8592e5"],
}
LETTER_OF = {fid: ltr for ltr, fids in LETTER_FIELDS.items() for fid in fids}


def main():
    asks = json.loads((DATA / "asks-observed.json").read_text())
    fields = list(csv.DictReader((DATA / "field-map.tsv").open(), delimiter="\t"))

    def fmt_ask(i):
        spec, arg = asks[i]
        return f"{i}:{spec}" + (f" [{arg}]" if arg not in ("", None) else "")

    # --- field inventory -----------------------------------------------------
    rows = []
    for r in fields:
        fid = r["field_id"]
        idxs = [int(x) for x in r["ask_indices"].replace(",", " ").split()]
        src_asks = "; ".join(fmt_ask(i) for i in idxs)
        status = []
        if idxs:
            status.append("ask")
        if fid in LETTER_OF:
            status.append("letter")
        if fid in INTERNAL_NAME:
            status.append("internal_name")
        if not status:
            status.append("unknown")
        rows.append(
            {
                "field_id": fid,
                "in_baseline_v": r["in_baseline_v"],
                "baseline_value": r["baseline_value"],
                "ask_indices": r["ask_indices"],
                "source_asks": src_asks,
                "letter": LETTER_OF.get(fid, ""),
                "internal_name": INTERNAL_NAME.get(fid, ""),
                "status": "+".join(status),
            }
        )
    with (DATA / "field-inventory.tsv").open("w", newline="") as f:
        w = csv.DictWriter(
            f, fieldnames=list(rows[0]), delimiter="\t", lineterminator="\n"
        )
        w.writeheader()
        w.writerows(rows)

    # --- ask inventory -------------------------------------------------------
    mapping = json.loads((DATA / "map" / "mapping.json").read_text())["mapping"]
    assert len(mapping) == len(asks)
    arows = []
    for m in mapping:
        spec, arg = m["ask"], m.get("ask_arg", "")
        deps = [d["field"] for d in m.get("dependent_fields", [])]
        cleared = m.get("error_change", {}).get("cleared", [])
        arows.append(
            {
                "ask_index": m["ask_index"],
                "prefix": spec.split("|")[0] if "|" in spec else spec[:1],
                "spec": spec,
                "arg": arg,
                "dependent_fields": " ".join(deps),
                "n_dependent": len(deps),
                "error_cleared": " ".join(cleared),
                "n_error_cleared": len(cleared),
            }
        )
    with (DATA / "ask-inventory.tsv").open("w", newline="") as f:
        w = csv.DictWriter(
            f, fieldnames=list(arows[0]), delimiter="\t", lineterminator="\n"
        )
        w.writeheader()
        w.writerows(arows)

    print(f"wrote data/field-inventory.tsv ({len(rows)} rows)")
    print(f"wrote data/ask-inventory.tsv ({len(arows)} rows)")
    by_status = {}
    for r in rows:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1
    print(
        "field status counts:", dict(sorted(by_status.items(), key=lambda kv: -kv[1]))
    )


if __name__ == "__main__":
    main()
