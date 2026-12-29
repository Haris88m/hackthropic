#!/usr/bin/env python3
"""Per-ask dependency mapping for umber-finch 20.3155.1 wasm VM.

For each runtime `ask` invocation index i, re-run the offline harness with a
distinct sentinel value returned for that ask only, then diff the decrypted
report JSON against the baseline run. Fields whose value or error state
changes are causally dependent on ask i.
"""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "map")
os.makedirs(OUT, exist_ok=True)
TAIL = "".join(
    l.strip() for l in open(os.path.join(HERE, "field-ids.txt")) if l.strip()
)


def run(mutate=None, tag="base"):
    env = dict(
        os.environ,
        TAIL=TAIL,
        ASK_MODE="auto",
        CHALLENGE="testchal",
        REPORT_PATH=os.path.join(OUT, tag + ".json"),
    )
    if mutate is not None:
        env["MUTATE"] = str(mutate)
    p = subprocess.run(
        ["node", os.path.join(HERE, "harness.mjs"), "run"],
        cwd=HERE,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    raw = open(os.path.join(OUT, tag + ".json"), "rb").read()
    try:
        return json.loads(raw.decode("utf-8", "replace").replace("undefined", "null"))
    except Exception as e:
        return {"v": {}, "e": [], "_err": str(e)}


def ask_list():
    subprocess.run(
        ["node", os.path.join(HERE, "harness.mjs"), "run"],
        cwd=HERE,
        env=dict(os.environ, TAIL=TAIL, ASK_MODE="auto", CHALLENGE="testchal"),
        capture_output=True,
        timeout=60,
    )
    return json.load(open(os.path.join(HERE, "asks-observed.json")))


def main():
    asks = ask_list()
    base = run(None, "base")
    print(f"asks={len(asks)} base v={len(base['v'])} e={len(base['e'])}", flush=True)

    def one(i):
        r = run(i, f"ask{i}")
        diffs = []
        bv, rv = base["v"], r["v"]
        for k in sorted(set(bv) | set(rv)):
            if bv.get(k, "<absent>") != rv.get(k, "<absent>"):
                diffs.append(
                    {
                        "field": k,
                        "base": bv.get(k, "<absent>"),
                        "mut": rv.get(k, "<absent>"),
                    }
                )
        be, re_ = set(base["e"]), set(r["e"])
        err_change = {"cleared": sorted(be - re_), "added": sorted(re_ - be)}
        return i, diffs, err_change

    mapping = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        for i, diffs, err_change in ex.map(one, range(len(asks))):
            mapping.append(
                {
                    "ask_index": i,
                    "ask": asks[i][0],
                    "ask_arg": asks[i][1],
                    "dependent_fields": diffs,
                    "error_change": err_change,
                }
            )
            if i % 10 == 0:
                print(f"  {i}/{len(asks)}", flush=True)

    json.dump(
        {
            "baseline_v": len(base["v"]),
            "baseline_e": len(base["e"]),
            "asks": len(asks),
            "mapping": mapping,
        },
        open(os.path.join(OUT, "mapping.json"), "w"),
        indent=1,
    )

    # invert: field -> asks it depends on
    fields = {}
    for m in mapping:
        for d in m["dependent_fields"]:
            fields.setdefault(d["field"], []).append(m["ask_index"])
        for f_ in m["error_change"]["cleared"] + m["error_change"]["added"]:
            fields.setdefault(f_, [])
            if m["ask_index"] not in fields[f_]:
                fields[f_].append(m["ask_index"])
    inv = {k: sorted(set(v)) for k, v in fields.items()}
    json.dump(inv, open(os.path.join(OUT, "field_to_asks.json"), "w"), indent=1)
    print("dependent fields:", len(inv), "of asks:", len(asks))
    unmapped = [i for i, m in enumerate(mapping) if not m["dependent_fields"]]
    print("asks with no field mutation:", len(unmapped))


if __name__ == "__main__":
    main()
