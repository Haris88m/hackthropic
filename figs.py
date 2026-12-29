"""Generate all figures (PNG) for the umber-finch report folder. Uses only local data."""

import ast
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle

C_MAIN = "#1f4e79"
C_SEC = "#2a7f9e"
C_ACC = "#c1663a"
C_OK = "#2e7d4f"
C_WARN = "#b8860b"
C_MUTE = "#7a8691"
C_BG = "#f6f8fa"

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.edgecolor": "#c8d0d8",
        "axes.linewidth": 0.8,
        "figure.facecolor": "white",
        "savefig.facecolor": "white",
    }
)


def box(ax, x, y, w, h, title, body="", fc="#eaf2f8", ec=C_MAIN, fs_t=10.5, fs_b=8.6):
    ax.add_patch(
        FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.6,rounding_size=1.2",
            fc=fc,
            ec=ec,
            lw=1.3,
        )
    )
    if body:
        ax.text(
            x + w / 2,
            y + h * 0.70,
            title,
            ha="center",
            va="center",
            fontsize=fs_t,
            fontweight="bold",
            color="#16324f",
        )
        ax.text(
            x + w / 2,
            y + h * 0.30,
            body,
            ha="center",
            va="center",
            fontsize=fs_b,
            color="#22313f",
        )
    else:
        ax.text(
            x + w / 2,
            y + h / 2,
            title,
            ha="center",
            va="center",
            fontsize=fs_t,
            fontweight="bold",
            color="#16324f",
        )


def arrow(
    ax,
    x1,
    y1,
    x2,
    y2,
    label="",
    color=C_MAIN,
    style="-|>",
    ls="-",
    lx=None,
    ly=None,
    fs=8.6,
):
    ax.add_patch(
        FancyArrowPatch(
            (x1, y1),
            (x2, y2),
            arrowstyle=style,
            mutation_scale=14,
            color=color,
            lw=1.4,
            linestyle=ls,
            shrinkA=2,
            shrinkB=2,
        )
    )
    if label:
        ax.text(
            lx if lx is not None else (x1 + x2) / 2,
            ly if ly is not None else (y1 + y2) / 2,
            label,
            ha="center",
            va="center",
            fontsize=fs,
            color=color,
            bbox=dict(boxstyle="square,pad=0.15", fc="white", ec="none", alpha=0.9),
        )


def fig01_pipeline(H):
    fig, ax = plt.subplots(figsize=(14, 4.2))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 34)
    ax.axis("off")
    ax.text(
        50,
        31.5,
        "Research & decode pipeline (every stage reproducible offline)",
        ha="center",
        fontsize=13,
        fontweight="bold",
        color="#16324f",
    )
    stages = [
        ("1. Payload", "umber-finch.bin\n255,597 B (4 blocks)\nAES-256-GCM"),
        ("2. Container", "grant[0:32] key\n1 block authenticates\n62,530 B plaintext"),
        ("3. Split", "u32be H + descriptor\n+ 61,712 B wasm\nsha256 1efe5bdf..."),
        (
            "4. Offline VM",
            "Node re-host of host ABI\nsynthetic P-256 grant\n146 native asks",
        ),
        (
            "5. Memory &\ncrypto",
            "2,031,616 B linear memory\n3,755-char report JSON\n8,291 B blob + tag",
        ),
        ("6. Decode", "decode_all.py\nstrings + +8 layer\nask legend + field map"),
    ]
    w = 14.0
    for i, (t, b) in enumerate(stages):
        x = 1.5 + i * 16.2
        box(ax, x, 13, w, 14, t, b)
        if i < len(stages) - 1:
            arrow(ax, x + w + 0.3, 20, x + 16.2 - 0.3, 20)
    box(
        ax,
        1.5,
        2.2,
        95,
        7.2,
        "Artifacts per stage: container.plain.bin · descriptor.json · program.wasm · asks-observed.json · "
        "mem-after-run.bin · crypto.json (padKey/tag inputs) · strings-classified.tsv · shift8-decoded.tsv · field-map.tsv",
        fc=C_BG,
        ec=C_MUTE,
        fs_t=8.8,
    )
    fig.tight_layout()
    fig.savefig(H / "figures" / "01-pipeline.png", dpi=150)
    plt.close(fig)


def fig02_architecture(H):
    fig, ax = plt.subplots(figsize=(14, 7.6))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 76)
    ax.axis("off")
    ax.text(
        50,
        73.5,
        "What umber-finch actually is: a Wasm interpreter running an obfuscated JavaScript-compiled program",
        ha="center",
        fontsize=12.5,
        fontweight="bold",
        color="#16324f",
    )
    # row 1 (Electron wrapper)
    box(
        ax,
        2,
        58,
        22,
        11,
        "Server (1p only)",
        "/v1/device_check_token\nreturns g (grant), k (next),\nc (challenge), v (fields)",
        fc="#fdf3e7",
        ec=C_ACC,
    )
    box(
        ax,
        28,
        58,
        22,
        11,
        "Wrapper + worker",
        "chunks + heavyWorkWorker\nkey = grant[0:32] (AES-GCM)\nmarker = grant[32] or next[0]",
        fc="#fdf3e7",
        ec=C_ACC,
    )
    box(
        ax,
        54,
        58,
        21,
        11,
        "Container",
        "u32be(L) || nonce12 ||\nct || tag16  (3-4 blocks)\nonly 1 block opens",
        fc=C_BG,
        ec=C_MUTE,
    )
    box(
        ax,
        79,
        58,
        19,
        11,
        "Descriptor + Wasm",
        "{c: opcodes/types,\nn: imports/exports}\nwasm 61,712 B",
        fc="#e8f5ee",
        ec=C_OK,
    )
    for x1, x2 in ((24, 28), (50, 54), (75, 79)):
        arrow(ax, x1, 63.5, x2, 63.5)
    # middle: VM
    box(
        ax,
        20,
        27,
        60,
        25,
        "umber-finch Wasm VM  (interpreter of custom bytecode)",
        "unpack() loops until nonzero -> enter(I, 0) returns entry function\n"
        "6 program inputs: (1) field-id list from grant[98:]  (2) challenge  (3) marker\n"
        "(4) peer pubkey (65 B P-256 or 1,216 B X-Wing)  (5) host env  (6) app env\n"
        "VM never touches Node/fs/network directly; all side effects via host bridge",
        fc="#eaf2f8",
        ec=C_MAIN,
        fs_t=12,
        fs_b=9.2,
    )
    arrow(ax, 88, 58, 70, 52.2, "instantiate + run", lx=84, ly=54.6)
    # host functions row
    box(
        ax,
        2,
        9,
        14,
        13,
        "host env",
        "agree(epk65)\npad(k,iv,n)\nrandom(n)\nwrap (0 calls)",
        fc="#eef7f0",
        ec=C_OK,
    )
    box(
        ax,
        18,
        9,
        22,
        13,
        "app env",
        "system=4, pid\nversions, given, notice\nask(x, y) -> umberFinchAsk\n15 s hard deadline",
        fc="#eef7f0",
        ec=C_OK,
    )
    box(
        ax,
        43,
        9,
        26,
        13,
        "Native addon (stubbed here)",
        "Windows: Win32/Registry/TPM/NTAPI\nmacOS: IOKit/sysctl/ObjC/Security\n(not exercised: app.system=4)\nLinux: /proc, file reads",
        fc="#fff6e5",
        ec=C_WARN,
    )
    box(
        ax,
        73,
        9,
        25,
        13,
        "Output (fixed 8,291 B)",
        "AES-256-CTR(JSON, 8,192 B)\n+ EC key exchange material\n+ 16 B trailing tag (unknown)\n(no wrap/HPKE in this run)",
        fc="#eaf2f8",
        ec=C_MAIN,
    )
    for cx in (50, 31, 6, 85):
        pass
    arrow(ax, 30, 27, 9, 22.3, color=C_OK)
    arrow(ax, 36, 27, 29, 22.3, color=C_OK)
    arrow(ax, 50, 27, 56, 22.3, color=C_WARN)
    arrow(ax, 66, 27, 84, 22.3, color=C_MAIN)
    ax.text(
        50,
        3.2,
        "Local gate 4002574122 = false on macOS 19.56994.1  ->  0 device_check_token requests, umber-finch.bin absent in that build (payload only analysed offline).",
        ha="center",
        fontsize=9,
        color=C_ACC,
    )
    fig.tight_layout()
    fig.savefig(H / "figures" / "02-architecture.png", dpi=150)
    plt.close(fig)


def fig03_blob(H, D, B):
    fig = plt.figure(figsize=(14, 5.6))
    gs = fig.add_gridspec(2, 1, height_ratios=[1.15, 1], hspace=0.42)
    ax = fig.add_subplot(gs[0])
    ax.set_xlim(0, 8291)
    ax.set_ylim(0, 10)
    ax.axis("off")
    segs = [
        (0, 2, "header\n04 marker", "#b0bec5"),
        (2, 67, "ephemeral P-256 public key (65 B)", "#2a7f9e"),
        (67, 83, "IV (16 B)", "#80cbc4"),
        (
            83,
            8275,
            "AES-256-CTR ciphertext: 8,192 B  (JSON envelope, space-padded, fixed length)",
            "#1f4e79",
        ),
        (8275, 8291, "tag (16 B)", "#c1663a"),
    ]
    for a, b, lbl, col in segs:
        ax.add_patch(Rectangle((a, 3), b - a, 4, fc=col, ec="white", lw=1))
        if b - a > 900:
            ax.text(
                (a + b) / 2,
                5,
                lbl,
                ha="center",
                va="center",
                color="white",
                fontsize=10.5,
                fontweight="bold",
            )
    ax.annotate(
        "0-1: header",
        xy=(1, 3),
        xytext=(200, 0.8),
        arrowprops=dict(arrowstyle="->", color="#555"),
        fontsize=9,
        color="#333",
    )
    ax.annotate(
        "2-66: peer/ephemeral key",
        xy=(34, 7),
        xytext=(600, 8.9),
        arrowprops=dict(arrowstyle="->", color="#555"),
        fontsize=9,
        color="#333",
    )
    ax.annotate(
        "67-82: random(16) IV",
        xy=(75, 3),
        xytext=(1400, 0.8),
        arrowprops=dict(arrowstyle="->", color="#555"),
        fontsize=9,
        color="#333",
    )
    ax.annotate(
        "8275-8290: tag — MAC/KDF UNSOLVED\n(identical ct + different marker => different tag)",
        xy=(8283, 7),
        xytext=(6200, 8.7),
        arrowprops=dict(arrowstyle="->", color=C_ACC),
        fontsize=9,
        color=C_ACC,
    )
    ax.set_title(
        "Output blob layout — exactly 8,291 bytes regardless of report content (published Windows run also 8,291 B)",
        fontsize=11.5,
        fontweight="bold",
        color="#16324f",
        pad=10,
    )
    # bottom: host call sequence from crypto record
    ax2 = fig.add_subplot(gs[1])
    ax2.set_xlim(0, 100)
    ax2.set_ylim(0, 20)
    ax2.axis("off")
    ax2.text(
        50,
        18,
        "Observed host env call order (only 4 non-ask host calls, wrap = 0 calls)",
        ha="center",
        fontsize=11,
        fontweight="bold",
        color="#16324f",
    )
    seq = [
        ("random(32)", "returned 32 B\nunused in output", "#f1f3f5", C_MUTE),
        ("agree(peer65)", "P-256 ECDH\n-> epk65 || shared32", "#e8f5ee", C_OK),
        ("random(16)", "IV used by\nAES-CTR pad", "#eef7f7", C_SEC),
        (
            "pad(key32, iv16, 8192)",
            "VM supplies derived key32\npad is just a CTR keystream\norchestrator",
            "#eaf2f8",
            C_MAIN,
        ),
        (
            "X_COPY x3",
            "32 B + 16 B + 8,291 B\nassembled in wasm,\nthen tag appended",
            "#fdf3e7",
            C_ACC,
        ),
    ]
    for i, (t, b, fc, ec) in enumerate(seq):
        x = 1 + i * 19.8
        box(ax2, x, 4, 17.8, 11.5, t, b, fc=fc, ec=ec, fs_t=9.4, fs_b=8.2)
        if i < 4:
            arrow(ax2, x + 18.1, 9.8, x + 19.5, 9.8)
    ax2.text(
        50,
        1.2,
        "padKey causal inputs (proven by controlled runs): marker + peer pubkey + ephemeral pubkey + ECDH shared secret.  NOT: challenge, random(32), IV, grant[0:32].",
        ha="center",
        fontsize=8.8,
        color=C_MAIN,
    )
    fig.savefig(H / "figures" / "03-blob-layout.png", dpi=150, bbox_inches="tight")
    plt.close(fig)


def fig04_strings(H, D):
    d = json.load(open(D / "strings-by-category.json"))
    items = sorted(((k, len(v)) for k, v in d.items()), key=lambda x: x[1])
    labels = [k for k, _ in items]
    vals = [v for _, v in items]
    colors = [
        C_ACC if l in ("shift8_encoded", "internal_field_name") else C_MAIN
        for l in labels
    ]
    fig, ax = plt.subplots(figsize=(11.5, 8.6))
    ax.barh(range(len(vals)), vals, color=colors, height=0.72)
    ax.set_yticks(range(len(vals)), labels, fontsize=9)
    ax.invert_yaxis() if False else None
    ax.set_xlabel("Number of distinct strings / runs in category")
    for i, v in enumerate(vals):
        ax.text(v + 4, i, str(v), va="center", fontsize=8.5, color="#222")
    ax.set_xlim(0, max(vals) * 1.12)
    ax.spines[["top", "right"]].set_visible(False)
    ax.set_title(
        "String inventory of umber-finch VM memory — 3,099 distinct texts (2,031,616 B memory dump)\norange = highlighted in this report (newly decoded layers)",
        fontsize=11,
        fontweight="bold",
        color="#16324f",
    )
    note = (
        "Note: ~823 ask_spec entries include intermediate concatenation prefixes of the same spec.\n"
        "field_id = 158 (157 real + 07070707 artifact). sha256_constant = 185 (182 watchlist + 3 other digests)."
    )
    ax.text(
        0.99,
        0.02,
        note,
        transform=ax.transAxes,
        ha="right",
        va="bottom",
        fontsize=8,
        color="#444",
        bbox=dict(boxstyle="round,pad=0.4", fc=C_BG, ec="#c8d0d8"),
    )
    fig.tight_layout()
    fig.savefig(H / "figures" / "04-string-categories.png", dpi=150)
    plt.close(fig)


def fig05_asks(H, D):
    win = [
        l.strip()
        for l in open(D / "20.3155.1" / "asks.txt").read().splitlines()
        if l.strip()
    ]
    from collections import Counter

    wp = Counter(l.split("|", 1)[0] if "|" in l else "1-letter" for l in win)
    cats = json.load(open(D / "strings-by-category.json"))
    mac_pref = [
        "i",
        "o",
        "s",
        "r",
        "n",
        "q",
        "y",
        "u",
        "x",
        "z",
        "J",
        "C",
        "D",
        "R",
        "M",
        "f",
        "g",
        "h",
        "e",
        "l",
        "a",
        "d",
    ]
    mp = Counter()
    for s in cats["ask_spec"] + cats["label"] + cats["ask_spec_fragment"]:
        if "|" in s:
            p = s.split("|", 1)[0]
            if p in mac_pref:
                mp[p] += 1
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.4))
    items = wp.most_common()
    ax1.bar(range(len(items)), [v for _, v in items], color=C_MAIN, width=0.68)
    ax1.set_xticks(range(len(items)), [k for k, _ in items], fontsize=9)
    ax1.set_title(
        "Windows ask specs executed under app.system=4\n153 published specs -> 146 executed (7 never reached on macOS stubs)",
        fontsize=10.5,
        fontweight="bold",
        color="#16324f",
    )
    ax1.set_ylabel("Specs / calls")
    for i, (_, v) in enumerate(items):
        ax1.text(i, v + 0.6, str(v), ha="center", fontsize=8)
    ax1.spines[["top", "right"]].set_visible(False)
    mp2 = [(k, mp.get(k, 0)) for k in mac_pref]
    ax2.bar(range(len(mp2)), [v for _, v in mp2], color=C_SEC, width=0.68)
    ax2.set_xticks(range(len(mp2)), [k for k, _ in mp2], fontsize=9)
    ax2.set_title(
        "macOS / Linux ask spec strings present in the same wasm memory\n(prefix counts of spec strings, incl. concatenation prefixes — family NOT executed)",
        fontsize=10.5,
        fontweight="bold",
        color="#16324f",
    )
    ax2.set_ylabel("Spec strings")
    for i, (_, v) in enumerate(mp2):
        ax2.text(i, v + 0.5, str(v), ha="center", fontsize=8)
    ax2.spines[["top", "right"]].set_visible(False)
    fig.text(
        0.5,
        0.005,
        "Prefix meanings: f Win32 API · g API+freeFn · h handle+buf API · v HKLM · k key exists · p TPM/PCP · c/d constants · K hosts · E env · A process info · e export · w WinRT   ||   macOS: i IOKit · o IODeviceTree · s sysctl · r file · q ObjC · J class match",
        ha="center",
        fontsize=7.6,
        color="#333",
    )
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(H / "figures" / "05-ask-prefixes.png", dpi=150)
    plt.close(fig)


def fig06_mapping(H, D):
    base = json.loads(open(D / "map" / "base.json").read().replace("undefined", "null"))
    mapping = json.load(open(D / "map" / "mapping.json"))["mapping"]
    f2a = json.load(open(D / "map" / "field_to_asks.json"))
    asks_with_dep = sum(1 for m in mapping if m["dependent_fields"])
    n_asks = len(mapping)
    v = base["v"]
    types = {"bool": 0, "number": 0, "string": 0, "list": 0, "other": 0}
    for val in v.values():
        if isinstance(val, bool):
            types["bool"] += 1
        elif isinstance(val, (int, float)):
            types["number"] += 1
        elif isinstance(val, str):
            types["string"] += 1
        elif isinstance(val, list):
            types["list"] += 1
        else:
            types["other"] += 1
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(14.5, 4.8))
    ax1.bar(
        [0, 1, 2, 3], [50, 78, 136, 0], color=[C_SEC, C_WARN, C_OK, C_OK], width=0.6
    )
    ax1.set_xticks(
        [0, 1, 2, 3],
        [
            "v fields\n(our mac\nstubs)",
            "e errors\n(our mac\nstubs)",
            "v fields\n(published\nWindows)",
            "e errors\n(published\nWindows)",
        ],
        fontsize=8.5,
    )
    for i, y in enumerate([50, 78, 136, 0]):
        ax1.text(i, y + 3, str(y), ha="center", fontweight="bold")
    ax1.set_ylim(0, 155)
    ax1.set_title(
        "Report content by environment\n(c=challenge, v=fields, e=error IDs)",
        fontsize=10,
        fontweight="bold",
        color="#16324f",
    )
    ax1.spines[["top", "right"]].set_visible(False)
    tnames = list(types)
    tvals = [types[k] for k in tnames]
    ax2.bar(tnames, tvals, color=C_MAIN, width=0.6)
    for i, y in enumerate(tvals):
        ax2.text(i, y + 0.8, str(y), ha="center")
    ax2.set_title(
        f"Baseline v={len(v)} values by JSON type\n(stub returns — not real device data)",
        fontsize=10,
        fontweight="bold",
        color="#16324f",
    )
    ax2.spines[["top", "right"]].set_visible(False)
    cats = [
        "Fields causally\nmapped to >=1 ask",
        "Fields not\nmapped",
        "Asks that change\n>=1 field",
        "Asks with no\nobserved effect",
    ]
    vals = [len(f2a), 158 - len(f2a), asks_with_dep, n_asks - asks_with_dep]
    ax3.barh(range(4), vals, color=[C_OK, C_MUTE, C_SEC, C_MUTE])
    ax3.set_yticks(range(4), cats, fontsize=9)
    ax3.invert_yaxis()
    for i, y in enumerate(vals):
        ax3.text(y + 1.5, i, str(y), va="center", fontweight="bold")
    ax3.set_xlim(0, max(vals) * 1.22)
    ax3.set_title(
        f"Causal mapping ({n_asks} per-ask sentinel runs)",
        fontsize=10,
        fontweight="bold",
        color="#16324f",
    )
    ax3.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(H / "figures" / "06-field-mapping.png", dpi=150)
    plt.close(fig)


def fig07_cipher(H):
    fig = plt.figure(figsize=(14, 6.6))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 66)
    ax.axis("off")
    ax.text(
        50,
        63.5,
        "The hidden +8 layer: sensitive strings stored as (UTF-16 code unit + 8), no wrap",
        ha="center",
        fontsize=13.5,
        fontweight="bold",
        color="#16324f",
    )
    ax.text(
        50,
        59.8,
        "Example: plaintext 'wireguard' -> every code unit +8 -> stored UTF-16 units; decoding = subtract 8",
        ha="center",
        fontsize=10.5,
        color="#333",
    )
    plain = "wireguard"
    xs = [14 + i * 8.4 for i in range(len(plain))]
    for i, (x, ch) in enumerate(zip(xs, plain)):
        box(ax, x - 3.2, 44, 6.4, 6, ch, fc="#eaf2f8", ec=C_MAIN, fs_t=14)
        code = ord(ch)
        enc_u = code + 8
        enc_c = chr(enc_u)
        lbl = f"{enc_u:#x}" if enc_u >= 0x7B else enc_c
        fc = "#ffe3d6" if enc_u >= 0x7B else "#f6f8fa"
        box(
            ax,
            x - 3.2,
            26,
            6.4,
            7,
            lbl,
            fc=fc,
            ec=C_ACC if enc_u >= 0x7B else C_MUTE,
            fs_t=10,
        )
        ax.text(x, 39.2, "+8", ha="center", va="center", fontsize=8.5, color=C_ACC)
        ax.text(x, 48.6, "", fontsize=6)
        if i == 0:
            ax.text(x, 23.6, f"{code}+8 = {enc_u}", ha="center", fontsize=7.5, color=C_ACC)
    ax.text(5.2, 47, "plain", ha="center", fontsize=10, fontweight="bold", color=C_MAIN)
    ax.text(
        9, 29.5, "+8 store", ha="center", fontsize=10, fontweight="bold", color=C_ACC
    )
    ax.text(
        96.0,
        36.5,
        "orange = code unit >= 0x7b ({ } ~ 0x7f-0x82): breaks printable-run extractors  [w -> 0x7f, u -> 0x7d]",
        ha="right",
        fontsize=8.2,
        color=C_ACC,
    )
    rows = [
        ("Stored raw UTF-16 run in VM memory", "Subtract 8", "Recovered token"),
        ("w\x7fqzmo}izl", "->", "wireguard"),
        ("xi{{\x7fwzl5{|wzmEji{qk", "->", "password-store=basic"),
        ("p\x81xmz~q{wzti}vkp|\x81xmEi}|w", "->", "hypervisorlaunchtype=auto"),
        ("v/vwlmgm\x80|zigkigkmz|{", "->", "node_extra_ca_certs"),
        ("}{m5uwks5sm\x81kpiqv", "->", "use-mock-keychain"),
        (chr(0x7f) + "{tglq{|zwgvium", "->", "wsl_distro_name"),
        (chr(0x7f) + "lio}|qtq|" + chr(0x81) + "ikkw}v|", "->", "wdagutilityaccount"),
    ]
    y = 20.5
    for i, (a, b, c) in enumerate(rows):
        yy = y - i * 2.75
        is_h = i == 0
        ax.text(
            3,
            yy,
            a.encode("unicode_escape").decode() if not is_h else a,
            fontsize=8.6,
            fontweight="bold" if is_h else "normal",
            family="monospace" if not is_h else "DejaVu Sans",
            color=C_MAIN if is_h else "#111",
            va="center",
        )
        ax.text(52, yy, b, fontsize=9, color=C_ACC, ha="center", va="center")
        ax.text(
            55,
            yy,
            c,
            fontsize=8.8,
            fontweight="bold" if not is_h else "normal",
            family="monospace" if not is_h else "DejaVu Sans",
            color=C_OK if not is_h else C_MAIN,
            va="center",
        )
    ax.set_ylim(0, 66)
    fig.savefig(H / "figures" / "07-cipher-layer.png", dpi=150)
    plt.close(fig)


def fig08_bench(H, B):
    fig, axs = plt.subplots(2, 2, figsize=(13.5, 8.6))
    vm = B["vm_offline_run"]
    dec = B["decode_all"]
    ex = B["extraction_stage"]
    # A: decode_all wall times
    ax = axs[0][0]
    runs = dec["runs_ms"]
    ax.bar(range(len(runs)), runs, color=C_MAIN, width=0.6, label="runs")
    m = dec["wall_ms"]["mean"]
    ax.axhline(m, color=C_ACC, ls="--", lw=1.5, label=f"mean {m:.1f} ms")
    ax.errorbar(
        [len(runs) - 0.5], [m], yerr=[dec["wall_ms"]["stdev"]], color=C_ACC, capsize=5
    )
    ax.set_xticks(
        range(len(runs)), [f"run {i + 1}" for i in range(len(runs))], fontsize=9
    )
    ax.set_ylim(0, max(runs) * 1.35)
    ax.set_ylabel("wall time (ms)")
    ax.legend(fontsize=8.5, loc="upper left")
    ax.set_title(
        f"A. decode_all.py cold runs (n=5)\npeak RSS {dec['peak_rss_bytes_max'] / 1048576:.1f} MB, "
        f"{dec['throughput_strings_per_s']:,} strings/s, {dec['throughput_memory_MBps']} MB/s",
        fontsize=10,
        fontweight="bold",
        color="#16324f",
    )
    ax.spines[["top", "right"]].set_visible(False)
    # B: stage breakdown
    ax = axs[0][1]
    em = ex["extract_strings_ms"]["mean"]
    rest = m - em
    ax.bar([0], [em], color=C_SEC, width=0.5, label="extract_strings (scan heap)")
    ax.bar(
        [0],
        [rest],
        bottom=[em],
        color=C_ACC,
        width=0.5,
        label="classify, +8 filter, write, hash",
    )
    ax.text(
        0,
        em / 2,
        f"{em:.1f} ms\n({em / m * 100:.0f}%)",
        ha="center",
        va="center",
        color="white",
        fontweight="bold",
    )
    ax.text(
        0,
        em + rest / 2,
        f"{rest:.1f} ms",
        ha="center",
        va="center",
        color="white",
        fontsize=9,
    )
    ax.bar([1], [m], color=C_MAIN, width=0.5)
    ax.text(1, m + 6, f"{m:.1f} ms", ha="center", fontsize=9, fontweight="bold")
    ax.set_xticks([0, 1], ["stage breakdown", "total decode_all.py"])
    ax.set_ylim(0, m * 1.28)
    ax.set_ylabel("mean wall time (ms)")
    ax.legend(fontsize=8, loc="upper right")
    ax.set_title(
        "B. Where decode time goes\n(heap scan is 73% of total runtime)",
        fontsize=10,
        fontweight="bold",
        color="#16324f",
    )
    ax.spines[["top", "right"]].set_visible(False)
    # C: VM runs
    ax = axs[1][0]
    w = vm["vm_full_tail_summary"]["wall_ms"]
    labels = [
        "VM run\n(auto stubs, fixed grant\nn=7)",
        "warm null mode\n(128 asks,\n5 runs)",
        "warm auto mode\n(146 asks,\n5 runs)",
    ]
    means = [w["mean"], 50.65, 51.06]
    stds = [w["stdev"], 0.54, 0.12]
    ax.bar(
        range(3), means, yerr=stds, capsize=6, color=[C_MAIN, C_SEC, C_OK], width=0.55
    )
    ax.scatter(
        [0.6],
        [159.68],
        color=C_ACC,
        marker="D",
        zorder=5,
        s=40,
        label="cold null run (159.7 ms)",
    )
    ax.text(
        1.05, 159.68, "cold 159.7 ms\n(warmup)", color=C_ACC, fontsize=8.5, va="center"
    )
    ax.set_ylim(0, 180)
    for i, y in enumerate(means):
        ax.text(i, y + 7, f"{y:.1f} ms", ha="center", fontweight="bold", fontsize=9)
    ax.set_xticks(range(3), labels, fontsize=8)
    ax.set_ylabel("wall time (ms)")
    ax.legend(fontsize=8, loc="upper right")
    ax.set_title(
        "C. Offline VM execution (Node v24)\n8,291 B output every time; 55 ms includes unpack + run + report",
        fontsize=10,
        fontweight="bold",
        color="#16324f",
    )
    ax.spines[["top", "right"]].set_visible(False)
    # D: host crypto
    ax = axs[1][1]
    nc = B["hash_and_crypto"]["node_crypto"]
    names = [
        "P-256 ECDH\n(computeSecret)",
        "SHA-256\n(8.2 KB input)",
        "AES-256-CTR\n(8 KB input)",
        "Python SHA-256\n(32 B input)",
    ]
    rates = [
        nc["ecdh_p256"]["per_sec"],
        nc["sha256_8182B"]["per_sec"],
        nc["aes256ctr_8192B"]["per_sec"],
        B["hash_and_crypto"]["python_sha256_short_input"]["per_sec"],
    ]
    ax.bar(range(4), rates, color=[C_WARN, C_SEC, C_OK, C_MUTE], width=0.6)
    ax.set_yscale("log")
    for i, r in enumerate(rates):
        lbl = f"{r / 1e6:.2f} M/s" if r >= 1e6 else f"{r:,.0f}/s"
        ax.text(i, r * 1.15, lbl, ha="center", fontsize=8.5, fontweight="bold")
    ax.set_ylim(1e4, 3e7)
    ax.set_xticks(range(4), names, fontsize=8)
    ax.set_ylabel("operations / second (log scale)")
    ax.set_title(
        "D. Host crypto primitives (measured, NOT the VM's\nunknown tag/KDF): ECDH dominates at 17.6k ops/s",
        fontsize=10,
        fontweight="bold",
        color="#16324f",
    )
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(H / "figures" / "08-benchmarks.png", dpi=150)
    plt.close(fig)


def fig09_report_map(H):
    fig, ax = plt.subplots(figsize=(14, 4.4))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 44)
    ax.axis("off")
    ax.text(
        50,
        41.5,
        "How this report folder is created (self-building)",
        ha="center",
        fontsize=13,
        fontweight="bold",
        color="#16324f",
    )
    box(
        ax,
        1,
        24,
        29,
        13,
        "Staged research artifacts",
        "payload/ (container, wasm, descriptor)\ndata/ (decoded TSV/JSON, map)\ntools/ (harness, decoder, scripts)",
        fc=C_BG,
        ec=C_MUTE,
    )
    box(
        ax,
        35.5,
        24,
        29,
        13,
        "benchmark.py (measured)",
        "timed subprocess runs of harness\n& decode_all.py + timeit sha256\n-> BENCHMARKS.json",
        fc="#fff6e5",
        ec=C_WARN,
    )
    box(
        ax,
        70,
        24,
        29,
        13,
        "build_report.py + figs.py",
        "9 matplotlib figures -> figures/\nREPORT.html + REPORT.md + README.md\nBENCHMARKS.md, REPRODUCE.md",
        fc="#eaf2f8",
        ec=C_MAIN,
    )
    arrow(ax, 30.2, 30.5, 35.3, 30.5)
    arrow(ax, 64.7, 30.5, 69.8, 30.5)
    box(
        ax,
        10,
        4,
        36,
        13,
        "run_offline_repro.py (proof)",
        "runs bundled payload + VM + decode_all\nin a fresh temp dir; asserts 8,291 B & 146 asks",
        fc="#e8f5ee",
        ec=C_OK,
    )
    box(
        ax,
        55,
        4,
        35,
        13,
        "SHA256SUMS (integrity)",
        "every file hashed; verify with\nshasum -a 256 -c SHA256SUMS",
        fc="#e8f5ee",
        ec=C_OK,
    )
    arrow(ax, 84, 23.8, 45, 17.3, color=C_OK)
    fig.tight_layout()
    fig.savefig(H / "figures" / "09-folder-build.png", dpi=150)
    plt.close(fig)


def make_all(H):
    D = H / "data"
    B = json.load(open(H / "BENCHMARKS.json"))
    fig01_pipeline(H)
    fig02_architecture(H)
    fig03_blob(H, D, B)
    fig04_strings(H, D)
    fig05_asks(H, D)
    fig06_mapping(H, D)
    fig07_cipher(H)
    fig08_bench(H, B)
    fig09_report_map(H)
    fig00_banner(H)
    fig10_layers(H)
    fig11_social(H)
    return sorted(p.name for p in (H / "figures").glob("*.png"))


# ───────────────────────── Hackthropic branding figures ─────────────────────────
def fig00_banner(H):
    import numpy as np
    fig = plt.figure(figsize=(16, 6.4))
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 100); ax.set_ylim(0, 40); ax.axis("off")
    grad = np.linspace(0, 1, 512).reshape(1, -1)
    ax.imshow(grad, extent=[0, 100, 0, 40], aspect="auto", cmap=plt.matplotlib.colors.LinearSegmentedColormap.from_list("hk", ["#0b1220", "#12263f", "#0b1220"]), zorder=0)
    for i, (y, a) in enumerate([(33.5, 0.9), (6.5, 0.9)]):
        ax.plot([3, 97], [y, y], color="#2dd4bf", lw=1.2, alpha=a)
    ax.text(50, 27.5, "HACKTHROPIC", ha="center", va="center", fontsize=54, fontweight="bold", color="#ffffff", family="DejaVu Sans")
    ax.text(50, 21.0, "The undercover VM working without approvals", ha="center", va="center", fontsize=21, color="#2dd4bf", fontweight="bold")
    ax.text(50, 15.3, "Reverse engineering umber-finch — Claude Desktop's encrypted device-check bytecode VM",
            ha="center", va="center", fontsize=12.5, color="#cbd5e1")
    chips = ["8,291-byte sealed report", "153 native questions", "+8 string cipher broken", "97 tokens decoded", "macOS + Windows ask families"]
    xs = np.linspace(18, 82, len(chips))
    for x, t in zip(xs, chips):
        ax.text(x, 9.6, t, ha="center", va="center", fontsize=10, color="#0b1220", fontweight="bold",
                bbox=dict(boxstyle="round,pad=0.45", fc="#2dd4bf", ec="none"))
    ax.text(50, 3.4, "Open-source reproduction · offline VM host · live-capture proxy · layer-by-layer decode",
            ha="center", va="center", fontsize=10, color="#94a3b8")
    fig.savefig(H / "figures" / "00-hackthropic-banner.png", dpi=150, facecolor="#0b1220")
    plt.close(fig)


def fig10_layers(H):
    fig, ax = plt.subplots(figsize=(14, 7.2))
    ax.set_xlim(0, 100); ax.set_ylim(0, 72); ax.axis("off")
    ax.text(50, 68.5, "HACKTHROPIC — anatomy of the undercover VM (all layers decoded)", ha="center", fontsize=15, fontweight="bold", color="#16324f")
    ax.text(50, 64.8, "Each layer is reproducible: see vm/re_layers.py and the JSON dumps in vm/layers/", ha="center", fontsize=10, color="#4a5866")
    layers = [
        ("L6  Output", "fixed 8,291 B = 04 marker · P-256 key 65 · IV 16 · AES-256-CTR 8,192 · tag 16 (unsolved)", "#1f4e79", "white"),
        ("L5  Host env + app.ask", "agree (ECDH) · pad (AES-CTR keystream) · random · wrap (0 calls) | ask(spec, arg) → native addon", "#2a7f9e", "white"),
        ("L4  Host bridge (JS side)", "X_GET/X_SET/X_METHOD/X_CALL/X_COPY/X_TRY/X_WRAP… — the only ways bytecode touches the host", "#5aa9c9", "#0b1220"),
        ("L3  program.wasm", "61,712 B bytecode interpreter · 140 function bodies · 3 host imports · memory 31–1024 pages", "#8ec5dc", "#0b1220"),
        ("L2  Descriptor", "{c: opcode/type/slot numbers, n: import/export names} — the ABI table (814 B JSON)", "#f2c14e", "#0b1220"),
        ("L1  Plaintext container", "u32be(H) || descriptor || program.wasm  — 62,530 B, wasm sha256 1efe5bdf…", "#f4a261", "#0b1220"),
        ("L0  Encrypted container", "umber-finch.bin 255,597 B = 4 AES-256-GCM blocks; key = grant[0:32]; exactly 1 block opens", "#c1663a", "white"),
        ("    Server side", "device_check_token → grant g (key · marker · P-256 pubkey · field-ID list) + challenge c", "#7a8691", "white"),
    ]
    y = 57.5
    for i, (name, body, fc, tc) in enumerate(layers):
        ax.add_patch(FancyBboxPatch((8, y - 5.2), 84, 5.6, boxstyle="round,pad=0.25,rounding_size=0.8", fc=fc, ec="white", lw=1.2))
        ax.text(10.5, y - 2.4, name, ha="left", va="center", fontsize=11, fontweight="bold", color=tc)
        ax.text(44, y - 2.4, body, ha="left", va="center", fontsize=8.9, color=tc)
        if i < len(layers) - 1:
            ax.annotate("", xy=(50, y - 5.9), xytext=(50, y - 5.3), arrowprops=dict(arrowstyle="-|>", color="#555", lw=1.2))
        y -= 6.9
    ax.text(50, 1.2, "Direction of a run: server grant → open container → load descriptor + wasm → unpack → enter(I,0) → 146–153 asks → sealed report",
            ha="center", fontsize=9.2, color="#4a5866")
    fig.tight_layout()
    fig.savefig(H / "figures" / "10-hackthropic-layers.png", dpi=150)
    plt.close(fig)


def fig11_social(H):
    """1280x640 GitHub repository social preview card."""
    import numpy as np
    fig = plt.figure(figsize=(12.8, 6.4), dpi=100)
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 100); ax.set_ylim(0, 50); ax.axis("off")
    grad = np.linspace(0, 1, 512).reshape(1, -1)
    ax.imshow(grad, extent=[0, 100, 0, 50], aspect="auto", cmap=plt.matplotlib.colors.LinearSegmentedColormap.from_list("hk2", ["#0b1220", "#16324f", "#0b1220"]), zorder=0)
    ax.add_patch(Rectangle((4, 4), 92, 42, fill=False, ec="#2dd4bf", lw=1.4, alpha=0.7, zorder=1))
    ax.text(8, 37.0, "HACKTHROPIC", ha="left", va="center", fontsize=40, fontweight="bold", color="#ffffff", zorder=2)
    ax.text(8, 30.0, "The undercover VM working without approvals", ha="left", va="center", fontsize=15.5, color="#2dd4bf", fontweight="bold", zorder=2)
    ax.text(8, 23.5, "umber-finch: Claude Desktop's encrypted device-check bytecode VM", ha="left", va="center", fontsize=10.5, color="#cbd5e1", zorder=2)
    ax.text(8, 18.6, "open-source VM host  ·  every layer decoded (L0–L6)  ·  live-capture proxy", ha="left", va="center", fontsize=9.5, color="#94a3b8", zorder=2)
    for x, top, bot in [(8, "8,291 B", "sealed report"), (28, "153", "native asks"), (44, "97", "+8 tokens"), (58, "40/40", "VM QA"), (73, "59", "proxy tests")]:
        ax.text(x, 11.0, top, ha="left", va="center", fontsize=16, fontweight="bold", color="#2dd4bf", zorder=2)
        ax.text(x, 7.3, bot, ha="left", va="center", fontsize=8.5, color="#cbd5e1", zorder=2)
    fig.savefig(H / "figures" / "11-github-social.png", dpi=100, facecolor="#0b1220")
    plt.close(fig)


if __name__ == "__main__":
    print(make_all(Path(__file__).resolve().parent))
