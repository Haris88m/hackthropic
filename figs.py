"""Generate all figures (PNG) for the umber-finch report folder. Uses only local data."""

import json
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
    fig, ax = plt.subplots(figsize=(12, 6))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 52)
    ax.axis("off")
    ax.text(
        2,
        45,
        "From published payload to decoded tables",
        ha="left",
        fontsize=20,
        fontweight="bold",
        color="#16324f",
    )
    stages = [
        ("01   Payload", "Published Windows input\n255,597 bytes · 4 blocks"),
        ("02   Container", "One block authenticates\n62,530 bytes of plaintext"),
        ("03   Split", "Descriptor and module\n61,712 bytes of Wasm"),
        ("04   Offline VM", "Node host with stubbed answers\n146 observed asks"),
        ("05   Capture", "Save memory and report\n8,291-byte sealed output"),
        ("06   Decode", "Classify strings; map asks\nExport tables to data/"),
    ]
    ax.text(2, 50, "FIG 01   /   REPRODUCTION", fontsize=9, weight="bold", color=C_SEC)
    ax.text(2, 40.5, "Fetch and verify once. The remaining stages use the pinned inputs locally.",
            fontsize=11, color="#455461")
    for i, (t, b) in enumerate(stages):
        x = 2 + (i % 3) * 33
        y = 23 if i < 3 else 4
        box(ax, x, y, 29, 13.5, t, b, fc="#edf4f5" if i < 3 else "#fcf2e6",
            ec="#90a9ad" if i < 3 else "#c8a780", fs_t=13, fs_b=10.5)
        if i % 3 != 2:
            arrow(ax, x + 29.7, y + 7, x + 32.5, y + 7, color="#627780")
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
        "Inside the VM: the wrapper, interpreter and host",
        ha="center",
        fontsize=18,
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
        "Server",
        "Device-check response\nGrant, challenge and fields",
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
        "Desktop wrapper passes\ninputs to the worker",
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
        "Encrypted blocks\nOne block opens",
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
        "ABI description\n61,712-byte module",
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
        "The Wasm interpreter",
        "Custom bytecode runs inside program.wasm.\n"
        "It reaches the operating system through the host bridge,\n"
        "not through direct filesystem or network calls.",
        fc="#eaf2f8",
        ec=C_MAIN,
        fs_t=17,
        fs_b=11,
    )
    arrow(ax, 88, 58, 70, 52.2, "instantiate + run", lx=84, ly=54.6)
    # host functions row
    box(
        ax,
        2,
        9,
        14,
        13,
        "Host functions",
        "agree · pad\nrandom · wrap",
        fc="#eef7f0",
        ec=C_OK,
    )
    box(
        ax,
        18,
        9,
        22,
        13,
        "App environment",
        "Platform and process info\nNative ask bridge",
        fc="#eef7f0",
        ec=C_OK,
    )
    box(
        ax,
        43,
        9,
        26,
        13,
        "Native addon",
        "Answers platform queries\nStubbed in the offline run",
        fc="#fff6e5",
        ec=C_WARN,
    )
    box(
        ax,
        73,
        9,
        25,
        13,
        "Sealed output",
        "8,291 bytes, fixed length\nIncludes a 16-byte tag",
        fc="#eaf2f8",
        ec=C_MAIN,
    )
    arrow(ax, 30, 27, 9, 22.3, color=C_OK)
    arrow(ax, 36, 27, 29, 22.3, color=C_OK)
    arrow(ax, 50, 27, 56, 22.3, color=C_WARN)
    arrow(ax, 66, 27, 84, 22.3, color=C_MAIN)
    ax.text(
        50,
        3.2,
        "Offline run: published Windows payload, synthetic grant, stubbed OS answers.",
        ha="center",
        fontsize=9,
        color=C_ACC,
    )
    fig.tight_layout()
    fig.savefig(H / "figures" / "02-architecture.png", dpi=150)
    plt.close(fig)


def fig03_blob(H, D, B):
    fig = plt.figure(figsize=(14, 5.8))
    gs = fig.add_gridspec(2, 1, height_ratios=[0.8, 1.2], hspace=0.16,
                          left=0.035, right=0.965, bottom=0.04, top=0.89)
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
    # The small fields are too narrow to label inside a byte-scale bar.
    for x, index, caption in [
        (0.01, 0, "0–1: header\n04 marker"),
        (0.18, 1, "2–66: ephemeral P-256\npublic key (65 B)"),
        (0.43, 2, "67–82: random(16) IV\n(16 B)"),
        (0.64, 4, "8275–8290: tag (16 B); MAC/KDF unknown\nSame ciphertext, different marker → different tag"),
    ]:
        ax.plot(x, 0.18, "s", color=segs[index][3], markersize=8, transform=ax.transAxes)
        ax.text(x + 0.014, 0.18, caption, transform=ax.transAxes, va="center",
                fontsize=9.5, color="#333")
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
        x = 1 + i * 20.2
        box(ax2, x, 5, 17.2, 11, t, b, fc=fc, ec=ec, fs_t=9.8, fs_b=9)
        if i < 4:
            arrow(ax2, x + 17.8, 10.5, x + 19.6, 10.5)
    ax2.text(
        50,
        1.2,
        "padKey inputs observed in controlled runs: marker, peer public key, ephemeral public key and ECDH shared secret.\n"
        "No effect observed: challenge, random(32), IV or grant[0:32].",
        ha="center",
        va="center",
        fontsize=9.5,
        color=C_MAIN,
    )
    fig.savefig(H / "figures" / "03-blob-layout.png", dpi=150)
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
    bars = ax.barh(range(len(vals)), vals, color=colors, height=0.72)
    ax.set_yticks(range(len(vals)), labels, fontsize=9)
    ax.set_xlabel("Number of distinct strings / runs in category")
    ax.bar_label(bars, padding=4, fontsize=9, color="#222")
    ax.margins(y=0.025)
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
    fig.text(
        0.025,
        0.022,
        note,
        ha="left",
        va="bottom",
        fontsize=9,
        color="#444",
    )
    fig.tight_layout(rect=(0, 0.065, 1, 1))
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
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.6))
    items = wp.most_common()
    bars = ax1.bar(range(len(items)), [v for _, v in items], color=C_MAIN, width=0.68)
    ax1.set_xticks(range(len(items)), [k for k, _ in items], fontsize=9)
    ax1.set_title(
        "Windows ask specs under app.system=4\n153 published; 146 executed, 7 unreached on macOS stubs",
        fontsize=10.5,
        fontweight="bold",
        color="#16324f",
    )
    ax1.set_ylabel("Specs / calls")
    ax1.bar_label(bars, padding=3, fontsize=9)
    ax1.margins(y=0.12)
    ax1.spines[["top", "right"]].set_visible(False)
    mp2 = [(k, mp.get(k, 0)) for k in mac_pref]
    bars = ax2.bar(range(len(mp2)), [v for _, v in mp2], color=C_SEC, width=0.68)
    ax2.set_xticks(range(len(mp2)), [k for k, _ in mp2], fontsize=9)
    ax2.set_title(
        "macOS / Linux ask specs in Wasm memory (not executed)\nString counts include intermediate concatenation prefixes",
        fontsize=10.5,
        fontweight="bold",
        color="#16324f",
    )
    ax2.set_ylabel("Spec strings")
    ax2.bar_label(bars, padding=3, fontsize=9)
    ax2.margins(y=0.12)
    ax2.spines[["top", "right"]].set_visible(False)
    fig.text(
        0.025,
        0.025,
        "Windows: f Win32 API · g API+freeFn · h handle+buf API · v HKLM · k key exists · p TPM/PCP · "
        "c/d constants · K hosts · E env · A process info · e export · w WinRT\n"
        "macOS: i IOKit · o IODeviceTree · s sysctl · r file · q ObjC · J class match",
        ha="left",
        va="bottom",
        fontsize=9,
        color="#333",
    )
    fig.tight_layout(rect=(0, 0.105, 1, 1), w_pad=2.5)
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
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(14.5, 4.8),
                                         gridspec_kw={"width_ratios": [1.1, 1, 1.1]})
    bars = ax1.bar(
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
    ax1.bar_label(bars, padding=4, fontsize=9.5, fontweight="bold")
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
    bars = ax2.bar(tnames, tvals, color=C_MAIN, width=0.6)
    ax2.bar_label(bars, padding=4, fontsize=9.5)
    ax2.margins(y=0.14)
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
    bars = ax3.barh(range(4), vals, color=[C_OK, C_MUTE, C_SEC, C_MUTE], height=0.62)
    ax3.set_yticks(range(4), cats, fontsize=9)
    ax3.invert_yaxis()
    ax3.bar_label(bars, padding=4, fontsize=9.5, fontweight="bold")
    ax3.set_xlim(0, max(vals) * 1.22)
    ax3.set_title(
        f"Causal mapping ({n_asks} per-ask sentinel runs)",
        fontsize=10,
        fontweight="bold",
        color="#16324f",
    )
    ax3.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(pad=1.4, w_pad=2.2)
    fig.savefig(H / "figures" / "06-field-mapping.png", dpi=150)
    plt.close(fig)


def fig07_cipher(H):
    fig = plt.figure(figsize=(14, 7.2))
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
    xs = [18 + i * 9.2 for i in range(len(plain))]
    for i, (x, ch) in enumerate(zip(xs, plain)):
        box(ax, x - 3.2, 48, 6.4, 6, ch, fc="#eaf2f8", ec=C_MAIN, fs_t=14)
        code = ord(ch)
        enc_u = code + 8
        enc_c = chr(enc_u)
        lbl = f"{enc_u:#x}" if enc_u >= 0x7B else enc_c
        fc = "#ffe3d6" if enc_u >= 0x7B else "#f6f8fa"
        box(
            ax,
            x - 3.2,
            36,
            6.4,
            7,
            lbl,
            fc=fc,
            ec=C_ACC if enc_u >= 0x7B else C_MUTE,
            fs_t=10,
        )
        ax.text(x, 45.5, "+8", ha="center", va="center", fontsize=9, color=C_ACC)
        if i == 0:
            ax.text(x, 32.8, f"{code} + 8 = {enc_u}", ha="center", fontsize=9, color=C_ACC)
    ax.text(12, 51, "Plain", ha="right", va="center", fontsize=10, fontweight="bold", color=C_MAIN)
    ax.text(
        12, 39.5, "Stored (+8)", ha="right", va="center", fontsize=10, fontweight="bold", color=C_ACC
    )
    ax.text(
        50,
        29.8,
        "Orange cells mark code units ≥ 0x7b. Units outside printable ASCII can interrupt string extraction (w → 0x7f; u → 0x7d).",
        ha="center",
        fontsize=9.5,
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
    y = 25
    for i, (a, b, c) in enumerate(rows):
        yy = y - i * 3.1
        is_h = i == 0
        ax.text(
            8,
            yy,
            a.encode("unicode_escape").decode() if not is_h else a,
            fontsize=9.5,
            fontweight="bold" if is_h else "normal",
            family="monospace" if not is_h else "DejaVu Sans",
            color=C_MAIN if is_h else "#111",
            va="center",
        )
        ax.text(50, yy, b, fontsize=9.5, color=C_ACC, ha="center", va="center")
        ax.text(
            59,
            yy,
            c,
            fontsize=9.5,
            fontweight="bold",
            family="monospace" if not is_h else "DejaVu Sans",
            color=C_OK if not is_h else C_MAIN,
            va="center",
        )
    fig.savefig(H / "figures" / "07-cipher-layer.png", dpi=150)
    plt.close(fig)


def fig08_bench(H, B):
    fig, axs = plt.subplots(2, 2, figsize=(14, 9))
    vm = B["vm_offline_run"]
    dec = B["decode_all"]
    ex = B["extraction_stage"]
    # A: decode_all wall times
    ax = axs[0][0]
    runs = dec["runs_ms"]
    ax.bar(range(len(runs)), runs, color=C_MAIN, width=0.6)
    m = dec["wall_ms"]["mean"]
    ax.axhline(m, color=C_ACC, ls="--", lw=1.5)
    ax.errorbar(
        [len(runs)], [m], yerr=[dec["wall_ms"]["stdev"]], fmt="o", color=C_ACC, capsize=5
    )
    ax.set_xticks(
        range(len(runs) + 1), [f"run {i + 1}" for i in range(len(runs))] + ["mean ± SD"], fontsize=9
    )
    ax.annotate(f"{m:.1f} ms", (len(runs), m + dec["wall_ms"]["stdev"]),
                xytext=(0, 5), textcoords="offset points", ha="center", fontsize=9)
    ax.set_xlim(-0.55, len(runs) + 0.55)
    ax.set_ylim(0, max(runs) * 1.35)
    ax.set_ylabel("wall time (ms)")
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
    ax.bar([0], [em], color=C_SEC, width=0.72)
    ax.bar(
        [0],
        [rest],
        bottom=[em],
        color=C_ACC,
        width=0.72,
    )
    ax.text(
        0,
        em / 2,
        f"extract_strings (heap scan)\n{em:.1f} ms ({em / m * 100:.0f}%)",
        ha="center",
        va="center",
        color="white",
        fontsize=9,
        fontweight="bold",
    )
    ax.text(
        0,
        em + rest / 2,
        f"Classify, +8 filter, write, hash\n{rest:.1f} ms",
        ha="center",
        va="center",
        color="white",
        fontsize=9,
    )
    total = ax.bar([1], [m], color=C_MAIN, width=0.72)
    ax.bar_label(total, fmt="%.1f ms", padding=4, fontsize=9, fontweight="bold")
    ax.set_xticks([0, 1], ["stage breakdown", "total decode_all.py"])
    ax.set_ylim(0, m * 1.28)
    ax.set_ylabel("mean wall time (ms)")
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
        [1],
        [159.68],
        color=C_ACC,
        marker="D",
        zorder=5,
        s=40,
    )
    ax.annotate("Cold null run: 159.7 ms", (1, 159.68), xytext=(8, 0),
                textcoords="offset points", color=C_ACC, fontsize=9, va="center")
    ax.set_ylim(0, 180)
    for i, (mean, sd) in enumerate(zip(means, stds)):
        ax.annotate(f"{mean:.1f} ms", (i, mean + sd), xytext=(0, 4),
                    textcoords="offset points", ha="center", fontweight="bold", fontsize=9)
    ax.set_xticks(range(3), labels, fontsize=8)
    ax.set_ylabel("wall time (ms)")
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
    bars = ax.bar(range(4), rates, color=[C_WARN, C_SEC, C_OK, C_MUTE], width=0.6)
    ax.set_yscale("log")
    rate_labels = [f"{r / 1e6:.2f} M/s" if r >= 1e6 else f"{r:,.0f}/s" for r in rates]
    ax.bar_label(bars, labels=rate_labels, padding=4, fontsize=9, fontweight="bold")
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
    fig.tight_layout(pad=1.4, h_pad=2.4, w_pad=2.5)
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
        "Where to find the evidence and rebuild the figures",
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
        "Decoded tables",
        "data/ holds measured results\nTSV tables and JSON records",
        fc=C_BG,
        ec=C_MUTE,
    )
    box(
        ax,
        35.5,
        24,
        29,
        13,
        "Measured timings",
        "BENCHMARKS.json stores timings\nfrom the benchmark run",
        fc="#fff6e5",
        ec=C_WARN,
    )
    box(
        ax,
        70,
        24,
        29,
        13,
        "Figure generator",
        "figs.py renders 12 PNGs\ninto figures/ for the report",
        fc="#eaf2f8",
        ec=C_MAIN,
    )
    arrow(ax, 64.7, 30.5, 69.8, 30.5)
    ax.plot([15.5, 15.5, 74, 74], [23.3, 20.8, 20.8, 23.1], color=C_MAIN, lw=1.1)
    arrow(ax, 74, 22.3, 74, 23.7)
    box(
        ax,
        10,
        4,
        36,
        13,
        "Reproduce the baseline",
        "run_offline_repro.py runs the VM\nusing the pinned payload inputs",
        fc="#e8f5ee",
        ec=C_OK,
    )
    box(
        ax,
        55,
        4,
        35,
        13,
        "Verify the checkout",
        "verify_all.sh checks integrity and tests\n.github/workflows/verify.yml runs CI",
        fc="#e8f5ee",
        ec=C_OK,
    )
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
def _finch_plate(H, filename, social=False):
    """A folded-paper finch: seven facets for the seven layers of the study."""
    from matplotlib.patches import Circle, Polygon

    ink, paper, mint = "#142f33", "#f6f2e6", "#8cd5bd"
    fig = plt.figure(figsize=(12.8, 6.4 if social else 5.4), facecolor=ink)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set(xlim=(0, 100), ylim=(0, 50))
    ax.axis("off")
    ax.plot([5, 95], [42.5, 42.5], color="#628581", lw=0.8)
    ax.plot([5, 95], [8, 8], color="#628581", lw=0.8)
    mono = {"family": "DejaVu Sans Mono", "fontsize": 10, "va": "center"}
    ax.text(5, 46, "FIELD NOTES   /   SOFTWARE ANATOMY", color=mint, **mono)
    ax.text(95, 46, "PLATE  01", ha="right", color=mint, **mono)
    ax.text(5, 30, "Hackthropic", color=paper, fontsize=49, weight="bold", va="center")
    ax.text(5.3, 20, "Inside Claude Desktop’s\ndevice-check VM", color=paper,
            fontsize=21, linespacing=1.22, va="center")
    ax.text(5, 4.3, "UMBER-FINCH   /   OFFLINE VM STUDY", color=mint, **mono)
    ax.text(95, 4.3, "L0 — L6", color=mint, ha="right", **mono)

    # A registration grid and three fold lines suggest a specimen drawing.
    for x in range(62, 95, 4):
        for y in range(12, 41, 4):
            ax.plot(x, y, ".", color="#476562", ms=2, zorder=1)
    facets = [
        ([(61, 13), (74, 18), (70, 22)], "#e5a158"),  # tail
        ([(70, 22), (74, 18), (82, 18), (87, 27)], "#e8cd94"),  # breast
        ([(65, 32), (70, 22), (85, 28)], "#86c6ac"),  # far wing
        ([(62, 36), (71, 21), (84, 29)], "#cfe8d4"),  # near wing
        ([(71, 21), (77, 23.5), (62, 36)], "#639c8b"),  # folded edge
        ([(81, 26), (84, 33), (88, 35), (92, 31), (87, 26)], "#ed9661"),
        ([(91, 31.8), (95, 30.2), (91, 29.4)], "#f6ebbd"),  # beak
    ]
    for vertices, color in facets:
        ax.add_patch(Polygon(vertices, closed=True, fc=color, ec=ink, lw=1, zorder=2))
    ax.add_patch(Circle((88.8, 32), .52, fc=ink, zorder=3))
    for dx in (0, 2.5):
        ax.plot([78 + dx, 77.6 + dx, 76.1 + dx], [18, 15, 15],
                lw=1, color="#e8cd94", zorder=1)
    fig.savefig(H / "figures" / filename, dpi=100 if social else 150, facecolor=ink)
    plt.close(fig)


def fig00_banner(H):
    _finch_plate(H, "00-hackthropic-banner.png")


def fig10_layers(H):
    fig, ax = plt.subplots(figsize=(12.8, 6.8))
    ax.set(xlim=(0, 100), ylim=(0, 72))
    ax.axis("off")
    ax.text(3, 69, "FIG 10   /   ANATOMY", fontsize=9, weight="bold", color=C_SEC)
    ax.text(3, 63.5, "Seven layers, from container to report", fontsize=19,
            weight="bold", color="#16324f")
    layers = [
        ("Encrypted container", "255,597 bytes across four encrypted blocks"),
        ("Plaintext container", "62,530 bytes holding the descriptor and Wasm"),
        ("Descriptor", "814-byte JSON table of codes and names"),
        ("Wasm interpreter", "61,712-byte module with 140 function bodies"),
        ("Host bridge", "JavaScript operations exposed to the bytecode"),
        ("Host environment", "Host functions and the app’s native ask interface"),
        ("Sealed report", "8,291 bytes, including a 16-byte integrity tag"),
    ]
    for i, (name, body) in enumerate(layers):
        y = 54 - 7.6 * i
        ax.add_patch(FancyBboxPatch((3, y-3), 94, 6, boxstyle="round,pad=0.15,rounding_size=0.65",
                                   fc="#eaf3ef" if i < 4 else "#f8efdf", ec="none"))
        ax.text(5, y, f"L{i}", va="center", family="DejaVu Sans Mono", fontsize=12, color="#426261")
        ax.text(13, y, name, va="center", fontsize=13, weight="bold", color="#142f33")
        ax.text(45, y, body, va="center", fontsize=11.8, color="#233c43")
    ax.text(3, 1.4, "Source: vm/re_layers.py   /   Published Windows payload 20.3155.1",
            fontsize=10, color="#4a5866")
    fig.tight_layout()
    fig.savefig(H / "figures" / "10-hackthropic-layers.png", dpi=150)
    plt.close(fig)


def fig11_social(H):
    """1280x640 GitHub repository social preview card."""
    _finch_plate(H, "11-github-social.png", social=True)


if __name__ == "__main__":
    print(make_all(Path(__file__).resolve().parent))
