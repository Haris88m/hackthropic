"""Offline Agg layout regression. Run: python -I -B tests/test_figure_layout.py

Requires matplotlib. Use --generator /path/to/figs.py to compare another
generator; --root selects the directory with data/ and BENCHMARKS.json.
Only the figure generator runs, and all PNGs go into a temporary directory.
"""

import argparse
import itertools
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
# Expected number of text artists per diagram box (sorted). Do not silently
# ignore a missing box or a text anchor that has moved entirely out of its box.
BOX_LABELS = {
    "01": [2] * 6,
    "02": [2] * 9,
    "03": [2] * 5,
    "07": [1] * 18,
    "09": [2] * 5,
    "10": [3] * 7,
}
EPS = 1.0  # output pixel, for font/raster rounding


def _spill(inner, outer):
    return max(
        outer.x0 - inner.x0,
        outer.y0 - inner.y0,
        inner.x1 - outer.x1,
        inner.y1 - outer.y1,
        0,
    )


def _label(text):
    return repr(" ".join(text.get_text().split())[:64])


def _measure(fig, number, renderer, drawn):
    from matplotlib.patches import FancyBboxPatch
    from matplotlib.transforms import Bbox

    errors = []
    if not drawn:
        errors.append("no visible text measured")
    for text, extent in drawn.items():
        spill = _spill(extent, fig.bbox)
        if spill > EPS:
            errors.append(f"{_label(text)} exceeds canvas by {spill:.1f}px")

    if number not in BOX_LABELS:
        return errors
    counts = []
    for ax in fig.axes:
        boxes = [
            p for p in ax.patches if isinstance(p, FancyBboxPatch) and p.get_visible()
        ]
        labels = [t for t in ax.texts if t in drawn]
        for box in boxes:
            bounds = box.get_window_extent(renderer)
            members = []
            for t in labels:
                anchor = t.get_transform().transform(t.get_position())
                if bounds.contains(*anchor):
                    members.append(t)
                    spill = _spill(drawn[t], bounds)
                    if spill > EPS:
                        errors.append(f"{_label(t)} exceeds its box by {spill:.1f}px")
                else:
                    # A row caption can intrude into a box even without
                    # hitting its short (e.g. one-character) label.
                    hit = Bbox.intersection(drawn[t], bounds)
                    if hit is not None and min(hit.width, hit.height) > EPS:
                        errors.append(f"external label {_label(t)} intrudes into a box")
            counts.append(len(members))
        # Includes title/body siblings, adjacent cards, and unboxed captions.
        for a, b in itertools.combinations(labels, 2):
            hit = Bbox.intersection(drawn[a], drawn[b])
            if hit is not None and min(hit.width, hit.height) > EPS:
                errors.append(
                    f"{_label(a)} / {_label(b)} overlap "
                    f"({hit.width:.1f} x {hit.height:.1f}px)"
                )
    if sorted(counts) != BOX_LABELS[number]:
        errors.append(
            f"text counts per box: expected {BOX_LABELS[number]}, got {sorted(counts)}"
        )
    return errors


def check_layout(root, generator):
    import matplotlib as mpl

    mpl.use("Agg")
    from matplotlib.figure import Figure
    from matplotlib.text import Text

    failures, seen = [], []
    savefig, draw = Figure.savefig, Text.draw

    def inspect(fig, filename, *args, **kwargs):
        number = Path(filename).name.split("-")[0]
        seen.append(number)
        drawn, passes = {}, []

        def record(text, renderer):
            result = draw(text, renderer)
            if text.get_visible() and text.get_text().strip() and text.get_alpha() != 0:
                # Measure text, not an Annotation's optional arrow. Recording
                # draw calls avoids hidden axes and off-range log tick labels.
                drawn[text] = Text.get_window_extent(text, renderer).frozen()
            return result

        def on_draw(event):
            passes.append(_measure(fig, number, event.renderer, drawn))
            drawn.clear()

        cid = fig.canvas.mpl_connect("draw_event", on_draw)
        try:
            with patch.object(Text, "draw", record):
                result = savefig(fig, filename, *args, **kwargs)
        finally:
            fig.canvas.mpl_disconnect(cid)
        # bbox_inches="tight" can cause a preliminary measurement pass.
        for msg in passes[-1] if passes else ["no render pass captured"]:
            failures.append(f"figure {number}: {msg}")
        return result

    with tempfile.TemporaryDirectory(prefix="figure-layout-") as temp, mpl.rc_context():
        mpl.rcdefaults()
        dest = Path(temp)
        for name in ("data", "BENCHMARKS.json"):
            (dest / name).symlink_to((root / name).resolve(strict=True))
        (dest / "figures").mkdir()
        make_all = runpy.run_path(str(generator))["make_all"]
        with patch.object(Figure, "savefig", inspect):
            make_all(dest)
    if sorted(seen) != [f"{n:02}" for n in range(12)]:
        failures.append(f"expected one render each of 00–11, got {sorted(seen)}")
    return failures


class FigureLayoutTest(unittest.TestCase):
    def test_figure_layout(self):
        failures = check_layout(ROOT, ROOT / "figs.py")
        self.assertFalse(failures, "\n" + "\n".join(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--generator", type=Path)
    args = parser.parse_args()
    failures = check_layout(args.root, args.generator or args.root / "figs.py")
    if failures:
        raise SystemExit("\n".join(failures))
    print(
        "PASS: canvas text 00–11; diagram boxes and sibling text 01, 02, 03, 07, 09, 10"
    )
