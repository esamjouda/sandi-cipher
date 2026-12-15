"""Structural figures for the report.

The measured results are charts and belong in experiments.py. These are the
diagrams: the shape of a round, how a change spreads, and what the
authentication tag covers. They exist because those three things were only
written down in prose, ASCII art or pseudocode, none of which survives being
pasted into a report.

Everything that can be derived is derived. The diffusion figure works out
which words depend on the changed one by running the dependency rule, rather
than by colouring squares by hand, so it cannot disagree with the cipher.

Run from the code/ directory:

    python -m analysis.diagrams
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

INK = "#1a1c1f"
MUTED = "#6b7280"
ACCENT = "#2d7ff9"
WARM = "#e8590c"

#: The same four fills the Mermaid flowcharts use, so a reader moving between
#: a drawn diagram and a rendered flowchart sees one colour language: pale
#: blue for ordinary state, green for the cipher's own work, violet for
#: anything carrying key material, amber for what goes in and comes out.
FILL = "#eef2f8"
CORE = "#d7f2de"
KEYED = "#e7e1f7"
IO = "#fbeccb"
BAND = "#f7f8fa"
PALE = "#f3f4f6"
GOOD = CORE
TAG = "#f7d9ec"


def _canvas(width, height):
    import matplotlib.pyplot as plt
    figure, axes = plt.subplots(figsize=(width, height))
    axes.set_xlim(0, 100)
    axes.set_ylim(0, 100)
    axes.axis("off")
    return figure, axes


def _box(axes, x, y, w, h, label, fill=FILL, edge=INK, size=10, weight="normal"):
    from matplotlib.patches import FancyBboxPatch
    axes.add_patch(FancyBboxPatch(
        (x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2",
        linewidth=1.1, edgecolor=edge, facecolor=fill))
    axes.text(x + w / 2, y + h / 2, label, ha="center", va="center",
              fontsize=size, color=INK, fontweight=weight)


def _arrow(axes, start, end, colour=INK, style="-|>", width=1.1, dashed=False):
    from matplotlib.patches import FancyArrowPatch
    axes.add_patch(FancyArrowPatch(
        start, end, arrowstyle=style, mutation_scale=11,
        linewidth=width, color=colour,
        linestyle=(0, (3, 2)) if dashed else "solid",
        shrinkA=0, shrinkB=0))


def _xor(axes, x, y, r=1.9):
    from matplotlib.patches import Circle
    axes.add_patch(Circle((x, y), r, fill=True, facecolor="white",
                          edgecolor=INK, linewidth=1.1, zorder=3))
    axes.plot([x - r * 0.6, x + r * 0.6], [y, y], color=INK, lw=1.0, zorder=4)
    axes.plot([x, x], [y - r * 0.6, y + r * 0.6], color=INK, lw=1.0, zorder=4)


# ---------------------------------------------------------------------------
# 1. one round
# ---------------------------------------------------------------------------

def round_structure(path: Path) -> None:
    """The shape of a single round: two injections, then the mixing layer."""
    figure, axes = _canvas(9.6, 6.2)
    # A gutter on the left holds the stage labels, so they never sit on top
    # of a wire. Columns are spaced so each F box clears its target's XOR.
    columns = [29, 48, 70, 89]
    half = 8.0
    y_in, y_f, y_mid, y_out = 88.0, 64.0, 44.0, 14.0
    y_wire = y_f + 4.0

    from matplotlib.patches import Rectangle
    # A tint behind each stage separates the two halves at a glance without
    # drawing a border that would compete with the boxes.
    axes.add_patch(Rectangle((0, y_mid + 7), 100, 100 - (y_mid + 7) - 6,
                             facecolor=BAND, edgecolor="none", zorder=0))

    for x, label in zip(columns, ("W0 = A", "W1 = B", "W2 = C", "W3 = D")):
        _box(axes, x - half, y_in, half * 2, 8, label, fill=IO,
             weight="bold")

    axes.text(1, y_wire + 8, "Stage 1", fontsize=10, color=INK,
              fontweight="bold")
    axes.text(1, y_wire + 3.5, "the round function", fontsize=8.5,
              color=MUTED)
    axes.text(1, y_wire - 0.5, "goes into two words", fontsize=8.5,
              color=MUTED)

    for source, target, subkey in ((0, 1, "RK[2r]"), (2, 3, "RK[2r+1]")):
        sx, tx = columns[source], columns[target]
        fx = (sx + tx) / 2.0
        # the source runs straight down, with a branch into F
        _arrow(axes, (sx, y_in), (sx, y_mid + 8))
        _arrow(axes, (sx, y_wire), (fx - 5.5, y_wire))
        _box(axes, fx - 5.5, y_f, 11, 8, "F", fill=CORE, size=12,
             weight="bold")
        axes.text(fx, y_f - 3.2, subkey, ha="center", fontsize=8.5,
                  color=MUTED)
        # F output into the XOR sitting on the target's wire
        _arrow(axes, (fx + 5.5, y_wire), (tx - 2.2, y_wire), colour=WARM)
        _arrow(axes, (tx, y_in), (tx, y_wire + 2.2))
        _xor(axes, tx, y_wire)
        _arrow(axes, (tx, y_wire - 2.2), (tx, y_mid + 8))

    for x, label in zip(columns, ("A", "B' = B ⊕ F(A)", "C", "D' = D ⊕ F(C)")):
        _box(axes, x - half, y_mid, half * 2, 8, label, fill=FILL, size=9.5)

    axes.text(1, y_mid - 8, "Stage 2", fontsize=10, color=INK,
              fontweight="bold")
    axes.text(1, y_mid - 12.5, "the mixing layer,", fontsize=8.5, color=MUTED)
    axes.text(1, y_mid - 16.5, "rounds 1 to 15 only", fontsize=8.5,
              color=MUTED)

    for x, label in zip(columns, ("B'", "D'", "A ⊕ B'", "C ⊕ D'")):
        _box(axes, x - half, y_out, half * 2, 8, label, fill=IO,
             weight="bold")
    for i, x in enumerate(columns):
        axes.text(x, y_out - 5.5, f"new W{i}", ha="center", fontsize=9,
                  color=MUTED)

    # the two freshly updated words move to the front
    _arrow(axes, (columns[1], y_mid), (columns[0], y_out + 8),
           colour=ACCENT, width=1.4)
    _arrow(axes, (columns[3], y_mid), (columns[1], y_out + 8),
           colour=ACCENT, width=1.4)
    # each source is carried forward, masked by the word it just fed
    _arrow(axes, (columns[0], y_mid), (columns[2] - 2, y_out + 8),
           colour=WARM, width=1.4, dashed=True)
    _arrow(axes, (columns[2], y_mid), (columns[3] - 2, y_out + 8),
           colour=WARM, width=1.4, dashed=True)

    axes.text(50, 1.5,
              "Blue: the two updated words become the next round's inputs.    "
              "Orange: each source is XORed into the word it fed.",
              ha="center", fontsize=8.5, color=MUTED)
    axes.set_title("One round of SANDI", fontsize=13, color=INK, pad=4)
    figure.tight_layout()
    figure.savefig(path, dpi=200, facecolor="white")


# ---------------------------------------------------------------------------
# 2. how a change spreads
# ---------------------------------------------------------------------------

def _spread(matrix, changed, rounds=5):
    """Which words depend on input word `changed` after each round.

    matrix[j][i] = 1 means output word j takes input word i. The injection
    rule is applied first, exactly as a round does, then the layer.
    """
    dep = [{0}, {1}, {2}, {3}]
    history = [[changed in d for d in dep]]
    for _ in range(rounds):
        dep[1] = dep[1] | dep[0]
        dep[3] = dep[3] | dep[2]
        dep = [set().union(*(dep[i] for i in range(4) if matrix[j][i]))
               for j in range(4)]
        history.append([changed in d for d in dep])
    return history


def _slowest(matrix):
    """The input word that takes longest to reach all four, and how long.

    The diffusion round is a worst case over the input words, not the count
    for a convenient one: with a plain rotation a change in W0 arrives in
    three rounds but a change in W1 needs four, and four is the figure that
    describes the layer.
    """
    worst, worst_word = -1, 0
    for word in range(4):
        history = _spread(matrix, word)
        rounds = next(i for i, row in enumerate(history) if all(row))
        if rounds > worst:
            worst, worst_word = rounds, word
    return worst_word, worst


def diffusion_spread(path: Path) -> None:
    """Rounds needed before one changed word has reached all four."""
    rotation = [[0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1], [1, 0, 0, 0]]
    mixing = [[0, 1, 0, 0], [0, 0, 0, 1], [1, 1, 0, 0], [0, 0, 1, 1]]

    figure, axes = _canvas(9.6, 5.4)
    from matplotlib.patches import FancyBboxPatch
    # The row labels live in a gutter to the left of both panels, and the
    # panels are drawn only around their own grids. Sizing the tint to the
    # full half-width put its border under the labels and under the rule
    # that marks the round everything is reached.
    grids = (16, 60)
    for left in grids:
        axes.add_patch(FancyBboxPatch(
            (left - 3, 5), 42, 79,
            boxstyle="round,pad=0,rounding_size=1.5",
            facecolor=BAND, edgecolor="#e3e6ea", linewidth=1, zorder=0))
    axes.text(50, 95, "How far a change has spread after each round",
              ha="center", fontsize=12.5, color=INK, fontweight="bold")
    axes.text(50, 89,
              "A filled box depends on the word that changed. Worst case "
              "over the four starting words.",
              ha="center", fontsize=8.5, color=MUTED)

    for panel, (title, matrix) in enumerate(
            (("Plain rotation", rotation), ("Mixing layer M", mixing))):
        # Only the left panel carries the row labels; repeating them for the
        # right one would put text on top of the left panel's last box.
        left = grids[panel]
        word, rounds_needed = _slowest(matrix)
        axes.text(left + 17, 76, title, ha="center", fontsize=11,
                  color=INK, fontweight="bold")
        axes.text(left + 17, 70.5, f"change starts in W{word}", ha="center",
                  fontsize=8.5, color=MUTED)
        for r, row in enumerate(_spread(matrix, word, rounds=4)):
            y = 60 - r * 11.5
            reached = r == rounds_needed
            if panel == 0:
                axes.text(left - 6, y + 2.4,
                          "start" if r == 0 else f"round {r}", ha="right",
                          fontsize=8.5,
                          color=WARM if reached else MUTED,
                          fontweight="bold" if reached else "normal")
            for w, touched in enumerate(row):
                _box(axes, left + w * 9.2, y, 8.0, 5.6, f"W{w}",
                     fill=WARM if touched else "white",
                     edge=INK if touched else "#c3c8cf", size=8.5,
                     weight="bold" if touched else "normal")
            if reached:
                axes.plot([left - 0.5, left + 35], [y - 2.2, y - 2.2],
                          color=WARM, lw=1.4)
        # Sits below the last row. The rule above marks the round it happens
        # on, and for the slower layer that rule lands on the bottom row, so
        # the two need real clearance rather than a nominal gap.
        axes.text(left + 17, 8, f"all four reached after {rounds_needed} rounds",
                  ha="center", fontsize=10, color=WARM, fontweight="bold")

    figure.tight_layout()
    figure.savefig(path, dpi=200, facecolor="white")


# ---------------------------------------------------------------------------
# 3. what the tag covers
# ---------------------------------------------------------------------------

def authenticated_message(path: Path) -> None:
    """The container layout, and the span the tag is computed over."""
    figure, axes = _canvas(9.6, 2.6)
    parts = [("header", 8, KEYED), ("starting value", 16, FILL),
             ("encrypted text", 48, CORE), ("tag", 16, IO)]
    total = sum(size for _, size, _ in parts)
    left, span = 4.0, 92.0

    x = left
    covered_end = tag_centre = 0.0
    for name, size, colour in parts:
        w = span * size / total
        _box(axes, x, 58, w, 22, "", fill=colour)
        axes.text(x + w / 2, 71, name, ha="center", fontsize=9.5, color=INK,
                  fontweight="bold")
        axes.text(x + w / 2, 63, f"{size} bytes", ha="center", fontsize=8.5,
                  color=MUTED)
        if name == "encrypted text":
            covered_end = x + w
        if name == "tag":
            tag_centre = x + w / 2
        x += w

    # bracket under everything the tag commits to, then one short arrow up
    # into the tag itself. Routing it around the caption keeps them apart.
    axes.plot([left, covered_end], [51, 51], color=WARM, lw=1.5)
    for edge in (left, covered_end):
        axes.plot([edge, edge], [51, 55], color=WARM, lw=1.5)
    _arrow(axes, (covered_end, 51), (tag_centre, 56), colour=WARM, width=1.5)
    axes.text((left + covered_end) / 2, 41,
              "the tag is a fingerprint of all of this",
              ha="center", fontsize=10.5, color=WARM, fontweight="bold")

    axes.text(50, 22,
              "The header is not secret, but it chooses the mode and the key "
              "settings.\nCovering it stops an attacker rewriting those to "
              "switch the check off.",
              ha="center", fontsize=9, color=MUTED)
    axes.text(50, 89, "One sealed message, as it is sent", ha="center",
              fontsize=12.5, color=INK, fontweight="bold")
    figure.tight_layout()
    figure.savefig(path, dpi=200, facecolor="white")


# ---------------------------------------------------------------------------

def main() -> int:
    try:
        import matplotlib
        matplotlib.use("Agg")
    except ImportError:
        print("matplotlib is not installed; cannot draw the figures.")
        return 1

    directory = Path(__file__).resolve().parent / "figures"
    directory.mkdir(parents=True, exist_ok=True)
    drawings = [("round_structure.png", round_structure),
                ("diffusion_spread.png", diffusion_spread),
                ("authenticated_message.png", authenticated_message)]
    for name, draw in drawings:
        draw(directory / name)
        print(f"  wrote {name}")
    print(f"\nFigures written to {directory}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
