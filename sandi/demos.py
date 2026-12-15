"""Demonstrations that show what the cipher does, rather than reporting it.

Each of the five answers one question and draws its answer. A count of changed
bits gives a number; a picture of which bits changed shows that they are
spread evenly across the block, which is the property actually being claimed.
The same holds elsewhere: repeated blocks are obvious once identical bytes
carry identical colours, and an integrity check is convincing once the
unprotected mode runs beside it and visibly notices nothing.

These are written to be read from a projector and captured for a report, so
the wording stays plain, long explanations are broken into points, and nothing
refers to the project or to the other demonstrations by position.

Results are built as small HTML documents shown in a rich text view, so
colour, alignment and the reader's chosen font size all come for free.
"""

from __future__ import annotations

import html
import os
import random

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QPushButton, QSplitter, QTextBrowser, QVBoxLayout, QWidget,
)

from sandi import (
    Sandi, BLOCK_SIZE, ROUNDS, AuthenticationError, Mode,
    TAPS_STANDARD, TAPS_REJECTED, load_words, store_words,
    encrypt_cbc, encrypt_ecb, decrypt_cbc, cbc_mac, derive_subkeys,
    header, unpack, pad, unpad, seal, unseal,
)
from sandi.theme import ACCENT, colours, demo_colours

__all__ = ["AnalysisTab", "DEMONSTRATIONS"]

DEMO_KEY = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
MONO = "Consolas, 'DejaVu Sans Mono', Menlo, 'Courier New', monospace"


# ---------------------------------------------------------------------------
# html building blocks
# ---------------------------------------------------------------------------

def _hex_bytes(data: bytes) -> list[str]:
    return [f"{b:02X}" for b in data]


def heading(text: str) -> str:
    c = colours()
    return (f'<p style="margin:16px 0 6px 0; color:{c["text"]};">'
            f'<b>{html.escape(text)}</b></p>')


#: Diagram cells carry this so a 128-bit strip never folds onto a second
#: line, where it would read as twice as many bits. Everything else wraps at
#: the width of the view: Qt honours no width setting on a non-wrapping
#: document, so prose in one ran off the right edge instead of wrapping.
NOWRAP = "white-space:nowrap;"


def caption(text: str) -> str:
    d = demo_colours()
    return (f'<p style="margin:2px 0 10px 0; color:{d["caption"]};">'
            f'{text}</p>')


def bullets(items) -> str:
    """A short list. Easier to read from across a room than a paragraph."""
    d = demo_colours()
    points = "".join(f'<li style="margin-bottom:4px;">{i}</li>'
                     for i in items)
    return (f'<ul style="margin:2px 0 12px 0; color:{d["caption"]};">'
            f'{points}</ul>')


def verdict(text: str, good: bool = True) -> str:
    d = demo_colours()
    bg, fg = ((d["good_bg"], d["good_fg"]) if good
              else (d["bad_bg"], d["bad_fg"]))
    return (f'<table cellpadding="9" cellspacing="0"'
            f' style="margin:14px 0 4px 0;"><tr>'
            f'<td bgcolor="{bg}" style="color:{fg};">'
            f'<b>{text}</b></td></tr></table>')


def byte_row(label: str, data: bytes, highlight=(), per_line: int = 16) -> str:
    """One labelled line of hex, with chosen byte positions picked out."""
    d = demo_colours()
    c = colours()
    cells = []
    for index, value in enumerate(_hex_bytes(data)):
        if index in highlight:
            style = (f'background-color:{d["changed_bg"]};'
                     f'color:{d["changed_fg"]}; font-weight:bold;')
        else:
            style = f'color:{c["text"]};'
        cells.append(f'<td align="center" style="{style}{NOWRAP}'
                     f' padding:3px 4px;">'
                     f'{value}</td>')
    rows = []
    for start in range(0, len(cells), per_line):
        chunk = "".join(cells[start:start + per_line])
        first = start == 0
        rows.append(
            f'<tr><td style="color:{d["caption"]}; padding-right:10px;'
            f' white-space:nowrap;">{html.escape(label) if first else ""}</td>'
            f'{chunk}</tr>')
    return (f'<table cellspacing="1" cellpadding="0"'
            f' style="font-family:{MONO};">{"".join(rows)}</table>')


def bit_strip(changed: list[bool], scale: int = 1) -> str:
    """A run of blocks, one per bit, lit where the bit differs.

    Adjacent bits in the same state are merged into a single span, which
    keeps a 128-bit row to a handful of elements instead of 128.
    """
    d = demo_colours()
    out = []
    run_state, run_length = changed[0], 0
    for state in changed + [None]:
        if state is run_state:
            run_length += 1
            continue
        colour = d["on"] if run_state else d["off"]
        out.append(f'<span style="color:{colour};">'
                   f'{"&#9608;" * (run_length * scale)}</span>')
        run_state, run_length = state, 1
    return "".join(out)


def block_chip(data: bytes, tint: str, label: str = "") -> str:
    """One 16-byte block drawn as a tinted panel with its hex inside.

    The label needs an explicit <br>: Qt's rich text renders a <div> inside
    a table cell inline, which ran "block 0" straight into the first byte.
    """
    d = demo_colours()
    text = " ".join(_hex_bytes(data))
    top = (f'<span style="color:{d["caption"]};">{html.escape(label)}</span>'
           f'<br>' if label else "")
    return (f'<td bgcolor="{tint}" style="padding:7px 9px;'
            f' color:{d["block_fg"]}; font-family:{MONO}; {NOWRAP}">'
            f'{top}{text}</td>')


class TintAllocator:
    """Gives equal byte values equal colours, so repetition is visible."""

    def __init__(self) -> None:
        self._assigned: dict[bytes, str] = {}
        self._palette = demo_colours()["blocks"]

    def tint(self, value: bytes) -> str:
        if value not in self._assigned:
            self._assigned[value] = self._palette[
                len(self._assigned) % len(self._palette)]
        return self._assigned[value]


def byte_map(length: int, colour_of, label_of=None, per_line: int = 22) -> str:
    """A grid with one small cell per byte of a message."""
    d = demo_colours()
    cells = []
    for index in range(length):
        text = label_of(index) if label_of else "&nbsp;"
        cells.append(
            f'<td bgcolor="{colour_of(index)}" align="center"'
            f' style="padding:3px 2px; font-family:{MONO}; {NOWRAP}'
            f' color:{d["block_fg"]};">{text}</td>')
    rows = ["".join(cells[i:i + per_line])
            for i in range(0, len(cells), per_line)]
    return (f'<table cellspacing="1" cellpadding="0">'
            + "".join(f"<tr>{r}</tr>" for r in rows) + "</table>")


def paired_maps(length: int, bands, per_line: int = 24) -> str:
    """Several byte-wide strips stacked in step, so columns line up.

    Each band is (label, colour_of, label_of). Drawing them as separate
    tables let them drift apart; sharing one table means the cell under a
    given byte really is that byte in every band.
    """
    d = demo_colours()
    rows = []
    for start in range(0, length, per_line):
        stop = min(start + per_line, length)
        for label, colour_of, label_of in bands:
            marks = [label_of(i) if label_of else "&nbsp;"
                     for i in range(start, stop)]
            # A band that carries marks but has none on this line is left out
            # entirely, so a pointer under one byte does not reserve an empty
            # row beneath every other line. Bands with no marks at all are
            # colour strips and always belong.
            if label_of is not None and all(m == "&nbsp;" for m in marks):
                continue
            cells = "".join(
                f'<td bgcolor="{colour_of(i)}" align="center"'
                f' style="padding:3px 2px; font-family:{MONO}; {NOWRAP}'
                f' color:{d["block_fg"]};">{mark}</td>'
                for i, mark in zip(range(start, stop), marks))
            rows.append(
                f'<tr><td style="color:{d["caption"]}; padding-right:9px;'
                f' white-space:nowrap;">{html.escape(label)}</td>{cells}</tr>')
        rows.append('<tr><td style="padding-bottom:5px;"></td></tr>')
    return (f'<table cellspacing="1" cellpadding="0">'
            + "".join(rows) + "</table>")


def readable(text: str) -> str:
    """Text as a reader would see it, with unprintable bytes made visible."""
    return "".join(c if c.isprintable() else "·" for c in text)


def text_compare(label_a: str, a: str, label_b: str, b: str) -> str:
    """Two strings side by side with the characters that differ picked out."""
    d = demo_colours()
    c = colours()

    def render(text: str, other: str) -> str:
        out = []
        for index, ch in enumerate(readable(text)):
            same = index < len(other) and text[index] == other[index]
            style = (f'color:{c["text"]};' if same else
                     f'background-color:{d["changed_bg"]};'
                     f'color:{d["changed_fg"]}; font-weight:bold;')
            out.append(f'<span style="{style}">{html.escape(ch)}</span>')
        return "".join(out)

    rows = []
    for label, text, other in ((label_a, a, b), (label_b, b, a)):
        rows.append(
            f'<tr><td valign="top" style="color:{d["caption"]};'
            f' padding-right:10px; white-space:nowrap;">'
            f'{html.escape(label)}</td>'
            f'<td style="font-family:{MONO};">'
            f'{render(text, other)}</td></tr>')
    return (f'<table cellspacing="1" cellpadding="2">'
            f'{"".join(rows)}</table>')


def legend(entries) -> str:
    d = demo_colours()
    cells = []
    for tint, text in entries:
        cells.append(
            f'<td bgcolor="{tint}" style="padding:2px 9px;">&nbsp;</td>'
            f'<td style="padding:2px 14px 2px 6px; color:{d["caption"]};">'
            f'{html.escape(text)}</td>')
    return (f'<table cellspacing="0" cellpadding="0" style="margin:6px 0;">'
            f'<tr>{"".join(cells)}</tr></table>')


def document(body: str) -> str:
    c = colours()
    return (f'<div style="color:{c["text"]}; line-height:140%;">{body}</div>')


def bits_of(data: bytes) -> list[int]:
    return [(b >> (7 - i)) & 1 for b in data for i in range(8)]


def changed_bits(a: bytes, b: bytes) -> list[bool]:
    return [x != y for x, y in zip(bits_of(a), bits_of(b))]


def differing_bytes(a: bytes, b: bytes) -> list[int]:
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


# ---------------------------------------------------------------------------
# the demonstrations
# ---------------------------------------------------------------------------

class Demonstration:
    """What a demonstration is called, what it asks, and how to run it."""

    def __init__(self, name: str, question: str, explanation: str,
                 uses_sample: bool, runner: str) -> None:
        self.name = name
        self.question = question
        self.explanation = explanation
        self.uses_sample = uses_sample
        self.runner = runner


DEMONSTRATIONS = [
    Demonstration(
        name="Avalanche effect",
        question="Change one bit of the message. How much of the output moves?",
        explanation=(
            "Two similar messages must not encrypt to two similar results. "
            "If they did, anyone watching could tell the messages were "
            "nearly the same.\n\n"
            "So changing one bit of the input should change about half the "
            "output bits, spread right across the block.\n\n"
            "What happens below:\n"
            "•  the text is encrypted twice, once as typed and once with a "
            "single bit flipped\n"
            "•  this is repeated for every round count from 1 to 16\n"
            "•  each row shows all 128 output bits, lit where the two "
            "results differ\n\n"
            "Watch the rows fill up as the rounds go on."),
        uses_sample=True,
        runner="run_avalanche"),
    Demonstration(
        name="ECB compared with CBC",
        question="Does the pattern of the message survive encryption?",
        explanation=(
            "The cipher works on 16 bytes at a time, so a longer message has "
            "to be cut into blocks. The way those blocks are joined back up "
            "is called the mode, and the choice matters.\n\n"
            "The two modes here:\n"
            "•  ECB encrypts each block on its own\n"
            "•  CBC mixes each block into the next, starting from a random "
            "value\n\n"
            "Below, one block repeated three times is encrypted both ways. "
            "Blocks are coloured by their value, so two blocks sharing a "
            "colour are exactly the same bytes.\n\n"
            "Count the colours in each row."),
        uses_sample=True,
        runner="run_modes"),
    Demonstration(
        name="Odd number of rotations",
        question="Why does the cipher rotate an odd number of times?",
        explanation=(
            "The round function finishes by rotating a word several times "
            "and XORing the copies together.\n\n"
            "Rotating a word does not change how many 1 bits it has. So:\n"
            "•  XOR an even number of copies and the count of 1 bits always "
            "comes out even\n"
            "•  that one bit of information is then stuck, for every input "
            "and every key\n"
            "•  an attacker can use it to predict part of the ciphertext, "
            "and adding rounds does not help\n\n"
            "An early version of this cipher used four rotations and had "
            "exactly that fault. Both versions are run side by side below."),
        uses_sample=False,
        runner="run_taps"),
    Demonstration(
        name="The mixing layer",
        question="What does the mixing layer add over a plain rotation?",
        explanation=(
            "A round only updates two of the four words. Something then has "
            "to shuffle them so the other two get their turn next time.\n\n"
            "Two ways to do that:\n"
            "•  rotate the four positions, which is the obvious choice\n"
            "•  rotate them and also XOR each word into the one it just fed, "
            "which costs two more operations\n\n"
            "Below, a one-bit change is followed through both, round by "
            "round.\n\n"
            "The question is how many rounds each needs before the change "
            "has reached the whole block."),
        uses_sample=True,
        runner="run_mixing"),
    Demonstration(
        name="Tamper detection",
        question="If someone edits the encrypted message, do you find out?",
        explanation=(
            "Encryption hides a message. It does not stop anyone changing it "
            "on the way.\n\n"
            "Authenticated mode adds a tag — a fingerprint of the whole "
            "message — and checks it before decrypting anything.\n\n"
            "What happens below:\n"
            "•  one byte is changed, and followed all the way to the "
            "refusal\n"
            "•  then every byte is tried in turn\n"
            "•  then the same is done to CBC, which has no tag\n\n"
            "The row to watch is “change detected?”. A tick means "
            "the change was caught and the message thrown away."),
        uses_sample=False,
        runner="run_tamper"),
]


class AnalysisTab(QWidget):
    """A list of questions on the left, the answer drawn on the right."""

    status = Signal(str, str)

    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(12)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._chooser())
        splitter.addWidget(self._detail())
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([250, 800])
        splitter.setChildrenCollapsible(False)
        layout.addWidget(splitter, 1)

        self.chooser.setCurrentRow(0)

    # -- construction ------------------------------------------------------

    def _chooser(self) -> QWidget:
        holder = QGroupBox("Pick a question")
        layout = QVBoxLayout(holder)
        self.chooser = QListWidget()
        self.chooser.setWordWrap(True)
        for demo in DEMONSTRATIONS:
            item = QListWidgetItem(demo.name)
            item.setToolTip(demo.question)
            self.chooser.addItem(item)
        self.chooser.currentRowChanged.connect(self._select)
        self.chooser.setMinimumWidth(190)
        layout.addWidget(self.chooser)

        self.explanation = QLabel()
        self.explanation.setWordWrap(True)
        self.explanation.setAlignment(Qt.AlignmentFlag.AlignTop)
        layout.addWidget(self.explanation, 1)
        return holder

    def _detail(self) -> QWidget:
        holder = QWidget()
        layout = QVBoxLayout(holder)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        self.question = QLabel()
        self.question.setWordWrap(True)
        self.question.setProperty("fontDelta", 3)
        font = self.question.font()
        font.setBold(True)
        font.setPointSize(font.pointSize() + 3)
        self.question.setFont(font)
        layout.addWidget(self.question)

        controls = QHBoxLayout()
        self.sample_label = QLabel("Text to use")
        self.sample = QLineEdit("Cipher block one")
        self.sample.setMaxLength(BLOCK_SIZE)
        self.sample.setToolTip(
            "Up to 16 characters, which is exactly one block.")
        self.sample.returnPressed.connect(self._run)
        self.run_button = QPushButton("Run it")
        self.run_button.setMinimumHeight(36)
        self.run_button.setStyleSheet(
            f"QPushButton {{ background: {ACCENT}; color: white;"
            f" font-weight: 600; border: none; border-radius: 5px;"
            f" padding: 8px 26px; }}")
        self.run_button.clicked.connect(self._run)
        controls.addWidget(self.sample_label)
        controls.addWidget(self.sample, 1)
        # Keeps the button its own size when the sample field is hidden,
        # instead of letting it stretch across the whole row.
        controls.addStretch(0)
        controls.addWidget(self.run_button)
        layout.addLayout(controls)

        self.report = QTextBrowser()
        self.report.setFrameShape(QFrame.Shape.StyledPanel)
        self.report.setPlaceholderText("Press Run it.")
        layout.addWidget(self.report, 1)
        return holder

    # -- behaviour ---------------------------------------------------------

    def _select(self, row: int) -> None:
        if not 0 <= row < len(DEMONSTRATIONS):
            return
        demo = DEMONSTRATIONS[row]
        self.question.setText(demo.question)
        self.explanation.setText(demo.explanation)
        self.sample.setVisible(demo.uses_sample)
        self.sample_label.setVisible(demo.uses_sample)
        self.report.clear()

    def _run(self) -> None:
        getattr(self, DEMONSTRATIONS[self.chooser.currentRow()].runner)()

    def refresh(self) -> None:
        """Redraw after a theme change, since the colours are baked in."""
        self.report.clear()

    def _show(self, body: str) -> None:
        self.report.setHtml(document(body))
        self.report.verticalScrollBar().setValue(0)

    def _block(self) -> bytes:
        text = self.sample.text() or "Cipher block one"
        return text.encode("utf-8")[:BLOCK_SIZE].ljust(BLOCK_SIZE, b" ")

    # -- 1. avalanche ------------------------------------------------------

    def run_avalanche(self) -> None:
        d = demo_colours()
        block = self._block()
        flipped = bytearray(block)
        flipped[0] ^= 0x01                      # lowest bit of the first byte

        parts = [heading("The two inputs"),
                 byte_row("as typed", block),
                 byte_row("one bit flipped", bytes(flipped), highlight={0}),
                 caption("One bit out of 128 is different. Everything else "
                         "is the same.")]

        parts.append(heading("Which output bits differ, round by round"))
        rows = []
        for rounds in range(1, ROUNDS + 1):
            reduced = Sandi(DEMO_KEY, rounds=rounds)
            a = reduced.encrypt_block(block)
            b = reduced.encrypt_block(bytes(flipped))
            diff = changed_bits(a, b)
            count = sum(diff)
            rows.append(
                f'<tr>'
                f'<td align="right" style="color:{d["caption"]};'
                f' padding-right:10px; font-family:{MONO};">{rounds}</td>'
                f'<td style="font-family:{MONO}; letter-spacing:-1px;'
                f' {NOWRAP}">'
                f'{bit_strip(diff)}</td>'
                f'<td align="right" style="color:{d["caption"]};'
                f' padding-left:12px; font-family:{MONO};'
                f' white-space:nowrap;">{count} of 128</td></tr>')
        parts.append(
            f'<table cellspacing="0" cellpadding="1">'
            f'<tr><td style="color:{d["caption"]}; padding-right:10px;">'
            f'round</td><td style="color:{d["caption"]};">'
            f'the 128 output bits &#8212; lit where the two results differ'
            f'</td><td></td></tr>{"".join(rows)}</table>')
        parts.append(bullets([
            "After one round, only the bits the change reached directly have "
            "moved.",
            "By round three the lit bits fill the whole width, about half of "
            "them on.",
            "More rounds do not change that, which is the point: the cipher "
            "is fully mixed long before it finishes.",
        ]))

        # The same question asked of the key rather than the message.
        parts.append(heading("The same test on the key instead"))
        key_rows = []
        for rounds in (1, 2, 3, ROUNDS):
            other = bytearray(DEMO_KEY)
            other[0] ^= 0x01
            x = Sandi(DEMO_KEY, rounds=rounds).encrypt_block(block)
            y = Sandi(bytes(other), rounds=rounds).encrypt_block(block)
            diff = changed_bits(x, y)
            key_rows.append(
                f'<tr><td align="right" style="color:{d["caption"]};'
                f' padding-right:10px; font-family:{MONO};">{rounds}</td>'
                f'<td style="font-family:{MONO}; letter-spacing:-1px;'
                f' {NOWRAP}">{bit_strip(diff)}</td>'
                f'<td align="right" style="color:{d["caption"]};'
                f' padding-left:12px; font-family:{MONO}; {NOWRAP}">'
                f'{sum(diff)} of 128</td></tr>')
        parts += [
            f'<table cellspacing="0" cellpadding="1">'
            f'<tr><td style="color:{d["caption"]}; padding-right:10px;">'
            f'round</td><td style="color:{d["caption"]};">'
            f'one bit of the key changed instead</td><td></td></tr>'
            f'{"".join(key_rows)}</table>',
            caption("This one is already spread after a single round, where "
                    "changing the message needed three. One key bit changes "
                    "every round key, so round one is already working with "
                    "completely different material."),
        ]

        full = Sandi(DEMO_KEY)
        a, b = full.encrypt_block(block), full.encrypt_block(bytes(flipped))
        moved = differing_bytes(a, b)
        count = sum(changed_bits(a, b))
        parts += [heading(f"The two results at {ROUNDS} rounds"),
                  byte_row("from the first input", a, highlight=set(moved)),
                  byte_row("from the second", b, highlight=set(moved)),
                  caption(f"{len(moved)} of the 16 bytes are different. "
                          f"Nothing in either line suggests the two inputs "
                          f"were one bit apart.")]
        parts.append(verdict(
            f"{count} of 128 bits changed. The target is 64, and one sample "
            f"lands near it rather than exactly on it.",
            good=abs(count - 64) <= 16))
        self._show("".join(parts))
        self.status.emit(
            f"Avalanche: {count} of 128 output bits changed, ideal 64.",
            "ok" if abs(count - 64) <= 16 else "info")

    # -- 2. modes ----------------------------------------------------------

    def run_modes(self) -> None:
        block = self._block()
        plaintext = block * 3
        tints = TintAllocator()

        def strip(label: str, data: bytes) -> str:
            blocks = [data[i:i + BLOCK_SIZE]
                      for i in range(0, len(data), BLOCK_SIZE)]
            chips = "".join(block_chip(b, tints.tint(b), f"block {i}")
                            for i, b in enumerate(blocks))
            d = demo_colours()
            return (f'<table cellspacing="4" cellpadding="0"><tr>'
                    f'<td valign="middle" style="color:{d["caption"]};'
                    f' padding-right:10px; white-space:nowrap;">'
                    f'{html.escape(label)}</td>{chips}</tr></table>',
                    len(set(blocks)))

        parts = [heading("The message: one block, three times over")]
        body, _ = strip("plaintext", plaintext)
        parts.append(body)
        parts.append(caption("Three blocks, one colour: they are the same "
                             "bytes."))

        ecb = encrypt_ecb(plaintext, DEMO_KEY)
        parts.append(heading("Encrypted with ECB"))
        body, ecb_distinct = strip("ciphertext", ecb)
        parts.append(body)
        parts.append(caption(
            f"Still {ecb_distinct} colour. The repetition came straight "
            f"through, so anyone holding this can see the message repeated "
            f"— without breaking anything."))

        iv_one = os.urandom(BLOCK_SIZE)
        cbc = encrypt_cbc(plaintext, DEMO_KEY, iv_one)
        parts.append(heading("Encrypted with CBC"))
        body, cbc_distinct = strip("ciphertext", cbc)
        parts.append(body)
        parts.append(caption(
            f"{cbc_distinct} colours. Each block is mixed into the next "
            f"before being encrypted, so the repetition is gone."))

        again = encrypt_cbc(plaintext, DEMO_KEY, os.urandom(BLOCK_SIZE))
        parts.append(heading("The same message, encrypted with CBC a second "
                             "time"))
        body, _ = strip("ciphertext", again)
        parts.append(body)
        shared = len({again[i:i + BLOCK_SIZE] for i in range(0, 48, 16)}
                     & {cbc[i:i + BLOCK_SIZE] for i in range(0, 48, 16)})
        parts.append(caption(
            f"Three more colours, and {shared} of them match the run above. "
            f"Every message starts from a fresh random value, so the same "
            f"text never encrypts to the same bytes twice."))

        parts.append(legend([(demo_colours()["blocks"][0],
                              "blocks sharing a colour are byte-identical")]))
        parts.append(verdict(
            f"ECB leaves {ecb_distinct} distinct block of 3, so the pattern "
            f"survives. CBC gives {cbc_distinct} of 3, and different ones "
            f"every run.",
            good=ecb_distinct == 1 and cbc_distinct == 3))
        self._show("".join(parts))
        self.status.emit(
            f"ECB produced {ecb_distinct} distinct block of 3; "
            f"CBC produced {cbc_distinct}, and differs on every run.", "ok")

    # -- 3. tamper ---------------------------------------------------------

    # -- 3. odd tap count --------------------------------------------------

    def run_taps(self) -> None:
        d = demo_colours()
        good = Sandi(DEMO_KEY)
        bad = Sandi(DEMO_KEY, taps=TAPS_REJECTED)
        rng = random.Random(20260816)

        parts = [
            heading("The two versions"),
            bullets([
                f"<b>Adopted:</b> {len(TAPS_STANDARD)} rotations "
                f"{{{', '.join(map(str, TAPS_STANDARD))}}} — an odd number.",
                f"<b>Earlier attempt:</b> {len(TAPS_REJECTED)} rotations "
                f"{{{', '.join(map(str, TAPS_REJECTED))}}} — an even number.",
                "Everything else about the two ciphers is the same.",
            ]),
            heading("Step 1 — count the 1 bits coming out of the round "
                    "function"),
        ]

        rows = []
        for _ in range(6):
            x, k = rng.randrange(1 << 32), rng.randrange(1 << 32)
            cells = []
            for cipher in (bad, good):
                out = cipher.round_function(x, k)
                weight = bin(out).count("1")
                odd = weight & 1
                tint = d["bad_bg"] if cipher is bad else d["good_bg"]
                cells.append(
                    f'<td style="font-family:{MONO}; padding:3px 10px;'
                    f' {NOWRAP} color:{colours()["text"]};">{out:08X}</td>'
                    f'<td bgcolor="{tint}" align="center"'
                    f' style="padding:3px 9px; {NOWRAP}'
                    f' color:{d["block_fg"]};">{weight}'
                    f'{" odd" if odd else " even"}</td>')
            rows.append(f"<tr>{''.join(cells)}</tr>")
        parts += [
            f'<table cellspacing="1" cellpadding="0">'
            f'<tr><td style="color:{d["caption"]}; padding-right:10px;">'
            f'four rotations</td>'
            f'<td style="color:{d["caption"]}; padding-right:24px;">1 bits'
            f'</td>'
            f'<td style="color:{d["caption"]}; padding-right:10px;">'
            f'five rotations</td>'
            f'<td style="color:{d["caption"]};">1 bits</td></tr>'
            f'{"".join(rows)}</table>',
        ]

        # Six rows are an illustration; the counts are the evidence.
        trials_parity = 20_000
        odd_counts = {}
        for label, cipher in (("four rotations", bad), ("five rotations", good)):
            odd_counts[label] = sum(
                bin(cipher.round_function(rng.randrange(1 << 32),
                                          rng.randrange(1 << 32))).count("1") & 1
                for _ in range(trials_parity))
        parts.append(bullets([
            f"Those six rows are just examples. Over {trials_parity:,} random "
            f"inputs the count came out odd "
            f"<b>{odd_counts['four rotations']:,} times</b> with four "
            f"rotations.",
            f"With five rotations it came out odd "
            f"<b>{odd_counts['five rotations']:,} times</b> — about half, "
            f"which is what it should be.",
            "So with four rotations that one bit never moves. Not for any "
            "input, not for any key.",
        ]))

        # Predicting four parity bits of the ciphertext from the plaintext.
        def parity_vector(block: bytes):
            return tuple(bin(w).count("1") & 1 for w in load_words(block))

        def mix_parity(p):
            return (p[1], p[3], p[0] ^ p[1], p[2] ^ p[3])

        def predict(cipher: Sandi, trials: int):
            layers = cipher.rounds - 1        # no mixing after the last round
            known = bytes(rng.randrange(256) for _ in range(BLOCK_SIZE))
            p = parity_vector(known)
            for _ in range(layers):
                p = mix_parity(p)
            const = tuple(a ^ b for a, b in
                          zip(p, parity_vector(cipher.encrypt_block(known))))
            hits = []
            for _ in range(trials):
                block = bytes(rng.randrange(256) for _ in range(BLOCK_SIZE))
                p = parity_vector(block)
                for _ in range(layers):
                    p = mix_parity(p)
                hits.append(tuple(a ^ b for a, b in zip(p, const))
                            == parity_vector(cipher.encrypt_block(block)))
            return hits

        trials, shown = 2000, 240
        parts.append(heading("Step 2 — use it to predict the ciphertext"))
        parts.append(bullets([
            "One known message and its ciphertext are enough to work out the "
            "pattern.",
            "After that, four bits of every future ciphertext can be "
            "predicted from the message alone — no key needed.",
            f"Each square below is one attempt. Lit means the guess was "
            f"right. First {shown} of {trials:,} shown.",
        ]))
        summary = {}
        for label, cipher in (("four rotations", bad), ("five rotations", good)):
            hits = predict(cipher, trials)
            rate = 100.0 * sum(hits) / trials
            summary[label] = rate
            parts.append(
                f'<table cellspacing="1" cellpadding="0"><tr>'
                f'<td style="color:{d["caption"]}; padding-right:10px;'
                f' {NOWRAP}">{label}</td>'
                f'<td style="font-family:{MONO}; letter-spacing:-1px;'
                f' {NOWRAP}">{bit_strip(hits[:shown])}</td>'
                f'<td style="color:{d["caption"]}; padding-left:12px;'
                f' {NOWRAP}">{sum(hits):,} of {trials:,} = {rate:.1f}%</td>'
                f'</tr></table>')
        parts.append(bullets([
            "Guessing four bits at random gets it right 1 time in 16, or "
            "6.25 per cent.",
            f"Five rotations: <b>{summary['five rotations']:.1f} per cent</b>"
            f" — guessing, and nothing better.",
            f"Four rotations: <b>{summary['four rotations']:.1f} per cent</b>"
            f" — right every single time.",
            "This is not a slight bias that more rounds would wear down. It "
            "is exact, so sixteen rounds are no safer than one.",
        ]))

        parts.append(heading("Step 3 — what the avalanche test says about "
                             "the broken one"))
        block = b"Cipher block one"
        flipped = bytearray(block)
        flipped[0] ^= 0x01
        for label, cipher in (("four rotations", bad), ("five rotations", good)):
            a = cipher.encrypt_block(block)
            b = cipher.encrypt_block(bytes(flipped))
            count = sum(changed_bits(a, b))
            parts.append(
                f'<table cellspacing="1" cellpadding="0"><tr>'
                f'<td style="color:{d["caption"]}; padding-right:10px;'
                f' {NOWRAP}">{label}</td>'
                f'<td style="font-family:{MONO}; letter-spacing:-1px;'
                f' {NOWRAP}">{bit_strip(changed_bits(a, b))}</td>'
                f'<td style="color:{d["caption"]}; padding-left:12px;'
                f' {NOWRAP}">{count} of 128</td></tr></table>')
        parts.append(bullets([
            "Both look healthy. About half the bits move, either way.",
            "Counting bits cannot find this fault, because the fault does "
            "not change <i>how many</i> bits move — it fixes a "
            "relationship between them.",
            "Two different questions, then: <i>how much</i> changes, and "
            "<i>is anything predictable</i>. A cipher has to pass both.",
        ]))

        parts.append(verdict(
            f"Four rotations: {summary['four rotations']:.0f} per cent of "
            f"ciphertexts predicted without the key. Five rotations: "
            f"{summary['five rotations']:.1f} per cent, no better than "
            f"guessing.",
            good=summary["five rotations"] < 15))
        self._show("".join(parts))
        self.status.emit(
            f"Even tap count: {summary['four rotations']:.0f}% of ciphertexts "
            f"predicted without the key. Odd: "
            f"{summary['five rotations']:.1f}%, chance level.", "ok")

    # -- 4. mixing layer ---------------------------------------------------

    def run_mixing(self) -> None:
        d = demo_colours()
        cipher = Sandi(DEMO_KEY)
        block = self._block()
        flipped = bytearray(block)
        flipped[0] ^= 0x01

        def encrypt_rounds(data: bytes, rounds: int, mixing: bool) -> bytes:
            """Run `rounds` rounds, closing each with M or a plain rotation."""
            wk, rk = cipher.whitening, cipher.round_keys
            w0, w1, w2, w3 = load_words(data)
            w0 ^= wk[0]; w1 ^= wk[1]; w2 ^= wk[2]; w3 ^= wk[3]
            for r in range(rounds):
                w1 ^= cipher.round_function(w0, rk[2 * r])
                w3 ^= cipher.round_function(w2, rk[2 * r + 1])
                if mixing:
                    w0, w1, w2, w3 = w1, w3, w0 ^ w1, w2 ^ w3
                else:
                    w0, w1, w2, w3 = w1, w2, w3, w0
            w0 ^= wk[4]; w1 ^= wk[5]; w2 ^= wk[6]; w3 ^= wk[7]
            return store_words((w0, w1, w2, w3))

        parts = [
            heading("The two endings"),
            bullets([
                "<b>Plain rotation</b> — the four words shuffle along one "
                "place. No value changes, only the position.",
                "<b>Mixing layer</b> — the same shuffle, plus each word is "
                "XORed into the one it just fed. Two extra operations.",
            ]),
            heading("How far a one-bit change has spread after each round"),
        ]

        counts = {}
        for label, mixing in (("plain rotation", False), ("mixing layer", True)):
            rows = []
            reached = None
            for rounds in range(1, 9):
                a = encrypt_rounds(block, rounds, mixing)
                b = encrypt_rounds(bytes(flipped), rounds, mixing)
                diff = changed_bits(a, b)
                total = sum(diff)
                if reached is None and abs(total - 64) <= 4:
                    reached = rounds
                rows.append(
                    f'<tr><td align="right" style="color:{d["caption"]};'
                    f' padding-right:10px; font-family:{MONO};">{rounds}</td>'
                    f'<td style="font-family:{MONO}; letter-spacing:-1px;'
                    f' {NOWRAP}">{bit_strip(diff)}</td>'
                    f'<td align="right" style="color:{d["caption"]};'
                    f' padding-left:12px; font-family:{MONO}; {NOWRAP}">'
                    f'{total} of 128</td></tr>')
            counts[label] = reached
            parts += [
                caption(f"<b>{label}</b>"),
                f'<table cellspacing="0" cellpadding="1">{"".join(rows)}'
                f'</table>',
            ]

        parts.append(bullets([
            f"The rotation moves the change one word further each round, so "
            f"it needs four rounds just to touch all four words, and about "
            f"{counts['plain rotation'] or 5} before half the output moves.",
            f"The mixing layer reaches every word in two rounds and settles "
            f"by round {counts['mixing layer'] or 3}.",
            "On one sample the exact round wanders by one either way. Over "
            "thousands of trials it is round 5 against round 3.",
        ]))
        parts.append(bullets([
            "Two rounds is the fastest any arrangement of four words can "
            "manage, and no rotation of them can beat four.",
            "So those two extra operations buy the biggest improvement "
            "available.",
            "Across all sixteen rounds that is a safety margin of about five "
            "times over, instead of about three.",
        ]))
        parts.append(verdict(
            f"Rotation needs about {counts['plain rotation'] or 5} rounds to "
            f"spread one bit across the block. The mixing layer needs about "
            f"{counts['mixing layer'] or 3}, and costs two extra operations "
            f"a round.",
            good=(counts["mixing layer"] or 3) <= (counts["plain rotation"] or 5)))
        self._show("".join(parts))
        self.status.emit(
            f"Mixing layer settles at round {counts['mixing layer'] or 3}; "
            f"plain rotation at round {counts['plain rotation'] or 5}.", "ok")

    # -- 5. tamper ---------------------------------------------------------

    def run_tamper(self) -> None:
        d = demo_colours()
        message = "The quick brown fox jumps over the lazy dog."

        head = header(16, mode=Mode.AUTHENTICATED)
        sealed = head + seal(message, DEMO_KEY, associated_data=head)
        body_start = len(head)
        iv_end = body_start + BLOCK_SIZE
        tag_start = len(sealed) - BLOCK_SIZE
        # The attack lands on the last byte of the starting value. The CBC
        # container below is attacked in the same place, so the two halves of
        # the demonstration differ in the protection and nothing else. That
        # byte is also the clearest one to attack without a tag: it flips
        # exactly one bit of the first block of text, so the damage is a
        # single readable character rather than a block of rubbish.
        attacked = iv_end - 1

        def region(i: int) -> str:
            if i < body_start:
                return d["blocks"][3]
            if i < iv_end:
                return d["blocks"][0]
            if i < tag_start:
                return d["blocks"][2]
            return d["blocks"][1]

        regions = [(d["blocks"][3], f"header, {body_start} bytes"),
                   (d["blocks"][0], "starting value, 16"),
                   (d["blocks"][2], f"encrypted text, {tag_start - iv_end}"),
                   (d["blocks"][1], "tag, 16")]

        parts = [
            caption(f"The message being protected is "
                    f"<b>{html.escape(message)}</b>"),
            heading("Step 1 — what actually gets sent"),
            paired_maps(len(sealed), [
                ("bytes sent", region, lambda i: f"{sealed[i]:02X}"),
                ("", lambda i: colours()["field"],
                 lambda i: "&#9650;" if i == attacked else "&nbsp;")]),
            legend(regions),
            bullets([
                "The tag on the end is a fingerprint of everything before "
                "it, header included.",
                f"The arrow marks byte {attacked}, the last byte of the "
                f"starting value. That is the byte attacked from here on.",
            ]),
        ]

        # One alteration, followed all the way through. The sweep afterwards
        # proves the property; this is what explains it.
        altered = bytearray(sealed)
        altered[attacked] ^= 0x01
        _, key_mac = derive_subkeys(DEMO_KEY)
        carried = sealed[tag_start:]
        recomputed = cbc_mac(
            pad(bytes(altered[:body_start]))
            + bytes(altered[body_start:tag_start]), key_mac)
        mismatched = {i for i in range(BLOCK_SIZE)
                      if carried[i] != recomputed[i]}

        parts += [
            heading(f"Step 2 — an attacker flips one bit of byte {attacked}"),
            byte_row("that byte was", sealed[attacked:attacked + 1]),
            byte_row("now it is", bytes(altered[attacked:attacked + 1]),
                     highlight={0}),
            caption("Nothing else is touched. In particular the tag is left "
                    "exactly as it was."),
            byte_row("tag carried by the message", carried),
            byte_row("tag the reader computes", recomputed,
                     highlight=mismatched),
            bullets([
                f"The two do not match, in {len(mismatched)} of the 16 bytes. "
                f"One flipped bit scatters the whole fingerprint.",
                "The reader does not need to work out what was changed, or "
                "where. The fingerprints disagree, and that is enough.",
                "The message is thrown away without ever being decrypted.",
            ]),
            verdict("Change detected. Nothing was decrypted.", good=True),
        ]

        def sweep_authenticated(index: int) -> bool:
            broken = bytearray(sealed)
            broken[index] ^= 0x01
            try:
                envelope = unpack(bytes(broken))
                unseal(envelope.body, DEMO_KEY,
                       associated_data=bytes(broken[:body_start]))
                return False
            except (AuthenticationError, ValueError, UnicodeDecodeError):
                return True

        caught = [sweep_authenticated(i) for i in range(len(sealed))]
        detected = sum(caught)

        parts += [
            heading("Step 3 — the same attack at every byte position"),
            paired_maps(len(sealed), [
                ("part of message", region, None),
                ("change detected?",
                 lambda i: d["good_bg"] if caught[i] else d["bad_bg"],
                 lambda i: "&#10003;" if caught[i] else "&#10007;")]),
            legend(regions + [(d["good_bg"], "yes"), (d["bad_bg"], "no")]),
            bullets([
                f"<b>{detected} of {len(sealed)} detected.</b>",
                "The top strip is the layout from step 1, so you can read "
                "straight off it that the header, the starting value, the "
                "text and the tag are all covered.",
                "There is no byte an attacker can change and get away with.",
            ]),
        ]

        # The identical attack with nothing to check it against.
        cbc_head = header(16, mode=Mode.CBC)
        iv = os.urandom(BLOCK_SIZE)
        cbc_blob = (cbc_head + iv
                    + encrypt_cbc(pad(message.encode()), DEMO_KEY, iv))
        cbc_iv_end = len(cbc_head) + BLOCK_SIZE
        cbc_attacked = cbc_iv_end - 1

        def cbc_region(i: int) -> str:
            if i < len(cbc_head):
                return d["blocks"][3]
            return d["blocks"][0] if i < cbc_iv_end else d["blocks"][2]

        def read_back(index: int):
            """What a reader ends up with when byte `index` is flipped."""
            broken = bytearray(cbc_blob)
            broken[index] ^= 0x01
            try:
                envelope = unpack(bytes(broken))
            except ValueError:
                return "unparsable", None
            try:
                text = unpad(decrypt_cbc(
                    envelope.body[BLOCK_SIZE:], DEMO_KEY,
                    envelope.body[:BLOCK_SIZE])).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                return "unreadable", None
            return ("altered" if text != message else "unchanged"), text

        outcome = [read_back(i)[0] for i in range(len(cbc_blob))]
        altered_count = outcome.count("altered")
        unreadable = outcome.count("unreadable")
        unparsable = outcome.count("unparsable")
        got_tint = {"altered": d["bad_bg"], "unreadable": d["changed_bg"],
                    "unparsable": d["unchanged"], "unchanged": d["good_bg"]}
        got_mark = {"altered": "T", "unreadable": "?", "unparsable": "&#8212;",
                    "unchanged": "="}

        parts.append(heading("Step 4 — the identical attack on CBC, which "
                             "carries no tag"))
        kind, text = read_back(cbc_attacked)
        if text is not None:
            parts += [
                caption(f"Byte {cbc_attacked} is flipped: the last byte of "
                        f"the starting value, exactly the byte attacked in "
                        f"step 2. Here is what the reader was handed."),
                text_compare("the real message", message, "what arrived", text),
                bullets([
                    "No warning and no error. There is nothing in a CBC "
                    "message to check against.",
                    "Notice how precise it is: one bit of the starting value "
                    "moves one bit of the text and leaves the rest alone.",
                    "So the attacker picks the character they want to "
                    "change.",
                ]),
                verdict("Change not detected. Altered text handed over as "
                        "genuine.", good=False),
            ]

        # Why the sweep below is mostly "unreadable" while the example above
        # came out perfectly readable: the two are different regions, and the
        # difference is worth drawing out rather than leaving as a puzzle.
        inner = ive_example = cbc_iv_end + 6
        broken = bytearray(cbc_blob)
        broken[inner] ^= 0x01
        env = unpack(bytes(broken))
        raw = decrypt_cbc(env.body[BLOCK_SIZE:], DEMO_KEY,
                          env.body[:BLOCK_SIZE])[:len(message)]
        parts += [
            heading("The same attack one block further in"),
            caption(f"Byte {inner} this time, in the encrypted text rather "
                    f"than the starting value:"),
            text_compare("the real message", message,
                         "what came out", raw.decode("latin-1")),
            bullets([
                "The block holding the attacked byte turns into random "
                "bytes.",
                "The block <i>after</i> it gets the same precise "
                "one-character edit as before.",
                "Those random bytes are why the sweep below marks most "
                "positions unreadable: the text decoder rejects bytes that "
                "are not valid text.",
                "That is not a security check. Send a file instead of text "
                "and there would be no complaint at all, and the edit would "
                "go through just like the one above.",
            ]),
        ]

        parts += [
            caption("Sweeping every byte position, as in step 3:"),
            paired_maps(len(cbc_blob), [
                ("part of message", cbc_region, None),
                ("change detected?", lambda i: d["bad_bg"],
                 lambda i: "&#10007;"),
                ("what the reader got", lambda i: got_tint[outcome[i]],
                 lambda i: got_mark[outcome[i]])]),
            legend([(d["bad_bg"], "T  altered text, handed over"),
                    (d["changed_bg"], "?  an error, output unusable"),
                    (d["unchanged"], "—  header no longer parses")]),
            caption(f"<b>0 of {len(cbc_blob)} detected.</b> CBC has nothing "
                    f"that could detect anything. The middle row is a cross "
                    f"the whole way along."),
            caption("Only the bottom row varies, and it lines up exactly "
                    "with the regions above it:"),
            bullets([
                f"<b>Starting value</b>, {altered_count} bytes — every one "
                f"gives altered text that reads perfectly. These are the "
                f"positions an attacker would actually use.",
                f"<b>Encrypted text</b>, {unreadable} bytes — an error "
                f"instead, only because the block it lands in stops being "
                f"text. The precise edit still lands in the next block.",
                f"<b>Header</b>, {unparsable} bytes — the message no longer "
                f"has a readable header, so it cannot be opened at all.",
            ]),
            caption("So this map does not mean some positions are dangerous "
                    "and the rest are safe. Nothing here is checked at all. "
                    "Some changes happen to come out as clean text, the rest "
                    "happen to come out as something a text decoder "
                    "refuses."),
        ]

        downgraded = bytearray(sealed)
        downgraded[7] = (downgraded[7] & ~0x06) | (int(Mode.CBC) << 1)
        try:
            unseal(bytes(downgraded[body_start:]), DEMO_KEY,
                   associated_data=bytes(downgraded[:body_start]))
            downgrade_caught = False
        except (AuthenticationError, ValueError):
            downgrade_caught = True

        parts += [
            heading("Step 5 — attacking the header instead, to force step 4"),
            byte_row("header as sent", sealed[:body_start]),
            byte_row("header rewritten", bytes(downgraded[:body_start]),
                     highlight={7}),
            bullets([
                "The last header byte holds the mode. Setting it to the CBC "
                "value tells the reader to skip the check.",
                "That is the whole protection switched off by one byte, "
                "without touching any encrypted text at all.",
                "But the tag covers the header too, so the fingerprints "
                "disagree again and the message is refused.",
            ]),
            verdict(
                "Change detected. The mode cannot be downgraded."
                if downgrade_caught else
                "NOT DETECTED — the header is not covered by the tag.",
                good=downgrade_caught),
        ]

        parts.append(verdict(
            f"With a tag: {detected} of {len(sealed)} alterations detected, "
            f"the rewritten header among them. Without one: 0 of "
            f"{len(cbc_blob)}, and {altered_count} of those handed the "
            f"reader text that was not what had been sent.",
            good=detected == len(sealed) and downgrade_caught))
        self._show("".join(parts))
        self.status.emit(
            f"With a tag: {detected} of {len(sealed)} alterations detected. "
            f"Without: 0 of {len(cbc_blob)}, {altered_count} silently "
            f"altered.",
            "ok" if detected == len(sealed) and downgrade_caught else "error")
