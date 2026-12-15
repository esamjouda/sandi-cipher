"""Graphical interface for SANDI, built with PySide6.

The window opens on the encryption tab with the direction set to Encrypt.
Choosing Decrypt relabels the panels and, as soon as a message is pasted,
reads the key size and mode out of its header so neither has to be guessed.

Launch with:

    python run_gui.py
"""

from __future__ import annotations

import base64
import os
import sys
from pathlib import Path

from PySide6.QtCore import QSettings, QSize, Qt, QThread, Signal
from PySide6.QtGui import (
    QAction, QActionGroup, QFont, QGuiApplication, QIcon, QKeySequence,
    QPainter, QPainterPath, QPixmap,
)
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QComboBox, QFrame, QGridLayout,
    QGroupBox, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QPlainTextEdit, QProgressBar, QPushButton, QRadioButton,
    QScrollArea, QSizePolicy, QSplitter, QStackedWidget,
    QTabWidget, QToolButton, QVBoxLayout, QWidget,
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sandi import (  # noqa: E402
    BLOCK_SIZE, DEFAULT_ITERATIONS, RECOMMENDED_ITERATIONS,
    MINIMUM_SENSIBLE, AuthenticationError, Mode, calibrate, estimate_seconds,
    derive_key, random_salt, seal, unseal, header, unpack,
    encrypt_cbc, decrypt_cbc, encrypt_ecb, decrypt_ecb, pad, unpad,
)
from sandi.demos import AnalysisTab  # noqa: E402
from sandi.theme import (  # noqa: E402
    ACCENT, DEFAULT_FONT_SIZE, FAILURE, MAX_FONT_SIZE, MIN_FONT_SIZE,
    MUTED, SUCCESS, Theme, apply_font_size, apply_theme, colours,
    current_palette, demo_colours,
)

MONO_FAMILIES = ["Consolas", "DejaVu Sans Mono", "Menlo", "Courier New"]
SAMPLE_TEXT = "Welcome to UCSI University. Cryptography is fascinating!"
ENCRYPT, DECRYPT = 0, 1

#: Offered iteration counts. Arbitrary values are still accepted when they
#: arrive inside a message; these are simply the ones worth choosing.
ITERATION_CHOICES = [10_000, 50_000, 100_000, 250_000, 500_000]


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def monospace(point_size: int | None = None) -> QFont:
    font = QFont()
    font.setFamilies(MONO_FAMILIES)
    font.setStyleHint(QFont.StyleHint.Monospace)
    if point_size:
        font.setPointSize(point_size)
    return font


def grouped_hex(data: bytes, group: int = 4, per_line: int = 8) -> str:
    """Format bytes as hexadecimal in readable groups."""
    words = [data[i:i + group].hex().upper() for i in range(0, len(data), group)]
    return "\n".join(" ".join(words[i:i + per_line])
                     for i in range(0, len(words), per_line))


def application_icon() -> QIcon:
    """Load assets/icon.png if it is there, otherwise draw a placeholder."""
    path = Path(__file__).resolve().parent.parent / "assets" / "icon.png"
    if path.exists():
        return QIcon(str(path))

    icon = QIcon()
    for size in (16, 32, 64, 256):
        pixmap = QPixmap(size, size)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        path_ = QPainterPath()
        radius = size * 0.22
        path_.addRoundedRect(0, 0, size, size, radius, radius)
        painter.fillPath(path_, Qt.GlobalColor.black)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.fillPath(path_, QGuiApplication.palette().highlight())
        font = QFont()
        font.setBold(True)
        font.setPixelSize(int(size * 0.58))
        painter.setFont(font)
        painter.setPen(Qt.GlobalColor.white)
        painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, "S")
        painter.end()
        icon.addPixmap(pixmap)
    return icon


class HintBox(QLabel):
    """A tinted, bordered panel for an explanation the user should read.

    Plain grey helper text under a field is easy to skip past. Giving the
    explanation its own surface makes it read as part of the interface
    rather than as decoration.
    """

    def __init__(self, text: str = "") -> None:
        super().__init__(text)
        self.setWordWrap(True)
        self.setTextFormat(Qt.TextFormat.RichText)
        self.restyle()

    def restyle(self) -> None:
        c = colours()
        self.setStyleSheet(
            f"QLabel {{ background: {c['hint_bg']};"
            f" border: 1px solid {c['hint_border']};"
            f" border-radius: 5px; padding: 9px 11px;"
            f" color: {c['text']}; }}")


class StepBox(QGroupBox):
    """A titled section, numbered so the order of use is obvious."""

    def __init__(self, number: int, title: str) -> None:
        super().__init__(f"  {number}.  {title}")
        font = self.font()
        font.setBold(True)
        self.setFont(font)


class Banner(QLabel):
    """A coloured strip reporting the outcome, next to the result itself.

    The status bar is at the far bottom of the window, a long way from where
    the eye is after pressing Encrypt. Success and failure both deserve to be
    said where the result appears.
    """

    def __init__(self) -> None:
        super().__init__()
        self.setWordWrap(True)
        self.setVisible(False)

    def show_message(self, text: str, level: str) -> None:
        d = demo_colours()
        c = colours()
        background, foreground = {
            "ok": (d["good_bg"], d["good_fg"]),
            "error": (d["bad_bg"], d["bad_fg"]),
            "warn": (d["changed_bg"], d["changed_fg"]),
        }.get(level, (c["hint_bg"], c["text"]))
        self.setStyleSheet(
            f"QLabel {{ background: {background}; color: {foreground};"
            f" border-radius: 5px; padding: 8px 11px; font-weight: 600; }}")
        self.setText(text)
        self.setVisible(True)

    def hide_message(self) -> None:
        self.clear()
        self.setVisible(False)


# ---------------------------------------------------------------------------
# background worker
# ---------------------------------------------------------------------------

class KeyDerivationWorker(QThread):
    """Derives a key off the interface thread.

    At the default iteration count this takes a few seconds in pure Python,
    which would freeze the window if it ran inline.
    """

    derived = Signal(bytes)
    failed = Signal(str)

    def __init__(self, passphrase: str, salt: bytes, iterations: int,
                 key_size: int) -> None:
        super().__init__()
        self._arguments = (passphrase, salt, iterations, key_size)

    def run(self) -> None:
        try:
            self.derived.emit(derive_key(*self._arguments))
        except Exception as exc:                    # reported in the status bar
            self.failed.emit(str(exc))


# ---------------------------------------------------------------------------
# tab 1 — encrypt and decrypt
# ---------------------------------------------------------------------------

class CipherTab(QWidget):
    """Message encryption and decryption, arranged as three numbered steps."""

    status = Signal(str, str)          # message, level: ok | error | info

    def __init__(self) -> None:
        super().__init__()
        self._worker: KeyDerivationWorker | None = None
        self._pending: tuple | None = None
        self._detected = None
        self._calibration = calibrate()
        self._build()
        self._sync_direction()
        self._sync_key_mode()

    # -- construction ------------------------------------------------------

    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        page = QWidget()
        scroll.setWidget(page)
        outer.addWidget(scroll)

        layout = QVBoxLayout(page)
        layout.setSpacing(18)
        layout.setContentsMargins(16, 14, 16, 14)

        layout.addWidget(self._direction_bar())
        self.overview = HintBox("")
        layout.addWidget(self.overview)
        layout.addWidget(self._key_step())
        layout.addWidget(self._action_row())

        # Message and result sit side by side rather than stacked, so the
        # input and what came out of it can be seen at once.
        panes = QSplitter(Qt.Orientation.Horizontal)
        panes.addWidget(self._message_step())
        panes.addWidget(self._result_step())
        panes.setChildrenCollapsible(False)
        # Equal stretch, not equal starting sizes: the result pane holds a
        # wrapping banner whose width hint would otherwise claim most of the
        # row and leave the message box a sliver.
        panes.setStretchFactor(0, 1)
        panes.setStretchFactor(1, 1)
        panes.setMinimumHeight(280)
        layout.addWidget(panes, 1)

    def _direction_bar(self) -> QWidget:
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 0, 0, 0)

        self.encrypt_choice = QPushButton("Encrypt a message")
        self.decrypt_choice = QPushButton("Decrypt a message")
        for button in (self.encrypt_choice, self.decrypt_choice):
            button.setCheckable(True)
            button.setMinimumHeight(38)
            button.setSizePolicy(QSizePolicy.Policy.Expanding,
                                 QSizePolicy.Policy.Fixed)
        self.encrypt_choice.setChecked(True)

        self.direction = QButtonGroup(self)
        self.direction.addButton(self.encrypt_choice, ENCRYPT)
        self.direction.addButton(self.decrypt_choice, DECRYPT)
        self.direction.setExclusive(True)
        self.direction.idClicked.connect(self._sync_direction)

        row.addWidget(self.encrypt_choice)
        row.addWidget(self.decrypt_choice)
        return bar

    def _key_step(self) -> QGroupBox:
        box = StepBox(1, "Choose a key")
        layout = QVBoxLayout(box)

        chooser = QHBoxLayout()
        self.use_passphrase = QRadioButton("Passphrase")
        self.use_hex_key = QRadioButton("Hexadecimal key")
        self.use_passphrase.setChecked(True)
        self.use_passphrase.setToolTip(
            "Type any phrase. It is stretched into a key, and the salt and "
            "iteration count are stored with the message.")
        self.use_hex_key.setToolTip(
            "Supply the key directly as 32 or 64 hexadecimal characters.")
        self.use_passphrase.toggled.connect(self._sync_key_mode)
        chooser.addWidget(self.use_passphrase)
        chooser.addWidget(self.use_hex_key)
        chooser.addSpacing(20)

        chooser.addWidget(QLabel("Key size"))
        self.key_size = QComboBox()
        self.key_size.addItems(["128-bit", "256-bit"])
        chooser.addWidget(self.key_size)
        chooser.addStretch(1)
        layout.addLayout(chooser)

        self.key_stack = QStackedWidget()

        passphrase_page = QWidget()
        grid = QGridLayout(passphrase_page)
        grid.setContentsMargins(0, 6, 0, 0)
        grid.setColumnStretch(1, 1)
        self.passphrase = QLineEdit()
        self.passphrase.setPlaceholderText("a phrase only you know")
        self.passphrase.setEchoMode(QLineEdit.EchoMode.Password)
        self.passphrase.setClearButtonEnabled(True)
        self.passphrase.returnPressed.connect(self._run_clicked)
        reveal = QToolButton()
        reveal.setText("Show")
        reveal.setCheckable(True)
        reveal.toggled.connect(
            lambda on: self.passphrase.setEchoMode(
                QLineEdit.EchoMode.Normal if on
                else QLineEdit.EchoMode.Password))
        grid.addWidget(QLabel("Passphrase"), 0, 0)
        grid.addWidget(self.passphrase, 0, 1)
        grid.addWidget(reveal, 0, 2)

        self.iterations = QComboBox()
        for value in ITERATION_CHOICES:
            label = f"{value:,}"
            if value == RECOMMENDED_ITERATIONS:
                label += "   recommended"
            self.iterations.addItem(label, value)
        self.iterations.setCurrentIndex(
            ITERATION_CHOICES.index(DEFAULT_ITERATIONS))
        self.iterations.setToolTip(
            "How much work goes into turning the passphrase into a key.\n"
            "Higher is slower for you and slower for anyone guessing.")
        self.iterations.currentIndexChanged.connect(self._describe_iterations)
        self.iterations.setMinimumWidth(190)
        iteration_row = QHBoxLayout()
        iteration_row.addWidget(self.iterations)
        self.iterations_note = QLabel()
        self.iterations_note.setWordWrap(True)
        iteration_row.addWidget(self.iterations_note, 1)
        grid.addWidget(QLabel("Iterations"), 1, 0)
        grid.addLayout(iteration_row, 1, 1, 1, 2)
        self.key_stack.addWidget(passphrase_page)

        hex_page = QWidget()
        hex_row = QHBoxLayout(hex_page)
        hex_row.setContentsMargins(0, 6, 0, 0)
        self.hex_key = QLineEdit()
        self.hex_key.setFont(monospace())
        self.hex_key.setClearButtonEnabled(True)
        self.hex_key.textChanged.connect(self._check_hex_key)
        self.hex_key.returnPressed.connect(self._run_clicked)
        generate = QPushButton("Generate")
        generate.clicked.connect(self._generate_key)
        hex_row.addWidget(QLabel("Key"))
        hex_row.addWidget(self.hex_key, 1)
        hex_row.addWidget(generate)
        self.key_stack.addWidget(hex_page)

        layout.addWidget(self.key_stack)

        self.key_hint = QLabel()
        self.key_hint.setWordWrap(True)
        layout.addWidget(self.key_hint)

        self.key_explanation = HintBox("")
        layout.addWidget(self.key_explanation)

        self.key_size.currentIndexChanged.connect(self._check_hex_key)
        self.key_size.currentIndexChanged.connect(self._describe_iterations)
        return box

    def _message_step(self) -> QGroupBox:
        self.message_box = StepBox(2, "Message")
        layout = QVBoxLayout(self.message_box)

        self.input = QPlainTextEdit()
        self.input.setPlainText(SAMPLE_TEXT)
        self.input.textChanged.connect(self._input_changed)
        self.input.setMinimumHeight(120)
        layout.addWidget(self.input, 1)

        self.input_count = QLabel()
        self.input_count.setStyleSheet(f"color: {MUTED[current_palette()]};")
        layout.addWidget(self.input_count)

        self.detection = QLabel()
        self.detection.setWordWrap(True)
        self.detection.setVisible(False)
        layout.addWidget(self.detection)
        return self.message_box

    def _action_row(self) -> QWidget:
        holder = QWidget()
        row = QHBoxLayout(holder)
        row.setContentsMargins(0, 0, 0, 0)

        self.run_button = QPushButton("Encrypt")
        self.run_button.setMinimumHeight(42)
        self.run_button.setDefault(True)
        self.run_button.setStyleSheet(
            f"QPushButton {{ background: {ACCENT}; color: white;"
            f" font-weight: 600; border: none; border-radius: 5px;"
            f" padding: 8px 28px; }}"
            f"QPushButton:disabled {{ background: #8fa8c8; }}")
        self.run_button.clicked.connect(self._run_clicked)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        self.progress.setTextVisible(False)
        self.progress.setMaximumHeight(6)
        self.progress.setMaximumWidth(180)

        # Mode used to be behind an "Advanced options" tick. It decides
        # whether the message can be checked for tampering, which is not an
        # advanced concern, so it is on show.
        self.mode = QComboBox()
        self.mode.addItems(["Authenticated", "CBC only", "ECB only"])
        self.mode.setToolTip(
            "Authenticated also detects tampering. CBC and ECB only hide "
            "the contents, and are here so the difference can be seen.")
        self.mode.currentIndexChanged.connect(self._mode_changed)
        self.output_format = QComboBox()
        self.output_format.addItems(["Hexadecimal", "Base64"])
        self.output_format.currentIndexChanged.connect(self._reformat_output)

        row.addWidget(self.run_button)
        row.addWidget(self.progress)
        row.addStretch(1)
        row.addWidget(QLabel("Mode"))
        row.addWidget(self.mode)
        row.addSpacing(14)
        row.addWidget(QLabel("Show as"))
        row.addWidget(self.output_format)
        return holder

    def _result_step(self) -> QGroupBox:
        self.result_box = StepBox(3, "Result")
        layout = QVBoxLayout(self.result_box)

        self.banner = Banner()
        layout.addWidget(self.banner)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setFont(monospace())
        self.output.setMinimumHeight(120)
        self.output.setPlaceholderText("The result will appear here.")
        layout.addWidget(self.output, 1)

        self.output_count = QLabel()
        self.output_count.setStyleSheet(f"color: {MUTED[current_palette()]};")
        layout.addWidget(self.output_count)

        row = QHBoxLayout()
        self.copy_button = QPushButton("Copy")
        self.copy_button.clicked.connect(self._copy_output)
        self.reuse_button = QPushButton("Send to message box")
        self.reuse_button.setToolTip(
            "Move the result into the message box and switch direction, so a "
            "message can be encrypted and then decrypted straight away.")
        self.reuse_button.clicked.connect(self._reuse_output)
        clear = QPushButton("Clear all")
        clear.clicked.connect(self._clear)
        row.addStretch(1)
        row.addWidget(self.reuse_button)
        row.addWidget(self.copy_button)
        row.addWidget(clear)
        layout.addLayout(row)
        return self.result_box

    # -- reactions ---------------------------------------------------------

    def _is_decrypting(self) -> bool:
        return self.direction.checkedId() == DECRYPT

    def _sync_direction(self) -> None:
        decrypting = self._is_decrypting()
        self.run_button.setText("Decrypt" if decrypting else "Encrypt")
        self.message_box.setTitle(
            "  2.  Encrypted message" if decrypting else "  2.  Your message")
        self.result_box.setTitle(
            "  3.  Recovered message" if decrypting else "  3.  Encrypted result")
        self.input.setPlaceholderText(
            "Paste the encrypted message here."
            if decrypting else "Type the message you want to protect.")
        self.output.setFont(QFont() if decrypting else monospace())
        self.reuse_button.setText(
            "Send to message box" if not decrypting else "Encrypt this again")
        self.overview.setText(self.OVERVIEW_HELP[decrypting])
        self.output.clear()
        self.output_count.clear()
        self.banner.hide_message()
        self._input_changed()
        self._warn_about_mode()

    KEY_HELP = {
        True: "<b>Passphrase.</b> Type anything you can remember. It is "
              "stretched into a full key, which is what makes guessing it "
              "expensive. The salt and iteration count travel with the "
              "message; the phrase never does.",
        False: "<b>Hexadecimal key.</b> 32 characters for 128 bits, 64 for "
               "256. Press Generate for a random one, and keep a copy — "
               "lose it and the message is gone for good.",
    }

    OVERVIEW_HELP = {
        False: "<b>Encrypting.</b> Same text, different result every time, "
               "because each message gets a fresh random starting value. A "
               "tag goes with it so any later edit shows up. Keep the key.",
        True: "<b>Decrypting.</b> Paste a message below and its settings are "
              "read from the header — you only supply the secret. A wrong "
              "key or an edited message is refused, not turned into "
              "nonsense.",
    }

    def _sync_key_mode(self) -> None:
        passphrase = self.use_passphrase.isChecked()
        current = 0 if passphrase else 1
        self.key_stack.setCurrentIndex(current)
        # A stacked widget reserves room for its tallest page whichever one
        # is showing, which left an empty band under the shorter one. Only
        # the visible page is allowed to ask for height.
        for index in range(self.key_stack.count()):
            page = self.key_stack.widget(index)
            page.setSizePolicy(
                QSizePolicy.Policy.Preferred,
                QSizePolicy.Policy.Preferred if index == current
                else QSizePolicy.Policy.Ignored)
        self.key_stack.adjustSize()
        self.key_explanation.setText(self.KEY_HELP[passphrase])
        self._describe_iterations()
        self._check_hex_key()

    def _generate_key(self) -> None:
        size = 16 if self.key_size.currentIndex() == 0 else 32
        self.hex_key.setText(os.urandom(size).hex().upper())
        self.status.emit(
            "A random key was generated. Copy it somewhere safe, because "
            "without it the message cannot be recovered.", "info")

    def _iterations_value(self) -> int:
        """The iteration count currently chosen."""
        return int(self.iterations.currentData())

    def _set_iterations(self, count: int) -> None:
        """Select a count, adding it to the list if it is not a preset.

        A message may have been made with any count at all, so decrypting one
        has to be able to display whatever it carries.
        """
        index = self.iterations.findData(count)
        if index < 0:
            position = sum(1 for value in ITERATION_CHOICES if value < count)
            self.iterations.insertItem(position, f"{count:,}   from message",
                                       count)
            index = position
        self.iterations.setCurrentIndex(index)

    def _describe_iterations(self) -> None:
        """Say what the chosen count costs, and whether it is enough.

        An iteration count means nothing on its own. Turning it into a wait
        in seconds, measured on the machine actually running, lets the number
        be chosen sensibly instead of guessed at.

        The figure covers the passphrase-to-key step only, which is where the
        whole cost of this setting lives. Encrypting the message afterwards
        takes well under a millisecond, so quoting a combined number would
        just be this one rounded.
        """
        count = self._iterations_value()
        key_size = 16 if self.key_size.currentIndex() == 0 else 32
        seconds = estimate_seconds(count, key_size, self._calibration)
        if seconds < 1:
            cost = f"about {seconds * 1000:.0f} ms"
        elif seconds < 90:
            cost = f"about {seconds:.1f} seconds"
        else:
            cost = f"about {seconds / 60:.1f} minutes"

        doubled = " (a 256-bit key is derived twice over)" if key_size == 32 \
            else ""
        if count >= RECOMMENDED_ITERATIONS:
            note, level = (
                f"{cost} to turn your passphrase into a key on this "
                f"computer{doubled}. At or above the recommended "
                f"{RECOMMENDED_ITERATIONS:,}.", "ok")
        elif count >= MINIMUM_SENSIBLE:
            note, level = (
                f"{cost} to turn your passphrase into a key on this "
                f"computer{doubled}. Below the recommended "
                f"{RECOMMENDED_ITERATIONS:,}.", "muted")
        else:
            note, level = (
                f"{cost} to turn your passphrase into a key on this "
                f"computer{doubled}. Too low to slow a guessing attack "
                f"down meaningfully.", "error")
        colour = {"ok": SUCCESS, "error": FAILURE, "muted": MUTED}[level]
        self.iterations_note.setText(note)
        self.iterations_note.setStyleSheet(
            f"color: {colour[current_palette()]};")
        self.iterations.setToolTip(
            "How much work goes into turning your passphrase into a key.\n"
            "Paid once per message, whatever its length, because each "
            "message gets a fresh salt. Encrypting the text itself is "
            "instant either way.\n"
            "The time shown is measured on this computer as the window "
            "opens. An attacker doing the same work faces the same number "
            "of steps per guess, but not the same wait: this derivation has "
            "no defence against dedicated hardware, so theirs will be "
            "quicker than yours.")

    def _check_hex_key(self) -> None:
        """Show, live, whether the typed key is the right length."""
        if self.use_passphrase.isChecked():
            self.key_hint.setText("")
            self.hex_key.setPlaceholderText("")
            return
        size = 16 if self.key_size.currentIndex() == 0 else 32
        self.hex_key.setPlaceholderText(f"{size * 2} hexadecimal characters")
        text = "".join(self.hex_key.text().split())
        if not text:
            self._hint(f"Enter {size * 2} hexadecimal characters, "
                       f"or press Generate.", "muted")
        elif any(c not in "0123456789abcdefABCDEF" for c in text):
            self._hint("That contains characters which are not hexadecimal.",
                       "error")
        elif len(text) != size * 2:
            self._hint(f"{len(text)} of {size * 2} characters.", "muted")
        else:
            self._hint("Key length is correct.", "ok")

    def _hint(self, text: str, level: str) -> None:
        colour = {"ok": SUCCESS, "error": FAILURE, "muted": MUTED}[level]
        self.key_hint.setText(text)
        self.key_hint.setStyleSheet(f"color: {colour[current_palette()]};")

    def _mode_changed(self, index: int) -> None:
        self._warn_about_mode()
        if index and not self._is_decrypting():
            self.status.emit(
                "This mode hides the contents but cannot tell you if the "
                "message was edited. It is here for comparison.", "info")

    def _warn_about_mode(self) -> None:
        """Say so, permanently, while an unauthenticated mode is selected.

        Announcing it once in the status bar is not enough: the choice
        persists and the consequence persists with it.
        """
        if self.mode.currentIndex() == 0:
            if not self.output.toPlainText():
                self.banner.hide_message()
            return
        self.banner.show_message(
            f"{self.mode.currentText()} has no tag. Anything can be changed "
            f"in transit and this window cannot tell.", "warn")

    def _input_changed(self) -> None:
        """When decrypting, read the header and report what it says."""
        text = self.input.toPlainText()
        self.input_count.setText(
            f"{len(text)} characters, {len(text.encode('utf-8'))} bytes"
            if text else "")
        if not self._is_decrypting():
            self.detection.setVisible(False)
            self.mode.setEnabled(True)
            self._detected = None
            return
        text = text.strip()
        if not text:
            self.detection.setVisible(False)
            self._detected = None
            return
        try:
            envelope = unpack(self._decode(text))
        except ValueError as exc:
            self._detected = None
            self.detection.setVisible(True)
            message = str(exc)
            self._set_detection(message[:1].upper() + message[1:], "error")
            self.mode.setEnabled(True)
            return

        self._detected = envelope
        self.key_size.setCurrentIndex(0 if envelope.key_size == 16 else 1)
        self.mode.setCurrentIndex(int(envelope.mode))
        self.mode.setEnabled(False)
        if envelope.from_passphrase:
            self.use_passphrase.setChecked(True)
            self._set_iterations(envelope.iterations)
        else:
            self.use_hex_key.setChecked(True)
        self.detection.setVisible(True)
        self._set_detection(f"Recognised: {envelope.describe()}. "
                            f"These settings were read from the message.", "ok")

    def _set_detection(self, text: str, level: str) -> None:
        colour = {"ok": SUCCESS, "error": FAILURE}[level]
        self.detection.setText(text)
        self.detection.setStyleSheet(f"color: {colour[current_palette()]};")

    def _reformat_output(self) -> None:
        """Re-encode an existing encrypted result when the format changes."""
        if self._is_decrypting() or not self.output.toPlainText():
            return
        try:
            data = self._decode(self.output.toPlainText())
        except ValueError:
            return
        self.output.setPlainText(self._encode(data))

    def _reuse_output(self) -> None:
        text = self.output.toPlainText()
        if not text:
            return
        was_encrypting = not self._is_decrypting()
        self.input.setPlainText(text)
        self.output.clear()
        (self.decrypt_choice if was_encrypting else self.encrypt_choice).setChecked(True)
        self._sync_direction()
        self.input.setPlainText(text)
        self.status.emit(
            "Moved into the message box and switched direction. "
            "Press the button to check the round trip.", "info")

    def _copy_output(self) -> None:
        text = self.output.toPlainText()
        if text:
            QGuiApplication.clipboard().setText(text)
            self.status.emit("Copied to the clipboard.", "ok")

    def _clear(self) -> None:
        self.input.clear()
        self.output.clear()
        self.output_count.clear()
        self.banner.hide_message()
        self._warn_about_mode()
        self.status.emit("Cleared.", "info")

    def _busy(self, busy: bool) -> None:
        self.progress.setVisible(busy)
        self.run_button.setEnabled(not busy)
        self.run_button.setText(
            "Working..." if busy
            else ("Decrypt" if self._is_decrypting() else "Encrypt"))

    # -- encoding ----------------------------------------------------------

    def _encode(self, data: bytes) -> str:
        if self.output_format.currentIndex() == 0:
            return grouped_hex(data)
        return base64.b64encode(data).decode("ascii")

    @staticmethod
    def _decode(text: str) -> bytes:
        """Accept hexadecimal or Base64, with whitespace anywhere."""
        compact = "".join(text.split())
        if not compact:
            raise ValueError("there is nothing here to read")
        try:
            return bytes.fromhex(compact)
        except ValueError:
            pass
        try:
            return base64.b64decode(compact, validate=True)
        except Exception:
            raise ValueError(
                "this is neither valid hexadecimal nor valid Base64") from None

    # -- running -----------------------------------------------------------

    def _run_clicked(self) -> None:
        try:
            self._start(DECRYPT if self._is_decrypting() else ENCRYPT)
        except (ValueError, AuthenticationError) as exc:
            self.status.emit(str(exc), "error")

    def _start(self, action: int) -> None:
        if action == DECRYPT:
            if self._detected is None:
                raise ValueError(
                    "Paste an encrypted message into the message box first.")
            envelope = self._detected
            key_size = envelope.key_size
        else:
            envelope = None
            if not self.input.toPlainText().strip():
                raise ValueError("Type a message to encrypt first.")
            key_size = 16 if self.key_size.currentIndex() == 0 else 32

        if self.use_hex_key.isChecked():
            key = self._read_hex_key(key_size)
            self._execute(action, key, envelope, None, 0)
            return

        passphrase = self.passphrase.text()
        if not passphrase:
            raise ValueError(
                "Enter a passphrase, or switch to a hexadecimal key.")

        if envelope is not None:
            if not envelope.from_passphrase:
                raise ValueError(
                    "This message was made with a key supplied directly. "
                    "Switch to Hexadecimal key to read it.")
            salt, iterations = envelope.salt, envelope.iterations
        else:
            salt, iterations = random_salt(), self._iterations_value()

        self._pending = (action, envelope, salt, iterations)
        self._busy(True)
        self.status.emit(
            f"Turning the passphrase into a key, {iterations:,} iterations. "
            f"This takes a moment.", "info")
        self._worker = KeyDerivationWorker(passphrase, salt, iterations,
                                           key_size)
        self._worker.derived.connect(self._key_ready)
        self._worker.failed.connect(self._key_failed)
        self._worker.start()

    def _read_hex_key(self, key_size: int) -> bytes:
        text = "".join(self.hex_key.text().split())
        if not text:
            raise ValueError("Enter a hexadecimal key, or use a passphrase.")
        try:
            key = bytes.fromhex(text)
        except ValueError:
            raise ValueError(
                "The key contains characters that are not hexadecimal.") from None
        if len(key) != key_size:
            raise ValueError(
                f"A {key_size * 8}-bit key needs {key_size * 2} hexadecimal "
                f"characters; {len(text)} were given.")
        return key

    def _key_ready(self, key: bytes) -> None:
        self._busy(False)
        action, envelope, salt, iterations = self._pending
        self._execute(action, key, envelope, salt, iterations)

    def _key_failed(self, message: str) -> None:
        self._busy(False)
        self.status.emit(message, "error")

    def _execute(self, action, key, envelope, salt, iterations) -> None:
        try:
            if action == ENCRYPT:
                self._encrypt(key, salt, iterations)
            else:
                self._decrypt(key, envelope)
        except (AuthenticationError, ValueError, UnicodeDecodeError):
            # One message for every failure. Saying which check failed, and
            # in particular separating a padding complaint from any other,
            # hands an attacker a yes-or-no oracle that recovers plaintext a
            # byte at a time without ever needing the key.
            self.output.clear()
            self.output_count.clear()
            self.banner.show_message(
                "Refused. Either the key is wrong or the message was "
                "changed after it was encrypted. Nothing was decrypted.",
                "error")
            self.status.emit(
                "Refused: wrong key, or the message was altered.", "error")

    def _header_for(self, key, salt, iterations, mode) -> bytes:
        """The container header, which is also what the tag commits to."""
        return header(len(key), mode=mode, salt=salt, iterations=iterations)

    def _encrypt(self, key, salt, iterations) -> None:
        message = self.input.toPlainText()
        mode = Mode(self.mode.currentIndex())
        head = self._header_for(key, salt, iterations, mode)
        if mode is Mode.AUTHENTICATED:
            # The header chooses the mode and the key settings, so the tag
            # covers it: rewriting it to ask for a weaker mode, or for a
            # cheaper key derivation, fails verification.
            body = seal(message, key, associated_data=head)
        else:
            data = pad(message.encode("utf-8"))
            if mode is Mode.CBC:
                iv = os.urandom(BLOCK_SIZE)
                body = iv + encrypt_cbc(data, key, iv)
            else:
                body = encrypt_ecb(data, key)
        blob = head + body
        self.output.setPlainText(self._encode(blob))
        self.output_count.setText(
            f"{len(blob)} bytes: {len(head)} header"
            + (f" + 16 starting value + {len(body) - 32} encrypted + 16 tag"
               if mode is Mode.AUTHENTICATED else
               f" + {len(body)} encrypted"))
        if mode is Mode.AUTHENTICATED:
            self.banner.show_message(
                f"Encrypted and signed. {len(message)} characters became "
                f"{len(blob)} bytes with a {len(key) * 8}-bit key.", "ok")
        else:
            self.banner.show_message(
                f"Encrypted with {mode.label}, no tag. The contents are "
                f"hidden but an edit would go unnoticed.", "warn")
        self.status.emit(
            f"Encrypted {len(message)} characters into {len(blob)} bytes, "
            f"{mode.label}, {len(key) * 8}-bit key.", "ok")

    def _decrypt(self, key, envelope) -> None:
        if envelope.mode is Mode.AUTHENTICATED:
            message = unseal(envelope.body, key,
                             associated_data=envelope.header)
        elif envelope.mode is Mode.CBC:
            iv, ciphertext = envelope.body[:BLOCK_SIZE], envelope.body[BLOCK_SIZE:]
            message = unpad(decrypt_cbc(ciphertext, key, iv)).decode("utf-8")
        else:
            message = unpad(decrypt_ecb(envelope.body, key)).decode("utf-8")
        self.output.setPlainText(message)
        self.output_count.setText(f"{len(message)} characters")
        if envelope.mode.verifies_integrity:
            self.banner.show_message(
                "Decrypted, and the tag checked out: this is exactly what "
                "was encrypted, header included.", "ok")
        else:
            self.banner.show_message(
                f"Decrypted, but {envelope.mode.label} carries no tag. There "
                f"is no way to tell whether this is what was sent.", "warn")
        self.status.emit(f"Recovered {len(message)} characters.", "ok")


# ---------------------------------------------------------------------------
# main window
# ---------------------------------------------------------------------------

class MainWindow(QMainWindow):

    def __init__(self, application: QApplication) -> None:
        super().__init__()
        self.application = application
        self.settings = QSettings("UCSI", "SANDI")
        self.setWindowTitle("SANDI")
        self.setWindowIcon(application_icon())
        self.setMinimumSize(QSize(640, 520))

        self.tabs = QTabWidget()
        self.cipher_tab = CipherTab()
        self.analysis_tab = AnalysisTab()
        self.tabs.addTab(self.cipher_tab, "Encrypt and decrypt")
        self.tabs.addTab(self.analysis_tab, "Demonstrations")
        self.setCentralWidget(self.tabs)

        for tab in (self.cipher_tab, self.analysis_tab):
            tab.status.connect(self._show_status)

        self._build_menu()
        self._build_status_bar()
        self._restore_settings()

        # While the setting is "Match system", follow the operating system as
        # it changes rather than only at start-up.
        hints = QGuiApplication.styleHints()
        if hasattr(hints, "colorSchemeChanged"):
            hints.colorSchemeChanged.connect(self._system_theme_changed)

    def _system_theme_changed(self, _scheme=None) -> None:
        if self.theme is Theme.SYSTEM:
            self._set_theme(Theme.SYSTEM)

    # -- chrome ------------------------------------------------------------

    def _build_menu(self) -> None:
        view = self.menuBar().addMenu("&View")

        self.theme_group = QActionGroup(self)
        self.theme_group.setExclusive(True)
        for theme in Theme:
            action = QAction(theme.label, self, checkable=True)
            action.setData(theme)
            action.triggered.connect(lambda _, t=theme: self._set_theme(t))
            self.theme_group.addAction(action)
            view.addAction(action)
        view.addSeparator()

        bigger = QAction("Larger text", self)
        bigger.setShortcut(QKeySequence.StandardKey.ZoomIn)
        bigger.triggered.connect(lambda: self._nudge_font(+1))
        smaller = QAction("Smaller text", self)
        smaller.setShortcut(QKeySequence.StandardKey.ZoomOut)
        smaller.triggered.connect(lambda: self._nudge_font(-1))
        reset = QAction("Reset text size", self)
        reset.setShortcut("Ctrl+0")
        reset.triggered.connect(lambda: self._set_font(DEFAULT_FONT_SIZE))
        view.addActions([bigger, smaller, reset])
        view.addSeparator()

        full_screen = QAction("Full screen", self, checkable=True)
        full_screen.setShortcut(QKeySequence.StandardKey.FullScreen)
        full_screen.triggered.connect(self._toggle_full_screen)
        view.addAction(full_screen)
        self.full_screen_action = full_screen

    def _build_status_bar(self) -> None:
        self.status_label = QLabel("Ready.")
        self.status_label.setWordWrap(True)
        self.statusBar().addWidget(self.status_label, 1)

        self.theme_button = QToolButton()
        self.theme_button.setAutoRaise(True)
        self.theme_button.clicked.connect(self._cycle_theme)
        self.theme_button.setToolTip("Switch between light and dark")
        self.statusBar().addPermanentWidget(self.theme_button)

        for text, delta, tip in (("A-", -1, "Smaller text"),
                                 ("A+", +1, "Larger text")):
            button = QToolButton()
            button.setText(text)
            button.setAutoRaise(True)
            button.setToolTip(tip)
            button.clicked.connect(lambda _=False, d=delta: self._nudge_font(d))
            self.statusBar().addPermanentWidget(button)

        self.size_label = QLabel()
        self.statusBar().addPermanentWidget(self.size_label)

    # -- appearance --------------------------------------------------------

    def _set_theme(self, theme: Theme) -> None:
        self.theme = theme
        resolved = apply_theme(self.application, theme)
        self.theme_button.setText("Dark" if resolved == "light" else "Light")
        for action in self.theme_group.actions():
            action.setChecked(action.data() is theme)
        self.settings.setValue("theme", theme.value)
        for hint in self.findChildren(HintBox):
            hint.restyle()
        self.cipher_tab._describe_iterations()
        self.cipher_tab._check_hex_key()
        self.cipher_tab._input_changed()
        self.cipher_tab._warn_about_mode()
        for label in (self.cipher_tab.input_count,
                      self.cipher_tab.output_count):
            label.setStyleSheet(f"color: {MUTED[current_palette()]};")
        # Demonstration results have their colours written into the html,
        # so a stale one would keep the old theme's palette.
        self.analysis_tab.refresh()
        self._show_status(self.status_label.text(), self._level)

    def _cycle_theme(self) -> None:
        """Flip to the opposite of whatever is on screen.

        Choosing a side explicitly leaves "Match system" behind; the menu is
        where a user goes back to following the operating system.
        """
        self._set_theme(Theme.DARK if current_palette() == "light"
                        else Theme.LIGHT)

    def _set_font(self, points: int) -> None:
        self.font_size = apply_font_size(self.application, points)
        self.size_label.setText(f"{self.font_size} pt")
        self.settings.setValue("font_size", self.font_size)

    def _nudge_font(self, delta: int) -> None:
        self._set_font(self.font_size + delta)
        if self.font_size in (MIN_FONT_SIZE, MAX_FONT_SIZE):
            self._show_status(
                f"Text size is at its {'smallest' if delta < 0 else 'largest'}.",
                "info")

    def _toggle_full_screen(self, checked: bool) -> None:
        self.showFullScreen() if checked else self.showMaximized()

    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key.Key_Escape and self.isFullScreen():
            self.full_screen_action.setChecked(False)
            self.showMaximized()
            return
        super().keyPressEvent(event)

    # -- status ------------------------------------------------------------

    def _show_status(self, message: str, level: str = "info") -> None:
        self._level = level
        palette = current_palette()
        colour = {"ok": SUCCESS[palette], "error": FAILURE[palette],
                  "info": ""}.get(level, "")
        self.status_label.setText(message)
        font = self.status_label.font()
        font.setBold(level == "error")
        self.status_label.setFont(font)
        self.status_label.setStyleSheet(f"color: {colour};" if colour else "")

    # -- persistence -------------------------------------------------------

    def _restore_settings(self) -> None:
        self._level = "info"
        stored = self.settings.value("theme", Theme.SYSTEM.value)
        try:
            theme = Theme(stored)
        except ValueError:
            theme = Theme.SYSTEM
        self._set_theme(theme)
        self._set_font(int(self.settings.value("font_size",
                                               DEFAULT_FONT_SIZE)))
        geometry = self.settings.value("geometry")
        if geometry is not None:
            self.restoreGeometry(geometry)

    def closeEvent(self, event) -> None:
        self.settings.setValue("geometry", self.saveGeometry())
        super().closeEvent(event)


def main() -> int:
    application = QApplication(sys.argv)
    application.setApplicationName("SANDI")
    application.setOrganizationName("UCSI")
    window = MainWindow(application)
    window.showMaximized()
    return application.exec()


if __name__ == "__main__":
    sys.exit(main())
