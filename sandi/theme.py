"""Appearance: light and dark palettes, borders, and interface scale.

Two layers are applied together.

The palette sets the base colours, which reaches every widget including the
ones the interface never touches directly. On its own, though, the Fusion
style draws input fields almost flush with their background, so text areas
and entry boxes disappear into the panel behind them. The stylesheet layer
therefore adds explicit borders, a distinct surface colour for anything the
user can type into, and a visible focus ring.

Both layers are defined for light and dark, so the two themes stay in step.
"""

from __future__ import annotations

from enum import Enum

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QGuiApplication, QPalette

__all__ = ["Theme", "apply_theme", "apply_font_size", "current_palette",
           "colours", "demo_colours", "MIN_FONT_SIZE", "MAX_FONT_SIZE",
           "DEFAULT_FONT_SIZE", "ACCENT", "SUCCESS", "FAILURE", "MUTED"]

MIN_FONT_SIZE = 8
MAX_FONT_SIZE = 20
DEFAULT_FONT_SIZE = 10

#: Accent colour, legible on both backgrounds.
ACCENT = "#2d7ff9"

SUCCESS = {"light": "#1c7c3f", "dark": "#57d07f"}
FAILURE = {"light": "#c0392b", "dark": "#ff8272"}
MUTED = {"light": "#5f6368", "dark": "#a2a8ae"}

#: Every surface colour, per theme. `field` is anything the user types into
#: and is deliberately several steps away from `panel` so the two never blur.
COLOURS = {
    "light": {
        "window": "#eef0f3",
        "panel": "#f8f8fa",
        "field": "#ffffff",
        "border": "#b9bfc7",
        "border_strong": "#8f97a1",
        "text": "#1a1c1f",
        "text_dim": "#5f6368",
        "title_bg": "#e3e8f0",
        "hint_bg": "#e4eaf4",
        "hint_border": "#b7c6de",
        "selected": "#dce8fb",
    },
    "dark": {
        "window": "#1b1d20",
        "panel": "#24272b",
        "field": "#0f1113",
        "border": "#454a51",
        "border_strong": "#616872",
        "text": "#e6e8eb",
        "text_dim": "#a2a8ae",
        "title_bg": "#31363d",
        "hint_bg": "#1f2a38",
        "hint_border": "#33475f",
        "selected": "#243449",
    },
}


#: Colours used only by the demonstrations, which paint their results rather
#: than describing them. `blocks` is a set of tints assigned one per distinct
#: block value, so two blocks sharing a colour means they are byte-identical
#: and that fact is visible without reading any hexadecimal.
DEMO = {
    "light": {
        "changed_bg": "#ffe0b2", "changed_fg": "#8a3d00",
        "unchanged": "#c3c8cf",
        "on": "#e8590c", "off": "#d0d4da",
        "good_bg": "#d7f2de", "good_fg": "#14612f",
        "bad_bg": "#fbdcd8", "bad_fg": "#8d2018",
        "cell_border": "#b9bfc7", "caption": "#5f6368",
        "blocks": ["#cfe3fb", "#f7d9ec", "#d5f0d9", "#fbeccb",
                   "#e2dcf7", "#cdeeea", "#fadcd9", "#d9ecf9"],
        "block_fg": "#1a1c1f",
    },
    "dark": {
        "changed_bg": "#5a3a12", "changed_fg": "#ffcf99",
        "unchanged": "#4a5058",
        "on": "#ff9f5a", "off": "#3a4048",
        "good_bg": "#1d3c28", "good_fg": "#7fe0a0",
        "bad_bg": "#4a1f1c", "bad_fg": "#ff9d92",
        "cell_border": "#454a51", "caption": "#a2a8ae",
        "blocks": ["#1e3550", "#4a2340", "#1f4030", "#4a3a17",
                   "#332c52", "#17423e", "#4d2723", "#1b3a4a"],
        "block_fg": "#e6e8eb",
    },
}


class Theme(Enum):
    """The three settings a user can choose between."""

    SYSTEM = "system"
    LIGHT = "light"
    DARK = "dark"

    @property
    def label(self) -> str:
        return {"system": "Match system", "light": "Light",
                "dark": "Dark"}[self.value]


def resolve(theme: Theme) -> str:
    """Turn a Theme into the concrete palette name, "light" or "dark"."""
    if theme is not Theme.SYSTEM:
        return theme.value
    hints = QGuiApplication.styleHints()
    scheme = getattr(hints, "colorScheme", None)
    if scheme is not None and scheme() == Qt.ColorScheme.Dark:
        return "dark"
    return "light"


_current = "light"


def current_palette() -> str:
    """The palette in force, "light" or "dark".

    Widgets ask this rather than inspecting their own palette, because a
    widget's palette is not guaranteed to have been refreshed at the moment
    a caller needs to choose a colour.
    """
    return _current


def colours() -> dict[str, str]:
    """The colour table for the palette in force."""
    return COLOURS[_current]


def demo_colours() -> dict:
    """The demonstration colour table for the palette in force."""
    return DEMO[_current]


def _palette(name: str) -> QPalette:
    c = COLOURS[name]
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(c["window"]))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(c["text"]))
    palette.setColor(QPalette.ColorRole.Base, QColor(c["field"]))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(c["panel"]))
    palette.setColor(QPalette.ColorRole.Text, QColor(c["text"]))
    palette.setColor(QPalette.ColorRole.Button, QColor(c["panel"]))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(c["text"]))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(c["panel"]))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor(c["text"]))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(ACCENT))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor(c["text_dim"]))
    palette.setColor(QPalette.ColorRole.Link, QColor(ACCENT))
    disabled = QColor(c["text_dim"])
    disabled.setAlpha(140)
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.Text,
                 QPalette.ColorRole.ButtonText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, disabled)
    return palette


def _stylesheet(name: str) -> str:
    """Borders and surfaces the Fusion style leaves too faint to see."""
    c = COLOURS[name]
    return f"""
    /* The title is drawn as a small labelled tab sitting on the box's top
       edge. Left as plain text it floats in the gap between two boxes and
       reads as though it could belong to either. */
    QGroupBox {{
        background: {c["panel"]};
        border: 1px solid {c["border"]};
        border-radius: 6px;
        margin-top: 15px;
        padding: 16px 12px 12px 12px;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        subcontrol-position: top left;
        left: 12px;
        padding: 3px 11px;
        background: {c["title_bg"]};
        border: 1px solid {c["border"]};
        border-radius: 5px;
        color: {c["text"]};
    }}

    QPlainTextEdit, QTextEdit, QLineEdit, QComboBox, QListWidget {{
        background: {c["field"]};
        border: 1px solid {c["border"]};
        border-radius: 5px;
        padding: 4px 6px;
        selection-background-color: {ACCENT};
        selection-color: #ffffff;
    }}
    QPlainTextEdit:focus, QTextEdit:focus, QLineEdit:focus,
    QComboBox:focus, QListWidget:focus {{
        border: 1px solid {ACCENT};
    }}
    QPlainTextEdit:disabled, QLineEdit:disabled, QComboBox:disabled {{
        background: {c["panel"]};
        border: 1px solid {c["border"]};
    }}

    /* Sub-controls are left to the Fusion style. Overriding ::drop-down or
       ::down-arrow replaces Qt's native arrow with a stylesheet box, and Qt
       does not support the CSS border-triangle trick, so the arrow vanishes.
       Styling only the widget itself keeps the border and the arrow both. */

    QListWidget {{ padding: 2px; }}
    QListWidget::item {{
        padding: 8px 8px;
        border-radius: 4px;
        margin: 1px 0;
    }}
    QListWidget::item:selected {{
        background: {c["selected"]};
        color: {c["text"]};
        border: 1px solid {ACCENT};
    }}
    QListWidget::item:hover:!selected {{ background: {c["panel"]}; }}

    QPushButton {{
        background: {c["panel"]};
        border: 1px solid {c["border_strong"]};
        border-radius: 5px;
        padding: 6px 14px;
    }}
    QPushButton:hover {{ border-color: {ACCENT}; }}
    QPushButton:pressed {{ background: {c["selected"]}; }}
    QPushButton:checked {{
        background: {c["selected"]};
        border: 1px solid {ACCENT};
        font-weight: 600;
    }}
    QPushButton:disabled {{ color: {c["text_dim"]}; }}

    QToolButton {{ border: none; padding: 3px 7px; border-radius: 4px; }}
    QToolButton:hover {{ background: {c["selected"]}; }}

    QTabWidget::pane {{
        border: 1px solid {c["border"]};
        border-radius: 6px;
        top: -1px;
    }}
    QTabBar::tab {{
        background: {c["window"]};
        border: 1px solid {c["border"]};
        border-bottom: none;
        border-top-left-radius: 6px;
        border-top-right-radius: 6px;
        padding: 7px 16px;
        margin-right: 2px;
        color: {c["text_dim"]};
    }}
    QTabBar::tab:selected {{
        background: {c["panel"]};
        color: {c["text"]};
        font-weight: 600;
        border-bottom: 2px solid {ACCENT};
    }}

    QProgressBar {{
        background: {c["field"]};
        border: 1px solid {c["border"]};
        border-radius: 3px;
    }}
    QProgressBar::chunk {{ background: {ACCENT}; border-radius: 2px; }}

    QScrollBar:vertical {{
        background: transparent; width: 12px; margin: 0;
    }}
    QScrollBar::handle:vertical {{
        background: {c["border"]}; border-radius: 6px; min-height: 30px;
    }}
    QScrollBar::handle:vertical:hover {{ background: {c["border_strong"]}; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
    QScrollBar:horizontal {{
        background: transparent; height: 12px; margin: 0;
    }}
    QScrollBar::handle:horizontal {{
        background: {c["border"]}; border-radius: 6px; min-width: 30px;
    }}

    QStatusBar {{ border-top: 1px solid {c["border"]}; }}
    QStatusBar::item {{ border: none; }}
    QMenuBar {{ background: {c["window"]}; }}
    QMenuBar::item:selected {{ background: {c["selected"]}; }}
    QMenu {{
        background: {c["panel"]};
        border: 1px solid {c["border_strong"]};
    }}
    QMenu::item:selected {{ background: {ACCENT}; color: #ffffff; }}

    /* Radio and check indicators are left to the Fusion style, which draws
       them correctly from the palette. Overriding the indicator with a
       stylesheet replaces the native drawing with a plain filled rectangle
       and also disturbs the size hint, which truncates the label. */
    QRadioButton, QCheckBox {{ spacing: 7px; padding: 2px 0; }}
    """


def apply_theme(application, theme: Theme) -> str:
    """Apply a theme to the application. Returns the resolved palette name."""
    global _current
    _current = resolve(theme)
    application.setStyle("Fusion")
    application.setPalette(_palette(_current))
    application.setStyleSheet(_stylesheet(_current))
    return _current


def apply_font_size(application, points: int) -> int:
    """Set the interface font size, clamped to the supported range.

    Setting the application font only affects widgets created afterwards;
    widgets that already exist keep the size they were built with, and one
    that had its font set explicitly, to choose a monospaced family for
    instance, ignores the application font entirely. Every live widget is
    therefore updated in place.

    A widget may carry an integer "fontDelta" property to sit a fixed number
    of points above or below the base size. That keeps headings proportional
    instead of freezing them at one size.

    Returns the size actually applied.
    """
    points = max(MIN_FONT_SIZE, min(MAX_FONT_SIZE, points))
    base = application.font()
    base.setPointSize(points)
    application.setFont(base)
    for widget in application.allWidgets():
        delta = widget.property("fontDelta")
        wanted = max(MIN_FONT_SIZE, points + int(delta or 0))
        font = widget.font()
        if font.pointSize() != wanted:
            font.setPointSize(wanted)
            widget.setFont(font)
    return points
