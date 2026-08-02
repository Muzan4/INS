"""
ui/theme.py
===========
Centralised design token registry for the Hybrid Crypto application.

All colours, fonts, spacing, and style dictionaries are defined here so that
every widget in the application stays visually consistent. To retheme the
whole application, change values in this one file.

Palette
-------
Background (darkest) : #0A0E1A  — deep space navy
Surface (cards)      : #111827  — dark graphite
Surface-2 (elevated) : #1F2937  — mid slate
Border               : #374151  — subtle divide
Accent-teal          : #00D4FF  — electric cyan (primary actions)
Accent-violet        : #7C3AED  — deep violet (secondary / RSA)
Success              : #22C55E  — emerald green
Warning              : #F59E0B  — amber
Error                : #EF4444  — vivid red
Text-primary         : #F9FAFB  — near white
Text-secondary       : #9CA3AF  — cool grey
Text-muted           : #6B7280  — dimmed
"""

# ── Background & Surface colours ─────────────────────────────────────────────
BG_PRIMARY    = "#0A0E1A"   # root window fill
BG_SURFACE    = "#111827"   # card / panel background
BG_SURFACE_2  = "#1F2937"   # elevated card / hover
BG_SIDEBAR    = "#080C17"   # left navigation sidebar

# ── Border ────────────────────────────────────────────────────────────────────
BORDER        = "#374151"
BORDER_LIGHT  = "#4B5563"

# ── Accent colours ────────────────────────────────────────────────────────────
ACCENT_TEAL   = "#00D4FF"   # primary CTA, active indicators
ACCENT_VIOLET = "#7C3AED"   # RSA / key-related highlights
ACCENT_TEAL_DIM  = "#0099BB"
ACCENT_VIOLET_DIM = "#5B21B6"

# ── Semantic colours ──────────────────────────────────────────────────────────
SUCCESS       = "#22C55E"
WARNING       = "#F59E0B"
ERROR         = "#EF4444"
INFO          = "#38BDF8"   # sky blue

SUCCESS_DIM   = "#166534"
WARNING_DIM   = "#78350F"
ERROR_DIM     = "#7F1D1D"
INFO_DIM      = "#0C4A6E"

# ── Typography ────────────────────────────────────────────────────────────────
TEXT_PRIMARY   = "#F9FAFB"
TEXT_SECONDARY = "#9CA3AF"
TEXT_MUTED     = "#6B7280"

# Font tuples for tkinter / customtkinter
# Fallback chain: attempts modern fonts, falls back to system defaults
FONT_HEADING_XL = ("Segoe UI", 26, "bold")
FONT_HEADING_LG = ("Segoe UI", 20, "bold")
FONT_HEADING_MD = ("Segoe UI", 16, "bold")
FONT_HEADING_SM = ("Segoe UI", 13, "bold")

FONT_BODY       = ("Segoe UI", 12)
FONT_BODY_SM    = ("Segoe UI", 11)
FONT_CAPTION    = ("Segoe UI", 10)

FONT_MONO       = ("Consolas", 11)       # monospace for keys/hex/logs
FONT_MONO_SM    = ("Consolas", 10)

FONT_LABEL      = ("Segoe UI", 11)
FONT_LABEL_BOLD = ("Segoe UI", 11, "bold")

# ── Spacing ───────────────────────────────────────────────────────────────────
PAD_XL   = 32
PAD_LG   = 20
PAD_MD   = 14
PAD_SM   = 8
PAD_XS   = 4

CORNER_LG = 16
CORNER_MD = 10
CORNER_SM = 6

# ── Log terminal severity → colour map ───────────────────────────────────────
LOG_COLORS = {
    "INFO"   : "#38BDF8",   # sky blue
    "SUCCESS": "#22C55E",   # green
    "WARNING": "#F59E0B",   # amber
    "ERROR"  : "#EF4444",   # red
    "CRYPTO" : "#00D4FF",   # electric teal
}

LOG_BG         = "#060A14"   # almost black terminal background
LOG_TIMESTAMP  = "#6B7280"   # muted grey for timestamps
LOG_SEVERITY   = {           # background highlights for severity badges
    "INFO"   : "#0C4A6E",
    "SUCCESS": "#166534",
    "WARNING": "#78350F",
    "ERROR"  : "#7F1D1D",
    "CRYPTO" : "#164E63",
}

# ── Sidebar nav button styles ─────────────────────────────────────────────────
NAV_ACTIVE_BG    = "#1F2937"
NAV_HOVER_BG     = "#161D2B"
NAV_INACTIVE_BG  = "transparent"
NAV_ACTIVE_STRIP = ACCENT_TEAL   # the 3px left accent bar on active item

# ── Progress bar ─────────────────────────────────────────────────────────────
PROGRESS_BG     = "#1F2937"
PROGRESS_FILL   = ACCENT_TEAL

# ── Status badge ──────────────────────────────────────────────────────────────
BADGE_ACTIVE   = SUCCESS
BADGE_INACTIVE = "#374151"
BADGE_ACTIVE_TEXT   = "#FFFFFF"
BADGE_INACTIVE_TEXT = TEXT_MUTED
