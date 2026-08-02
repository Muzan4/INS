"""
ui/widgets/status_card.py
=========================
Reusable glassy status/info card widget built on customtkinter.
"""

import customtkinter as ctk
from ui import theme as T


class StatusCard(ctk.CTkFrame):
    """
    A rounded, dark glass-style card that displays a title, icon badge,
    and a primary value — used for key fingerprints, file metadata, etc.

    Parameters
    ----------
    parent       : tk widget parent
    title        : Header text (e.g. "Public Key Fingerprint")
    icon         : Unicode emoji / symbol shown in the badge (e.g. "🔑")
    icon_color   : Background color of the icon badge circle
    value        : Main text value (e.g. the fingerprint hex string)
    subtitle     : Optional smaller label below the value
    """

    def __init__(
        self,
        parent,
        title: str = "Status",
        icon: str = "•",
        icon_color: str = T.ACCENT_TEAL,
        value: str = "—",
        subtitle: str = "",
        **kwargs
    ):
        super().__init__(
            parent,
            fg_color=T.BG_SURFACE_2,
            corner_radius=T.CORNER_MD,
            border_width=1,
            border_color=T.BORDER,
            **kwargs
        )

        self._build(title, icon, icon_color, value, subtitle)

    def _build(self, title, icon, icon_color, value, subtitle):
        self.grid_columnconfigure(1, weight=1)

        # ── Icon badge ────────────────────────────────────────────────────────
        self._icon_frame = ctk.CTkFrame(
            self, width=44, height=44,
            corner_radius=22,
            fg_color=icon_color
        )
        self._icon_frame.grid(row=0, column=0, rowspan=3,
                              padx=(T.PAD_MD, T.PAD_SM), pady=T.PAD_MD,
                              sticky="nsw")
        self._icon_frame.grid_propagate(False)

        self._icon_lbl = ctk.CTkLabel(
            self._icon_frame, text=icon,
            font=("Segoe UI Emoji", 18),
            text_color="#FFFFFF",
            fg_color="transparent"
        )
        self._icon_lbl.place(relx=0.5, rely=0.5, anchor="center")

        # ── Title ─────────────────────────────────────────────────────────────
        self._title_lbl = ctk.CTkLabel(
            self, text=title,
            font=T.FONT_CAPTION,
            text_color=T.TEXT_MUTED,
            anchor="w"
        )
        self._title_lbl.grid(row=0, column=1,
                             padx=(0, T.PAD_MD), pady=(T.PAD_SM, 0),
                             sticky="ew")

        # ── Value ─────────────────────────────────────────────────────────────
        self._value_lbl = ctk.CTkLabel(
            self, text=value,
            font=T.FONT_MONO,
            text_color=T.TEXT_PRIMARY,
            anchor="w",
            wraplength=380
        )
        self._value_lbl.grid(row=1, column=1,
                             padx=(0, T.PAD_MD), pady=0,
                             sticky="ew")

        # ── Subtitle ──────────────────────────────────────────────────────────
        self._sub_lbl = ctk.CTkLabel(
            self, text=subtitle,
            font=T.FONT_CAPTION,
            text_color=T.TEXT_MUTED,
            anchor="w"
        )
        self._sub_lbl.grid(row=2, column=1,
                           padx=(0, T.PAD_MD), pady=(0, T.PAD_SM),
                           sticky="ew")

    # ── Public mutators ───────────────────────────────────────────────────────
    def set_value(self, value: str):
        """Update the main displayed value."""
        self._value_lbl.configure(text=value)

    def set_subtitle(self, subtitle: str):
        """Update the subtitle text."""
        self._sub_lbl.configure(text=subtitle)

    def set_icon_color(self, color: str):
        """Change the icon badge background colour (e.g. indicate loaded status)."""
        self._icon_frame.configure(fg_color=color)


class InfoCard(ctk.CTkFrame):
    """
    A compact card for displaying a key-value pair with a coloured left accent bar.
    Used for the Cryptographic Envelope display in the encryption panel.
    """

    def __init__(
        self,
        parent,
        label: str,
        value: str = "—",
        accent_color: str = T.ACCENT_TEAL,
        **kwargs
    ):
        super().__init__(
            parent,
            fg_color=T.BG_SURFACE,
            corner_radius=T.CORNER_SM,
            border_width=1,
            border_color=T.BORDER,
            **kwargs
        )

        # Left accent bar
        ctk.CTkFrame(
            self, width=3, fg_color=accent_color, corner_radius=0
        ).pack(side="left", fill="y", padx=(0, T.PAD_SM))

        # Content
        content = ctk.CTkFrame(self, fg_color="transparent")
        content.pack(side="left", fill="both", expand=True,
                     padx=(0, T.PAD_SM), pady=T.PAD_SM)

        ctk.CTkLabel(
            content, text=label,
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED,
            anchor="w"
        ).pack(anchor="w")

        self._val_lbl = ctk.CTkLabel(
            content, text=value,
            font=T.FONT_MONO_SM, text_color=T.TEXT_PRIMARY,
            anchor="w", wraplength=320
        )
        self._val_lbl.pack(anchor="w")

    def set_value(self, v: str):
        self._val_lbl.configure(text=v)


class SectionHeader(ctk.CTkFrame):
    """Styled section title with an optional coloured left indicator."""

    def __init__(self, parent, text: str, color: str = T.ACCENT_TEAL, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)

        ctk.CTkFrame(self, width=3, height=20, fg_color=color,
                     corner_radius=2).pack(side="left", padx=(0, 8))

        ctk.CTkLabel(
            self, text=text,
            font=T.FONT_HEADING_SM,
            text_color=T.TEXT_PRIMARY
        ).pack(side="left")
