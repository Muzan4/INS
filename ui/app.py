"""
ui/app.py
=========
Root application window — HybridCryptoApp

Responsibilities
----------------
• Configure the CustomTkinter window (1200×800, dark mode, custom title bar)
• Build the left sidebar navigation with icon + label buttons
• Manage panel routing (show/hide content panels on nav click)
• Mount the shared RSAEngine and HybridEngine instances
• Display the bottom status bar with active key fingerprint and live clock
• Start the AuditPanel's log-polling loop after the window is rendered
"""

import threading
import time
import tkinter as tk
from datetime import datetime

import customtkinter as ctk

from core.rsa_engine import RSAEngine
from core.hybrid_engine import HybridEngine
from core.audit_logger import AuditLogger
from ui import theme as T
from ui.panels.key_management import KeyManagementPanel
from ui.panels.encryption     import EncryptionPanel
from ui.panels.decryption     import DecryptionPanel
from ui.panels.audit          import AuditPanel
from ui.panels.tamper_lab     import TamperLabPanel

log = AuditLogger.get_instance()

# Navigation entries: (icon, label, panel class name)
NAV_ITEMS = [
    ("🔑", "RSA Key Vault",         "key"),
    ("🔒", "Encryption Studio",     "enc"),
    ("🔓", "Decryption Engine",     "dec"),
    ("📊", "Audit & Benchmarks",    "aud"),
    ("⚗",  "Tamper Lab",            "tam"),
]


class HybridCryptoApp(ctk.CTk):
    """
    Main application window.

    Architecture
    ------------
    The window is split into two columns via grid:
      Column 0 (fixed 220px)  → Sidebar (logo + nav buttons + footer)
      Column 1 (weight=1)     → Content area (panels swapped on nav click)

    A single RSAEngine and HybridEngine are created here and injected into
    each panel that needs them — this ensures all panels share state
    (e.g., a key generated in KeyManagementPanel is immediately usable
    in EncryptionPanel).
    """

    def __init__(self):
        super().__init__()

        # ── CustomTkinter global config ───────────────────────────────────────
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")   # overridden by our custom colours

        # ── Window config ─────────────────────────────────────────────────────
        self.title("HybridCrypt — AES-256-GCM + RSA-2048-OAEP")
        self.geometry("1260x820")
        self.minsize(1100, 700)
        self.configure(fg_color=T.BG_PRIMARY)

        # ── Shared crypto engines ─────────────────────────────────────────────
        self.rsa    = RSAEngine()
        self.hybrid = HybridEngine(self.rsa)

        # ── Layout ────────────────────────────────────────────────────────────
        self.grid_columnconfigure(0, weight=0)   # sidebar: fixed
        self.grid_columnconfigure(1, weight=1)   # content: expands
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0)      # status bar

        self._build_sidebar()
        self._build_content()
        self._build_status_bar()

        # ── Initial state ─────────────────────────────────────────────────────
        self._active_panel = None
        self._nav_btns: dict[str, ctk.CTkFrame] = {}
        self._panels: dict[str, ctk.CTkFrame]   = {}
        self._build_panels()
        self._switch_panel("key")

        # ── Start audit log polling ───────────────────────────────────────────
        self.after(200, self._audit_panel.start_polling)

        # ── Clock updater ─────────────────────────────────────────────────────
        self._update_clock()

        log.info("HybridCrypt application started.")
        log.info("AES-256-GCM + RSA-2048-OAEP-SHA256 hybrid system ready.")
        log.info("Navigate to 'RSA Key Vault' to generate your key pair.")

    # ── Sidebar ───────────────────────────────────────────────────────────────
    def _build_sidebar(self):
        self._sidebar = ctk.CTkFrame(
            self,
            width=220,
            fg_color=T.BG_SIDEBAR,
            corner_radius=0,
            border_width=0
        )
        self._sidebar.grid(row=0, column=0, sticky="nsew", rowspan=2)
        self._sidebar.grid_propagate(False)
        self._sidebar.grid_rowconfigure(10, weight=1)  # spacer

        # ── Logo area ─────────────────────────────────────────────────────────
        logo_frame = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        logo_frame.grid(row=0, column=0, sticky="ew",
                        padx=T.PAD_MD, pady=(T.PAD_LG, T.PAD_MD))

        ctk.CTkLabel(
            logo_frame,
            text="⚛",
            font=("Segoe UI Emoji", 32),
            text_color=T.ACCENT_TEAL
        ).pack(side="left", padx=(0, T.PAD_SM))

        name_frame = ctk.CTkFrame(logo_frame, fg_color="transparent")
        name_frame.pack(side="left")
        ctk.CTkLabel(
            name_frame, text="HybridCrypt",
            font=T.FONT_HEADING_MD, text_color=T.TEXT_PRIMARY
        ).pack(anchor="w")
        ctk.CTkLabel(
            name_frame, text="AES-256 + RSA-2048",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED
        ).pack(anchor="w")

        # ── Divider ───────────────────────────────────────────────────────────
        ctk.CTkFrame(
            self._sidebar, height=1, fg_color=T.BORDER
        ).grid(row=1, column=0, sticky="ew",
               padx=T.PAD_MD, pady=(0, T.PAD_SM))

        ctk.CTkLabel(
            self._sidebar, text="NAVIGATION",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED, anchor="w"
        ).grid(row=2, column=0, sticky="ew",
               padx=(T.PAD_MD + 4, 0), pady=(T.PAD_SM, T.PAD_XS))

        # ── Nav buttons (built in _build_panels after panels exist) ───────────
        self._nav_container = ctk.CTkFrame(
            self._sidebar, fg_color="transparent"
        )
        self._nav_container.grid(row=3, column=0, sticky="nsew",
                                 padx=T.PAD_SM)

        # ── Spacer row ────────────────────────────────────────────────────────
        self._sidebar.grid_rowconfigure(10, weight=1)

        # ── Sidebar footer ────────────────────────────────────────────────────
        footer = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        footer.grid(row=11, column=0, sticky="ew",
                    padx=T.PAD_MD, pady=(0, T.PAD_MD))

        ctk.CTkFrame(footer, height=1, fg_color=T.BORDER).pack(fill="x",
                                                                pady=T.PAD_SM)
        ctk.CTkLabel(
            footer,
            text="CS Group Project\nHybrid Cryptographic System",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED,
            justify="left"
        ).pack(anchor="w")

    # ── Content area ──────────────────────────────────────────────────────────
    def _build_content(self):
        self._content = ctk.CTkFrame(
            self, fg_color=T.BG_PRIMARY, corner_radius=0
        )
        self._content.grid(row=0, column=1, sticky="nsew")
        self._content.grid_rowconfigure(0, weight=1)
        self._content.grid_columnconfigure(0, weight=1)

    def _build_status_bar(self):
        self._status_bar = ctk.CTkFrame(
            self, fg_color=T.BG_SIDEBAR, corner_radius=0, height=30
        )
        self._status_bar.grid(row=1, column=1, sticky="ew")
        self._status_bar.grid_propagate(False)
        self._status_bar.grid_columnconfigure(0, weight=1)

        self._status_key_lbl = ctk.CTkLabel(
            self._status_bar,
            text="🔑  No key loaded",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED, anchor="w"
        )
        self._status_key_lbl.grid(row=0, column=0, sticky="w",
                                  padx=T.PAD_MD)

        self._clock_lbl = ctk.CTkLabel(
            self._status_bar, text="",
            font=T.FONT_MONO_SM, text_color=T.TEXT_MUTED, anchor="e"
        )
        self._clock_lbl.grid(row=0, column=1, sticky="e", padx=T.PAD_MD)

        # Algorithm badge
        ctk.CTkLabel(
            self._status_bar,
            text="  AES-256-GCM + RSA-2048-OAEP-SHA256  ",
            font=T.FONT_CAPTION,
            text_color=T.ACCENT_TEAL,
            fg_color=T.BG_SURFACE_2,
            corner_radius=4
        ).grid(row=0, column=2, sticky="e", padx=(0, T.PAD_MD))

    # ── Panels & nav ─────────────────────────────────────────────────────────
    def _build_panels(self):
        """Instantiate all four panels and mount them in the content frame."""

        self._key_panel    = KeyManagementPanel(self._content, self.rsa)
        self._enc_panel   = EncryptionPanel(self._content, self.rsa, self.hybrid)
        self._dec_panel   = DecryptionPanel(self._content, self.rsa, self.hybrid)
        self._audit_panel = AuditPanel(self._content, self.rsa, self.hybrid)
        self._tam_panel   = TamperLabPanel(self._content)

        self._panels = {
            "key": self._key_panel,
            "enc": self._enc_panel,
            "dec": self._dec_panel,
            "aud": self._audit_panel,
            "tam": self._tam_panel,
        }

        # Configure all panels to fill the content frame
        for panel in self._panels.values():
            panel.grid(row=0, column=0, sticky="nsew")
            panel.grid_remove()

        # Build nav buttons
        for i, (icon, label, key) in enumerate(NAV_ITEMS):
            btn_frame = self._make_nav_button(
                self._nav_container, icon, label, key
            )
            btn_frame.grid(row=i, column=0, sticky="ew", pady=1)
            self._nav_btns[key] = btn_frame

    def _make_nav_button(self, parent, icon: str, label: str,
                         panel_key: str) -> ctk.CTkFrame:
        """
        Build a single sidebar navigation entry.
        Returns the outer frame (used for active-state styling).
        """
        outer = ctk.CTkFrame(
            parent, fg_color="transparent", corner_radius=T.CORNER_SM,
            cursor="hand2", height=54
        )
        outer.grid_propagate(False)
        outer.grid_columnconfigure(2, weight=1)
        outer.grid_rowconfigure(0, weight=1)

        # Active indicator strip (hidden by default)
        strip = ctk.CTkFrame(
            outer, width=4, fg_color=T.ACCENT_TEAL, corner_radius=2
        )
        strip.grid(row=0, column=0, sticky="ns", padx=(2, 0), pady=12)
        strip.grid_remove()
        outer._strip = strip

        # Icon
        ctk.CTkLabel(
            outer, text=icon,
            font=("Segoe UI Emoji", 22),
            text_color=T.TEXT_SECONDARY
        ).grid(row=0, column=1, padx=(T.PAD_SM, T.PAD_XS))

        # Label
        text_lbl = ctk.CTkLabel(
            outer, text=label,
            font=T.FONT_BODY, text_color=T.TEXT_SECONDARY, anchor="w"
        )
        text_lbl.grid(row=0, column=2, sticky="ew", padx=(T.PAD_XS, T.PAD_MD))
        outer._text_lbl = text_lbl

        # Bind click & hover
        def _click(e=None, k=panel_key): self._switch_panel(k)
        def _enter(e=None): outer.configure(fg_color=T.NAV_HOVER_BG)
        def _leave(e=None):
            if self._active_panel != panel_key:
                outer.configure(fg_color="transparent")

        for w in (outer, strip, text_lbl):
            w.bind("<Button-1>", _click)
            w.bind("<Enter>",    _enter)
            w.bind("<Leave>",    _leave)

        return outer

    def _switch_panel(self, key: str):
        """Show the requested panel and update nav button active states."""
        # Deactivate all buttons
        for k, btn in self._nav_btns.items():
            if k == key:
                btn.configure(fg_color=T.NAV_ACTIVE_BG)
                btn._strip.grid()
                btn._text_lbl.configure(
                    text_color=T.ACCENT_TEAL, font=T.FONT_HEADING_SM
                )
            else:
                btn.configure(fg_color="transparent")
                btn._strip.grid_remove()
                btn._text_lbl.configure(
                    text_color=T.TEXT_SECONDARY, font=T.FONT_BODY
                )

        # Hide all panels, show active
        for k, panel in self._panels.items():
            if k == key:
                panel.grid()
            else:
                panel.grid_remove()

        self._active_panel = key

        # Notify panels that need to refresh state on focus
        if key == "enc":
            self._enc_panel.refresh_key_status()
        elif key == "dec":
            self._dec_panel.refresh_key_status()

        self._refresh_status_bar()
        _nav_labels = {n[2]: n[1] for n in NAV_ITEMS}
        log.info(f"Navigated to: {_nav_labels.get(key, key)}")

    def _refresh_status_bar(self):
        if self.rsa.is_keypair_complete():
            fp = self.rsa.get_public_fingerprint()
            self._status_key_lbl.configure(
                text=f"🔑  Key pair active — {fp}",
                text_color=T.SUCCESS
            )
        elif self.rsa.is_public_key_loaded():
            self._status_key_lbl.configure(
                text="🔑  Public key only",
                text_color=T.WARNING
            )
        else:
            self._status_key_lbl.configure(
                text="🔑  No key loaded",
                text_color=T.TEXT_MUTED
            )

    def _update_clock(self):
        """Update the bottom-right clock every second."""
        now = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
        self._clock_lbl.configure(text=now)
        self.after(1000, self._update_clock)
