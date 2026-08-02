"""
ui/widgets/log_terminal.py
==========================
Colour-coded terminal-style log display widget.

Uses a tkinter Text widget (not CTkTextbox) to support fine-grained text tags
with per-severity foreground colours and styled severity badges.
"""

import tkinter as tk
import customtkinter as ctk
from datetime import datetime
from ui import theme as T


class LogTerminal(ctk.CTkFrame):
    """
    A scrollable, colour-coded, read-only terminal log widget.

    Features
    --------
    - Five severity levels: INFO, SUCCESS, WARNING, ERROR, CRYPTO
    - Each entry is formatted as: [HH:MM:SS.mmm] [SEVERITY] message
    - Background is near-black (#060A14) to resemble a real terminal
    - Auto-scrolls to the bottom on new entries

    Usage
    -----
    term = LogTerminal(parent)
    term.append("INFO", "Starting encryption …")
    term.append("SUCCESS", "Done!")
    term.clear()
    """

    def __init__(self, parent, **kwargs):
        super().__init__(parent,
                         fg_color=T.LOG_BG,
                         corner_radius=T.CORNER_MD,
                         border_width=1,
                         border_color=T.BORDER,
                         **kwargs)

        self._build()

    def _build(self):
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)

        # ── Text widget ───────────────────────────────────────────────────────
        self._text = tk.Text(
            self,
            bg=T.LOG_BG,
            fg=T.TEXT_PRIMARY,
            font=T.FONT_MONO_SM,
            wrap=tk.WORD,
            state=tk.DISABLED,
            relief=tk.FLAT,
            padx=12,
            pady=8,
            insertbackground=T.ACCENT_TEAL,
            selectbackground=T.BG_SURFACE_2,
            selectforeground=T.TEXT_PRIMARY,
            cursor="arrow",
            bd=0,
            highlightthickness=0,
        )
        self._text.grid(row=0, column=0, sticky="nsew", padx=(2, 0), pady=2)

        # ── Scrollbar ─────────────────────────────────────────────────────────
        scrollbar = ctk.CTkScrollbar(
            self,
            command=self._text.yview,
            fg_color=T.LOG_BG,
            button_color=T.BG_SURFACE_2,
            button_hover_color=T.BORDER_LIGHT,
        )
        scrollbar.grid(row=0, column=1, sticky="ns", padx=(0, 2), pady=2)
        self._text.configure(yscrollcommand=scrollbar.set)

        # ── Configure text tags (colours per severity) ─────────────────────
        for severity, color in T.LOG_COLORS.items():
            self._text.tag_configure(
                f"sev_{severity}",
                foreground=color,
                font=T.FONT_MONO_SM,
            )
        self._text.tag_configure(
            "ts",
            foreground=T.LOG_TIMESTAMP,
            font=T.FONT_MONO_SM
        )
        self._text.tag_configure(
            "msg",
            foreground=T.TEXT_SECONDARY,
            font=T.FONT_MONO_SM
        )

        # Welcome banner
        self._write_banner()

    def _write_banner(self):
        banner = (
            "╔══════════════════════════════════════════════════════════════╗\n"
            "║         HYBRID CRYPTOGRAPHIC SYSTEM — AUDIT STREAM          ║\n"
            "║                AES-256-GCM + RSA-2048-OAEP                  ║\n"
            "╚══════════════════════════════════════════════════════════════╝\n\n"
        )
        self._text.configure(state=tk.NORMAL)
        self._text.insert(tk.END, banner, "sev_CRYPTO")
        self._text.configure(state=tk.DISABLED)

    def append(self, severity: str, message: str, timestamp: str = ""):
        """
        Append a new log entry to the terminal.

        Parameters
        ----------
        severity  : str — one of INFO / SUCCESS / WARNING / ERROR / CRYPTO
        message   : str — the log message text
        timestamp : str — optional pre-formatted timestamp (HH:MM:SS.mmm)
        """
        if not timestamp:
            timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]

        sev_tag = f"sev_{severity}"

        # Pad severity to 7 chars for alignment
        sev_label = f"[{severity:>7}]"

        self._text.configure(state=tk.NORMAL)

        # Timestamp
        self._text.insert(tk.END, f"[{timestamp}] ", "ts")
        # Severity badge
        self._text.insert(tk.END, sev_label + " ", sev_tag)
        # Message
        self._text.insert(tk.END, message + "\n", "msg")

        self._text.configure(state=tk.DISABLED)
        # Auto-scroll to bottom
        self._text.see(tk.END)

    def append_entry(self, entry) -> None:
        """
        Append a LogEntry object from core.audit_logger.
        Called by the UI polling loop.
        """
        self.append(entry.severity, entry.message, entry.timestamp)

    def clear(self):
        """Erase all log content and re-display the banner."""
        self._text.configure(state=tk.NORMAL)
        self._text.delete("1.0", tk.END)
        self._text.configure(state=tk.DISABLED)
        self._write_banner()
