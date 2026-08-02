"""
ui/panels/audit.py
==================
Panel 4 — Live Audit Stream & Performance Benchmark Suite

Responsibilities
----------------
• Drain the AuditLogger queue every 100 ms and display entries
  in the colour-coded LogTerminal widget
• "Run Benchmark Suite" button → compares RSA-only vs Hybrid speeds
• Benchmark results displayed in a styled comparison table
• "Clear Log" utility button
"""

import threading
import tkinter.messagebox as mb

import customtkinter as ctk

from core.hybrid_engine import HybridEngine
from core.rsa_engine import RSAEngine
from core.audit_logger import AuditLogger
from ui import theme as T
from ui.widgets.log_terminal import LogTerminal
from ui.widgets.status_card import SectionHeader

log = AuditLogger.get_instance()


class AuditPanel(ctk.CTkFrame):
    """
    Audit Stream + Benchmark panel.

    Drains the shared AuditLogger queue on a 100 ms Tk timer and
    feeds entries into the LogTerminal widget.
    """

    def __init__(self, parent, rsa_engine: RSAEngine,
                 hybrid_engine: HybridEngine, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)
        self.rsa    = rsa_engine
        self.hybrid = hybrid_engine
        self._polling = False
        self._build()

    # ── Layout ────────────────────────────────────────────────────────────────
    def _build(self):
        self.grid_columnconfigure(0, weight=3)
        self.grid_columnconfigure(1, weight=2)
        self.grid_rowconfigure(2, weight=1)

        # ── Page header ───────────────────────────────────────────────────────
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, columnspan=2,
                 sticky="ew", padx=T.PAD_LG, pady=(T.PAD_LG, T.PAD_SM))
        ctk.CTkLabel(
            hdr, text="Audit Stream  &  Benchmarks",
            font=T.FONT_HEADING_LG, text_color=T.TEXT_PRIMARY
        ).pack(side="left")
        ctk.CTkLabel(
            hdr,
            text="    Live cryptographic event log + RSA vs Hybrid speed analysis",
            font=T.FONT_BODY_SM, text_color=T.TEXT_MUTED
        ).pack(side="left")

        ctk.CTkFrame(self, height=1, fg_color=T.BORDER).grid(
            row=1, column=0, columnspan=2, sticky="ew",
            padx=T.PAD_LG, pady=(0, T.PAD_MD)
        )

        # ── Left: log terminal ────────────────────────────────────────────────
        left = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                            corner_radius=T.CORNER_MD,
                            border_width=1, border_color=T.BORDER)
        left.grid(row=2, column=0, sticky="nsew",
                  padx=(T.PAD_LG, T.PAD_SM))
        left.grid_rowconfigure(1, weight=1)
        left.grid_columnconfigure(0, weight=1)
        self._build_terminal(left)

        # ── Right: benchmark ──────────────────────────────────────────────────
        right = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                             corner_radius=T.CORNER_MD,
                             border_width=1, border_color=T.BORDER)
        right.grid(row=2, column=1, sticky="nsew",
                   padx=(T.PAD_SM, T.PAD_LG))
        right.grid_columnconfigure(0, weight=1)
        self._build_benchmark(right)

    def _build_terminal(self, parent):
        # ── Header row ────────────────────────────────────────────────────────
        hrow = ctk.CTkFrame(parent, fg_color="transparent")
        hrow.grid(row=0, column=0, sticky="ew",
                  padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM))
        SectionHeader(hrow, "Live Audit Stream", T.ACCENT_TEAL).pack(side="left")

        # Legend
        legend = ctk.CTkFrame(hrow, fg_color="transparent")
        legend.pack(side="right")
        for sev, color in [("INFO", T.INFO), ("SUCCESS", T.SUCCESS),
                           ("WARN", T.WARNING), ("ERROR", T.ERROR),
                           ("CRYPTO", T.ACCENT_TEAL)]:
            ctk.CTkLabel(
                legend, text=f"● {sev}",
                font=T.FONT_CAPTION, text_color=color
            ).pack(side="left", padx=4)

        # ── Terminal widget ───────────────────────────────────────────────────
        self._terminal = LogTerminal(parent)
        self._terminal.grid(row=1, column=0, sticky="nsew",
                            padx=T.PAD_SM, pady=(0, T.PAD_SM))

        # ── Toolbar ───────────────────────────────────────────────────────────
        toolbar = ctk.CTkFrame(parent, fg_color="transparent")
        toolbar.grid(row=2, column=0, sticky="ew",
                     padx=T.PAD_MD, pady=(0, T.PAD_MD))

        ctk.CTkButton(
            toolbar,
            text="🗑  Clear Log",
            font=T.FONT_BODY_SM, height=32,
            corner_radius=T.CORNER_SM,
            fg_color=T.BG_SURFACE_2, hover_color=T.BORDER_LIGHT,
            text_color=T.TEXT_SECONDARY,
            border_width=1, border_color=T.BORDER_LIGHT,
            command=self._terminal.clear
        ).pack(side="left", padx=(0, T.PAD_SM))

        self._entry_count = ctk.CTkLabel(
            toolbar, text="0 entries",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED
        )
        self._entry_count.pack(side="left")

        self._log_count = 0

    def _build_benchmark(self, parent):
        SectionHeader(parent, "Performance Benchmark Suite", T.ACCENT_VIOLET).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        ctk.CTkLabel(
            parent,
            text=(
                "Compares RSA-only encryption against the Hybrid approach\n"
                "across multiple payload sizes.\n\n"
                "RSA-2048 can only encrypt ≤190 bytes per operation.\n"
                "Hybrid wraps any file size in milliseconds.\n"
            ),
            font=T.FONT_BODY_SM,
            text_color=T.TEXT_SECONDARY,
            justify="left", anchor="w", wraplength=320
        ).pack(anchor="w", padx=T.PAD_MD, pady=(0, T.PAD_SM))

        self._bench_btn = ctk.CTkButton(
            parent,
            text="▶  Run Benchmark Suite",
            font=T.FONT_HEADING_SM, height=48,
            corner_radius=T.CORNER_MD,
            fg_color=T.ACCENT_VIOLET,
            hover_color=T.ACCENT_VIOLET_DIM,
            text_color="#FFFFFF",
            command=self._on_benchmark
        )
        self._bench_btn.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_MD))

        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=T.PAD_MD, pady=(0, T.PAD_SM)
        )

        # ── Results table ─────────────────────────────────────────────────────
        SectionHeader(parent, "Results", T.SUCCESS).pack(
            anchor="w", padx=T.PAD_MD, pady=(0, T.PAD_SM)
        )

        self._table_frame = ctk.CTkFrame(
            parent, fg_color="transparent"
        )
        self._table_frame.pack(fill="x", padx=T.PAD_MD)
        self._table_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        # Table header
        for col, (text, color) in enumerate([
            ("Payload", T.TEXT_SECONDARY),
            ("Hybrid (ms)", T.SUCCESS),
            ("RSA-only (ms)", T.ERROR),
            ("Speedup", T.ACCENT_TEAL),
        ]):
            ctk.CTkLabel(
                self._table_frame,
                text=text, font=T.FONT_LABEL_BOLD,
                text_color=color, anchor="center"
            ).grid(row=0, column=col, sticky="ew",
                   padx=T.PAD_XS, pady=T.PAD_XS)

        ctk.CTkFrame(
            self._table_frame, height=1, fg_color=T.BORDER
        ).grid(row=1, column=0, columnspan=4, sticky="ew",
               padx=0, pady=(0, T.PAD_XS))

        self._bench_rows: list[list[ctk.CTkLabel]] = []
        for i in range(4):  # up to 4 payload sizes
            row_labels = []
            for col in range(4):
                lbl = ctk.CTkLabel(
                    self._table_frame, text="—",
                    font=T.FONT_MONO_SM,
                    text_color=T.TEXT_MUTED, anchor="center"
                )
                lbl.grid(row=i + 2, column=col,
                         sticky="ew", padx=T.PAD_XS, pady=T.PAD_XS)
                row_labels.append(lbl)
            self._bench_rows.append(row_labels)

        # ── Conclusion card ───────────────────────────────────────────────────
        self._conclusion_lbl = ctk.CTkLabel(
            parent,
            text="Run the benchmark to see results.",
            font=T.FONT_BODY_SM,
            text_color=T.TEXT_MUTED,
            justify="left", anchor="w",
            wraplength=320
        )
        self._conclusion_lbl.pack(anchor="w", padx=T.PAD_MD,
                                  pady=T.PAD_MD, fill="x")

    # ── Polling ───────────────────────────────────────────────────────────────
    def start_polling(self):
        """Start the 100 ms log drain loop. Called once after window is shown."""
        self._polling = True
        self._poll_logs()

    def stop_polling(self):
        self._polling = False

    def _poll_logs(self):
        """Drain the AuditLogger queue and feed entries to the terminal."""
        if not self._polling:
            return
        entries = log.drain()
        for entry in entries:
            self._terminal.append_entry(entry)
            self._log_count += 1

        if entries:
            self._entry_count.configure(
                text=f"{self._log_count} entries"
            )

        # Schedule next poll in 100 ms
        self.after(100, self._poll_logs)

    # ── Benchmark ─────────────────────────────────────────────────────────────
    def _on_benchmark(self):
        if not self.rsa.is_keypair_complete():
            mb.showwarning(
                "No Key Pair",
                "A complete RSA key pair is required to run the benchmark.\n"
                "Generate or load keys in the RSA Key Vault panel."
            )
            return

        self._bench_btn.configure(
            state="disabled", text="⏳  Running benchmark …"
        )
        self._conclusion_lbl.configure(
            text="Running benchmark suite … please wait.",
            text_color=T.WARNING
        )

        # Clear previous results
        for row in self._bench_rows:
            for lbl in row:
                lbl.configure(text="—", text_color=T.TEXT_MUTED)

        log.info("═══ USER REQUESTED BENCHMARK SUITE ═══")

        def _work():
            try:
                results = self.hybrid.run_benchmark(
                    payload_sizes_kb=[1, 10, 100, 1000]
                )
                self.after(0, lambda: self._on_benchmark_done(results))
            except Exception as exc:
                self.after(0, lambda: self._on_bench_error(str(exc)))

        threading.Thread(target=_work, daemon=True).start()

    def _on_benchmark_done(self, results: dict):
        self._bench_btn.configure(
            state="normal", text="▶  Run Benchmark Suite"
        )

        max_speedup = 0.0
        for i, (label, data) in enumerate(results.items()):
            if i >= len(self._bench_rows):
                break
            row = self._bench_rows[i]

            hybrid_ms  = data["hybrid_ms"]
            rsa_ms     = data["rsa_only_ms"]
            speedup    = data["speedup"]
            max_speedup = max(max_speedup, speedup)

            # Color the speedup: high = teal, medium = green, low = white
            sp_color = (T.ACCENT_TEAL if speedup > 1000
                        else T.SUCCESS if speedup > 100
                        else T.TEXT_PRIMARY)

            row[0].configure(text=label,        text_color=T.TEXT_PRIMARY)
            row[1].configure(text=f"{hybrid_ms:.1f}",  text_color=T.SUCCESS)
            row[2].configure(text=f"{rsa_ms:.1f}",     text_color=T.ERROR)
            row[3].configure(text=f"{speedup:.0f}×",   text_color=sp_color)

        # ── Conclusion ────────────────────────────────────────────────────────
        max_size = list(results.keys())[-1]
        self._conclusion_lbl.configure(
            text=(
                f"✅ Benchmark complete!\n\n"
                f"For a {max_size} payload, Hybrid encryption is "
                f"~{max_speedup:.0f}× faster than RSA-only.\n\n"
                f"This empirically proves why Hybrid Architecture is\n"
                f"essential for real-world file encryption:\n"
                f"  • RSA secures the key (asymmetric, slow)\n"
                f"  • AES secures the data (symmetric, fast)\n"
                f"  • GCM provides authentication (integrity)"
            ),
            text_color=T.SUCCESS
        )
        log.success(f"Benchmark complete. Peak speedup: {max_speedup:.0f}×")

    def _on_bench_error(self, msg: str):
        log.error(f"Benchmark failed: {msg}")
        self._bench_btn.configure(
            state="normal", text="▶  Run Benchmark Suite"
        )
        mb.showerror("Benchmark Failed", msg)
