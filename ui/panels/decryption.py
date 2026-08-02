"""
ui/panels/decryption.py
=======================
Panel 3 — Decryption & Verification Engine

Responsibilities
----------------
• Load a .hyv encrypted bundle from disk
• Inspect and display bundle metadata (header preview) before decryption
• Match against the loaded RSA private key
• Show real-time decryption progress
• Display AES-GCM integrity verification result (pass / tamper detected)
• Restore the original file to a chosen output directory
"""

import threading
import tkinter.filedialog as fd
import tkinter.messagebox as mb
from pathlib import Path

import customtkinter as ctk
from cryptography.exceptions import InvalidTag

from core.hybrid_engine import HybridEngine
from core.rsa_engine import RSAEngine
from core.audit_logger import AuditLogger
from ui import theme as T
from ui.widgets.status_card import InfoCard, SectionHeader

log = AuditLogger.get_instance()


class DecryptionPanel(ctk.CTkFrame):
    """Decryption & Verification Engine panel."""

    def __init__(self, parent, rsa_engine: RSAEngine,
                 hybrid_engine: HybridEngine, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)
        self.rsa    = rsa_engine
        self.hybrid = hybrid_engine
        self._hyv_path = None
        self._out_dir  = None
        self._build()

    # ── Layout ────────────────────────────────────────────────────────────────
    def _build(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(3, weight=1)

        # ── Page header ───────────────────────────────────────────────────────
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, columnspan=2,
                 sticky="ew", padx=T.PAD_LG, pady=(T.PAD_LG, T.PAD_SM))
        ctk.CTkLabel(
            hdr, text="Decryption Engine",
            font=T.FONT_HEADING_LG, text_color=T.TEXT_PRIMARY
        ).pack(side="left")
        ctk.CTkLabel(
            hdr,
            text="    Decrypt .hyv bundles and verify AES-GCM integrity",
            font=T.FONT_BODY_SM, text_color=T.TEXT_MUTED
        ).pack(side="left")

        ctk.CTkFrame(self, height=1, fg_color=T.BORDER).grid(
            row=1, column=0, columnspan=2, sticky="ew",
            padx=T.PAD_LG, pady=(0, T.PAD_MD)
        )

        # ── Left: controls ────────────────────────────────────────────────────
        left = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                            corner_radius=T.CORNER_MD,
                            border_width=1, border_color=T.BORDER)
        left.grid(row=2, column=0, sticky="nsew",
                  padx=(T.PAD_LG, T.PAD_SM))
        left.grid_columnconfigure(0, weight=1)
        self._build_controls(left)

        # ── Right: bundle info + integrity result ─────────────────────────────
        right = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                             corner_radius=T.CORNER_MD,
                             border_width=1, border_color=T.BORDER)
        right.grid(row=2, column=1, sticky="nsew",
                   padx=(T.PAD_SM, T.PAD_LG))
        right.grid_columnconfigure(0, weight=1)
        self._build_info(right)

        # ── Progress ──────────────────────────────────────────────────────────
        prog_frame = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                                  corner_radius=T.CORNER_MD,
                                  border_width=1, border_color=T.BORDER)
        prog_frame.grid(row=3, column=0, columnspan=2, sticky="ew",
                        padx=T.PAD_LG, pady=T.PAD_MD)
        prog_frame.grid_columnconfigure(0, weight=1)
        self._build_progress(prog_frame)

    def _build_controls(self, parent):
        SectionHeader(parent, "Load .hyv Bundle", T.ACCENT_TEAL).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        ctk.CTkLabel(
            parent,
            text=(
                "Select the encrypted .hyv package file created\n"
                "by the Encryption Studio. The file contains all\n"
                "metadata needed for decryption."
            ),
            font=T.FONT_BODY_SM,
            text_color=T.TEXT_SECONDARY,
            justify="left", anchor="w"
        ).pack(anchor="w", padx=T.PAD_MD, pady=(0, T.PAD_SM))

        # ── HYV drop zone ─────────────────────────────────────────────────────
        self._hyv_zone = ctk.CTkFrame(
            parent, fg_color=T.BG_PRIMARY, corner_radius=T.CORNER_MD,
            border_width=2, border_color=T.BORDER_LIGHT, height=90
        )
        self._hyv_zone.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_SM))
        self._hyv_zone.pack_propagate(False)

        self._hyv_label = ctk.CTkLabel(
            self._hyv_zone,
            text="No .hyv file selected",
            font=T.FONT_BODY_SM, text_color=T.TEXT_MUTED
        )
        self._hyv_label.place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkButton(
            parent,
            text="📂  Browse .hyv File",
            font=T.FONT_BODY, height=36,
            corner_radius=T.CORNER_SM,
            fg_color=T.BG_SURFACE_2, hover_color=T.BORDER_LIGHT,
            text_color=T.ACCENT_TEAL,
            border_width=1, border_color=T.ACCENT_TEAL,
            command=self._browse_hyv
        ).pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_SM))

        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=T.PAD_MD, pady=T.PAD_SM
        )

        SectionHeader(parent, "Output Directory", T.INFO).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_SM, T.PAD_SM)
        )

        self._outdir_label = ctk.CTkLabel(
            parent, text="Same directory as .hyv file (default)",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED, anchor="w"
        )
        self._outdir_label.pack(anchor="w", padx=T.PAD_MD)

        ctk.CTkButton(
            parent,
            text="📁  Choose Output Folder",
            font=T.FONT_BODY, height=36,
            corner_radius=T.CORNER_SM,
            fg_color=T.BG_SURFACE_2, hover_color=T.BORDER_LIGHT,
            text_color=T.TEXT_SECONDARY,
            border_width=1, border_color=T.BORDER_LIGHT,
            command=self._browse_outdir
        ).pack(fill="x", padx=T.PAD_MD, pady=T.PAD_SM)

        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=T.PAD_MD, pady=T.PAD_SM
        )

        # ── Private key status ────────────────────────────────────────────────
        self._key_indicator = ctk.CTkLabel(
            parent, text="⚠  No private key loaded",
            font=T.FONT_LABEL, text_color=T.WARNING
        )
        self._key_indicator.pack(anchor="w", padx=T.PAD_MD, pady=(T.PAD_SM, 0))

        # ── Decrypt button ────────────────────────────────────────────────────
        self._decrypt_btn = ctk.CTkButton(
            parent,
            text="🔓  Decrypt & Verify",
            font=T.FONT_HEADING_SM, height=52,
            corner_radius=T.CORNER_MD,
            fg_color=T.ACCENT_VIOLET,
            hover_color=T.ACCENT_VIOLET_DIM,
            text_color="#FFFFFF",
            command=self._on_decrypt
        )
        self._decrypt_btn.pack(fill="x", padx=T.PAD_MD, pady=T.PAD_MD)

    def _build_info(self, parent):
        SectionHeader(parent, "Bundle Metadata", T.ACCENT_VIOLET).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        scroll = ctk.CTkScrollableFrame(
            parent, fg_color="transparent",
            scrollbar_button_color=T.BORDER
        )
        scroll.pack(fill="both", expand=True,
                    padx=T.PAD_SM, pady=(0, T.PAD_SM))
        scroll.grid_columnconfigure(0, weight=1)

        def ic(lbl, ac=T.ACCENT_TEAL):
            c = InfoCard(scroll, label=lbl, value="—", accent_color=ac)
            c.pack(fill="x", pady=(0, T.PAD_XS))
            return c

        self._bi_filename  = ic("Original Filename",   T.ACCENT_TEAL)
        self._bi_size      = ic("Original Size",        T.ACCENT_TEAL)
        self._bi_algorithm = ic("Algorithm Suite",      T.ACCENT_VIOLET)
        self._bi_timestamp = ic("Encrypted At",         T.INFO)
        self._bi_version   = ic("Bundle Version",       T.TEXT_MUTED)

        # ── Integrity result banner ───────────────────────────────────────────
        SectionHeader(parent, "Integrity Verification", T.SUCCESS).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_SM, T.PAD_XS)
        )

        self._integrity_frame = ctk.CTkFrame(
            parent, fg_color=T.BG_PRIMARY,
            corner_radius=T.CORNER_SM, height=80
        )
        self._integrity_frame.pack(fill="x", padx=T.PAD_MD,
                                   pady=(0, T.PAD_MD))
        self._integrity_frame.pack_propagate(False)

        self._integrity_icon = ctk.CTkLabel(
            self._integrity_frame, text="🛡",
            font=("Segoe UI Emoji", 26)
        )
        self._integrity_icon.place(relx=0.1, rely=0.5, anchor="center")

        self._integrity_title = ctk.CTkLabel(
            self._integrity_frame,
            text="Awaiting decryption …",
            font=T.FONT_HEADING_SM, text_color=T.TEXT_MUTED
        )
        self._integrity_title.place(relx=0.55, rely=0.35, anchor="center")

        self._integrity_sub = ctk.CTkLabel(
            self._integrity_frame,
            text="AES-GCM auth tag will be verified automatically",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED
        )
        self._integrity_sub.place(relx=0.55, rely=0.68, anchor="center")

        # ── Restored file label ───────────────────────────────────────────────
        self._restored_lbl = ctk.CTkLabel(
            parent, text="",
            font=T.FONT_CAPTION, text_color=T.SUCCESS,
            wraplength=350, anchor="w"
        )
        self._restored_lbl.pack(anchor="w", padx=T.PAD_MD,
                                pady=(0, T.PAD_SM))

    def _build_progress(self, parent):
        inner = ctk.CTkFrame(parent, fg_color="transparent")
        inner.pack(fill="x", padx=T.PAD_MD, pady=T.PAD_SM)
        inner.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            inner, text="Decryption Progress",
            font=T.FONT_LABEL_BOLD, text_color=T.TEXT_SECONDARY
        ).grid(row=0, column=0, sticky="w")

        self._progress_pct = ctk.CTkLabel(
            inner, text="0%",
            font=T.FONT_LABEL_BOLD, text_color=T.ACCENT_VIOLET
        )
        self._progress_pct.grid(row=0, column=1, sticky="e")

        self._progress_bar = ctk.CTkProgressBar(
            inner, height=10, corner_radius=5,
            fg_color=T.PROGRESS_BG,
            progress_color=T.ACCENT_VIOLET,
            mode="determinate"
        )
        self._progress_bar.set(0)
        self._progress_bar.grid(row=1, column=0, columnspan=2,
                                sticky="ew", pady=(T.PAD_XS, 0))

        self._phase_lbl = ctk.CTkLabel(
            inner, text="Ready.",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED
        )
        self._phase_lbl.grid(row=2, column=0, columnspan=2,
                             sticky="w", pady=(T.PAD_XS, 0))

    # ── Event handlers ────────────────────────────────────────────────────────
    def _browse_hyv(self):
        path = fd.askopenfilename(
            title="Select .hyv bundle",
            filetypes=[("HYV bundles", "*.hyv"), ("All files", "*.*")]
        )
        if path:
            self._hyv_path = path
            self._hyv_zone.configure(border_color=T.ACCENT_VIOLET)
            self._hyv_label.configure(
                text=Path(path).name, text_color=T.TEXT_PRIMARY
            )
            log.info(f".hyv bundle selected: {path}")
            self._inspect_bundle(path)

    def _browse_outdir(self):
        d = fd.askdirectory(title="Select Output Directory")
        if d:
            self._out_dir = d
            self._outdir_label.configure(text=d, text_color=T.TEXT_SECONDARY)

    def _inspect_bundle(self, path: str):
        """Read the header of the .hyv file and populate the metadata cards."""
        try:
            h = HybridEngine.inspect_bundle(path)
            self._bi_filename.set_value(h.get("original_filename", "—"))
            self._bi_size.set_value(
                _human_size(h.get("original_size", 0))
            )
            self._bi_algorithm.set_value(h.get("algorithm", "—"))
            self._bi_timestamp.set_value(h.get("timestamp", "—"))
            self._bi_version.set_value(h.get("version", "—"))
            log.info(f"Bundle header parsed: {h.get('original_filename')}")
        except Exception as exc:
            log.error(f"Bundle inspection failed: {exc}")
            self._bi_filename.set_value("⚠ Could not parse bundle header")

    def _on_decrypt(self):
        if not self.rsa.is_private_key_loaded():
            mb.showwarning(
                "No Private Key",
                "Load a Private Key in the 'RSA Key Vault' panel first."
            )
            return
        if not self._hyv_path:
            mb.showwarning("No File", "Select a .hyv bundle to decrypt.")
            return

        out_dir = self._out_dir or str(Path(self._hyv_path).parent)

        self._decrypt_btn.configure(state="disabled", text="⏳  Decrypting …")
        self._progress_bar.set(0)
        self._progress_pct.configure(text="0%")
        self._phase_lbl.configure(
            text="Starting decryption …", text_color=T.TEXT_MUTED
        )
        self._integrity_title.configure(
            text="Verifying …", text_color=T.WARNING
        )

        def _prog(p: float):
            self.after(0, lambda: self._set_progress(p))

        def _work():
            try:
                result = self.hybrid.decrypt_file(
                    self._hyv_path, out_dir, _prog
                )
                self.after(0, lambda: self._on_decrypt_done(result))
            except InvalidTag:
                self.after(0, self._on_tamper_detected)
            except Exception as exc:
                self.after(0, lambda: self._on_error("Decryption Failed", str(exc)))

        threading.Thread(target=_work, daemon=True).start()

    def _on_decrypt_done(self, result: dict):
        self._decrypt_btn.configure(state="normal", text="🔓  Decrypt & Verify")
        self._set_progress(1.0)
        self._phase_lbl.configure(
            text=f"✅  Complete in {result['elapsed_seconds']}s",
            text_color=T.SUCCESS
        )

        # ── Integrity card: PASS ──────────────────────────────────────────────
        self._integrity_frame.configure(fg_color=T.SUCCESS_DIM)
        self._integrity_icon.configure(text="✅")
        self._integrity_title.configure(
            text="INTEGRITY VERIFIED", text_color=T.SUCCESS
        )
        self._integrity_sub.configure(
            text="AES-GCM authentication tag matched — file is authentic",
            text_color=T.SUCCESS
        )

        self._restored_lbl.configure(
            text=f"Restored: {result['restored_path']}"
        )

        mb.showinfo(
            "Decryption Successful ✅",
            f"File decrypted and verified!\n\n"
            f"Original: {result['original_filename']}\n"
            f"Restored to: {result['restored_path']}\n"
            f"Size: {_human_size(result['original_size'])}\n"
            f"Time: {result['elapsed_seconds']}s\n\n"
            f"✓ AES-GCM authentication tag verified — file not tampered."
        )

    def _on_tamper_detected(self):
        """Called when AES-GCM raises InvalidTag — file has been tampered."""
        log.error("GCM AUTHENTICATION TAG MISMATCH — FILE TAMPERED OR CORRUPTED")
        self._decrypt_btn.configure(state="normal", text="🔓  Decrypt & Verify")
        self._set_progress(0)

        self._integrity_frame.configure(fg_color=T.ERROR_DIM)
        self._integrity_icon.configure(text="⛔")
        self._integrity_title.configure(
            text="INTEGRITY FAILURE", text_color=T.ERROR
        )
        self._integrity_sub.configure(
            text="GCM auth tag mismatch — file is TAMPERED or CORRUPTED",
            text_color=T.ERROR
        )
        self._phase_lbl.configure(text="Integrity check FAILED ✗",
                                  text_color=T.ERROR)

        mb.showerror(
            "⛔ Integrity Failure — Tampering Detected",
            "AES-GCM authentication tag does NOT match!\n\n"
            "The .hyv bundle has been modified after encryption.\n"
            "Decryption was aborted to protect data integrity.\n\n"
            "Possible causes:\n"
            "• Wrong private key used\n"
            "• File was manually edited or corrupted\n"
            "• Bundle was transmitted over an insecure channel"
        )

    def _set_progress(self, p: float):
        self._progress_bar.set(p)
        self._progress_pct.configure(text=f"{int(p * 100)}%")

    def _on_error(self, title: str, msg: str):
        log.error(f"{title}: {msg}")
        self._decrypt_btn.configure(state="normal", text="🔓  Decrypt & Verify")
        self._set_progress(0)
        self._phase_lbl.configure(text="Decryption FAILED ✗", text_color=T.ERROR)
        self._integrity_frame.configure(fg_color=T.BG_PRIMARY)
        self._integrity_icon.configure(text="🛡")
        self._integrity_title.configure(text="Decryption failed", text_color=T.ERROR)
        self._integrity_sub.configure(text="Error occurred during processing", text_color=T.TEXT_MUTED)
        mb.showerror(title, msg)

    def refresh_key_status(self):
        if self.rsa.is_private_key_loaded():
            fp = self.rsa.get_private_fingerprint()
            self._key_indicator.configure(
                text=f"✓  Private key loaded: {fp}",
                text_color=T.SUCCESS
            )
        else:
            self._key_indicator.configure(
                text="⚠  No private key — go to RSA Key Vault",
                text_color=T.WARNING
            )


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"
