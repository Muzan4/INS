"""
ui/panels/encryption.py
=======================
Panel 2 — Hybrid File Encryption Studio

Responsibilities
----------------
• File picker (any file type)
• Output directory selector
• Real-time progress bar during AES-GCM encryption
• Cryptographic Envelope info cards showing all metadata
• Runs encryption on a background thread (UI stays responsive)
"""

import threading
import tkinter.filedialog as fd
import tkinter.messagebox as mb
from pathlib import Path

import customtkinter as ctk

from core.hybrid_engine import HybridEngine
from core.rsa_engine import RSAEngine
from core.audit_logger import AuditLogger
from ui import theme as T
from ui.widgets.status_card import InfoCard, SectionHeader

log = AuditLogger.get_instance()


class EncryptionPanel(ctk.CTkFrame):
    """
    Encryption Studio panel.

    Accepts any file, displays encryption progress in real-time,
    and reveals the full Cryptographic Envelope once done.
    """

    def __init__(self, parent, rsa_engine: RSAEngine,
                 hybrid_engine: HybridEngine, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)
        self.rsa    = rsa_engine
        self.hybrid = hybrid_engine
        self._src_path = None
        self._out_dir  = None
        self._build()

    # ── Layout ────────────────────────────────────────────────────────────────
    def _build(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(5, weight=1)

        # ── Page header ───────────────────────────────────────────────────────
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, columnspan=2,
                 sticky="ew", padx=T.PAD_LG, pady=(T.PAD_LG, T.PAD_SM))

        ctk.CTkLabel(
            hdr, text="Encryption Studio",
            font=T.FONT_HEADING_LG, text_color=T.TEXT_PRIMARY
        ).pack(side="left")

        ctk.CTkLabel(
            hdr,
            text="    Hybrid AES-256-GCM + RSA-2048-OAEP file encryption",
            font=T.FONT_BODY_SM, text_color=T.TEXT_MUTED
        ).pack(side="left")

        # ── Divider ───────────────────────────────────────────────────────────
        ctk.CTkFrame(self, height=1, fg_color=T.BORDER).grid(
            row=1, column=0, columnspan=2, sticky="ew",
            padx=T.PAD_LG, pady=(0, T.PAD_MD)
        )

        # ── Left column: file picker + controls ───────────────────────────────
        left = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                            corner_radius=T.CORNER_MD,
                            border_width=1, border_color=T.BORDER)
        left.grid(row=2, column=0, sticky="nsew",
                  padx=(T.PAD_LG, T.PAD_SM), pady=0)
        left.grid_columnconfigure(0, weight=1)
        self._build_controls(left)

        # ── Right column: Cryptographic Envelope ─────────────────────────────
        right = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                             corner_radius=T.CORNER_MD,
                             border_width=1, border_color=T.BORDER)
        right.grid(row=2, column=1, sticky="nsew",
                   padx=(T.PAD_SM, T.PAD_LG), pady=0)
        right.grid_columnconfigure(0, weight=1)
        self._build_envelope(right)

        # ── Progress section ──────────────────────────────────────────────────
        prog_frame = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                                  corner_radius=T.CORNER_MD,
                                  border_width=1, border_color=T.BORDER)
        prog_frame.grid(row=3, column=0, columnspan=2, sticky="ew",
                        padx=T.PAD_LG, pady=T.PAD_MD)
        prog_frame.grid_columnconfigure(0, weight=1)
        self._build_progress(prog_frame)

    def _build_controls(self, parent):
        SectionHeader(parent, "Select File to Encrypt", T.ACCENT_TEAL).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        # ── Drop zone / file picker ───────────────────────────────────────────
        self._drop_zone = ctk.CTkFrame(
            parent,
            fg_color=T.BG_PRIMARY,
            corner_radius=T.CORNER_MD,
            border_width=2,
            border_color=T.BORDER_LIGHT,
            height=110
        )
        self._drop_zone.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_SM))
        self._drop_zone.pack_propagate(False)

        ctk.CTkLabel(
            self._drop_zone,
            text="📁",
            font=("Segoe UI Emoji", 28),
            text_color=T.TEXT_MUTED
        ).place(relx=0.5, rely=0.3, anchor="center")

        self._file_label = ctk.CTkLabel(
            self._drop_zone,
            text="Click 'Browse' to select any file",
            font=T.FONT_BODY_SM,
            text_color=T.TEXT_MUTED
        )
        self._file_label.place(relx=0.5, rely=0.65, anchor="center")

        ctk.CTkButton(
            parent,
            text="📂  Browse File",
            font=T.FONT_BODY,
            height=36,
            corner_radius=T.CORNER_SM,
            fg_color=T.BG_SURFACE_2,
            hover_color=T.BORDER_LIGHT,
            text_color=T.ACCENT_TEAL,
            border_width=1, border_color=T.ACCENT_TEAL,
            command=self._browse_file
        ).pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_SM))

        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=T.PAD_MD, pady=T.PAD_SM
        )

        SectionHeader(parent, "Output Directory", T.ACCENT_TEAL).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_SM, T.PAD_SM)
        )

        self._outdir_label = ctk.CTkLabel(
            parent, text="No output directory selected",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED, anchor="w"
        )
        self._outdir_label.pack(anchor="w", padx=T.PAD_MD)

        ctk.CTkButton(
            parent,
            text="📁  Choose Output Folder",
            font=T.FONT_BODY,
            height=36,
            corner_radius=T.CORNER_SM,
            fg_color=T.BG_SURFACE_2,
            hover_color=T.BORDER_LIGHT,
            text_color=T.TEXT_SECONDARY,
            border_width=1, border_color=T.BORDER_LIGHT,
            command=self._browse_outdir
        ).pack(fill="x", padx=T.PAD_MD, pady=(T.PAD_SM, T.PAD_MD))

        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=T.PAD_MD, pady=T.PAD_SM
        )

        # ── Key status indicator ──────────────────────────────────────────────
        self._key_indicator = ctk.CTkLabel(
            parent,
            text="⚠  No public key loaded",
            font=T.FONT_LABEL,
            text_color=T.WARNING
        )
        self._key_indicator.pack(anchor="w", padx=T.PAD_MD, pady=(T.PAD_SM, 0))

        # ── Encrypt button ────────────────────────────────────────────────────
        self._encrypt_btn = ctk.CTkButton(
            parent,
            text="🔒  Encrypt File",
            font=T.FONT_HEADING_SM,
            height=52,
            corner_radius=T.CORNER_MD,
            fg_color=T.ACCENT_TEAL,
            hover_color=T.ACCENT_TEAL_DIM,
            text_color="#000000",
            command=self._on_encrypt
        )
        self._encrypt_btn.pack(fill="x", padx=T.PAD_MD, pady=T.PAD_MD)

    def _build_envelope(self, parent):
        SectionHeader(parent, "Cryptographic Envelope", T.ACCENT_VIOLET).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        ctk.CTkLabel(
            parent,
            text=(
                "After encryption, the fields below show all components\n"
                "of the hybrid cryptographic package (.hyv bundle)."
            ),
            font=T.FONT_BODY_SM,
            text_color=T.TEXT_MUTED,
            justify="left", anchor="w"
        ).pack(anchor="w", padx=T.PAD_MD, pady=(0, T.PAD_SM))

        # ── Info cards ────────────────────────────────────────────────────────
        cards_area = ctk.CTkScrollableFrame(
            parent, fg_color="transparent", scrollbar_button_color=T.BORDER
        )
        cards_area.pack(fill="both", expand=True,
                        padx=T.PAD_SM, pady=(0, T.PAD_SM))
        cards_area.grid_columnconfigure(0, weight=1)

        def make_card(lbl, accent=T.ACCENT_TEAL):
            c = InfoCard(cards_area, label=lbl, value="—", accent_color=accent)
            c.pack(fill="x", pady=(0, T.PAD_XS))
            return c

        self._c_filename  = make_card("Original Filename",        T.ACCENT_TEAL)
        self._c_size      = make_card("Original Size",             T.ACCENT_TEAL)
        self._c_aes_key   = make_card("AES-256 Session Key (hex)", T.SUCCESS)
        self._c_iv        = make_card("IV / Nonce (96-bit)",       T.INFO)
        self._c_enc_key   = make_card("RSA-Encrypted Key (base64)",T.ACCENT_VIOLET)
        self._c_ct_size   = make_card("Ciphertext Size",           T.WARNING)
        self._c_output    = make_card("Output .hyv Bundle",        T.SUCCESS)
        self._c_elapsed   = make_card("Encryption Time",           T.TEXT_SECONDARY)

    def _build_progress(self, parent):
        prog_inner = ctk.CTkFrame(parent, fg_color="transparent")
        prog_inner.pack(fill="x", padx=T.PAD_MD, pady=T.PAD_SM)
        prog_inner.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            prog_inner, text="Encryption Progress",
            font=T.FONT_LABEL_BOLD, text_color=T.TEXT_SECONDARY
        ).grid(row=0, column=0, sticky="w")

        self._progress_lbl = ctk.CTkLabel(
            prog_inner, text="0%",
            font=T.FONT_LABEL_BOLD, text_color=T.ACCENT_TEAL
        )
        self._progress_lbl.grid(row=0, column=1, sticky="e")

        self._progress_bar = ctk.CTkProgressBar(
            prog_inner,
            height=10,
            corner_radius=5,
            fg_color=T.PROGRESS_BG,
            progress_color=T.ACCENT_TEAL,
            mode="determinate"
        )
        self._progress_bar.set(0)
        self._progress_bar.grid(row=1, column=0, columnspan=2,
                                sticky="ew", pady=(T.PAD_XS, 0))

        self._phase_lbl = ctk.CTkLabel(
            prog_inner, text="Ready.",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED
        )
        self._phase_lbl.grid(row=2, column=0, columnspan=2,
                             sticky="w", pady=(T.PAD_XS, 0))

    # ── Event handlers ────────────────────────────────────────────────────────
    def _browse_file(self):
        path = fd.askopenfilename(
            title="Select file to encrypt",
            filetypes=[("All files", "*.*")]
        )
        if path:
            self._src_path = path
            p = Path(path)
            size = p.stat().st_size
            self._file_label.configure(
                text=f"{p.name}  ({_human_size(size)})",
                text_color=T.TEXT_PRIMARY
            )
            self._drop_zone.configure(border_color=T.ACCENT_TEAL)
            log.info(f"File selected for encryption: {path} ({size:,} bytes)")

    def _browse_outdir(self):
        d = fd.askdirectory(title="Select Output Directory")
        if d:
            self._out_dir = d
            self._outdir_label.configure(text=d, text_color=T.TEXT_SECONDARY)
            log.info(f"Output directory set: {d}")

    def _on_encrypt(self):
        """Validate inputs and launch encryption on a background thread."""
        # ── Auto-fill output dir if not set ──────────────────────────────────
        if not self._out_dir and self._src_path:
            self._out_dir = str(Path(self._src_path).parent)
            self._outdir_label.configure(
                text=self._out_dir, text_color=T.TEXT_SECONDARY
            )

        if not self.rsa.is_public_key_loaded():
            mb.showwarning(
                "No Public Key",
                "Please load or generate a Public Key in the\n"
                "'RSA Key Vault' panel before encrypting."
            )
            return
        if not self._src_path:
            mb.showwarning("No File", "Please select a file to encrypt.")
            return
        if not self._out_dir:
            mb.showwarning("No Output", "Please choose an output directory.")
            return

        self._encrypt_btn.configure(state="disabled",
                                    text="⏳  Encrypting …")
        self._progress_bar.set(0)
        self._progress_lbl.configure(text="0%")

        def _update_progress(p: float):
            # Called from background thread → schedule on UI thread
            self.after(0, lambda: self._set_progress(p))

        def _work():
            try:
                result = self.hybrid.encrypt_file(
                    self._src_path, self._out_dir, _update_progress
                )
                self.after(0, lambda: self._on_encrypt_done(result))
            except Exception as exc:
                self.after(0, lambda: self._on_error("Encryption Failed", str(exc)))

        log.info(f"Starting encryption for: {self._src_path}")
        threading.Thread(target=_work, daemon=True).start()

    def _on_encrypt_done(self, result: dict):
        self._encrypt_btn.configure(state="normal", text="🔒  Encrypt File")
        self._set_progress(1.0)
        self._phase_lbl.configure(
            text=f"✅  Complete in {result['elapsed_seconds']}s",
            text_color=T.SUCCESS
        )

        # ── Update envelope cards ──────────────────────────────────────────
        self._c_filename.set_value(result["original_filename"])
        self._c_size.set_value(_human_size(result["original_size"]))
        self._c_aes_key.set_value(result["session_key_hex"][:48] + " …")
        self._c_iv.set_value(result["iv_hex"])
        self._c_enc_key.set_value(result["encrypted_key_b64"])
        self._c_ct_size.set_value(_human_size(result["ciphertext_size"]))
        self._c_output.set_value(result["output_path"])
        self._c_elapsed.set_value(f"{result['elapsed_seconds']} seconds")

        # ── Update key indicator ───────────────────────────────────────────
        self._key_indicator.configure(
            text="✓  Public key active", text_color=T.SUCCESS
        )

        mb.showinfo(
            "Encryption Successful",
            f"File encrypted successfully!\n\n"
            f"Output: {result['output_path']}\n"
            f"Time: {result['elapsed_seconds']}s\n\n"
            f"The .hyv bundle contains the encrypted file data\n"
            f"and the RSA-wrapped AES session key."
        )

    def _set_progress(self, p: float):
        self._progress_bar.set(p)
        self._progress_lbl.configure(text=f"{int(p * 100)}%")
        if p < 1.0:
            self._phase_lbl.configure(
                text=_phase_label(p), text_color=T.TEXT_MUTED
            )

    def _on_error(self, title: str, msg: str):
        log.error(f"{title}: {msg}")
        self._encrypt_btn.configure(state="normal", text="🔒  Encrypt File")
        mb.showerror(title, msg)

    def refresh_key_status(self):
        """Called when switching to this panel to re-check key availability."""
        if self.rsa.is_public_key_loaded():
            fp = self.rsa.get_public_fingerprint()
            self._key_indicator.configure(
                text=f"✓  Public key loaded: {fp}",
                text_color=T.SUCCESS
            )
        else:
            self._key_indicator.configure(
                text="⚠  No public key loaded — go to RSA Key Vault first",
                text_color=T.WARNING
            )


# ── Helpers ───────────────────────────────────────────────────────────────────
def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _phase_label(p: float) -> str:
    if p < 0.05:
        return "Initialising …"
    if p < 0.55:
        return "Reading and encrypting file with AES-256-GCM …"
    if p < 0.80:
        return "Encrypting session key with RSA-2048-OAEP …"
    return "Writing .hyv bundle …"
