"""
ui/panels/key_management.py
============================
Panel 1 — RSA Key Vault

Responsibilities
----------------
• Generate fresh RSA-2048 key pairs via RSAEngine
• Export / Load Public and Private keys in PEM format
• Display live key fingerprints on glassy StatusCard widgets
• Show a "key health" indicator (both keys loaded = complete pair)
"""

import threading
import tkinter.filedialog as fd
import tkinter.messagebox as mb

import customtkinter as ctk

from core.rsa_engine import RSAEngine
from core.audit_logger import AuditLogger
from ui import theme as T
from ui.widgets.status_card import StatusCard, SectionHeader

log = AuditLogger.get_instance()


class KeyManagementPanel(ctk.CTkFrame):
    """
    RSA Key Vault panel.

    Takes a shared RSAEngine reference so other panels can consume the
    keys that are generated or loaded here.
    """

    def __init__(self, parent, rsa_engine: RSAEngine, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)
        self.rsa = rsa_engine
        self._build()

    # ── Layout ────────────────────────────────────────────────────────────────
    def _build(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(4, weight=1)

        # ── Page header ───────────────────────────────────────────────────────
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, columnspan=2,
                    sticky="ew", padx=T.PAD_LG, pady=(T.PAD_LG, T.PAD_SM))

        ctk.CTkLabel(
            header, text="RSA Key Vault",
            font=T.FONT_HEADING_LG, text_color=T.TEXT_PRIMARY
        ).pack(side="left")

        self._pair_badge = ctk.CTkLabel(
            header, text="  NO KEY PAIR  ",
            font=T.FONT_CAPTION,
            fg_color=T.ERROR_DIM,
            text_color=T.ERROR,
            corner_radius=4
        )
        self._pair_badge.pack(side="left", padx=T.PAD_SM)

        ctk.CTkLabel(
            header,
            text="Generate, export, and load RSA-2048 key pairs for the hybrid pipeline.",
            font=T.FONT_BODY_SM,
            text_color=T.TEXT_MUTED
        ).pack(side="left", padx=T.PAD_MD)

        # ── Divider ───────────────────────────────────────────────────────────
        ctk.CTkFrame(self, height=1, fg_color=T.BORDER).grid(
            row=1, column=0, columnspan=2, sticky="ew",
            padx=T.PAD_LG, pady=(0, T.PAD_MD)
        )

        # ── Left column: Generate + Export ────────────────────────────────────
        left = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                            corner_radius=T.CORNER_MD,
                            border_width=1, border_color=T.BORDER)
        left.grid(row=2, column=0, sticky="nsew",
                  padx=(T.PAD_LG, T.PAD_SM), pady=0)
        left.grid_columnconfigure(0, weight=1)
        self._build_generate_section(left)

        # ── Right column: Load ────────────────────────────────────────────────
        right = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                             corner_radius=T.CORNER_MD,
                             border_width=1, border_color=T.BORDER)
        right.grid(row=2, column=1, sticky="nsew",
                   padx=(T.PAD_SM, T.PAD_LG), pady=0)
        right.grid_columnconfigure(0, weight=1)
        self._build_load_section(right)

        # ── Status cards ──────────────────────────────────────────────────────
        cards_frame = ctk.CTkFrame(self, fg_color="transparent")
        cards_frame.grid(row=3, column=0, columnspan=2,
                         sticky="ew", padx=T.PAD_LG, pady=T.PAD_MD)
        cards_frame.grid_columnconfigure((0, 1), weight=1)
        self._build_status_cards(cards_frame)

        # ── Progress / status bar at bottom ───────────────────────────────────
        self._status_lbl = ctk.CTkLabel(
            self, text="Ready. Generate or load a key pair to begin.",
            font=T.FONT_BODY_SM, text_color=T.TEXT_MUTED, anchor="w"
        )
        self._status_lbl.grid(row=4, column=0, columnspan=2,
                              sticky="ew", padx=T.PAD_LG, pady=(0, T.PAD_MD))

    def _build_generate_section(self, parent):
        SectionHeader(parent, "Generate Key Pair", T.ACCENT_VIOLET).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        desc = ctk.CTkLabel(
            parent,
            text=(
                "Creates a fresh RSA-2048 key pair using the cryptography library.\n"
                "Public exponent: 65537  |  Padding: OAEP-SHA256\n"
                "Keys are held in memory until exported."
            ),
            font=T.FONT_BODY_SM,
            text_color=T.TEXT_SECONDARY,
            justify="left",
            anchor="w"
        )
        desc.pack(anchor="w", padx=T.PAD_MD, pady=(0, T.PAD_MD), fill="x")

        # Big generate button
        self._gen_btn = ctk.CTkButton(
            parent,
            text="⚡  Generate RSA-2048 Key Pair",
            font=T.FONT_HEADING_SM,
            height=52,
            corner_radius=T.CORNER_MD,
            fg_color=T.ACCENT_VIOLET,
            hover_color=T.ACCENT_VIOLET_DIM,
            text_color="#FFFFFF",
            command=self._on_generate
        )
        self._gen_btn.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_MD))

        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=T.PAD_MD, pady=T.PAD_SM
        )

        SectionHeader(parent, "Export Keys", T.ACCENT_TEAL).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_SM, T.PAD_SM)
        )

        btn_frame = ctk.CTkFrame(parent, fg_color="transparent")
        btn_frame.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_MD))
        btn_frame.grid_columnconfigure((0, 1), weight=1)

        self._export_pub_btn = ctk.CTkButton(
            btn_frame,
            text="📤  Export Public Key",
            font=T.FONT_BODY,
            height=40,
            corner_radius=T.CORNER_SM,
            fg_color=T.BG_SURFACE_2,
            hover_color=T.BORDER_LIGHT,
            text_color=T.ACCENT_TEAL,
            border_width=1, border_color=T.ACCENT_TEAL,
            command=self._on_export_public
        )
        self._export_pub_btn.grid(row=0, column=0, sticky="ew",
                                  padx=(0, T.PAD_XS), pady=T.PAD_XS)

        self._export_priv_btn = ctk.CTkButton(
            btn_frame,
            text="📤  Export Private Key",
            font=T.FONT_BODY,
            height=40,
            corner_radius=T.CORNER_SM,
            fg_color=T.BG_SURFACE_2,
            hover_color=T.BORDER_LIGHT,
            text_color=T.ACCENT_VIOLET,
            border_width=1, border_color=T.ACCENT_VIOLET,
            command=self._on_export_private
        )
        self._export_priv_btn.grid(row=0, column=1, sticky="ew",
                                   padx=(T.PAD_XS, 0), pady=T.PAD_XS)

    def _build_load_section(self, parent):
        SectionHeader(parent, "Load Existing Keys", T.INFO).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        desc = ctk.CTkLabel(
            parent,
            text=(
                "Load PEM-encoded keys from disk.\n"
                "Loading a Private Key also auto-derives the Public Key.\n"
                "You can load Public + Private independently."
            ),
            font=T.FONT_BODY_SM,
            text_color=T.TEXT_SECONDARY,
            justify="left",
            anchor="w"
        )
        desc.pack(anchor="w", padx=T.PAD_MD, pady=(0, T.PAD_MD), fill="x")

        # ── Load Private Key ──────────────────────────────────────────────────
        self._load_priv_btn = ctk.CTkButton(
            parent,
            text="🔐  Load Private Key (.pem)",
            font=T.FONT_BODY,
            height=44,
            corner_radius=T.CORNER_SM,
            fg_color=T.ACCENT_VIOLET,
            hover_color=T.ACCENT_VIOLET_DIM,
            command=self._on_load_private
        )
        self._load_priv_btn.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_SM))

        self._priv_path_lbl = ctk.CTkLabel(
            parent, text="No private key file selected",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED, anchor="w"
        )
        self._priv_path_lbl.pack(anchor="w", padx=T.PAD_MD, pady=(0, T.PAD_SM))

        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=T.PAD_MD, pady=T.PAD_SM
        )

        # ── Load Public Key ───────────────────────────────────────────────────
        self._load_pub_btn = ctk.CTkButton(
            parent,
            text="🔓  Load Public Key (.pem)",
            font=T.FONT_BODY,
            height=44,
            corner_radius=T.CORNER_SM,
            fg_color=T.ACCENT_TEAL_DIM,
            hover_color=T.ACCENT_TEAL,
            command=self._on_load_public
        )
        self._load_pub_btn.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_SM))

        self._pub_path_lbl = ctk.CTkLabel(
            parent, text="No public key file selected",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED, anchor="w"
        )
        self._pub_path_lbl.pack(anchor="w", padx=T.PAD_MD,
                                pady=(0, T.PAD_MD))

    def _build_status_cards(self, parent):
        SectionHeader(parent, "Active Key Status", T.SUCCESS).grid(
            row=0, column=0, columnspan=2, sticky="w",
            padx=0, pady=(0, T.PAD_SM)
        )

        self._pub_card = StatusCard(
            parent,
            title="PUBLIC KEY  •  RSA-2048",
            icon="🔓",
            icon_color=T.BORDER_LIGHT,
            value="Not loaded",
            subtitle="Load or generate a key pair"
        )
        self._pub_card.grid(row=1, column=0, sticky="ew",
                            padx=(0, T.PAD_SM))

        self._priv_card = StatusCard(
            parent,
            title="PRIVATE KEY  •  RSA-2048",
            icon="🔐",
            icon_color=T.BORDER_LIGHT,
            value="Not loaded",
            subtitle="Required for decryption"
        )
        self._priv_card.grid(row=1, column=1, sticky="ew",
                             padx=(T.PAD_SM, 0))

    # ── Event handlers ────────────────────────────────────────────────────────
    def _on_generate(self):
        """Launch RSA key generation on a background thread."""
        self._gen_btn.configure(state="disabled", text="⏳  Generating …")
        self._set_status("Generating RSA-2048 key pair … (this takes ~0.5s)")
        log.info("User requested RSA key pair generation …")

        def _work():
            try:
                self.rsa.generate_keypair(bits=2048)
                self.after(0, self._on_generate_done)
            except Exception as exc:
                self.after(0, lambda: self._on_error("Key Generation Failed", str(exc)))

        threading.Thread(target=_work, daemon=True).start()

    def _on_generate_done(self):
        self._gen_btn.configure(state="normal",
                                text="⚡  Generate RSA-2048 Key Pair")
        self._refresh_cards()
        self._set_status("✅  RSA-2048 key pair generated. Export keys to save them.")

    def _on_export_public(self):
        if not self.rsa.is_public_key_loaded():
            mb.showwarning("No Key", "No public key to export. Generate or load first.")
            return
        path = fd.asksaveasfilename(
            title="Save Public Key",
            defaultextension=".pem",
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")],
            initialfile="public_key.pem"
        )
        if path:
            try:
                self.rsa.save_public_key(path)
                self._set_status(f"✅  Public key exported → {path}")
            except Exception as exc:
                self._on_error("Export Failed", str(exc))

    def _on_export_private(self):
        if not self.rsa.is_private_key_loaded():
            mb.showwarning("No Key", "No private key to export. Generate or load first.")
            return
        path = fd.asksaveasfilename(
            title="Save Private Key",
            defaultextension=".pem",
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")],
            initialfile="private_key.pem"
        )
        if path:
            try:
                self.rsa.save_private_key(path)
                self._set_status(f"✅  Private key exported → {path}")
            except Exception as exc:
                self._on_error("Export Failed", str(exc))

    def _on_load_private(self):
        path = fd.askopenfilename(
            title="Load Private Key",
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
        )
        if path:
            try:
                self.rsa.load_private_key(path)
                self._priv_path_lbl.configure(text=f"Loaded: {path}")
                self._refresh_cards()
                self._set_status(f"✅  Private key loaded from {path}")
            except Exception as exc:
                self._on_error("Load Failed",
                               f"Could not load private key:\n{exc}")

    def _on_load_public(self):
        path = fd.askopenfilename(
            title="Load Public Key",
            filetypes=[("PEM files", "*.pem"), ("All files", "*.*")]
        )
        if path:
            try:
                self.rsa.load_public_key(path)
                self._pub_path_lbl.configure(text=f"Loaded: {path}")
                self._refresh_cards()
                self._set_status(f"✅  Public key loaded from {path}")
            except Exception as exc:
                self._on_error("Load Failed",
                               f"Could not load public key:\n{exc}")

    # ── Helpers ───────────────────────────────────────────────────────────────
    def _refresh_cards(self):
        """Update the fingerprint status cards to reflect current key state."""
        if self.rsa.is_public_key_loaded():
            fp = self.rsa.get_public_fingerprint()
            self._pub_card.set_value(fp)
            self._pub_card.set_subtitle("RSA-2048  |  SPKI PEM  |  SHA-256 fingerprint")
            self._pub_card.set_icon_color(T.ACCENT_TEAL)
        else:
            self._pub_card.set_value("Not loaded")
            self._pub_card.set_subtitle("Load or generate a key pair")
            self._pub_card.set_icon_color(T.BORDER_LIGHT)

        if self.rsa.is_private_key_loaded():
            fp = self.rsa.get_private_fingerprint()
            self._priv_card.set_value(fp)
            self._priv_card.set_subtitle("RSA-2048  |  PKCS#8 PEM  |  SHA-256 fingerprint")
            self._priv_card.set_icon_color(T.ACCENT_VIOLET)
        else:
            self._priv_card.set_value("Not loaded")
            self._priv_card.set_subtitle("Required for decryption")
            self._priv_card.set_icon_color(T.BORDER_LIGHT)

        if self.rsa.is_keypair_complete():
            self._pair_badge.configure(
                text="  ✓ KEY PAIR ACTIVE  ",
                fg_color=T.SUCCESS_DIM,
                text_color=T.SUCCESS
            )
        elif self.rsa.is_public_key_loaded():
            self._pair_badge.configure(
                text="  PUBLIC ONLY  ",
                fg_color=T.WARNING_DIM,
                text_color=T.WARNING
            )
        else:
            self._pair_badge.configure(
                text="  NO KEY PAIR  ",
                fg_color=T.ERROR_DIM,
                text_color=T.ERROR
            )

    def _set_status(self, msg: str):
        self._status_lbl.configure(text=msg)

    def _on_error(self, title: str, msg: str):
        log.error(f"{title}: {msg}")
        mb.showerror(title, msg)
        self._gen_btn.configure(state="normal",
                                text="⚡  Generate RSA-2048 Key Pair")
