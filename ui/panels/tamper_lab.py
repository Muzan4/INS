"""
ui/panels/tamper_lab.py
=======================
Panel 5 — Tamper Lab (Live Demonstration Tool)

Purpose
-------
A dedicated educational panel for demonstrating cryptographic integrity
detection during university presentations.

Tamper Modes
------------
1. Flip Last Byte       — XORs the very last byte (inside AES-GCM auth tag)
2. Flip Ciphertext Byte — XORs a byte in the middle of the encrypted payload
3. Corrupt 8 Bytes      — Overwrites 8 bytes in the middle (obvious corruption)
4. Flip Random Byte     — Randomly selects any byte in the ciphertext region

Each mode preserves the .hyv file structure so the JSON header still parses
correctly — the tamper is specifically inside the AES-GCM protected region.
This means the app will reach the GCM authentication step and then fail with
a clean "INTEGRITY FAILURE" banner, proving the crypto works correctly.

A backup (.hyv.bak) is automatically saved before any tamper, and a
"Restore Original" button is always available to undo the tamper.
"""

import os
import random
import shutil
import struct
import threading
import tkinter.filedialog as fd
import tkinter.messagebox as mb
from pathlib import Path

import customtkinter as ctk

from core.audit_logger import AuditLogger
from ui import theme as T
from ui.widgets.status_card import SectionHeader, InfoCard

log = AuditLogger.get_instance()

# How many bytes to show in the hex diff preview
HEX_PREVIEW_BYTES = 16


class TamperLabPanel(ctk.CTkFrame):
    """
    Interactive tamper demonstration panel.

    Educational flow for a professor demo:
      1. Select an encrypted .hyv file
      2. Choose a tamper mode
      3. Click "Apply Tamper" — one byte is changed, hex diff shown
      4. Switch to Decryption Engine → load the tampered file → decrypt
      5. See the RED ⛔ INTEGRITY FAILURE card fire
      6. Come back here → click "Restore Original" → backup is restored
    """

    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color="transparent", **kwargs)
        self._hyv_path: str | None = None
        self._backup_path: str | None = None
        self._tamper_offset: int | None = None
        self._tamper_original_bytes: bytes | None = None
        self._tamper_applied = False
        self._build()

    # ─────────────────────────────────────────────────────────────────────────
    # Layout
    # ─────────────────────────────────────────────────────────────────────────
    def _build(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(3, weight=1)

        # ── Page header ───────────────────────────────────────────────────────
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, columnspan=2,
                 sticky="ew", padx=T.PAD_LG, pady=(T.PAD_LG, T.PAD_SM))

        ctk.CTkLabel(
            hdr, text="⚗  Tamper Lab",
            font=T.FONT_HEADING_LG, text_color=T.TEXT_PRIMARY
        ).pack(side="left")

        ctk.CTkLabel(
            hdr,
            text="    Educational integrity-detection demonstration tool",
            font=T.FONT_BODY_SM, text_color=T.TEXT_MUTED
        ).pack(side="left")

        # Warning badge
        ctk.CTkLabel(
            hdr, text="  ⚠  FOR DEMO ONLY  ",
            font=T.FONT_CAPTION,
            fg_color=T.WARNING_DIM, text_color=T.WARNING,
            corner_radius=4
        ).pack(side="right")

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

        # ── Right: hex diff + explanation ─────────────────────────────────────
        right = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                             corner_radius=T.CORNER_MD,
                             border_width=1, border_color=T.BORDER)
        right.grid(row=2, column=1, sticky="nsew",
                   padx=(T.PAD_SM, T.PAD_LG))
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(3, weight=1)
        self._build_diff(right)

        # ── Bottom: explanation card ───────────────────────────────────────────
        bottom = ctk.CTkFrame(self, fg_color=T.BG_SURFACE,
                              corner_radius=T.CORNER_MD,
                              border_width=1, border_color=T.BORDER)
        bottom.grid(row=3, column=0, columnspan=2, sticky="nsew",
                    padx=T.PAD_LG, pady=T.PAD_MD)
        bottom.grid_columnconfigure(0, weight=1)
        self._build_explanation(bottom)

    # ─────────────────────────────────────────────────────────────────────────
    def _build_controls(self, parent):
        # ── File selection ────────────────────────────────────────────────────
        SectionHeader(parent, "Select .hyv Bundle", T.ACCENT_TEAL).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        self._file_zone = ctk.CTkFrame(
            parent, fg_color=T.BG_PRIMARY, corner_radius=T.CORNER_MD,
            border_width=2, border_color=T.BORDER_LIGHT, height=70
        )
        self._file_zone.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_SM))
        self._file_zone.pack_propagate(False)

        self._file_label = ctk.CTkLabel(
            self._file_zone,
            text="No .hyv file selected",
            font=T.FONT_BODY_SM, text_color=T.TEXT_MUTED
        )
        self._file_label.place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkButton(
            parent,
            text="📂  Browse .hyv File",
            font=T.FONT_BODY, height=36,
            corner_radius=T.CORNER_SM,
            fg_color=T.BG_SURFACE_2, hover_color=T.BORDER_LIGHT,
            text_color=T.ACCENT_TEAL,
            border_width=1, border_color=T.ACCENT_TEAL,
            command=self._browse_hyv
        ).pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_MD))

        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=T.PAD_MD
        )

        # ── Tamper mode selection ─────────────────────────────────────────────
        SectionHeader(parent, "Tamper Mode", T.ERROR).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        self._mode_var = ctk.StringVar(value="last_byte")

        modes = [
            ("last_byte",   "🎯  Flip Last Byte",
             "Changes the last byte (inside GCM auth tag). Guaranteed detection."),
            ("cipher_mid",  "🔀  Flip Middle Ciphertext Byte",
             "Changes 1 byte in the encrypted payload. Tag mismatch detected."),
            ("corrupt_8",   "💥  Corrupt 8 Bytes",
             "Overwrites 8 bytes mid-ciphertext. Strong corruption, still caught."),
            ("random_byte", "🎲  Flip Random Byte",
             "Flips a random byte anywhere in the ciphertext region."),
        ]

        self._mode_frames = {}
        for value, label, desc in modes:
            frame = ctk.CTkFrame(parent, fg_color=T.BG_SURFACE_2,
                                 corner_radius=T.CORNER_SM)
            frame.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_XS))
            frame.bind("<Button-1>", lambda e, v=value: self._mode_var.set(v))
            self._mode_frames[value] = frame

            ctk.CTkRadioButton(
                frame,
                text=label,
                font=T.FONT_LABEL_BOLD,
                text_color=T.TEXT_PRIMARY,
                variable=self._mode_var,
                value=value,
                fg_color=T.ERROR,
                hover_color=T.ERROR_DIM,
                command=self._on_mode_change
            ).pack(anchor="w", padx=T.PAD_SM, pady=(T.PAD_SM, T.PAD_XS))

            ctk.CTkLabel(
                frame, text=f"    {desc}",
                font=T.FONT_CAPTION, text_color=T.TEXT_MUTED, anchor="w"
            ).pack(anchor="w", padx=T.PAD_SM, pady=(0, T.PAD_SM))

        ctk.CTkFrame(parent, height=1, fg_color=T.BORDER).pack(
            fill="x", padx=T.PAD_MD, pady=T.PAD_SM
        )

        # ── Action buttons ────────────────────────────────────────────────────
        self._tamper_btn = ctk.CTkButton(
            parent,
            text="⚡  Apply Tamper",
            font=T.FONT_HEADING_SM, height=48,
            corner_radius=T.CORNER_MD,
            fg_color=T.ERROR, hover_color=T.ERROR_DIM,
            text_color="#FFFFFF",
            command=self._on_tamper
        )
        self._tamper_btn.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_SM))

        self._restore_btn = ctk.CTkButton(
            parent,
            text="↩  Restore Original (Undo)",
            font=T.FONT_BODY, height=40,
            corner_radius=T.CORNER_MD,
            fg_color=T.SUCCESS_DIM, hover_color=T.SUCCESS,
            text_color=T.SUCCESS,
            border_width=1, border_color=T.SUCCESS,
            command=self._on_restore,
            state="disabled"
        )
        self._restore_btn.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_MD))

        # ── Status label ──────────────────────────────────────────────────────
        self._status_lbl = ctk.CTkLabel(
            parent, text="Select a .hyv file to begin the demonstration.",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED,
            wraplength=320, justify="left", anchor="w"
        )
        self._status_lbl.pack(anchor="w", padx=T.PAD_MD,
                              pady=(0, T.PAD_MD))

    # ─────────────────────────────────────────────────────────────────────────
    def _build_diff(self, parent):
        SectionHeader(parent, "Hex Byte Diff", T.ACCENT_VIOLET).grid(
            row=0, column=0, sticky="w",
            padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        ctk.CTkLabel(
            parent,
            text="Before and after bytes at the tamper location:",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED, anchor="w"
        ).grid(row=1, column=0, sticky="w",
               padx=T.PAD_MD, pady=(0, T.PAD_SM))

        # Before row
        before_frame = ctk.CTkFrame(parent, fg_color=T.SUCCESS_DIM,
                                    corner_radius=T.CORNER_SM)
        before_frame.grid(row=2, column=0, sticky="ew",
                          padx=T.PAD_MD, pady=(0, T.PAD_XS))

        ctk.CTkLabel(
            before_frame, text="BEFORE",
            font=T.FONT_LABEL_BOLD, text_color=T.SUCCESS
        ).pack(side="left", padx=T.PAD_SM, pady=T.PAD_SM)

        self._before_lbl = ctk.CTkLabel(
            before_frame, text="—",
            font=T.FONT_MONO, text_color=T.SUCCESS
        )
        self._before_lbl.pack(side="left", padx=(0, T.PAD_SM))

        # After row
        after_frame = ctk.CTkFrame(parent, fg_color=T.ERROR_DIM,
                                   corner_radius=T.CORNER_SM)
        after_frame.grid(row=3, column=0, sticky="ew",
                         padx=T.PAD_MD, pady=(0, T.PAD_SM))

        ctk.CTkLabel(
            after_frame, text="AFTER ",
            font=T.FONT_LABEL_BOLD, text_color=T.ERROR
        ).pack(side="left", padx=T.PAD_SM, pady=T.PAD_SM)

        self._after_lbl = ctk.CTkLabel(
            after_frame, text="—",
            font=T.FONT_MONO, text_color=T.ERROR
        )
        self._after_lbl.pack(side="left", padx=(0, T.PAD_SM))

        # Offset display
        off_frame = ctk.CTkFrame(parent, fg_color=T.BG_SURFACE_2,
                                 corner_radius=T.CORNER_SM)
        off_frame.grid(row=4, column=0, sticky="ew",
                       padx=T.PAD_MD, pady=(0, T.PAD_SM))

        self._offset_lbl = ctk.CTkLabel(
            off_frame,
            text="Offset: —    Bytes changed: —",
            font=T.FONT_MONO_SM, text_color=T.TEXT_SECONDARY
        )
        self._offset_lbl.pack(padx=T.PAD_SM, pady=T.PAD_SM)

        # Tamper status banner
        self._tamper_banner = ctk.CTkFrame(
            parent, fg_color=T.BG_PRIMARY,
            corner_radius=T.CORNER_SM, height=90
        )
        self._tamper_banner.grid(row=5, column=0, sticky="ew",
                                 padx=T.PAD_MD, pady=(0, T.PAD_MD))
        self._tamper_banner.pack_propagate(False)

        self._banner_icon = ctk.CTkLabel(
            self._tamper_banner, text="🧪",
            font=("Segoe UI Emoji", 28)
        )
        self._banner_icon.place(relx=0.12, rely=0.5, anchor="center")

        self._banner_title = ctk.CTkLabel(
            self._tamper_banner,
            text="No tamper applied yet",
            font=T.FONT_HEADING_SM, text_color=T.TEXT_MUTED
        )
        self._banner_title.place(relx=0.58, rely=0.35, anchor="center")

        self._banner_sub = ctk.CTkLabel(
            self._tamper_banner,
            text="Apply a tamper mode, then try to decrypt",
            font=T.FONT_CAPTION, text_color=T.TEXT_MUTED
        )
        self._banner_sub.place(relx=0.58, rely=0.68, anchor="center")

        # File info cards
        SectionHeader(parent, "File Info", T.INFO).grid(
            row=6, column=0, sticky="w",
            padx=T.PAD_MD, pady=(T.PAD_SM, T.PAD_XS)
        )

        cards = ctk.CTkFrame(parent, fg_color="transparent")
        cards.grid(row=7, column=0, sticky="ew",
                   padx=T.PAD_MD, pady=(0, T.PAD_MD))
        cards.grid_columnconfigure(0, weight=1)

        self._info_filename = InfoCard(cards, "File", "—", T.ACCENT_TEAL)
        self._info_filename.pack(fill="x", pady=(0, T.PAD_XS))

        self._info_filesize = InfoCard(cards, "File Size", "—", T.INFO)
        self._info_filesize.pack(fill="x", pady=(0, T.PAD_XS))

        self._info_backup = InfoCard(cards, "Backup", "—", T.SUCCESS)
        self._info_backup.pack(fill="x")

    # ─────────────────────────────────────────────────────────────────────────
    def _build_explanation(self, parent):
        SectionHeader(parent, "How AES-GCM Detects This Tamper", T.ACCENT_TEAL).pack(
            anchor="w", padx=T.PAD_MD, pady=(T.PAD_MD, T.PAD_SM)
        )

        self._explanation_lbl = ctk.CTkLabel(
            parent,
            text=(
                "Select a tamper mode above to see the explanation here.\n\n"
                "GCM (Galois/Counter Mode) appends a 128-bit authentication tag to "
                "every encrypted file. This tag is computed as a GHASH polynomial over "
                "ALL ciphertext bytes. Even a single bit change in any part of the "
                "ciphertext produces a completely different tag, causing decryption to "
                "abort with an InvalidTag exception."
            ),
            font=T.FONT_BODY_SM,
            text_color=T.TEXT_SECONDARY,
            justify="left", anchor="w",
            wraplength=1050
        )
        self._explanation_lbl.pack(anchor="w", padx=T.PAD_MD,
                                   pady=(0, T.PAD_MD), fill="x")

        # Step diagram
        steps = ctk.CTkFrame(parent, fg_color="transparent")
        steps.pack(fill="x", padx=T.PAD_MD, pady=(0, T.PAD_MD))

        step_data = [
            (T.ACCENT_TEAL,   "①  Load .hyv",       "Read bundle,\nparse header"),
            (T.ACCENT_VIOLET, "②  RSA Decrypt Key",  "Recover AES\nsession key"),
            (T.WARNING,       "③  AES-GCM Decrypt",  "Decrypt data +\nverify auth tag"),
            (T.ERROR,         "④  Tag Mismatch ✗",   "InvalidTag raised\ndecryption aborted"),
            (T.SUCCESS,       "✓  OR Tag Match",      "File is authentic,\nrestore succeeds"),
        ]

        for icon_color, title, subtitle in step_data:
            box = ctk.CTkFrame(steps, fg_color=T.BG_SURFACE_2,
                               corner_radius=T.CORNER_SM, width=140)
            box.pack(side="left", padx=(0, T.PAD_XS))
            box.pack_propagate(False)

            ctk.CTkFrame(box, width=3, fg_color=icon_color,
                         corner_radius=0).pack(side="left", fill="y")

            inner = ctk.CTkFrame(box, fg_color="transparent")
            inner.pack(fill="both", expand=True,
                       padx=T.PAD_SM, pady=T.PAD_SM)

            ctk.CTkLabel(
                inner, text=title,
                font=T.FONT_LABEL_BOLD, text_color=icon_color, anchor="w"
            ).pack(anchor="w")

            ctk.CTkLabel(
                inner, text=subtitle,
                font=T.FONT_CAPTION, text_color=T.TEXT_MUTED, anchor="w"
            ).pack(anchor="w")

    # ─────────────────────────────────────────────────────────────────────────
    # Event handlers
    # ─────────────────────────────────────────────────────────────────────────
    def _browse_hyv(self):
        path = fd.askopenfilename(
            title="Select .hyv bundle to tamper",
            filetypes=[("HYV bundles", "*.hyv"), ("All files", "*.*")]
        )
        if not path:
            return

        self._hyv_path = path
        p = Path(path)
        size = p.stat().st_size

        self._file_zone.configure(border_color=T.WARNING)
        self._file_label.configure(
            text=f"{p.name}  ({_human_size(size)})",
            text_color=T.TEXT_PRIMARY
        )
        self._info_filename.set_value(p.name)
        self._info_filesize.set_value(_human_size(size))
        self._info_backup.set_value("Not yet created")

        self._set_status(f"File loaded: {p.name}. Choose a tamper mode and click Apply Tamper.")
        self._tamper_applied = False
        self._restore_btn.configure(state="disabled")
        self._before_lbl.configure(text="—")
        self._after_lbl.configure(text="—")
        self._offset_lbl.configure(text="Offset: —    Bytes changed: —")
        self._reset_banner()

        log.info(f"[TamperLab] File selected: {path} ({size:,} bytes)")

    def _on_mode_change(self):
        """Update explanation text when tamper mode radio changes."""
        mode = self._mode_var.get()
        explanations = {
            "last_byte": (
                "Mode: Flip Last Byte\n\n"
                "The last 16 bytes of the .hyv file ARE the GCM authentication tag. "
                "Flipping the very last byte directly corrupts the tag itself.\n\n"
                "During decryption, Python's cryptography library recomputes the GHASH "
                "polynomial over the entire ciphertext. Since the stored tag no longer "
                "matches the computed tag, AESGCM.decrypt() raises InvalidTag immediately."
            ),
            "cipher_mid": (
                "Mode: Flip Middle Ciphertext Byte\n\n"
                "This flips a single byte deep inside the encrypted payload (not the tag). "
                "Even one bit-flip changes the GHASH result entirely due to the Galois Field "
                "multiplication — this is called the 'avalanche effect'.\n\n"
                "The recomputed authentication tag will not match the stored tag, "
                "so decryption aborts with InvalidTag before any plaintext is returned."
            ),
            "corrupt_8": (
                "Mode: Corrupt 8 Bytes\n\n"
                "Overwrites 8 consecutive bytes in the middle of the ciphertext with "
                "randomized data. This is a more dramatic, visually obvious change in "
                "the hex view, but still produces the same clean detection mechanism.\n\n"
                "The GHASH function over the entire modified ciphertext will produce a "
                "completely different 128-bit tag, causing guaranteed InvalidTag detection."
            ),
            "random_byte": (
                "Mode: Flip Random Byte\n\n"
                "Selects a random offset anywhere within the AES ciphertext region "
                "(excluding the first 8 bytes which are the .hyv header fields) and "
                "XORs it with 0xFF.\n\n"
                "This demonstrates that AES-GCM protects the ENTIRE ciphertext — there "
                "is no 'safe' byte to modify. Any change anywhere will be detected."
            ),
        }
        self._explanation_lbl.configure(text=explanations.get(mode, ""))

    def _on_tamper(self):
        """Validate and apply the selected tamper mode."""
        if not self._hyv_path:
            mb.showwarning("No File", "Select a .hyv bundle first.")
            return

        if self._tamper_applied:
            confirm = mb.askyesno(
                "Tamper Already Applied",
                "A tamper has already been applied to this file.\n\n"
                "Applying another tamper will modify the already-tampered file.\n"
                "Restore the original first, then re-apply.\n\n"
                "Continue anyway?"
            )
            if not confirm:
                return

        mode = self._mode_var.get()

        # Create backup before touching the file
        backup_path = self._hyv_path + ".bak"
        shutil.copy2(self._hyv_path, backup_path)
        self._backup_path = backup_path
        self._info_backup.set_value(f"{Path(backup_path).name}  ✓")
        log.info(f"[TamperLab] Backup created: {backup_path}")

        try:
            offset, before_bytes, after_bytes = _apply_tamper(
                self._hyv_path, mode
            )
        except Exception as exc:
            log.error(f"[TamperLab] Tamper failed: {exc}")
            mb.showerror("Tamper Failed", str(exc))
            return

        self._tamper_offset       = offset
        self._tamper_original_bytes = before_bytes
        self._tamper_applied      = True

        # ── Update hex diff display ───────────────────────────────────────────
        before_hex = " ".join(f"{b:02X}" for b in before_bytes)
        after_hex  = " ".join(f"{b:02X}" for b in after_bytes)

        self._before_lbl.configure(text=before_hex)
        self._after_lbl.configure(text=after_hex)
        self._offset_lbl.configure(
            text=f"Offset: 0x{offset:08X} ({offset})    "
                 f"Bytes changed: {len(before_bytes)}"
        )

        # ── Update banner ─────────────────────────────────────────────────────
        mode_labels = {
            "last_byte":   "Last Byte Flipped",
            "cipher_mid":  "Middle Ciphertext Byte Flipped",
            "corrupt_8":   "8 Bytes Corrupted",
            "random_byte": "Random Byte Flipped",
        }
        self._tamper_banner.configure(fg_color=T.ERROR_DIM)
        self._banner_icon.configure(text="💀")
        self._banner_title.configure(
            text=f"⚡ TAMPER APPLIED: {mode_labels[mode]}",
            text_color=T.ERROR
        )
        self._banner_sub.configure(
            text="Now go to Decryption Engine → load this file → Decrypt & Verify",
            text_color=T.WARNING
        )

        self._restore_btn.configure(state="normal")
        self._set_status(
            f"✅  Tamper applied at offset 0x{offset:X}. "
            f"Now try decrypting this file — the GCM integrity check will fail!"
        )

        log.warning(f"[TamperLab] Tamper applied: mode={mode}, "
                    f"offset=0x{offset:X}, "
                    f"before={before_hex}, after={after_hex}")

        self._info_filesize.set_value(
            _human_size(Path(self._hyv_path).stat().st_size) + "  (unchanged)"
        )

    def _on_restore(self):
        """Restore the original file from the .bak backup."""
        if not self._backup_path or not Path(self._backup_path).exists():
            mb.showerror("No Backup",
                         "No backup file found. Cannot restore.")
            return

        shutil.copy2(self._backup_path, self._hyv_path)
        os.remove(self._backup_path)

        self._tamper_applied = False
        self._backup_path    = None
        self._restore_btn.configure(state="disabled")

        self._before_lbl.configure(text="—")
        self._after_lbl.configure(text="—")
        self._offset_lbl.configure(text="Offset: —    Bytes changed: —")
        self._info_backup.set_value("Backup removed — file restored")
        self._reset_banner()
        self._set_status(
            "✅  Original file restored. You can apply another tamper or re-encrypt."
        )
        log.success("[TamperLab] Original file restored from backup.")

    # ── Helpers ───────────────────────────────────────────────────────────────
    def _set_status(self, msg: str):
        self._status_lbl.configure(text=msg)

    def _reset_banner(self):
        self._tamper_banner.configure(fg_color=T.BG_PRIMARY)
        self._banner_icon.configure(text="🧪")
        self._banner_title.configure(
            text="No tamper applied yet", text_color=T.TEXT_MUTED
        )
        self._banner_sub.configure(
            text="Apply a tamper mode, then try to decrypt",
            text_color=T.TEXT_MUTED
        )


# ─────────────────────────────────────────────────────────────────────────────
# Core tamper logic (standalone functions for clarity)
# ─────────────────────────────────────────────────────────────────────────────

def _get_ciphertext_start(file_path: str) -> int:
    """
    Return the byte offset where the AES ciphertext begins in a .hyv file.

    .hyv layout:
      [4 bytes]  magic
      [4 bytes]  header_len (big-endian uint32)
      [N bytes]  JSON header
      [M bytes]  AES-GCM ciphertext   ← we want this offset

    This means ciphertext starts at: 4 + 4 + header_len = 8 + header_len
    """
    with open(file_path, "rb") as f:
        magic = f.read(4)
        if magic != b"HYV1":
            raise ValueError(f"Not a valid .hyv file (bad magic: {magic!r})")
        header_len = struct.unpack(">I", f.read(4))[0]
    return 8 + header_len


def _apply_tamper(file_path: str, mode: str) -> tuple[int, bytes, bytes]:
    """
    Apply the chosen tamper mode to the file IN-PLACE.

    Returns
    -------
    (offset, before_bytes, after_bytes)
        offset       — byte offset where the tamper was applied
        before_bytes — original bytes at that location
        after_bytes  — the replacement bytes written
    """
    file_size = Path(file_path).stat().st_size
    ct_start  = _get_ciphertext_start(file_path)

    # The ciphertext region is from ct_start to file_size (exclusive)
    ct_length = file_size - ct_start

    if ct_length < 16:
        raise ValueError(
            f"Ciphertext region is too short ({ct_length} bytes) to tamper safely. "
            f"The file may already be corrupted."
        )

    if mode == "last_byte":
        # Last byte of the file = last byte of the GCM authentication tag
        offset    = file_size - 1
        n_bytes   = 1
        tamper_fn = lambda b: bytes([b[0] ^ 0x01])

    elif mode == "cipher_mid":
        # Pick a byte in the middle of the ciphertext (not the tag)
        mid = ct_start + ct_length // 2
        offset    = mid
        n_bytes   = 1
        tamper_fn = lambda b: bytes([b[0] ^ 0xFF])

    elif mode == "corrupt_8":
        # Overwrite 8 bytes in the first quarter of the ciphertext
        quarter = ct_start + ct_length // 4
        offset  = quarter
        n_bytes = 8
        tamper_fn = lambda b: bytes([x ^ 0xDE for x in b])

    elif mode == "random_byte":
        # Random offset within the ciphertext region
        offset    = random.randint(ct_start, file_size - 1)
        n_bytes   = 1
        tamper_fn = lambda b: bytes([b[0] ^ 0xFF])

    else:
        raise ValueError(f"Unknown tamper mode: {mode!r}")

    # Read original bytes, apply transform, write back
    with open(file_path, "r+b") as f:
        f.seek(offset)
        before_bytes = f.read(n_bytes)
        after_bytes  = tamper_fn(before_bytes)
        f.seek(offset)
        f.write(after_bytes)

    return offset, before_bytes, after_bytes


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"
