"""
main.py
=======
Entry point for the Hybrid Cryptographic System application.

Usage
-----
  python main.py

Prerequisites
-------------
  pip install -r requirements.txt

Architecture Summary
--------------------
  core/
    audit_logger.py  — Thread-safe event bus (queue-based)
    rsa_engine.py    — RSA-2048 OAEP key lifecycle & encryption
    aes_engine.py    — AES-256-GCM authenticated file encryption
    hybrid_engine.py — Full hybrid pipeline orchestrator + .hyv format

  ui/
    theme.py         — Colour palette, fonts, spacing tokens
    app.py           — Root CTk window, sidebar nav, panel routing
    panels/          — Four feature panels (Key, Encrypt, Decrypt, Audit)
    widgets/         — Reusable UI components (cards, terminal)
"""

import sys
import tkinter.messagebox as mb


def check_dependencies() -> bool:
    """
    Verify that required third-party packages are installed before
    launching the UI. Shows a clear error dialog if anything is missing.
    """
    missing = []

    try:
        import customtkinter
    except ImportError:
        missing.append("customtkinter  (pip install customtkinter)")

    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
    except ImportError:
        missing.append("cryptography   (pip install cryptography)")

    if missing:
        # Use a plain tkinter messagebox since CTk may not be available
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()
        mb.showerror(
            "Missing Dependencies",
            "The following required packages are not installed:\n\n"
            + "\n".join(f"  • {m}" for m in missing)
            + "\n\nRun:  pip install -r requirements.txt\n"
              "Then re-launch the application."
        )
        root.destroy()
        return False

    return True


def main():
    if not check_dependencies():
        sys.exit(1)

    # Import after dependency check so we get clean error messages
    from ui.app import HybridCryptoApp

    app = HybridCryptoApp()
    app.mainloop()


if __name__ == "__main__":
    main()
