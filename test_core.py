"""Quick smoke test — run this to verify all modules work before launching the GUI."""
import sys, os, tempfile, pathlib
sys.path.insert(0, os.path.dirname(__file__))

errors = []

# ── Core imports ──────────────────────────────────────────────────────────────
try:
    from core.audit_logger import AuditLogger
    from core.rsa_engine   import RSAEngine
    from core.aes_engine   import AESEngine
    from core.hybrid_engine import HybridEngine
    print("[OK] Core imports")
except Exception as e:
    errors.append(f"Core import error: {e}")
    print(f"[FAIL] Core imports: {e}")

# ── RSA round-trip ────────────────────────────────────────────────────────────
try:
    rsa = RSAEngine()
    rsa.generate_keypair(2048)
    sk = AESEngine.generate_session_key()
    enc = rsa.encrypt_session_key(sk)
    dec = rsa.decrypt_session_key(enc)
    assert dec == sk
    print(f"[OK] RSA-2048 key gen + OAEP encrypt/decrypt")
    print(f"     Fingerprint: {rsa.get_public_fingerprint()}")
except Exception as e:
    errors.append(f"RSA test: {e}")
    print(f"[FAIL] RSA: {e}")

# ── AES round-trip ────────────────────────────────────────────────────────────
try:
    import os as _os
    sk2 = AESEngine.generate_session_key()
    iv  = AESEngine.generate_iv()
    pt  = _os.urandom(4096)
    ct  = AESEngine.encrypt(pt, sk2, iv)
    rec = AESEngine.decrypt(ct, sk2, iv)
    assert rec == pt
    print("[OK] AES-256-GCM encrypt/decrypt (4 KB)")
except Exception as e:
    errors.append(f"AES test: {e}")
    print(f"[FAIL] AES: {e}")

# ── Hybrid file round-trip ────────────────────────────────────────────────────
try:
    tmpdir = pathlib.Path(tempfile.mkdtemp())
    src = tmpdir / "hello.txt"
    src.write_bytes(b"Hybrid Crypto Test! " * 200)
    hybrid = HybridEngine(rsa)
    enc_result = hybrid.encrypt_file(str(src), str(tmpdir))
    hyv = enc_result["output_path"]
    dec_result = hybrid.decrypt_file(hyv, str(tmpdir))
    restored = pathlib.Path(dec_result["restored_path"]).read_bytes()
    assert restored == src.read_bytes()
    print(f"[OK] Hybrid encrypt + decrypt round-trip")
    print(f"     Output: {pathlib.Path(hyv).name}")
except Exception as e:
    errors.append(f"Hybrid test: {e}")
    print(f"[FAIL] Hybrid: {e}")

# ── UI imports ────────────────────────────────────────────────────────────────
try:
    from ui import theme as T
    from ui.widgets.status_card import StatusCard, InfoCard
    from ui.widgets.log_terminal import LogTerminal
    from ui.panels.key_management import KeyManagementPanel
    from ui.panels.encryption import EncryptionPanel
    from ui.panels.decryption import DecryptionPanel
    from ui.panels.audit import AuditPanel
    from ui.app import HybridCryptoApp
    print("[OK] UI imports")
except Exception as e:
    errors.append(f"UI import: {e}")
    print(f"[FAIL] UI imports: {e}")

# ── Summary ───────────────────────────────────────────────────────────────────
print()
if errors:
    print(f"=== {len(errors)} ERROR(S) ===")
    for e in errors:
        print(f"  ✗ {e}")
    sys.exit(1)
else:
    print("=== ALL TESTS PASSED ✓ ===")
    print("Run 'python main.py' to launch the application.")
