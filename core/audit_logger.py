"""
core/audit_logger.py
====================
Thread-safe audit logging bus for the Hybrid Cryptographic System.

Design:
  - AuditLogger is a Singleton — one shared instance for the whole app.
  - Cryptographic engines call log.info() / log.success() / log.error() freely
    from any background thread without risk of race conditions.
  - All log entries are pushed into a thread-safe queue.Queue.
  - The UI layer (LogTerminal widget) polls this queue every ~100 ms on the
    main thread and drains it into the colour-coded terminal display.
"""

import queue
import threading
from datetime import datetime
from typing import Optional


# ─── Severity constants (also map to colours in the UI) ─────────────────────
SEVERITY_INFO    = "INFO"
SEVERITY_SUCCESS = "SUCCESS"
SEVERITY_WARNING = "WARNING"
SEVERITY_ERROR   = "ERROR"
SEVERITY_CRYPTO  = "CRYPTO"   # special level for step-by-step crypto detail


class LogEntry:
    """
    Immutable data object representing a single audit log message.

    Attributes
    ----------
    timestamp : str
        ISO-8601 formatted creation time (down to milliseconds).
    severity  : str
        One of the SEVERITY_* constants defined above.
    message   : str
        Human-readable description of the event.
    """

    __slots__ = ("timestamp", "severity", "message")

    def __init__(self, severity: str, message: str):
        self.timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]  # HH:MM:SS.mmm
        self.severity  = severity
        self.message   = message

    def __repr__(self) -> str:
        return f"[{self.timestamp}] [{self.severity:>7}] {self.message}"


class AuditLogger:
    """
    Thread-safe singleton logger.

    Usage
    -----
    from core.audit_logger import AuditLogger
    log = AuditLogger.get_instance()
    log.info("Starting key generation …")
    log.success("RSA-2048 key pair generated in 0.34 s")
    log.error("Private key file not found")

    Thread Safety
    -------------
    queue.Queue is internally thread-safe (uses a Condition lock), so multiple
    background threads can push entries simultaneously without corruption.
    """

    _instance: Optional["AuditLogger"] = None
    _lock = threading.Lock()

    def __init__(self):
        # Unbounded queue — entries accumulate until the UI drains them
        self._queue: queue.Queue[LogEntry] = queue.Queue()

    # ── Singleton accessor ────────────────────────────────────────────────────
    @classmethod
    def get_instance(cls) -> "AuditLogger":
        """Return the single shared AuditLogger, creating it on first call."""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:        # double-checked locking
                    cls._instance = cls()
        return cls._instance

    # ── Internal helper ───────────────────────────────────────────────────────
    def _push(self, severity: str, message: str) -> None:
        entry = LogEntry(severity, message)
        self._queue.put_nowait(entry)
        # Also print to stdout for debugging convenience
        print(repr(entry))

    # ── Public API ────────────────────────────────────────────────────────────
    def info(self, message: str) -> None:
        """Log an informational event (blue in the terminal)."""
        self._push(SEVERITY_INFO, message)

    def success(self, message: str) -> None:
        """Log a successful operation (green in the terminal)."""
        self._push(SEVERITY_SUCCESS, message)

    def warning(self, message: str) -> None:
        """Log a non-fatal warning (amber in the terminal)."""
        self._push(SEVERITY_WARNING, message)

    def error(self, message: str) -> None:
        """Log a failure event (red in the terminal)."""
        self._push(SEVERITY_ERROR, message)

    def crypto(self, message: str) -> None:
        """Log a low-level cryptographic step (cyan/teal in the terminal)."""
        self._push(SEVERITY_CRYPTO, message)

    def drain(self) -> list[LogEntry]:
        """
        Non-blocking drain: returns all currently queued entries and clears them.
        Called by the UI polling loop on the main thread.
        """
        entries: list[LogEntry] = []
        try:
            while True:
                entries.append(self._queue.get_nowait())
        except queue.Empty:
            pass
        return entries
