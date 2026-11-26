#!/usr/bin/env python
"""
Run the offline planning demo with all socket connections disabled.

This is a *proof of offline behavior*: after the interpreter and pip-audit
have been imported, `socket.socket.connect` is replaced with a function that
raises, so any attempt to reach the network (including accidental ones
through ``requests`` or ``pip``) aborts loudly. If the demo completes, every
audit and planning operation was served from local inputs only.

Run it from an interpreter in isolated mode, after the project's
dependencies have been installed once::

    python -I run_offline_check.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# Import first, so the standard library's ssl module (which subclasses
# socket at import time) is fully loaded before we block connections.
import socket  # noqa: E402

import demo_offline  # noqa: E402


def _no_connect(*args, **kwargs):  # pragma: no cover - only triggers on a bug
    raise RuntimeError(
        "network connection attempted during the offline planning demonstration"
    )


socket.socket.connect = _no_connect  # type: ignore[assignment]
socket.socket.connect_ex = _no_connect  # type: ignore[assignment]
socket.create_connection = _no_connect  # type: ignore[assignment]

if __name__ == "__main__":
    demo_offline.main()
    print()
    print("OK: completed with socket connections disabled; no network was used.")
