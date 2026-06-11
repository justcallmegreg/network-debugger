from __future__ import annotations

import socket

from .model import Mode


def detect_mode() -> Mode:
    """Privileged if we can open a raw ICMP socket, else fallback."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.close()
        return Mode.PRIVILEGED
    except (PermissionError, OSError):
        return Mode.FALLBACK
