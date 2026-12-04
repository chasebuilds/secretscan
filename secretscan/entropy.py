"""Shannon entropy helpers, scored per character set."""

from __future__ import annotations

import math
from collections import Counter

HEX = set("0123456789abcdefABCDEF")
B64 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def charset(s: str) -> str:
    if set(s) <= HEX:
        return "hex"
    if set(s) <= B64:
        return "base64"
    return "other"


def normalized(s: str) -> float:
    """Entropy as a fraction of the most a string of this length and charset can reach.

    A 20-char string can never exceed log2(20) bits per char, so raw thresholds
    punish short tokens. Dividing by the attainable maximum makes one threshold
    usable across lengths.
    """
    alphabet = 16 if charset(s) == "hex" else 64
    ceiling = math.log2(min(len(s), alphabet))
    return shannon(s) / ceiling if ceiling else 0.0
