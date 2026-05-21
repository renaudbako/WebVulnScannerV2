"""Shannon entropy scoring for secret/credential detection.

High-entropy strings adjacent to credential-like variable names are almost
always real secrets.  Low-entropy strings (dictionary words, placeholders)
are filtered out to cut false positives.
"""
from __future__ import annotations

import math
import re
from typing import Optional

# Minimum length before we bother scoring
_MIN_LEN = 12

# Entropy threshold — empirically chosen:
#   random hex / base64 ≈ 3.8–4.0 bits/char
#   English words        ≈ 1.5–2.5 bits/char
#   repeated chars       ≈ 0.0–1.0 bits/char
_MIN_ENTROPY = 3.5

# Obvious placeholder values that should never be flagged
_PLACEHOLDERS: frozenset[str] = frozenset({
    "changeme", "password", "secret", "example", "placeholder",
    "your_key_here", "xxx", "todo", "fixme", "dummy", "test",
    "insert_key_here", "replace_me", "my_secret", "enter_key",
    "put_your_key_here", "api_key_here", "token_here", "none",
    "null", "undefined", "false", "true", "1234567890",
    "abcdefghijklmnopqrstuvwxyz", "qwerty", "letmein",
})

# Character sets — higher variety → higher entropy signal
_B64_CHARS  = re.compile(r"^[A-Za-z0-9+/=_\-]{12,}$")
_HEX_CHARS  = re.compile(r"^[0-9a-fA-F]{16,}$")


def shannon_entropy(data: str) -> float:
    """Return the Shannon entropy (bits/char) of *data*."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values()
    )


def looks_like_secret(value: str) -> bool:
    """Return True when *value* appears to be a real high-entropy secret."""
    # Strip surrounding quotes / whitespace added by parsers
    value = value.strip().strip("\"'`")

    if len(value) < _MIN_LEN:
        return False

    # Reject obvious placeholders (case-insensitive)
    if value.lower() in _PLACEHOLDERS:
        return False

    # Reject environment variable references and template literals
    if value.startswith(("${", "%(", "{{")):
        return False

    # Must look like a token character set AND have high entropy
    if not (_B64_CHARS.match(value) or _HEX_CHARS.match(value)):
        # Still allow scoring for mixed-char strings longer than 24 chars
        if len(value) < 24:
            return False

    return shannon_entropy(value) >= _MIN_ENTROPY


def score_assignment(var_name: str, value: str) -> Optional[str]:
    """Return a severity string if (var_name, value) looks like a hardcoded secret.

    Returns ``"HIGH"`` or ``"CRITICAL"`` when the pair is suspicious,
    ``None`` when it looks safe.
    """
    name_lower = var_name.lower()

    _CREDENTIAL_KEYWORDS = (
        "password", "passwd", "pwd", "secret", "token", "api_key",
        "apikey", "access_key", "auth_key", "private_key", "client_secret",
        "signing_key", "encryption_key", "jwt_secret", "db_pass",
    )

    is_credential_name = any(kw in name_lower for kw in _CREDENTIAL_KEYWORDS)

    if not is_credential_name:
        return None

    # Short / placeholder values are informational at most
    if not looks_like_secret(value):
        if len(value.strip("\"'` ")) >= 4:
            return "LOW"          # named like a secret but looks like a placeholder
        return None

    # AWS key pattern is always CRITICAL
    if re.search(r"AKIA[0-9A-Z]{16}", value):
        return "CRITICAL"

    return "HIGH"
