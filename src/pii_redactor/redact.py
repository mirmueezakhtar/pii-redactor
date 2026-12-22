"""Replace the matches: mask, hash, fake values or reversible tokens."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from pathlib import Path

from .detect import find

MODES = ["mask", "token", "hash", "fake"]
FAKE_NAMES = ["Ali Raza", "Sara Khan", "Bilal Ahmed", "Hina Malik", "Usman Tariq", "Ayesha Noor", "Hamza Iqbal", "Zara Sheikh"]


class Vault:
    """Keeps token <-> value pairs so an answer can be restored. Save it only on your own machine."""

    def __init__(self):
        self.by_token: dict[str, str] = {}
        self.by_value: dict[tuple, str] = {}

    def token(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self.by_value:
            n = 1 + sum(k == kind for k, _ in self.by_value)
            tok = f"[{kind}_{n}]"
            self.by_value[key] = tok
            self.by_token[tok] = value
        return self.by_value[key]

    def restore(self, text: str) -> str:
        """Put real values back. Accepts small changes a model makes, like [email 1] or EMAIL_1."""
        def back(m):
            tok = f"[{m.group(1).upper().replace(' ', '_')}_{m.group(2)}]"
            return self.by_token.get(tok, m.group(0))

        kinds = sorted({k for k, _ in self.by_value}, key=len, reverse=True)
        if not kinds:
            return text
        loose = "|".join(k.replace("_", "[_ ]") for k in kinds)
        text = re.sub(rf"\[({loose})[_ ](\d+)\]", back, text, flags=re.I)
        return re.sub(rf"\b({'|'.join(kinds)})_(\d+)\b", back, text)

    def save(self, path):
        data = [{"kind": k, "value": v, "token": t} for (k, v), t in self.by_value.items()]
        # created with 0600 so other users on the machine can not read it
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)

    @classmethod
    def load(cls, path):
        v = cls()
        for row in json.loads(Path(path).read_text(encoding="utf-8")):
            v.by_value[(row["kind"], row["value"])] = row["token"]
            v.by_token[row["token"]] = row["value"]
        return v


def _digest(value: str, salt: str) -> bytes:
    return hmac.new(salt.encode(), value.encode(), hashlib.sha256).digest()


def fake(kind: str, value: str, salt: str) -> str:
    """Same input gives the same fake value, and digits keep their layout."""
    d = _digest(value, salt)
    n = int.from_bytes(d[:8], "big")
    if kind == "NAME":
        return FAKE_NAMES[n % len(FAKE_NAMES)]
    if kind == "EMAIL":
        return f"user{n % 9000 + 1000}@example.com"
    if kind == "ADDRESS":
        return f"House {n % 90 + 10}, Street {n % 20 + 1}, Example Town"
    if kind == "IP":
        return f"192.0.2.{n % 254 + 1}"  # range reserved for documentation
    if kind in ("API_KEY", "PRIVATE_KEY", "PASSWORD"):
        return f"<{kind.lower()}>"
    stream = iter(d * (len(value) // 16 + 2))
    out = [str(next(stream) % 10) if c.isdigit() else c for c in value]
    if kind == "PHONE":  # keep the +92 3xx part so it still looks like the same network
        keep = value.find("3") + 1 if value.lstrip("+0").startswith(("92", "3")) else 1
        out[:keep] = value[:keep]
    return "".join(out)


def redact(text: str, mode: str = "mask", kinds=None, allow=(), vault: Vault | None = None, salt: str = ""):
    """Return (clean text, matches)."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    if mode == "token" and vault is None:
        raise ValueError("token mode needs a Vault, otherwise the values are lost")
    matches = find(text, kinds, allow)
    out, pos = [], 0
    for m in matches:
        if mode == "mask":
            new = f"[{m.kind}]"
        elif mode == "token":
            new = vault.token(m.kind, m.text)
        elif mode == "hash":
            new = f"[{m.kind}:{_digest(m.text, salt).hex()[:10]}]"
        else:
            new = fake(m.kind, m.text, salt)
        out += [text[pos:m.start], new]
        pos = m.end
    return "".join(out) + text[pos:], matches
