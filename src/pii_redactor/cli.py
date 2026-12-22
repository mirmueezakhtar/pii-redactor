from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

from . import KINDS, MODES, Vault, __version__, find, redact


def read(path):
    if path == "-":
        return sys.stdin.read()
    try:
        return Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise SystemExit(f"error: can not read {path}: {e}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pii-redactor", description="Remove personal data from text before you share it with an LLM.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("file", nargs="?", default="-", help="text file, default stdin")
    common.add_argument("--kinds", type=lambda s: s.upper().split(","), help="only these, comma separated: " + ", ".join(KINDS))
    common.add_argument("--allow", action="append", default=[], metavar="TEXT", help="value to leave alone, can be repeated")

    r = sub.add_parser("redact", parents=[common], help="print the text without personal data")
    r.add_argument("-m", "--mode", choices=MODES, default="mask")
    r.add_argument("--vault", help="file for the token map (needed for token mode)")
    r.add_argument("--salt", default=os.environ.get("PII_SALT", ""), help="secret for hash and fake mode, or set PII_SALT")
    s = sub.add_parser("scan", parents=[common], help="list what was found, exit 1 if there is anything")
    s.add_argument("--json", action="store_true")
    s.add_argument("--show", action="store_true", help="print the values too")
    b = sub.add_parser("restore", help="put the real values back into an answer")
    b.add_argument("file", nargs="?", default="-")
    b.add_argument("--vault", required=True)
    v = sub.add_parser("serve", help="run the HTTP API")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8080)
    a = ap.parse_args(argv)

    if a.cmd == "serve":
        from .server import make_server
        srv = make_server(a.host, a.port, os.environ.get("PII_SALT", ""))
        print(f"listening on http://{a.host}:{srv.server_port}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            return 0

    text = read(a.file)
    if a.cmd == "restore":
        sys.stdout.write(Vault.load(a.vault).restore(text))
        return 0
    try:
        if a.cmd == "scan":
            found = find(text, a.kinds, a.allow)
            rows = [{"kind": m.kind, "line": text.count("\n", 0, m.start) + 1, **({"value": m.text} if a.show else {})} for m in found]
            if a.json:
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            else:
                for row in rows:
                    print(f"line {row['line']:>4}  {row['kind']:<11} {row.get('value', '')}".rstrip())
                counts = Counter(m.kind for m in found)
                print(", ".join(f"{n} {k}" for k, n in counts.items()) or "nothing found")
            return int(bool(found))
        vault = None
        if a.mode == "token":
            if not a.vault:
                ap.error("token mode needs --vault FILE")
            vault = Vault.load(a.vault) if Path(a.vault).exists() else Vault()
        clean, found = redact(text, a.mode, a.kinds, a.allow, vault, a.salt)
    except ValueError as e:
        ap.error(str(e))
    if vault:
        vault.save(a.vault)
    sys.stdout.write(clean)
    print(f"{len(found)} item(s) redacted", file=sys.stderr)
    return 0

