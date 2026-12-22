import io
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from pii_redactor import Vault, find, redact
from pii_redactor.cli import main
from pii_redactor.server import make_server

ROOT = Path(__file__).parent.parent


def kinds(text):
    return [m.kind for m in find(text)]


@pytest.mark.parametrize("text,kind", [
    ("03001234567", "PHONE"), ("+923001234567", "PHONE"), ("0092 300 1234567", "PHONE"), ("+1 212-555-0123", "PHONE"),
    ("a@b.co", "EMAIL"), ("61101-1234567-3", "CNIC"), ("cnic 6110112345673", "CNIC"), ("4242424242424242", "CARD"),
    ("PK36 SCBL 0000 0011 2345 6702", "IBAN"), ("8.8.8.8", "IP"), ("AKIAIOSFODNN7EXAMPLE", "API_KEY"),
])
def test_formats(text, kind):
    assert kinds(text) == [kind]


@pytest.mark.parametrize("text", ["4242424242424241", "PK36SCBL0000001123456703", "127.0.0.1", "999.1.1.1", "00000-0000000-0", "1.2.3", "Dear Sir"])
def test_checksums_and_lookalikes(text):
    assert kinds(text) == []


def test_mask_keeps_the_rest_of_the_text():
    clean, found = redact("Mail a@b.co now, or 0300-1234567.")
    assert clean == "Mail [EMAIL] now, or [PHONE]."
    assert len(found) == 2


def test_token_round_trip_and_reuse():
    vault = Vault()
    text = "my name is Ali Khan, mail ali@x.pk. Ali Khan again, ali@x.pk"
    clean, _ = redact(text, "token", vault=vault)
    assert clean == "my name is [NAME_1], mail [EMAIL_1]. [NAME_1] again, [EMAIL_1]"
    assert vault.restore(clean) == text


def test_restore_accepts_what_models_change():
    vault = Vault()
    redact("a@b.co and AKIAIOSFODNN7EXAMPLE", "token", vault=vault)
    assert vault.restore("Write to [email 1] or EMAIL_1") == "Write to a@b.co or a@b.co"
    assert vault.restore("[Api key 1]") == "AKIAIOSFODNN7EXAMPLE"
    assert vault.restore("[EMAIL_9] stays") == "[EMAIL_9] stays"


def test_vault_file(tmp_path):
    vault, path = Vault(), tmp_path / "v.json"
    redact("a@b.co", "token", vault=vault)
    vault.save(path)
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    again = Vault.load(path)
    assert redact("a@b.co c@d.co", "token", vault=again)[0] == "[EMAIL_1] [EMAIL_2]"


def test_hash_depends_on_salt():
    a, b, c = (redact("a@b.co", "hash", salt=s)[0] for s in ("x", "x", "y"))
    assert a == b != c


def test_fake_is_stable_and_hides_the_value():
    text = "0300-1234567 and a@b.co and 35202-1234567-1"
    one, two = redact(text, "fake", salt="s")[0], redact(text, "fake", salt="s")[0]
    assert one == two
    assert "1234567" not in one and "a@b.co" not in one
    assert one.startswith("03")


def test_kinds_and_allow():
    text = "a@b.co 8.8.8.8"
    assert redact(text, kinds=["IP"])[0] == "a@b.co [IP]"
    assert redact(text, allow=["A@b.co"])[0] == "a@b.co [IP]"
    with pytest.raises(ValueError, match="unknown kind"):
        find(text, kinds=["NOPE"])
    with pytest.raises(ValueError, match="Vault"):
        redact(text, "token")


def test_quality_does_not_drop():
    sys.path.insert(0, str(ROOT / "evaluation"))
    import evaluate
    hit, extra, missed = (sum(s[i] for s in evaluate.run().values()) for i in range(3))
    assert hit / (hit + extra) >= 0.95 and hit / (hit + missed) >= 0.95


def test_cli_token_flow(tmp_path, capsys, monkeypatch):
    f, v = tmp_path / "a.txt", tmp_path / "v.json"
    f.write_text("ask a@b.co")
    assert main(["redact", str(f), "-m", "token", "--vault", str(v)]) == 0
    assert capsys.readouterr().out == "ask [EMAIL_1]"
    monkeypatch.setattr("sys.stdin", io.StringIO("sent to [EMAIL_1]"))
    main(["restore", "--vault", str(v)])
    assert capsys.readouterr().out == "sent to a@b.co"
    assert main(["scan", str(f)]) == 1
    assert "a@b.co" not in capsys.readouterr().out


def test_http_api():
    srv = make_server(port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def post(path, data):
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}{path}", json.dumps(data).encode())
        return json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req))
    out = post("/redact", {"text": "a@b.co", "mode": "token"})
    assert out["text"] == "[EMAIL_1]"
    assert post("/restore", {"text": "to [EMAIL_1]", "tokens": out["tokens"]})["text"] == "to a@b.co"
    with pytest.raises(urllib.error.HTTPError) as e:
        post("/redact", {"nope": 1})
    assert e.value.code == 400
    srv.shutdown()


def test_module_runs():
    r = subprocess.run([sys.executable, "-m", "pii_redactor", "redact"], input="8.8.8.8", text=True, capture_output=True, env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    assert r.stdout == "[IP]"
