"""Unit tests for tools/secret_scanner.py (Day 10). No app server needed."""
import importlib.util
import json
import os

import pytest

_spec = importlib.util.spec_from_file_location(
    "secret_scanner", os.path.join(os.path.dirname(__file__), "..", "tools", "secret_scanner.py"))
scanner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scanner)

FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"          # split so this file itself is not a finding
FAKE_GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
FAKE_SMS = "sms_live_" + "IRONPEAK_55c9a1e7"         # the v1.0 training key (retired)
FAKE_URL = "postgres://admin:" + "S3cretPass@db/app"


def run(path, tmp_path, *extra):
    out = tmp_path / "report.json"
    code = scanner.main([str(path), "--json", str(out), "--quiet", *extra])
    return code, json.loads(out.read_text()) if out.exists() else None


@pytest.mark.parametrize("value", ["ironpeak", FAKE_SMS, "abc", FAKE_AWS],
                         ids=["v1-key", "sms-key", "short", "aws-key"])   # keep fake keys out of test ids / reports
def test_mask_never_shows_more_than_a_third(value):
    masked = scanner.mask(value)
    visible = len(masked.replace("*", ""))
    assert visible <= len(value) / 3
    assert value not in masked


def test_finds_planted_secrets_and_masks_them(tmp_path):
    src = tmp_path / "repo"
    src.mkdir()
    (src / "config.py").write_text(
        f'AWS = "{FAKE_AWS}"\nTOKEN_GH = "{FAKE_GH}"\n'
        f'app.secret_key = "ironpeak"\nSMS_API_KEY = "{FAKE_SMS}"\nDB = "{FAKE_URL}"\n')
    code, rep = run(src, tmp_path)
    rules = {(f["line"], f["rule"]) for f in rep["findings"]}
    assert code == 1
    assert {(1, "aws-access-key"), (2, "github-token"), (3, "flask-secret-key"),
            (4, "live-api-key"), (5, "url-credentials")} <= rules
    assert "ironpeak" not in json.dumps(rep) and "55c9a1e7" not in json.dumps(rep)


def test_clean_tree_exits_0(tmp_path):
    src = tmp_path / "repo"
    src.mkdir()
    (src / "app.py").write_text('import os\napp.secret_key = os.environ.get("SECRET_KEY")\npassword = "<your-password>"\n')
    code, rep = run(src, tmp_path)
    assert code == 0 and rep["findings"] == []


def test_skips_venv_nested_repo_and_outside_symlink(tmp_path):
    src = tmp_path / "repo"
    (src / "venv" / "lib").mkdir(parents=True)
    (src / "venv" / "lib" / "x.py").write_text(f'k = "{FAKE_AWS}"\n')
    (src / "vendor" / ".git").mkdir(parents=True)
    (src / "vendor" / "y.py").write_text(f'k = "{FAKE_AWS}"\n')
    outside = tmp_path / "outside.py"
    outside.write_text(f'k = "{FAKE_AWS}"\n')
    os.symlink(outside, src / "link.py")
    code, rep = run(src, tmp_path)
    assert code == 0, rep["findings"]
    reasons = {s["reason"] for s in rep["skipped"]}
    assert "nested git repository" in reasons and "points outside the scanned folder" in reasons


def test_allowlist_needs_reason_and_suppresses(tmp_path):
    src = tmp_path / "repo"
    src.mkdir()
    (src / "test_x.py").write_text('password = "Rahul@123"\n')
    (src / ".secretscan-allow").write_text("test_*.py generic-secret\n")
    code, _ = run(src, tmp_path)
    assert code == 2                                   # entry without a reason is refused
    (src / ".secretscan-allow").write_text("test_*.py generic-secret  # documented demo account\n")
    code, rep = run(src, tmp_path)
    assert code == 0 and rep["suppressed"][0]["suppressed_reason"] == "documented demo account"


def test_inline_ignore_and_bad_path(tmp_path):
    src = tmp_path / "repo"
    src.mkdir()
    (src / "a.py").write_text(f'k = "{FAKE_AWS}"  # secret-scan: ignore\n')
    assert run(src, tmp_path)[0] == 0
    assert run(tmp_path / "missing", tmp_path)[0] == 2
