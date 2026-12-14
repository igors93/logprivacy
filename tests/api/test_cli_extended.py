"""CLI behavior: exit codes, stdin/stdout streaming, JSON output, policy files, JSONL."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import logprivacy
from logprivacy.__main__ import EXIT_OK, EXIT_REFUSED, EXIT_UNSAFE, EXIT_USAGE, main

SECRET = "Hunter2SuperSecret"


def _stdin(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(text))


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--version"])

    assert caught.value.code == 0
    assert capsys.readouterr().out.strip() == f"logprivacy {logprivacy.__version__}"


def test_missing_file_is_a_one_line_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing.log"

    code = main(["scan", str(missing)])

    err = capsys.readouterr().err
    assert code == EXIT_USAGE
    assert err.startswith("logprivacy: error: ")
    assert "Traceback" not in err
    assert len(err.strip().splitlines()) == 1


def test_blocked_text_exits_with_refused_code_without_leaking(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["text", f"password={SECRET}", "--policy", "production"])

    captured = capsys.readouterr()
    assert code == EXIT_REFUSED
    assert "credential" in captured.err
    assert SECRET not in captured.err + captured.out
    assert "Traceback" not in captured.err


def test_text_reads_stdin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stdin(monkeypatch, f"token={SECRET}")

    assert main(["text", "-"]) == EXIT_OK
    assert capsys.readouterr().out == "token=[SECRET]\n"


def test_scan_stdin_with_json_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stdin(monkeypatch, "ok line\npassword=" + SECRET + "\n")

    code = main(["scan", "-", "--format", "json"])

    out = capsys.readouterr().out
    report = json.loads(out)
    assert code == EXIT_UNSAFE
    assert report["summary"]["safe"] is False
    assert report["findings"][0]["location"] == "<stdin>:2:1"
    assert SECRET not in out


def test_clean_file_to_stdout_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "app.log"
    source.write_text(f"user john@example.com\npassword={SECRET}\n", encoding="utf-8", newline="")

    code = main(["clean", str(source)])

    assert code == EXIT_OK
    assert capsys.readouterr().out == "user [EMAIL]\npassword=[SECRET]\n"


def test_clean_file_to_file_reports_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "app.log"
    target = tmp_path / "clean.log"
    source.write_text(f"password={SECRET}\n", encoding="utf-8")

    code = main(["clean", str(source), "--output", str(target)])

    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert captured.out == ""
    assert "Wrote cleaned file" in captured.err
    assert target.read_text(encoding="utf-8") == "password=[SECRET]\n"


def test_streaming_clean_replaces_refused_lines_and_continues(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stdin(monkeypatch, f"first ok\npassword={SECRET}\nmail john@example.com\n")

    code = main(["clean", "-", "--policy", "production"])

    captured = capsys.readouterr()
    assert code == EXIT_REFUSED
    assert captured.out == ("first ok\n[LOGPRIVACY BLOCKED categories=credential]\nmail [EMAIL]\n")
    assert "1 line(s) were refused" in captured.err
    assert SECRET not in captured.out + captured.err


def test_policy_file_is_applied(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        json.dumps({"schema_version": 1, "base": "strict", "sensitive_keys": ["pin"]}),
        encoding="utf-8",
    )

    code = main(["text", "client ip 10.0.0.1", "--policy-file", str(policy_file)])

    assert code == EXIT_OK
    assert capsys.readouterr().out == "client ip [IP_ADDRESS]\n"


@pytest.mark.parametrize(
    "content",
    ['{"schema_version": 2}', "not json", '{"schema_version": 1, "unknown": true}'],
)
def test_invalid_policy_file_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: str
) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(content, encoding="utf-8")

    code = main(["text", "x", "--policy-file", str(policy_file)])

    assert code == EXIT_USAGE
    assert capsys.readouterr().err.startswith("logprivacy: error: ")


def test_policy_and_policy_file_are_mutually_exclusive(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["text", "x", "--policy", "strict", "--policy-file", str(tmp_path / "p.json")])

    assert caught.value.code == EXIT_USAGE


def test_jsonl_scan_reports_lines(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / "app.jsonl"
    source.write_text('{"status": "ok"}\n{"password": "x"}\n', encoding="utf-8")

    assert main(["jsonl", "scan", str(source)]) == EXIT_UNSAFE
    assert capsys.readouterr().out == "line 2: 1 finding(s)\n"

    assert main(["jsonl", "scan", str(source), "--format", "json"]) == EXIT_UNSAFE
    records = json.loads(capsys.readouterr().out)
    assert records[0]["line"] == 2
    assert records[0]["findings"][0]["category"] == "credential"


def test_jsonl_clean_writes_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / "app.jsonl"
    target = tmp_path / "clean.jsonl"
    source.write_text('{"password": "' + SECRET + '"}\n', encoding="utf-8")

    code = main(["jsonl", "clean", str(source), "--output", str(target)])

    assert code == EXIT_OK
    assert json.loads(target.read_text(encoding="utf-8")) == {"password": "[SECRET]"}
    assert "read=1 written=1" in capsys.readouterr().err


def test_invalid_jsonl_is_a_usage_error_without_content(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "bad.jsonl"
    source.write_text('{"password": "' + SECRET + '"\n', encoding="utf-8")

    code = main(["jsonl", "scan", str(source)])

    err = capsys.readouterr().err
    assert code == EXIT_USAGE
    assert SECRET not in err


def test_module_entry_point_runs() -> None:
    root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        value for value in (str(root / "src"), env.get("PYTHONPATH", "")) if value
    )

    completed = subprocess.run(
        [sys.executable, "-m", "logprivacy", "text", "email=john@example.com"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )

    assert completed.returncode == EXIT_OK
    assert completed.stdout.strip() == "email=[EMAIL]"
