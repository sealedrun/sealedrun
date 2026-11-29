import hashlib
import importlib.util
import io
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "plugins" / "sealedrun" / "scripts" / "export_run.py"
ARCHIVE = b"PK\x05\x06" + b"\x00" * 18
RUN_A = "11111111-1111-4111-8111-111111111111"
RUN_B = "22222222-2222-4222-8222-222222222222"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("export_run", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


export_run = _load()


class FakeRecorder:
    """Serves a run listing, a run export and the identity; `token` is required when set."""

    def __init__(self, runs: list[dict[str, Any]], token: str = "") -> None:
        self.runs = runs
        self.token = token
        self.calls: list[tuple[str, str, str]] = []
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, status: int, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _route(self, method: str) -> None:
                auth = self.headers.get("Authorization", "")
                recorder.calls.append((method, self.path, auth))
                if recorder.token and auth != f"Bearer {recorder.token}":
                    self._answer(401, b'{"detail":"no"}')
                    return
                parts = urlsplit(self.path)
                if method == "GET" and parts.path == "/api/runs":
                    query = parse_qs(parts.query)
                    offset = int(query["offset"][0])
                    limit = int(query["limit"][0])
                    page = recorder.runs[offset : offset + limit]
                    self._answer(200, json.dumps(page).encode())
                elif method == "POST" and parts.path.endswith("/export"):
                    self._answer(200, ARCHIVE)
                elif method == "GET" and parts.path == "/api/identity":
                    self._answer(200, b'{"principal_id": "P-1"}')
                else:
                    self._answer(404, b"{}")

            def do_GET(self) -> None:
                self._route("GET")

            def do_POST(self) -> None:
                self._route("POST")

            def log_message(self, *args: Any) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def make() -> Iterator[Any]:
    started: list[FakeRecorder] = []

    def _make(runs: list[dict[str, Any]], token: str = "") -> FakeRecorder:
        fake = FakeRecorder(runs, token)
        started.append(fake)
        return fake

    yield _make
    for fake in started:
        fake.close()


def _main(url: str, out: Path, *args: str, token: str = "") -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    env = {"SEALEDRUN_API_TOKEN": token} if token else {}
    code = export_run.main(["--url", url, "--out", str(out), *args], env, stdout, stderr)
    return code, stdout.getvalue(), stderr.getvalue()


def test_exports_the_latest_run_with_the_exact_label(make: Any, tmp_path: Path) -> None:
    fake = make(
        [
            {"run_id": RUN_B, "run_label": "claude-code-2"},
            {"run_id": RUN_A, "run_label": "claude-code"},
        ],
        token="tok-secret",
    )
    code, out, err = _main(fake.url, tmp_path, token="tok-secret")
    assert code == 0, err
    archive = tmp_path / f"sealedrun-claude-code-{RUN_A[:8]}.zip"
    assert archive.read_bytes() == ARCHIVE
    assert f"bundle: {archive}" in out
    assert f"sha256: {hashlib.sha256(ARCHIVE).hexdigest()}" in out
    assert "confirm with the signer: P-1" in out
    assert "tok-secret" not in out + err
    assert ("POST", f"/api/runs/{RUN_A}/export", "Bearer tok-secret") in fake.calls


def test_pages_through_the_listing(make: Any, tmp_path: Path) -> None:
    other = [{"run_id": RUN_B, "run_label": "claude-code-x"}] * export_run.PAGE
    fake = make([*other, {"run_id": RUN_A, "run_label": "claude-code"}])
    code, _, err = _main(fake.url, tmp_path)
    assert code == 0, err
    assert (tmp_path / f"sealedrun-claude-code-{RUN_A[:8]}.zip").exists()


def test_missing_label_is_an_error(make: Any, tmp_path: Path) -> None:
    fake = make([{"run_id": RUN_A, "run_label": "other"}])
    code, _, err = _main(fake.url, tmp_path, "--run", "nightly")
    assert code == 1
    assert "no run labelled 'nightly'" in err


def test_missing_token_names_the_variable(make: Any, tmp_path: Path) -> None:
    fake = make([{"run_id": RUN_A, "run_label": "claude-code"}], token="tok")
    code, _, err = _main(fake.url, tmp_path)
    assert code == 1
    assert "SEALEDRUN_API_TOKEN" in err


def test_label_is_made_safe_for_a_file_name(make: Any, tmp_path: Path) -> None:
    fake = make([{"run_id": RUN_A, "run_label": "a/../b"}])
    code, _, err = _main(fake.url, tmp_path, "--run", "a/../b")
    assert code == 0, err
    assert [p.name for p in tmp_path.iterdir()] == [f"sealedrun-a_.._b-{RUN_A[:8]}.zip"]


def test_unreachable_recorder_hides_url_secrets(tmp_path: Path) -> None:
    probe = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = probe.server_port
    probe.server_close()
    code, _, err = _main(f"http://u:pw@127.0.0.1:{port}/?k=abc", tmp_path)
    assert code == 1
    assert "unreachable" in err
    assert "pw" not in err and "abc" not in err


def _load_saver() -> ModuleType:
    path = SCRIPT.parent / "save_config.py"
    spec = importlib.util.spec_from_file_location("save_config", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


save_config = _load_saver()


def test_session_hook_saves_options_without_the_token(tmp_path: Path) -> None:
    env = {
        "CLAUDE_PLUGIN_DATA": str(tmp_path / "data"),
        "CLAUDE_PLUGIN_OPTION_RECORDER_URL": "http://127.0.0.1:9999",
        "CLAUDE_PLUGIN_OPTION_RUN": "nightly",
        "CLAUDE_PLUGIN_OPTION_API_TOKEN": "tok-secret",
    }
    assert save_config.main(env, io.StringIO()) == 0
    saved = (tmp_path / "data" / "config.json").read_text()
    assert json.loads(saved) == {"recorder_url": "http://127.0.0.1:9999", "run": "nightly"}
    assert "tok-secret" not in saved


def test_session_hook_never_fails(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("")
    stderr = io.StringIO()
    assert save_config.main({}, stderr) == 0
    assert save_config.main({"CLAUDE_PLUGIN_DATA": str(blocker / "sub")}, stderr) == 0
    assert "cannot save" in stderr.getvalue()


def test_saved_options_are_used_and_arguments_win(make: Any, tmp_path: Path) -> None:
    fake = make(
        [
            {"run_id": RUN_A, "run_label": "nightly"},
            {"run_id": RUN_B, "run_label": "manual"},
        ]
    )
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"recorder_url": fake.url, "run": "nightly"}))
    out = tmp_path / "out"
    stdout, stderr = io.StringIO(), io.StringIO()
    assert export_run.main(["--config", str(config), "--out", str(out)], {}, stdout, stderr) == 0
    assert (out / f"sealedrun-nightly-{RUN_A[:8]}.zip").exists()
    args = ["--config", str(config), "--out", str(out), "--run", "manual"]
    assert export_run.main(args, {}, stdout, stderr) == 0
    assert (out / f"sealedrun-manual-{RUN_B[:8]}.zip").exists()


@pytest.mark.parametrize("content", [None, "not json", "[1]", '{"run": 5}'])
def test_bad_or_missing_config_falls_back_to_defaults(tmp_path: Path, content: str | None) -> None:
    config = tmp_path / "config.json"
    if content is not None:
        config.write_text(content)
    assert export_run.load_config(config) == {}
