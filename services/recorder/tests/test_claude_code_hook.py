import importlib.util
import json
import os
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sealedrun import verify_run
from sealedrun_recorder.db import RecordRow, RunRow

PLUGIN = Path(__file__).resolve().parents[3] / "plugins" / "sealedrun"
SCRIPT = PLUGIN / "scripts" / "record_tool.py"
CONFIG = """
upstreams:
  - name: cloudai
    url: https://cloud.example/v1
    dialect: openai
    key_env: TEST_UPSTREAM_KEY
    location: cloud
    models: ["gpt-*"]
"""
BASH_OK = {
    "session_id": "s-1",
    "hook_event_name": "PostToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": "ls", "description": "List files"},
    "tool_response": {"stdout": "a.txt\n", "stderr": "", "interrupted": False},
    "tool_use_id": "toolu_01",
    "duration_ms": 12,
    "cwd": "/home/someone/project",
}
EDIT_FAILED = {
    "session_id": "s-1",
    "hook_event_name": "PostToolUseFailure",
    "tool_name": "Edit",
    "tool_input": {"file_path": "/x.py", "old_string": "a", "new_string": "b"},
    "tool_use_id": "toolu_02",
    "error": "String to replace not found",
    "is_interrupt": False,
    "duration_ms": 3,
}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("record_tool", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hook = _load()


@pytest.fixture
def client(make_proxy: Callable[..., TestClient]) -> Iterator[TestClient]:
    with make_proxy(CONFIG) as client:
        yield client


@pytest.fixture
def api(secrets: dict[str, str]) -> dict[str, str]:
    return {"Authorization": f"Bearer {secrets['token']}", "X-SealedRun-Run": "claude-code"}


def _records(client: TestClient) -> list[dict[str, Any]]:
    with client.app.state.live._sessions() as session:  # type: ignore[attr-defined]
        [run] = session.query(RunRow).all()
        rows = session.query(RecordRow).filter_by(run_id=run.run_id).order_by(RecordRow.seq)
        return [row.document for row in rows]


def test_tool_calls_are_sealed_by_the_real_recorder(
    client: TestClient, api: dict[str, str]
) -> None:
    for event in (BASH_OK, EDIT_FAILED):
        reply = client.post("/api/steps", json=hook.build_step(event), headers=api)
        assert reply.status_code == 201, reply.text
    records = _records(client)
    assert [r["kind"] for r in records] == ["run_start", "tool_call", "tool_call"]
    ok, failed = records[1], records[2]
    assert ok["target"] == {
        "type": "tool",
        "name": "Bash",
        "location": "local",
        "provider": "claude-code",
    }
    assert ok["outcome"] == "success"
    assert failed["outcome"] == "error"
    assert ok["extensions"]["sealedrun.step"] == {"source": "self_reported"}
    assert ok["extensions"][hook.EXTENSION] == {
        "hook_event": "PostToolUse",
        "session_id": "s-1",
        "tool_use_id": "toolu_01",
        "duration_ms": 12,
    }
    request = client.get(f"/api/records/{ok['record_id']}/payload/request", headers=api)
    response = client.get(f"/api/records/{failed['record_id']}/payload/response", headers=api)
    assert json.loads(request.content) == BASH_OK["tool_input"]
    assert response.content == b"String to replace not found"
    delegation = client.get("/api/identity", headers=api).json()["delegation"]
    verify_run(records, {delegation["delegation_id"]: delegation})


def test_cwd_is_not_sent() -> None:
    assert "/home/someone" not in json.dumps(hook.build_step(BASH_OK))


def test_step_without_bodies_is_accepted(client: TestClient, api: dict[str, str]) -> None:
    step = hook.build_step(BASH_OK, bodies=False)
    reply = client.post("/api/steps", json=step, headers=api)
    assert reply.status_code == 201, reply.text
    assert reply.json()["extensions"][hook.EXTENSION]["bodies_omitted"] is True
    assert "request" not in step and "response" not in step


@pytest.mark.parametrize(
    ("tool", "where"),
    [("Read", "local"), ("WebFetch", "cloud"), ("mcp__github__create_issue", "unknown")],
)
def test_location(tool: str, where: str) -> None:
    assert hook.location(tool) == where


class FakeRecorder:
    """Answers POST /api/steps with the statuses in `answers`, one per call; records each call."""

    def __init__(self, *answers: int) -> None:
        self.answers = list(answers)
        self.posts: list[tuple[dict[str, str], dict[str, Any]]] = []
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                recorder.posts.append(({k.lower(): v for k, v in self.headers.items()}, body))
                status = recorder.answers.pop(0)
                self.send_response(status)
                if 300 <= status < 400:
                    self.send_header("Location", "http://elsewhere.example/api/steps")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args: Any) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _run(url: str, stdin: str, token: str = "tok") -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "CLAUDE_PLUGIN_OPTION_RECORDER_URL": url,
        "CLAUDE_PLUGIN_OPTION_API_TOKEN": token,
        "CLAUDE_PLUGIN_OPTION_RUN": "session-7",
    }
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


def test_script_posts_with_token_and_run_label() -> None:
    fake = FakeRecorder(201)
    try:
        done = _run(fake.url, json.dumps(BASH_OK))
    finally:
        fake.close()
    assert done.returncode == 0, done.stderr
    assert done.stderr == ""
    [(headers, body)] = fake.posts
    assert headers["authorization"] == "Bearer tok"
    assert headers["x-sealedrun-run"] == "session-7"
    assert body == hook.build_step(BASH_OK)


def test_oversize_step_is_sent_again_without_bodies() -> None:
    fake = FakeRecorder(413, 201)
    try:
        done = _run(fake.url, json.dumps(BASH_OK))
    finally:
        fake.close()
    assert done.returncode == 0, done.stderr
    first, second = (body for _, body in fake.posts)
    assert "request" in first
    assert "request" not in second
    assert second["extensions"][hook.EXTENSION]["bodies_omitted"] is True


def test_refused_step_exits_1_without_blocking() -> None:
    fake = FakeRecorder(401)
    try:
        done = _run(fake.url, json.dumps(BASH_OK), token="secret-token-x")
    finally:
        fake.close()
    assert done.returncode == 1
    assert "answered 401" in done.stderr
    assert "secret-token-x" not in done.stderr


def test_redirect_is_not_followed() -> None:
    fake = FakeRecorder(307)
    try:
        done = _run(fake.url, json.dumps(BASH_OK))
    finally:
        fake.close()
    assert done.returncode == 1
    assert len(fake.posts) == 1


def test_unreachable_recorder_exits_1_and_hides_url_secrets() -> None:
    probe = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = probe.server_port
    probe.server_close()
    done = _run(f"http://user:pw@127.0.0.1:{port}/?key=abc", json.dumps(BASH_OK))
    assert done.returncode == 1
    assert "unreachable" in done.stderr
    assert "pw" not in done.stderr and "abc" not in done.stderr


@pytest.mark.parametrize("stdin", ["not json", "[1, 2]"])
def test_bad_input_exits_1(stdin: str) -> None:
    done = _run("http://127.0.0.1:9", stdin)
    assert done.returncode == 1
    assert "not recorded" in done.stderr
