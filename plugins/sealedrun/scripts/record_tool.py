"""Claude Code hook: post one finished tool call to a SealedRun recorder as a self-reported step.

Claude Code runs this script after every tool call (`PostToolUse`) and every failed one
(`PostToolUseFailure`) with the hook input as JSON on stdin. The script posts a `tool_call` step
to `POST /api/steps` on the recorder named by the plugin options, under the run label the
recorder's LLM proxy also receives, so the recorder signs it into the same chain as the model
calls. The script holds no key: the recorder validates and signs.

The hook runs asynchronously and never blocks Claude Code. When the recorder cannot be reached or
refuses the step, the script says so on stderr and exits 1, which Claude Code shows as a
non-blocking hook error; it never exits 2. A step larger than the recorder accepts (413) is sent
again without its bodies and says so in its extension.

Only the standard library is used.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import IO, Any

DEFAULT_URL = "http://127.0.0.1:8080"
DEFAULT_RUN = "claude-code"
TIMEOUT = 10.0
EXTENSION = "com.sealedrun.claude_code"
CLOUD_TOOLS = frozenset({"WebFetch", "WebSearch"})
NAME_LIMIT = 256


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the bearer token must not travel to a host the user did not name."""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def location(tool: str) -> str:
    """Return where a tool's data went: `cloud` for web tools, `unknown` for MCP, else `local`.

    An MCP server can run anywhere, so the hook does not guess; built-in tools other than the web
    tools run on this machine.
    """
    if tool in CLOUD_TOOLS:
        return "cloud"
    if tool.startswith("mcp__"):
        return "unknown"
    return "local"


def _text(value: Any) -> str:
    """Return a hook field as text: strings unchanged, anything else as compact JSON."""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def build_step(event: dict[str, Any], *, bodies: bool = True) -> dict[str, Any]:
    """Turn one hook input into a step body for `POST /api/steps`.

    The request body is the tool input, the response body the tool result or, for a failed call,
    the error text. `bodies=False` leaves both out and marks the step `bodies_omitted`.
    """
    tool = str(event.get("tool_name") or "unknown")[:NAME_LIMIT]
    failed = event.get("hook_event_name") == "PostToolUseFailure"
    context: dict[str, Any] = {"hook_event": str(event.get("hook_event_name") or "")}
    for key in ("session_id", "tool_use_id", "agent_id", "agent_type"):
        value = event.get(key)
        if isinstance(value, str) and value:
            context[key] = value
    duration = event.get("duration_ms")
    if isinstance(duration, int) and not isinstance(duration, bool) and duration >= 0:
        context["duration_ms"] = duration
    if failed and event.get("is_interrupt") is True:
        context["interrupted"] = True
    step: dict[str, Any] = {
        "kind": "tool_call",
        "target": {
            "type": "tool",
            "name": tool,
            "location": location(tool),
            "provider": "claude-code",
        },
        "outcome": "error" if failed else "success",
        "extensions": {EXTENSION: context},
    }
    if bodies:
        step["request"] = _text(event.get("tool_input", {}))
        step["request_media_type"] = "application/json"
        result = event.get("error") if failed else event.get("tool_response")
        if result is not None:
            step["response"] = _text(result)
            step["response_media_type"] = (
                "text/plain" if isinstance(result, str) else "application/json"
            )
    else:
        context["bodies_omitted"] = True
    return step


def post(url: str, step: dict[str, Any], token: str, run: str) -> int:
    """POST the step and return the HTTP status; raises OSError when the recorder is unreachable."""
    headers = {"Content-Type": "application/json", "X-SealedRun-Run": run}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(  # noqa: S310
        f"{url.rstrip('/')}/api/steps",
        data=json.dumps(step, ensure_ascii=False).encode(),
        headers=headers,
        method="POST",
    )
    try:
        with _OPENER.open(request, timeout=TIMEOUT) as reply:
            return int(reply.status)
    except urllib.error.HTTPError as error:
        return int(error.code)


def public_url(url: str) -> str:
    """Return `url` reduced to scheme, host and port, so no secret in it reaches a message."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}"


def main(stdin: IO[str], env: dict[str, str], stderr: IO[str]) -> int:
    """Record the tool call read from `stdin`; return 0 when it was recorded, else 1."""
    url = env.get("CLAUDE_PLUGIN_OPTION_RECORDER_URL") or DEFAULT_URL
    token = env.get("CLAUDE_PLUGIN_OPTION_API_TOKEN") or ""
    run = env.get("CLAUDE_PLUGIN_OPTION_RUN") or DEFAULT_RUN
    try:
        event = json.load(stdin)
    except ValueError:
        print("sealedrun: hook input is not JSON; tool call not recorded", file=stderr)
        return 1
    if not isinstance(event, dict):
        print("sealedrun: hook input is not a JSON object; tool call not recorded", file=stderr)
        return 1
    try:
        status = post(url, build_step(event), token, run)
        if status == 413:
            status = post(url, build_step(event, bodies=False), token, run)
    except (OSError, ValueError) as error:
        print(
            f"sealedrun: recorder unreachable at {public_url(url)}: {error};"
            " tool call not recorded",
            file=stderr,
        )
        return 1
    if status == 201:
        return 0
    print(f"sealedrun: recorder answered {status}; tool call not recorded", file=stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.stdin, dict(os.environ), sys.stderr))
