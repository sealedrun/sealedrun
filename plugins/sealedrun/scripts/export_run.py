"""Export the latest SealedRun run with a given label from a recorder as a bundle archive.

Used by the plugin's `export` skill: Claude runs it, then verifies the archive offline with
`python -m sealedrun --report`. The run is found by its exact run label (latest start first),
exported with `POST /api/runs/<id>/export` and written to the output folder. The script prints
the archive path, its SHA-256 and the principal id the recorder reports, which is the recorder's
own claim: the reader confirms it with the signer before trusting it.

The recorder URL and run label come from the arguments, else from `--config` (the file the
plugin's `SessionStart` hook writes from the plugin options), else the defaults. The recorder
token comes from `SEALEDRUN_API_TOKEN` and is never printed. Only the standard
library is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import IO, Any

DEFAULT_URL = "http://127.0.0.1:8080"
DEFAULT_RUN = "claude-code"
TIMEOUT = 60.0
PAGE = 100
SAFE = re.compile(r"[^A-Za-z0-9._-]")


class ExportError(Exception):
    """The run could not be found or exported; the message says why."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the bearer token must not travel to a host the user did not name."""

    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())


def public_url(url: str) -> str:
    """Return `url` reduced to scheme, host and port, so no secret in it reaches a message."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}"


def _call(url: str, path: str, token: str, method: str = "GET") -> bytes:
    """Send one request to the recorder and return the body; raises ExportError on failure."""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    request = urllib.request.Request(  # noqa: S310
        f"{url.rstrip('/')}{path}", headers=headers, method=method
    )
    try:
        with _OPENER.open(request, timeout=TIMEOUT) as reply:
            return bytes(reply.read())
    except urllib.error.HTTPError as error:
        if error.code == 401:
            raise ExportError(
                "recorder answered 401: set SEALEDRUN_API_TOKEN to the recorder's token"
            ) from error
        detail = error.read(300).decode(errors="replace")
        raise ExportError(f"recorder answered {error.code}: {detail}") from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ExportError(f"recorder unreachable at {public_url(url)}: {error}") from error


def find_run(url: str, label: str, token: str) -> dict[str, Any]:
    """Return the latest run whose label is exactly `label`; raises ExportError when none is."""
    offset = 0
    while True:
        query = urllib.parse.urlencode({"q": label, "limit": PAGE, "offset": offset})
        runs = json.loads(_call(url, f"/api/runs?{query}", token))
        if not isinstance(runs, list):
            raise ExportError("recorder answered an unexpected run listing")
        for run in runs:
            if isinstance(run, dict) and run.get("run_label") == label:
                return run
        if len(runs) < PAGE:
            raise ExportError(f"no run labelled {label!r} on the recorder")
        offset += PAGE


def export(url: str, label: str, out: Path, token: str) -> tuple[Path, str, str | None]:
    """Export the run and return the archive path, its SHA-256 and the reported principal id."""
    run = find_run(url, label, token)
    run_id = str(run["run_id"])
    archive = _call(url, f"/api/runs/{urllib.parse.quote(run_id)}/export", token, "POST")
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"sealedrun-{SAFE.sub('_', label)}-{run_id[:8]}.zip"
    path.write_bytes(archive)
    identity = json.loads(_call(url, "/api/identity", token))
    principal = identity.get("principal_id") if isinstance(identity, dict) else None
    return path, hashlib.sha256(archive).hexdigest(), principal


def load_config(path: Path | None) -> dict[str, str]:
    """Return the string options saved in `path`; an absent or unreadable file gives none."""
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, str) and v}


def main(argv: list[str], env: dict[str, str], stdout: IO[str], stderr: IO[str]) -> int:
    """Parse arguments, export the run and print where it went; return 0 or 1."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--url", help="recorder base URL")
    parser.add_argument("--run", help="run label to export")
    parser.add_argument("--out", default=".", type=Path, help="folder for the archive")
    parser.add_argument("--config", type=Path, help="options file the SessionStart hook writes")
    args = parser.parse_args(argv)
    saved = load_config(args.config)
    url = args.url or saved.get("recorder_url") or DEFAULT_URL
    label = args.run or saved.get("run") or DEFAULT_RUN
    token = env.get("SEALEDRUN_API_TOKEN", "")
    try:
        path, digest, principal = export(url, label, args.out, token)
    except ExportError as error:
        print(f"sealedrun: {error}", file=stderr)
        return 1
    print(f"bundle: {path}", file=stdout)
    print(f"sha256: {digest}", file=stdout)
    if principal:
        print(
            f"principal reported by the recorder, confirm with the signer: {principal}", file=stdout
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], dict(os.environ), sys.stdout, sys.stderr))
