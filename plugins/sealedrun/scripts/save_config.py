"""Claude Code `SessionStart` hook: save the plugin's recorder URL and run label for the skill.

Commands Claude runs through the Bash tool do not receive the plugin options, so the `export`
skill cannot see them. This hook, which does, writes the two non-secret options to
`config.json` in the plugin data folder, where `export_run.py` reads them. The token is never
written. The hook always exits 0, so it never stands in the way of a session.

Only the standard library is used.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import IO

CONFIG = "config.json"


def main(env: dict[str, str], stderr: IO[str]) -> int:
    """Write the recorder URL and run label to the plugin data folder; return 0."""
    data = env.get("CLAUDE_PLUGIN_DATA")
    if not data:
        return 0
    config = {
        key: value
        for key, value in (
            ("recorder_url", env.get("CLAUDE_PLUGIN_OPTION_RECORDER_URL")),
            ("run", env.get("CLAUDE_PLUGIN_OPTION_RUN")),
        )
        if value
    }
    try:
        folder = Path(data)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / CONFIG).write_text(json.dumps(config), encoding="utf-8")
    except OSError as error:
        print(f"sealedrun: cannot save plugin options for the export skill: {error}", file=stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(dict(os.environ), sys.stderr))
