---
name: export
description: Export the SealedRun record of this Claude Code work as a signed bundle and verify it offline. Use when the user asks for the evidence, audit trail or record of what the agent did, or to export or verify a SealedRun run.
argument-hint: "[run label]"
allowed-tools: Bash(python3 ${CLAUDE_PLUGIN_ROOT}/scripts/export_run.py:*), Bash(python3 -m sealedrun:*), Bash(uvx --from sealedrun python -m sealedrun:*)
---

# Export and verify the SealedRun record

The recorder holds the signed record of this work. The plugin options (recorder URL and run
label) are saved in `${CLAUDE_PLUGIN_DATA}/config.json`; the script reads them from there. If the
user named a run label, it is here: `$ARGUMENTS`.

1. Export the latest run with that label into the current folder. Add `--run <label>` only when
   the user named a label above:

   ```bash
   python3 ${CLAUDE_PLUGIN_ROOT}/scripts/export_run.py --config ${CLAUDE_PLUGIN_DATA}/config.json
   ```

   It prints the archive path, its SHA-256 and the principal id the recorder reports. If it says
   the recorder answered 401, tell the user to start Claude Code with `SEALEDRUN_API_TOKEN` set to
   the recorder's token. Never ask for the token in chat and never print it. Do not read the
   plugin's files to find settings; the script already has them.

2. Verify the archive offline and print the evidence report:

   ```bash
   python3 -m sealedrun --report <archive>
   ```

   If the `sealedrun` package is missing, run `uvx --from sealedrun python -m sealedrun --report <archive>`
   instead, or ask the user to run `pip install sealedrun`.

3. Tell the user, in a few lines: the result (passed, or the failing check and seq), the number of
   records, the anchors, the archive path and its SHA-256. Say that the principal is confirmed
   only when the user passes the signer's principal id as an extra argument:
   `python3 -m sealedrun --report <archive> <principal_id>`. Do not take the principal id the
   recorder reports as confirmation; it comes from the recorder itself.

The record covers only what went through the recorder: model calls through its proxy and the tool
calls this plugin's hook posted. Records the hook marks self-reported are Claude Code's own account
of each tool call.
