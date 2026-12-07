# SealedRun plugin for Claude Code

Records every Claude Code tool call as a signed, hash-chained record in your own SealedRun
recorder, next to the model calls its LLM proxy sees, and exports the run as a bundle anyone can
verify offline (`/sealedrun:export`).

## Install

Start a recorder (it holds the signing keys; the plugin holds none), then install the plugin:

```bash
docker run -d --name sealedrun -p 127.0.0.1:8080:8080 \
  -e SEALEDRUN_API_TOKEN=change-me ghcr.io/sealedrun/sealedrun:0.10.1
claude plugin install sealedrun --marketplace sealedrun/sealedrun
```

The one-line install needs Claude Code 2.1.292 or later. On older versions run
`claude plugin marketplace add sealedrun/sealedrun` and then
`claude plugin install sealedrun@sealedrun`.

Then run `/plugin configure sealedrun@sealedrun` in Claude Code and set the recorder URL, the
recorder token and a run label. Recording model calls as well takes one more setting; see
[docs/claude-code.md](https://github.com/sealedrun/sealedrun/blob/main/docs/claude-code.md).

The plugin works where hooks load: Claude Code and Cowork. Chat on claude.ai ignores hooks, so
nothing is recorded there.

## Examples

1. Record a working session. Nothing to type: work as usual and each tool call is recorded.

   ```text
   Run the tests in this repo and fix the first failure.
   ```

   Every Bash, Read and Edit call of that task lands in the run `claude-code` (or the run label
   you configured), signed by the recorder.

2. Export the record and verify it offline. Start Claude Code with the recorder token in the
   environment (`SEALEDRUN_API_TOKEN=change-me claude`), then:

   ```text
   /sealedrun:export
   ```

   Claude writes `sealedrun-<label>-<run id>.zip` to the current folder, verifies it with
   `python -m sealedrun --report` and tells you the result, the number of records, the anchors
   and the SHA-256 of the archive.

3. Keep one task in its own run. Set the run label to `release-audit` in
   `/plugin configure sealedrun@sealedrun`, do the work, then:

   ```text
   /sealedrun:export release-audit
   ```

4. Ask in plain words. The export skill also starts from a request such as:

   ```text
   Give me the signed record of what you did in this session.
   ```

To confirm who signed a bundle, pass the principal id you got from the signer, not the one the
recorder reports: `python -m sealedrun --report <bundle> <principal_id>`.

## What the plugin sends

The plugin holds no key and sends data only to the recorder URL you configure: after each tool
call, the tool name, input, result or error, session id, tool use id and duration go to
`<recorder>/api/steps`. The working directory and the transcript are not sent. Nothing goes to
SealedRun or any other third party.

The hooks run two Python scripts from this folder (`scripts/save_config.py` at session start,
`scripts/record_tool.py` after each tool call), and `/sealedrun:export` runs
`scripts/export_run.py`. They use the Python standard library only and fetch nothing.

A tool call record is Claude Code's own account of that call. Only calls that went through the
hook or the recorder's proxy are recorded.

## Troubleshooting

| What you see                                       | Cause and fix                                                                                                                        |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| Hook error `recorder unreachable at ...`           | The recorder is not running or the Recorder URL is wrong. Check `curl http://127.0.0.1:8080/api/health`.                             |
| Hook error `recorder answered 401`                 | The Recorder API token in `/plugin configure sealedrun@sealedrun` does not match the recorder's `SEALEDRUN_API_TOKEN`.               |
| Hook error `recorder answered 403`                 | The recorder runs without `SEALEDRUN_API_TOKEN`. It accepts tool calls only with a token: set one on the recorder and in the plugin. |
| `/sealedrun:export` says the recorder answered 401 | Claude Code was started without the token. Start it as `SEALEDRUN_API_TOKEN=<token> claude`.                                         |
| `/sealedrun:export` finds no run                   | No tool call was recorded under that run label yet, or the label differs from the configured one.                                    |
| The run has tool calls but no model calls          | Model calls go through the recorder's proxy only after the `env` setting in docs/claude-code.md, step 3.                             |
| A hook error says `python3` was not found          | The hooks need `python3` 3.9 or later on the PATH.                                                                                   |
| Nothing is recorded in claude.ai chat              | Chat does not load hooks. Use Claude Code or Cowork.                                                                                 |

A failed hook never blocks Claude Code: the error is shown and the work goes on, without a record
for that call.

Setup in full, the complete list of what is sent, and what the record does and does not prove:
[docs/claude-code.md](https://github.com/sealedrun/sealedrun/blob/main/docs/claude-code.md).

License: Apache-2.0.
