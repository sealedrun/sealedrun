# Claude Code

The `sealedrun` plugin for Claude Code records every tool call Claude Code makes (Bash, Edit,
Read, WebFetch, MCP tools, ...) in your own SealedRun recorder, and the recorder's LLM proxy
records every model call. Both land in one signed, hash-chained run that you export as a bundle
and anyone verifies offline.

## Install

1. Start a recorder (it holds the signing keys; the plugin holds none):

   ```bash
   docker run -d --name sealedrun -p 127.0.0.1:8080:8080 \
     -e SEALEDRUN_API_TOKEN=change-me ghcr.io/sealedrun/sealedrun:0.10.1
   ```

2. Install the plugin from the SealedRun marketplace:

   ```bash
   claude plugin marketplace add sealedrun/sealedrun
   claude plugin install sealedrun@sealedrun
   ```

   Then run `/plugin configure sealedrun@sealedrun` in Claude Code and set:

   | Option             | Default                 | What                                                          |
   | ------------------ | ----------------------- | ------------------------------------------------------------- |
   | Recorder URL       | `http://127.0.0.1:8080` | Where tool calls are posted (`<url>/api/steps`)               |
   | Recorder API token | empty                   | The recorder's `SEALEDRUN_API_TOKEN`; kept in the OS keychain |
   | Run label          | `claude-code`           | The run the calls join (`X-SealedRun-Run`)                    |

3. Send model calls through the recorder. A plugin cannot set this for Claude Code, so add it to
   `~/.claude/settings.json` (same token and run label as above):

   ```json
   {
     "env": {
       "ANTHROPIC_BASE_URL": "http://127.0.0.1:8080",
       "ANTHROPIC_CUSTOM_HEADERS": "X-SealedRun-Token: change-me\nX-SealedRun-Run: claude-code"
     }
   }
   ```

   On a Pro or Max login, mark the recorder's Anthropic upstream `client_auth: passthrough` (see
   the README, "Record live traffic and export it"), so your login reaches Anthropic and the
   recorder token stays behind the proxy. Without this step the plugin still records tool calls,
   but not the model calls.

## Export and verify

Run `/sealedrun:export` (optionally with a run label). Claude exports the latest run with that
label to the current folder and verifies it offline with `python -m sealedrun --report`. The
export needs the recorder token in the environment Claude Code was started from:

```bash
SEALEDRUN_API_TOKEN=change-me claude
```

Commands Claude runs do not see the plugin's options, and a plugin must not read credentials from
the environment for its hooks, so the token is set in both places. The report confirms the signer
only when you pass the principal id you got from the signer, not the one the recorder reports:
`python -m sealedrun --report <bundle> <principal_id>`.

## What the plugin sends, and where

Everything goes to the recorder URL you configured, nowhere else.

- After every tool call (`PostToolUse`, `PostToolUseFailure`): one `POST <url>/api/steps` with
  the tool name, the tool input, the tool result or error text, and the Claude Code session id,
  tool use id and duration. The working directory and the transcript are not sent. A call larger
  than the recorder accepts is sent again without input and result.
- At session start (`SessionStart`): nothing is sent. The recorder URL and run label are written
  to the plugin's data folder (`~/.claude/plugins/data/...`) for the export command; the token is
  not written.
- `/sealedrun:export`: reads the run list, exports one run and reads the recorder's identity.

Model calls reach the recorder only through the `env` setting of step 3, which you add yourself.

## What it proves and what it does not

- A tool call record is Claude Code's own account of that call: the recorder marks it
  `self_reported` and signs it, so it cannot be changed afterwards unseen, but the recorder did not
  watch the call happen. Model calls through the proxy are what the recorder saw itself.
- Only calls that went through the hook or the proxy are recorded. Turning the plugin off, a hook
  that fails (the recorder is down, the token is wrong) or a model call outside the proxy leaves
  no record. The hook never blocks Claude Code: a failure shows as a hook error and the work goes
  on.
- See [TRUST.md](../TRUST.md) for the deployment the evidence depends on.

Requirements: Claude Code 2.1.281 or later, `python3` 3.9 or later on the PATH (the hooks use the
standard library only), and for `/sealedrun:export` either the `sealedrun` package or `uvx`.
