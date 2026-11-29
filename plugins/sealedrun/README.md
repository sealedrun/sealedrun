# SealedRun plugin for Claude Code

Records every Claude Code tool call as a signed, hash-chained record in your own SealedRun
recorder, next to the model calls its LLM proxy sees, and exports the run as a bundle anyone can
verify offline (`/sealedrun:export`).

The plugin holds no key and sends data only to the recorder URL you configure: after each tool
call, the tool name, input, result or error, session id, tool use id and duration go to
`<recorder>/api/steps`. The working directory and the transcript are not sent. Nothing goes to
SealedRun or any other third party.

Setup, the full list of what is sent, and what the record does and does not prove:
[docs/claude-code.md](https://github.com/sealedrun/sealedrun/blob/main/docs/claude-code.md).

License: Apache-2.0.
