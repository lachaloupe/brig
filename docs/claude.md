# Claude Code

`brig run claude` runs Claude Code in a sandbox, in the current directory, with credentials that only brig has.

```sh
brig run claude                            # log in as usual, with /login, the first time
brig run claude -p 'what is in here?'
ANTHROPIC_API_KEY=... brig run claude-key  # with a key
```

- The first run [installs](sandboxes.md#profiles) the profile, [claude](../profiles/claude.yaml) or [claude-key](../profiles/claude-key.yaml), and builds its image from its recipe, [images/claude](../images/claude/Dockerfile).
  Add the tools you want Claude Code to have to brig's copy, in `~/.config/brig/images/claude`: the next run builds it again.
- The recipe has Claude Code's version, as it doesn't update itself in the sandbox.
- With `claude`, brig keeps the [OAuth tokens](network.md#oauth-tokens) of the login in `~/.local/state/brig/claude/vault.json`, and the sandbox has only stand-ins, which brig replaces in the requests to Anthropic.
  Claude Code's home, `~/.local/state/brig/claude/home`, keeps its settings, sessions and stand-ins for the next sandbox.
- With `claude-key`, the sandbox has a placeholder, which brig replaces with `$ANTHROPIC_API_KEY` in the requests to `api.anthropic.com`.
- Either way, what runs in the sandbox can use the API while it runs, through brig, and can't take the credentials elsewhere.
  During a login, though, the sandbox has its code and its verifier, which it could trade for tokens of its own: where that matters, log in with `--default deny --allow-http '* https://platform.claude.com/**' --allow-http '* https://api.anthropic.com/**'`.
