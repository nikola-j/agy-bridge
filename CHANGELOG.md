# Changelog

## 0.1.0 (2026-11-30)

- An MCP stdio server that runs `agy acp` sessions as background workers:
  `agy_start`, `agy_send`, `agy_status`, `agy_result`, `agy_decide`,
  `agy_cancel`, `agy_images`.
- Every permission request agy sends is answered by a policy file: allow,
  deny, or escalate to the calling agent. Command lines are split and
  normalised, so a denied command stays denied inside `bash -c`, `$( )`,
  wrappers, quoting tricks and `git -C`.
- One config file holds the policy, the worktree command and the brief
  templates; `--config` and `--repo` (or `$AGY_BRIDGE_CONFIG`,
  `$AGY_BRIDGE_REPO`) choose them. The default config works in any git
  repository; `examples/python-project/` is a full project config.
- Worker sessions get a `git worktree` of their own; concept sessions make
  images and notes only.
- Standard library only, Python 3.10+; a bundled TOML reader stands in when
  neither `tomllib` nor `tomli` is there.
