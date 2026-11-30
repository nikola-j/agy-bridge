# Python project example

An example `agy-bridge` configuration for a typical Python repository:

- `agy_policy.toml`: allows `pytest`, `python -m pytest`, `ruff`, and
  `pip install -e .` inside the session's worktree, along with repository
  reads, worktree edits/commits, and read-only shell commands; escalates
  network access, installing external packages, and arbitrary scripts; denies
  pushes, `gh`/`glab` mutations, writes outside the worktree, and reads of
  credentials or secrets.
- `brief_worker.md`, `brief_concept.md`: worker and concept brief templates.
- `test_python_project_example.py`: policy and fake-agent tests for this
  config.

Register it from your Python repository's checkout:

```sh
claude mcp add agy --scope local -- python3 /path/to/agy_bridge.py \
    --config /path/to/examples/python-project/agy_policy.toml --repo .
```

Check a command against the policy before using it:

```sh
python3 /path/to/agy_bridge.py check 'pytest -q && git push' \
    --config /path/to/examples/python-project/agy_policy.toml --repo .
```

Run the example's tests from the `agy-bridge` root:

```sh
python3 -m pytest examples/python-project
```
