# agy-bridge

An [MCP](https://modelcontextprotocol.io) stdio server that lets one coding
agent (Claude Code, or any MCP client) run Google Antigravity CLI sessions as
background workers. It drives `agy acp`, Antigravity's Agent Client Protocol
server, and answers every permission request a session sends from a policy
file: **allow**, **deny**, or **escalate** to the calling agent, which
decides with `agy_decide`.

A worker gets a git worktree of its own, a brief prepended to its task, and a
policy that by default lets it read the repository, edit and commit in its
worktree and run read-only commands, escalates tests, builds and the network,
and denies pushes, gh/glab mutations, writes outside its worktree and reads of
credentials.

One file, `agy_bridge.py`, standard library only.

## Requirements

- Python 3.10 or newer. Nothing to install: `tomllib` (3.11+) or `tomli` read
  the config when present, and a bundled reader stands in otherwise.
- Antigravity's CLI installed as `agy` on `PATH`, and signed in (run `agy`
  once interactively). `agy models` lists the model ids a session can take.
- git, for worktrees.

## Install

```sh
git clone https://github.com/<owner>/agy-bridge.git ~/.local/share/agy-bridge
```

Register it with Claude Code, for one project (run in that project; the
server starts in the project directory and serves its git repository):

```sh
claude mcp add agy --scope local -- python3 ~/.local/share/agy-bridge/agy_bridge.py
```

or for every project you open (the repository is still the one Claude Code
was started in):

```sh
claude mcp add agy --scope user -- python3 ~/.local/share/agy-bridge/agy_bridge.py
```

`claude mcp list` should show `agy` connected; its tools appear as
`mcp__agy__*`. With a config of your own:

```sh
claude mcp add agy --scope local -- python3 ~/.local/share/agy-bridge/agy_bridge.py \
    --config ~/my-project-agy.toml --repo ~/src/my-project
```

| option | environment | default |
|---|---|---|
| `--config FILE` (or `--policy`) | `AGY_BRIDGE_CONFIG` | `default_policy.toml` beside the bridge |
| `--repo DIR` | `AGY_BRIDGE_REPO` | the git repository holding the current directory (a worktree resolves to its main checkout) |

Started outside a git repository, the bridge still serves, and `agy_start`
says why it cannot start a session.

## The tools

| tool | what it does |
|---|---|
| `agy_start(task, worktree, model?, kind?)` | starts a session in the background and returns its id |
| `agy_send(id, message)` | queues a follow-up turn, sent when the current turn ends |
| `agy_status(id?, last?)` | the state, the last steps compactly, the pending permission requests; with no id, every session |
| `agy_result(id)` | the final message of the latest finished turn and its stop reason |
| `agy_decide(id, request_id, decision, note?)` | answers an escalated request with `allow` or `deny`; the note reaches the agent with the next turn |
| `agy_cancel(id)` | cancels the turn and stops the agent; the worktree stays |
| `agy_images(id)` | the images the session made |

A session's states are `starting`, `creating worktree`, `running`, `waiting`
(a request is escalated), `idle` (the turn ended), `cancelled`, `exited` and
`failed`. A typical loop: `agy_start`, then run the `watch` command line it
returns in the background; when the watch exits, `agy_status` shows a
pending request to answer with `agy_decide`, or the turn ended and
`agy_result` has its answer; `agy_send` a follow-up or stop. `agy_send` and
`agy_decide` return a `watch` too: start it again after each.

**Why a watch.** A stdio MCP server can answer calls but cannot wake its
caller, so a request escalated while the caller is busy elsewhere would wait
unseen. `agy_bridge.py watch ID` blocks until the session needs its caller
(`waiting`, `idle`, `exited`, `failed` or `cancelled`), prints why and exits;
a client that notifies on a background command's exit, such as Claude Code,
gets that exit as its notification. It reads `state.json` in the session's
log folder, which the bridge rewrites on every state change.

**`kind="worker"`** (the default) works in `<worktree dir>/<worktree>`,
created with the config's `[worktree] create` command when it does not exist
(by default `git worktree add -b agy/<name>`). `worktree` is a name, or the
path of an existing worktree under the worktree directory. The brief from
the config's `[brief] worker` template is prepended to the task.

**`kind="concept"`** is for image generation and notes: no worktree, no
commands, no writes to the repository. It reads the repository for context,
makes images with agy's image generator, and writes notes only into its log
folder. `agy_images` returns the images, copied out of agy's conversation
folder.

`model` is any id `agy models` lists; the default is the config's
`default_model`, else agy's own.

After a turn that ended on a denial, the bridge itself sends a follow-up
naming what was denied and why (at most `auto_continue` times), because agy
ends its turn on a denied tool call.

## The config

`default_policy.toml` is the default and the reference; copy it to start
your own. `examples/python-project/` is a full project config for a typical
Python repository: `pytest`, `python -m pytest`, `ruff` and `pip install -e .`
allowed in the worktree, network escalated, pushes and secrets denied, with
project briefs and tests.

```toml
[agy]
argv = ["agy", "acp", "--cli_dir_name", "agy-bridge"]
settings_dir = "~/.gemini/antigravity-cli/agy-bridge"  # gets the `ask` rules
ask = ["command(*)", "write_file(*)", "read_file(*)", ...]
brain_dir = "~/.gemini/antigravity-cli/brain"           # where agy puts images
default_model = ""                                       # "": agy's default
log_root = "~/.cache/agy-bridge"
auto_continue = 3

[worktree]
dir = ".agy-worktrees"          # relative: under the repository
create = ["git", "worktree", "add", "-b", "agy/{name}", "{path}"]
                                # {name} {path} {repo} {python} are replaced

[brief]
worker = "briefs/worker.md"     # relative: beside the config, else the bridge
concept = "briefs/concept.md"   # {{task}} {{repo}} {{worktree}} {{branch}}
                                # {{notes}} are replaced
```

A worktree directory inside the repository is added to `.git/info/exclude`
unless git already ignores it.

### How a request is decided

A permission request is a tool call with an ACP `kind`.

- `[tools] allow`: tool names allowed whatever their kind
  (`generate_image`).
- **reads** (`read_kinds`): denied for `[paths] deny_read`, allowed inside the
  repository and its worktree directory, escalated elsewhere.
- **edits, deletes, moves** (`write_kinds`): allowed inside the session's
  write root (its worktree; a concept session's notes folder), never into a
  `deny_write_parts` component such as `.git`, denied anywhere else.
- **commands** (`exec_kinds`): the command line is split into simple commands
  on `;`, `&&`, `||`, `|`, `&`, parentheses and newlines. Each is normalised:
  `VAR=` assignments, wrappers (`env`, `timeout`, `nice`, ...), `flock`,
  `xargs`, `bash -c '...'` and `eval` are peeled off (their inner line
  analysed in turn), a path to a program inside the repository becomes its
  repository-relative name, `python script.py` becomes `script.py`, and
  git's global options (`-C`, `-c`, `--git-dir`) are read. Then the first
  `[[rule]]` whose `argv` matches wins; no match escalates. The line's answer
  is the strictest of its commands: deny over escalate over allow.

Whatever the matcher cannot see through never yields allow: backticks,
`$( )`, subshells, heredocs, loops and conditionals, a command named by a
variable, `GIT_*`/`PATH`/`LD_*` assignments, a cwd it cannot resolve.

A rule:

```toml
[[rule]]
argv = ["git", ["add", "commit"]]   # a prefix of the normalised argv; each
                                    # element a glob or a list of globs;
                                    # "@read_only" is [shell] read_only
any = ["-A", "--all"]               # optional: some later argument matches
action = "deny"                     # allow | deny | escalate
why = "stage by pathspec"           # told to the agent and the caller
check = "git_here"                  # optional, for allow: can only tighten
```

| check | an allowed command must also |
|---|---|
| `write_args` | name only paths inside the write root (a `sed` script excepted) |
| `read_args` | name no denied path; a path outside the repository escalates |
| `script_reads` | be a `sed`/`awk` program that neither writes nor runs commands, reading as `read_args` |
| `git_here` | run git in the session's worktree |
| `make_here` | run make (`-C` included) in the session's worktree |
| `api_get` | be a `gh`/`glab api` GET, without `-f`/`-F`/`--input` |
| `lock` | run as `flock <rule's lock file> ...` (`lock = "~/.cache/x.lock"`) |

To let a project's tests and builds run, add rules such as:

```toml
[[rule]]
argv = ["python", "-m", "pytest"]
action = "allow"
[[rule]]
argv = ["make"]
any = ["install", "deploy", "release*"]
action = "deny"
why = "installing and publishing are the caller's"
[[rule]]
argv = ["make"]
action = "allow"
check = "make_here"
```

Ask the policy what it answers before relying on it:

```sh
python3 agy_bridge.py check 'make test && git push' --config my.toml --repo .
# deny: agents never push: the main session lands work
```

## Security model, and its limits

The bridge is a **policy layer over agy's ACP permission requests, not a
sandbox**. It decides only what agy asks about.

- agy runs with `--cli_dir_name agy-bridge`, a CLI directory of its own,
  whose `settings.json` the bridge writes with `ask` rules for every command,
  file write, out-of-workspace read, URL and MCP call. Your own agy
  allow-list therefore does not answer for the policy. A newer agy that
  changes how these rules or that flag work changes what reaches the policy.
- agy reads files inside the session's working directory (the worktree)
  without asking, and writes its system temporary directory without asking;
  neither reaches the policy.
- A command that is allowed runs with your user's full rights. An allowed
  `make` or test runner executes whatever the repository's code says, and
  the worktree's code is the agent's to edit: allowing a build or test
  command lets the agent run arbitrary code. That is why the default
  escalates them.
- Command-line analysis is conservative but not a shell: it denies or
  escalates what it cannot read, and the test suite holds the smuggling
  cases it knows (quoting, wrappers, `bash -c`, `$( )`, `git -C`, `cd`, env
  assignments, symlinks). A rule set is only as tight as its `allow` rules.
- `deny_read` is matched on the resolved path and on the file name; it is a
  guard against accidents and casual exfiltration, not against a process
  that is already allowed to run code.
- Network access is escalated as far as agy asks (`read_url`, `curl`), but
  allowed code can reach the network.
- Sub-agent tool calls reach the policy like the session's own; invoking a
  sub-agent asks nothing.

Run it on a machine and account where an escaped worker costs what you can
afford, the same as any agent with a shell.

## Logs and images

Each session keeps `<log_root>/<id>/`: `brief.md` (the first prompt),
`acp.jsonl` (every protocol line), `decisions.jsonl` (every decision, the
policy's and the caller's), `events.jsonl`, `result.md`, `meta.json`,
`state.json` (the state and the pending request ids, for `watch`),
`agy.stderr`, `worktree.log` when it made the worktree, `notes/` for a
concept session, and `images/`.

## Known limits

- Sessions live as long as the bridge process, which the MCP client runs for
  its session: a new client session starts with none, and a running agy is
  stopped with it.
- `agy_send` queues; it does not interrupt a running turn. `agy_cancel` ends
  the session.
- The bridge does not merge, push or remove worktrees: landing the work is
  the caller's.
- Linux and macOS; Windows is untested.
- The ACP fields it reads (`rawInput` keys such as `CommandLine`, `Cwd`,
  `locations`) are what agy sends today. A request it cannot read escalates.

## Tests

```sh
python3 -m pip install pytest
python3 -m pytest -q
```

They need neither agy (a fake ACP agent stands in) nor network access.

## License

MIT, see [LICENSE](LICENSE).
