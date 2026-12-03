#!/usr/bin/env python3
# Map (grep -n a name to jump there):
#   load_toml / _MiniToml     the config file, read with tomllib, tomli or the
#                             bundled reader
#   Config                    the config file: [agy], [worktree], [brief],
#                             [boards], the policy tables
#   repo_root                 the main checkout of the repository served
#   -- the policy             what a permission request is answered
#   Policy.decide             a tool call: its kind, its paths, its command line
#   Policy.command            a command line: split, normalised, matched
#   Policy._match             the first [[rule]] that matches, and its check
#   AcpError                  the agent answered an error or exited
#   -- the agent              JSON-RPC over agy's stdin/stdout
#   Acp                       one agent process and its reader thread
#   -- a session              one agy conversation in the background
#   Session                   its state, steps, pending requests and logs
#   Session.run               worktree, settings, initialize, session/new, turns
#   Session._on_request       a permission request through the policy
#   Session._follow_up        the turn sent after one that ended on a denial
#   -- the MCP server         the tools the main session calls
#   Bridge                    the sessions and the tool calls
#   serve                     MCP over stdin/stdout
"""An MCP stdio server that runs Google Antigravity CLI sessions (`agy acp`,
the Agent Client Protocol) as background workers under a permission policy.

    agy_bridge.py [--config FILE] [--repo DIR]      serve MCP on stdin/stdout
    agy_bridge.py check 'CMD' [--config FILE] [--repo DIR] [--boards a,b]
                                                    what the policy answers to
                                                    a command line run in a
                                                    session's worktree

The config defaults to default_policy.toml beside this file ($AGY_BRIDGE_CONFIG
overrides it); the repository defaults to the git checkout holding the current
directory ($AGY_BRIDGE_REPO overrides it). README.md is the guide.
"""

import argparse
import fnmatch
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

__version__ = "0.2.0"

HERE = Path(__file__).resolve().parent
DEFAULT_CONFIG = HERE / "default_policy.toml"
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
MCP_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")


# -- the config file ----------------------------------------------------------

def load_toml(path):
    text = Path(path).read_text()
    try:
        import tomllib
        return tomllib.loads(text)
    except ImportError:
        pass
    try:
        import tomli
        return tomli.loads(text)
    except ImportError:
        return _MiniToml(text).parse()


class _MiniToml:
    """The TOML a config file uses, for a Python without tomllib or tomli:
    tables, arrays of tables, bare or quoted (dotted) keys, basic and literal
    strings (multi-line too), integers, floats, booleans, arrays and inline
    tables. Dates are not read."""

    _ESC = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r",
            '"': '"', "\\": "\\"}

    def __init__(self, text):
        self.s, self.i = text, 0

    def err(self, what):
        line = self.s.count("\n", 0, self.i) + 1
        return ValueError("TOML line %d: %s" % (line, what))

    def parse(self):
        root = cur = {}
        while True:
            self.skip(newlines=True)
            if self.i >= len(self.s):
                return root
            if self.s.startswith("[[", self.i):
                self.i += 2
                keys = self.keys("]]")
                parent = self.walk(root, keys[:-1])
                arr = parent.setdefault(keys[-1], [])
                if not isinstance(arr, list):
                    raise self.err("%s is not an array of tables" % keys[-1])
                cur = {}
                arr.append(cur)
            elif self.s[self.i] == "[":
                self.i += 1
                cur = self.walk(root, self.keys("]"))
            else:
                keys = self.keys("=")
                self.skip()
                tbl = self.walk(cur, keys[:-1])
                if keys[-1] in tbl:
                    raise self.err("%s is defined twice" % keys[-1])
                tbl[keys[-1]] = self.value()
            self.skip()
            if self.i < len(self.s) and self.s[self.i] != "\n":
                raise self.err("unexpected %r" % self.s[self.i])

    def walk(self, tbl, keys):
        for k in keys:
            tbl = tbl.setdefault(k, {})
            if isinstance(tbl, list):
                tbl = tbl[-1]
            if not isinstance(tbl, dict):
                raise self.err("%s is not a table" % k)
        return tbl

    def skip(self, newlines=False):
        ws = " \t\r\n" if newlines else " \t\r"
        while self.i < len(self.s):
            c = self.s[self.i]
            if c in ws:
                self.i += 1
            elif c == "#":
                while self.i < len(self.s) and self.s[self.i] != "\n":
                    self.i += 1
            else:
                return

    def keys(self, end):
        keys = []
        while True:
            self.skip()
            c = self.s[self.i:self.i + 1]
            if c in ('"', "'"):
                keys.append(self.string())
            else:
                m = re.compile(r"[A-Za-z0-9_-]+").match(self.s, self.i)
                if not m:
                    raise self.err("a key expected")
                keys.append(m.group())
                self.i = m.end()
            self.skip()
            if self.s.startswith(end, self.i):
                self.i += len(end)
                return keys
            if self.s[self.i:self.i + 1] != ".":
                raise self.err("%r expected" % end)
            self.i += 1

    def string(self):
        q = self.s[self.i]
        multi = self.s.startswith(q * 3, self.i)
        self.i += 3 if multi else 1
        if multi and self.s.startswith("\n", self.i):
            self.i += 1
        out = []
        while True:
            if self.i >= len(self.s):
                raise self.err("an unterminated string")
            if self.s.startswith(q * 3 if multi else q, self.i):
                self.i += 3 if multi else 1
                return "".join(out)
            c = self.s[self.i]
            if c == "\n" and not multi:
                raise self.err("a newline in a string")
            if c == "\\" and q == '"':
                e = self.s[self.i + 1:self.i + 2]
                if e in self._ESC:
                    out.append(self._ESC[e])
                    self.i += 2
                elif e in ("u", "U"):
                    n = 4 if e == "u" else 8
                    out.append(chr(int(self.s[self.i + 2:self.i + 2 + n], 16)))
                    self.i += 2 + n
                elif multi and e in (" ", "\t", "\r", "\n"):
                    self.i += 1
                    while self.s[self.i] in " \t\r\n":
                        self.i += 1
                else:
                    raise self.err("an unknown escape \\%s" % e)
                continue
            out.append(c)
            self.i += 1

    def value(self):
        c = self.s[self.i:self.i + 1]
        if c in ('"', "'"):
            return self.string()
        if c == "[":
            self.i += 1
            arr = []
            while True:
                self.skip(newlines=True)
                if self.s[self.i:self.i + 1] == "]":
                    self.i += 1
                    return arr
                arr.append(self.value())
                self.skip(newlines=True)
                if self.s[self.i:self.i + 1] == ",":
                    self.i += 1
                elif self.s[self.i:self.i + 1] != "]":
                    raise self.err("',' or ']' expected")
        if c == "{":
            self.i += 1
            tbl = {}
            self.skip()
            if self.s[self.i:self.i + 1] == "}":
                self.i += 1
                return tbl
            while True:
                keys = self.keys("=")
                self.skip()
                self.walk(tbl, keys[:-1])[keys[-1]] = self.value()
                self.skip()
                if self.s[self.i:self.i + 1] == "}":
                    self.i += 1
                    return tbl
                if self.s[self.i:self.i + 1] != ",":
                    raise self.err("',' or '}' expected")
                self.i += 1
        for word, val in (("true", True), ("false", False)):
            if self.s.startswith(word, self.i):
                self.i += len(word)
                return val
        m = re.compile(r"[+-]?[0-9][0-9_]*(\.[0-9_]+)?([eE][+-]?[0-9]+)?"
                       ).match(self.s, self.i)
        if not m:
            raise self.err("a value expected")
        self.i = m.end()
        num = m.group().replace("_", "")
        return float(num) if m.group(1) or m.group(2) else int(num)


DEFAULTS = {
    "agy": {
        "argv": ["agy", "acp", "--cli_dir_name", "agy-bridge"],
        "settings_dir": "~/.gemini/antigravity-cli/agy-bridge",
        "ask": ["command(*)", "write_file(*)", "read_file(*)", "read_url(*)",
                "execute_url(*)", "mcp(*)", "unsandboxed(*)"],
        "brain_dir": "~/.gemini/antigravity-cli/brain",
        "default_model": "",
        "log_root": "~/.cache/agy-bridge",
        "auto_continue": 3,
    },
    "worktree": {
        "dir": ".agy-worktrees",
        "create": ["git", "worktree", "add", "-b", "agy/{name}", "{path}"],
    },
    "brief": {"worker": "briefs/worker.md", "concept": "briefs/concept.md"},
    "boards": {},
}


class Config:
    """A config file: the policy tables (`tools`, `paths`, `shell`, `rule`)
    and the bridge's own (`agy`, `worktree`, `brief`, `boards`), each key
    defaulting to DEFAULTS. Relative brief paths are read beside the file
    that names them, falling back to the bridge's own briefs."""

    def __init__(self, path=None, data=None):
        self.path = Path(path or os.environ.get("AGY_BRIDGE_CONFIG")
                         or DEFAULT_CONFIG).expanduser().resolve()
        self.data = data if data is not None else load_toml(self.path)
        for section, keys in DEFAULTS.items():
            got = self.data.setdefault(section, {})
            for k, v in keys.items():
                got.setdefault(k, v)
        for section in ("tools", "paths", "shell", "rule"):
            if section not in self.data:
                raise ValueError("%s: no [%s]" % (self.path, section))
        for r in self.data["rule"]:
            if r.get("action") not in (ALLOW, DENY, ESCALATE):
                raise ValueError("%s: a rule's action is allow, deny or "
                                 "escalate (%r)" % (self.path, r))
            if "check" in r and r["check"] not in CHECKS:
                raise ValueError("%s: no check %s (checks: %s)" % (
                    self.path, r["check"], ", ".join(sorted(CHECKS))))
            if r.get("check") == "lock" and not r.get("lock"):
                raise ValueError("%s: a `lock` check names its `lock` file "
                                 "(%r)" % (self.path, r))
        self.agy = self.data["agy"]

    def brief(self, kind):
        name = self.data["brief"][kind]
        p = Path(os.path.expanduser(name))
        if not p.is_absolute():
            p = self.path.parent / name
            if not p.exists():
                p = HERE / name
        return p.read_text()

    def worktree_root(self, repo):
        d = Path(os.path.expanduser(self.data["worktree"]["dir"]))
        return d if d.is_absolute() else Path(repo) / d

    def board_ids(self, repo):
        """The board ids the config knows: `ids`, and the first group of
        `id_regex` in each file matching `glob` under the repository."""
        b = self.data["boards"]
        ids = set(b.get("ids", []))
        if b.get("glob") and repo:
            rx = re.compile(b.get("id_regex", r"(.+)"), re.M)
            for f in Path(repo).glob(b["glob"]):
                m = rx.search(f.read_text(errors="replace"))
                if m:
                    ids.add(m.group(1))
        return ids


def fill(template, **values):
    """`{{name}}` in a brief template replaced by its value."""
    return re.sub(r"\{\{\s*(\w+)\s*\}\}",
                  lambda m: str(values.get(m.group(1), m.group(0))), template)


def repo_root(start=None):
    """The main checkout of the git repository holding `start` (a worktree
    resolves to its main checkout): --repo, else $AGY_BRIDGE_REPO, else the
    current directory."""
    start = start or os.environ.get("AGY_BRIDGE_REPO") or os.getcwd()
    out = subprocess.run(
        ["git", "-C", os.path.expanduser(str(start)), "rev-parse",
         "--path-format=absolute", "--git-common-dir"],
        capture_output=True, text=True)
    if out.returncode:
        raise ValueError("no git repository at %s" % start)
    return Path(out.stdout.strip()).parent


def _real(p):
    return os.path.realpath(os.path.expanduser(str(p)))


def _inside(path, base):
    p, b = _real(path), _real(base)
    return p == b or p.startswith(b.rstrip(os.sep) + os.sep)


# -- the policy ---------------------------------------------------------------

ALLOW, ESCALATE, DENY = "allow", "escalate", "deny"
_RANK = {ALLOW: 0, ESCALATE: 1, DENY: 2}
_PUNCT = set(";&|()<>")
_DEV_OK = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"}
_PY = re.compile(r"^python(\d+(\.\d+)*)?$")


class _State:
    def __init__(self, cwd):
        self.cwd = cwd          # None once a cd went somewhere unknowable


class Policy:
    """Answers a tool call with (allow|escalate|deny, why). One per session:
    `main` is the repository, `write_root` where it may write, `cwd` where
    its commands start; `read_roots` are read like the repository (the
    worktree directory when it lies outside it)."""

    def __init__(self, data, *, main, write_root, cwd, boards=(),
                 known_boards=(), kind="worker", read_roots=()):
        self.d = data
        self.main = str(main)
        self.write_root = str(write_root)
        self.cwd = str(cwd)
        self.read_roots = [self.main] + [str(r) for r in read_roots]
        self.boards = set(boards)
        self.known_boards = set(known_boards)
        self.kind = kind
        sh = data["shell"]
        self.read_only = set(sh["read_only"])
        self.keywords = set(sh["keywords"])

    def readable(self, p):
        return any(_inside(p, r) for r in self.read_roots)

    # a tool call --------------------------------------------------------------
    def decide(self, tc):
        name = tc.get("name") or ""
        kind = tc.get("kind") or "other"
        raw = tc.get("rawInput") or tc.get("args") or {}
        t = self.d["tools"]
        if name in t["allow"]:
            return ALLOW, "%s is allowed" % name
        if kind in t["exec_kinds"]:
            if self.kind == "concept":
                return DENY, "a concept session runs no commands"
            line = next((raw[k] for k in ("CommandLine", "command", "Command",
                                          "cmd") if isinstance(raw.get(k), str)),
                        None)
            if line is None:
                return ESCALATE, "a command with no command line"
            cwd = raw.get("Cwd") or raw.get("cwd") or self.cwd
            return self.command(line, cwd)
        paths = self._paths(tc, raw)
        if kind in t["write_kinds"]:
            if not paths:
                return ESCALATE, "an edit that names no path"
            for p in paths:
                if not self.writable(p):
                    return DENY, "writes only inside %s (not %s)" % (
                        self.write_root, p)
            return ALLOW, "write inside the write root"
        if kind in t["read_kinds"]:
            for p in paths:
                if self._read_denied(p):
                    return DENY, "%s is never read" % p
            if not paths:
                return (ALLOW, "search") if kind == "search" else (
                    ESCALATE, "a read that names no path")
            out = [p for p in paths if not self.readable(p)]
            if out:
                return ESCALATE, "reads outside the repository: %s" % out[0]
            return ALLOW, "read inside the repository"
        return ESCALATE, "no rule for a %s tool `%s`" % (kind, name)

    def _paths(self, tc, raw):
        found = [loc["path"] for loc in tc.get("locations") or []
                 if isinstance(loc, dict) and isinstance(loc.get("path"), str)]
        for k, v in raw.items():
            kl = k.lower()
            if isinstance(v, str) and v and (
                    kl.endswith(("path", "file", "dir", "directory"))
                    or kl in ("source", "destination", "target")):
                found.append(v)
        return [p if os.path.isabs(os.path.expanduser(p))
                else os.path.join(self.cwd, p) for p in dict.fromkeys(found)]

    def writable(self, p):
        if not _inside(p, self.write_root):
            return False
        rel = os.path.relpath(_real(p), _real(self.write_root))
        parts = set(Path(rel).parts)
        return not parts & set(self.d["paths"]["deny_write_parts"])

    def _read_denied(self, p):
        rp = _real(p)
        for pat in self.d["paths"]["deny_read"]:
            if "*" in pat:
                if fnmatch.fnmatchcase(rp, os.path.expanduser(pat)) or \
                        fnmatch.fnmatchcase(os.path.basename(rp),
                                            os.path.basename(pat)):
                    return True
            elif _inside(rp, pat):
                return True
        return False

    # a command line -----------------------------------------------------------
    def command(self, line, cwd=None, depth=0):
        """The strictest answer over every simple command in `line`."""
        if depth > 3:
            return ESCALATE, "commands nested too deep to read"
        results = []
        if "`" in line:
            results.append((ESCALATE, "backticks hide a command"))
            line = line.replace("`", " ; ")
        if "<<" in line.replace("<<<", ""):
            results.append((ESCALATE, "a heredoc hides its text"))
        try:
            # a backslash-newline continues the command, as in sh; any
            # other newline ends one
            segments = self._split(re.sub(r"\\\r?\n", " ", line)
                                   .replace("\n", " ; "))
        except ValueError as e:
            return ESCALATE, "cannot parse the command line (%s)" % e
        state = _State(cwd or self.cwd)
        for argv, redirs, opaque in segments:
            if opaque:
                results.append((ESCALATE, "a subshell or $( ) hides a command"))
            results.append(self._segment(argv, redirs, state, depth))
        if not results:
            return ALLOW, "an empty command"
        worst = max(results, key=lambda r: _RANK[r[0]])
        if worst[0] == ESCALATE:
            whys = list(dict.fromkeys(w for a, w in results if a == ESCALATE))
            return ESCALATE, "; ".join(whys)
        if worst[0] == ALLOW:
            return ALLOW, "; ".join(dict.fromkeys(w for _, w in results if w))
        return worst

    @staticmethod
    def _split(line):
        """[(argv, [(op, target)], opaque)] for each simple command."""
        lex = shlex.shlex(line, posix=True, punctuation_chars=";&|()<>")
        lex.whitespace_split = True
        lex.commenters = ""
        segs, argv, redirs, opaque = [], [], [], False
        toks = list(lex)
        i = 0
        while i < len(toks):
            tok = toks[i]
            if tok and set(tok) <= _PUNCT:
                if "(" in tok or ")" in tok:
                    opaque = True
                if "<" in tok or ">" in tok:
                    target = toks[i + 1] if i + 1 < len(toks) else ""
                    redirs.append((tok.strip("()"), target))
                    i += 2
                    continue
                if argv or redirs:
                    segs.append((argv, redirs, opaque))
                argv, redirs, opaque = [], [], "(" in tok or ")" in tok
                i += 1
                continue
            if tok.endswith("$") and i + 1 < len(toks) and toks[i + 1] == "(":
                tok = tok[:-1]           # `$(`: the substitution splits off
                if tok:
                    argv.append(tok)
                i += 1
                continue
            argv.append(tok)
            i += 1
        if argv or redirs:
            segs.append((argv, redirs, opaque))
        return segs

    def _resolve(self, p, cwd):
        if "$" in p or cwd is None:
            return None
        p = os.path.expanduser(p)
        return os.path.normpath(p if os.path.isabs(p) else os.path.join(cwd, p))

    def _segment(self, argv, redirs, state, depth):
        out = []
        for op, target in redirs:
            if ">" in op and not (op.endswith("&") and
                                  (target.isdigit() or target == "-")):
                if target in _DEV_OK:
                    continue
                path = self._resolve(target, state.cwd)
                if path is None:
                    out.append((ESCALATE, "a redirection to %s" % target))
                elif not self.writable(path):
                    out.append((DENY, "writes only inside %s (not %s)" % (
                        self.write_root, target)))
            elif op == "<":
                path = self._resolve(target, state.cwd)
                if path is None or not self.readable(path):
                    out.append((ESCALATE, "reads %s" % target))
        out.append(self._command(list(argv), state, depth))
        return max(out, key=lambda r: _RANK[r[0]])

    def _command(self, argv, state, depth):
        sh = self.d["shell"]
        escalate = []
        lock = None
        while argv:
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=", argv[0])
            if m:
                if any(fnmatch.fnmatchcase(m.group(1), g)
                       for g in sh["env_escalate"]):
                    escalate.append("sets %s" % m.group(1))
                argv.pop(0)
                continue
            prog = os.path.basename(argv[0])
            if argv[0] in self.keywords:
                escalate.append("a shell construct (%s)" % argv[0])
                argv.pop(0)
            elif prog in sh["wrappers"]:
                argv = self._unwrap(prog, argv[1:])
            elif prog == "flock":
                argv, lock = self._flock(argv[1:], state)
                if argv and argv[0] == "-c":
                    return self._worst(self.command(
                        " ".join(argv[1:]), state.cwd, depth + 1), escalate,
                        lock)
            elif prog in ("xargs", "parallel", "watch"):
                escalate.append("%s runs commands it builds" % prog)
                argv = self._skip_opts(argv[1:], ("-I", "-n", "-P", "-L",
                                                  "-d", "-E", "-s", "-n"))
            elif prog in sh["shells"]:
                rest = argv[1:]
                flags = [a for a in rest if a.startswith("-")]
                if any(f.startswith("-") and not f.startswith("--")
                       and "c" in f for f in flags):
                    ci = next(i for i, a in enumerate(rest)
                              if a.startswith("-") and not a.startswith("--")
                              and "c" in a)
                    inner = rest[ci + 1] if ci + 1 < len(rest) else ""
                    return self._worst(self.command(inner, state.cwd,
                                                    depth + 1), escalate, lock)
                rest = [a for a in rest if not a.startswith("-")]
                if not rest:
                    return ESCALATE, "a shell reading its commands from stdin"
                argv = rest
            elif prog == "eval":
                return self._worst(self.command(" ".join(argv[1:]), state.cwd,
                                                depth + 1), escalate, lock)
            else:
                break
        if not argv:
            return self._worst((ALLOW, ""), escalate, lock)
        if os.path.basename(argv[0]) in ("cd", "pushd", "popd"):
            self._cd(argv, state)
            return self._worst((ALLOW, ""), escalate, lock)
        norm, gitcwd, why = self._normalise(argv, state)
        if why:
            escalate.append(why)
        if any("$" in a for a in norm[:1]):
            return ESCALATE, "a command named by a variable"
        return self._worst(self._match(norm, state, gitcwd, lock), escalate,
                           lock)

    @staticmethod
    def _worst(result, escalate, lock):
        if result[0] == DENY or not escalate:
            return result
        return ESCALATE, "; ".join(escalate + ([result[1]] if
                                               result[0] == ESCALATE else []))

    @staticmethod
    def _skip_opts(args, with_value=()):
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in with_value else 1
        return args[i:]

    def _unwrap(self, prog, args):
        if prog == "env":
            while args and (args[0].startswith("-") or "=" in args[0]):
                if args[0] in ("-C", "--chdir") or args[0].startswith("--chdir"):
                    return ["$env-chdir"]
                if args[0] in ("-u", "--unset"):
                    args = args[2:]
                    continue
                if "=" in args[0] and not args[0].startswith("-"):
                    name = args[0].split("=", 1)[0]
                    if any(fnmatch.fnmatchcase(name, g)
                           for g in self.d["shell"]["env_escalate"]):
                        return ["$env-" + name]
                args = args[1:]
            return args
        if prog == "timeout":
            args = self._skip_opts(args, ("-s", "-k", "--signal",
                                          "--kill-after"))
            return args[1:]
        if prog == "nice":
            return self._skip_opts(args, ("-n", "--adjustment"))
        if prog == "ionice":
            return self._skip_opts(args, ("-c", "-n", "-p", "-t"))
        return self._skip_opts(args)

    def _flock(self, args, state):
        i = 0
        while i < len(args) and args[i].startswith("-") and args[i] != "-c":
            i += 2 if args[i] in ("-w", "--timeout", "-E",
                                  "--conflict-exit-code") else 1
        if i >= len(args):
            return [], None
        lock = self._resolve(args[i], state.cwd)
        return args[i + 1:], lock and _real(lock)

    def _cd(self, argv, state):
        if argv[0] == "popd" or len(argv) < 2 or argv[1] == "-":
            state.cwd = None if argv[0] == "popd" or len(argv) >= 2 else \
                os.path.expanduser("~")
            return
        state.cwd = self._resolve(argv[1], state.cwd)

    def _tree_rel(self, path):
        """`path` relative to the worktree or main checkout it lies in."""
        for base in [self.cwd, self.write_root] + self.read_roots:
            if _inside(path, base):
                return os.path.relpath(_real(path), _real(base))
        return None

    def _normalise(self, argv, state):
        """(argv with the program named canonically, git's cwd, why-escalate)."""
        tok = argv[0]
        name = os.path.basename(tok)
        if "/" in tok:
            path = self._resolve(tok, state.cwd)
            rel = path and self._tree_rel(path)
            if rel and not rel.startswith(".venv" + os.sep):
                name = rel
        if _PY.match(name):
            args = argv[1:]
            i = 0
            while i < len(args) and args[i].startswith("-"):
                if args[i] in ("-m", "-c"):
                    return ["python"] + args[i:], None, None
                if args[i] == "-":
                    return ["python", "-"], None, "python reading stdin"
                i += 2 if args[i] in ("-X", "-W") else 1
            if i >= len(args):
                return ["python"], None, None
            script = self._resolve(args[i], state.cwd)
            rel = script and self._tree_rel(script)
            return [rel or args[i]] + args[i + 1:], None, None
        if name in ("pytest", "py.test"):
            return [name] + argv[1:], None, None
        if name == "git":
            return self._git(argv[1:], state)
        return [name] + argv[1:], None, None

    def _git(self, args, state):
        gitcwd, why, i = state.cwd, None, 0
        while i < len(args) and args[i].startswith("-"):
            a = args[i]
            if a == "-C":
                gitcwd = self._resolve(args[i + 1], gitcwd) if \
                    i + 1 < len(args) else None
                i += 2
            elif a == "-c":
                if i + 1 < len(args) and args[i + 1].lower().startswith(
                        "alias."):
                    why = "a git alias defined on the command line"
                i += 2
            elif a.startswith(("--git-dir", "--work-tree", "--namespace",
                               "--exec-path", "--config-env")):
                why = "git pointed at another repository (%s)" % a
                i += 2 if "=" not in a else 1
            else:
                i += 1
        return ["git"] + args[i:], gitcwd, why

    def _match(self, norm, state, gitcwd, lock):
        for rule in self.d["rule"]:
            pats = rule["argv"]
            if len(norm) < len(pats):
                continue
            ok = True
            for tok, pat in zip(norm, pats):
                alts = pat if isinstance(pat, list) else [pat]
                if not any((tok in self.read_only) if a == "@read_only"
                           else fnmatch.fnmatchcase(tok, a) for a in alts):
                    ok = False
                    break
            if not ok:
                continue
            if "any" in rule and not any(
                    fnmatch.fnmatchcase(a, g) or
                    ("=" in a and fnmatch.fnmatchcase(a.split("=", 1)[0], g))
                    for a in norm[len(pats):] for g in rule["any"]):
                continue
            action, why = rule["action"], rule.get("why", "")
            said = "`%s` is %sed" % (" ".join(norm[:2]), action.rstrip("e"))
            if action == ALLOW and "check" in rule:
                got = CHECKS[rule["check"]](self, norm, state, gitcwd, lock,
                                            why, rule)
                return got if got[1] else (got[0], said)
            return action, why or said
        return ESCALATE, "no rule for `%s`" % " ".join(norm[:2])

    # checks: each can only make an allow stricter
    def _args(self, norm):
        return [a for a in norm[1:] if not a.startswith("-")]

    def _check_write_args(self, norm, state, gitcwd, lock, why, rule):
        args = self._args(norm)
        if norm[0] == "sed" and not any(a in ("-e", "-f") or
                                        a.startswith(("--expression",
                                                      "--file"))
                                        for a in norm):
            args = args[1:]              # the script
        for a in args:
            path = self._resolve(a, state.cwd)
            if path is None:
                return ESCALATE, "a write to a path it cannot resolve (%s)" % a
            if not self.writable(path):
                return DENY, "%s (not %s)" % (why, a)
        return ALLOW, ""

    def _check_read_args(self, norm, state, gitcwd, lock, why, rule):
        for a in self._args(norm):
            if not ("/" in a or a.startswith(("~", "."))):
                continue
            path = self._resolve(a, state.cwd)
            if path is None:
                return ESCALATE, "reads a path it cannot resolve (%s)" % a
            if self._read_denied(path):
                return DENY, "%s is never read" % a
            if path in _DEV_OK or path.startswith("/proc/self"):
                continue
            if not self.readable(path):
                return ESCALATE, (why or "reads outside the repository") + \
                    " (%s)" % a
        return ALLOW, ""

    def _check_script_reads(self, norm, state, gitcwd, lock, why, rule):
        for a in norm[1:]:
            if norm[0] == "sed":
                if re.search(r"(^|[/;}\s\d])[wWe](\s|$)", a):
                    return ESCALATE, "a sed script that writes or runs"
            elif re.search(r"system|getline|[>|]", a):
                return ESCALATE, "an awk program that writes or runs"
        return self._check_read_args(norm, state, gitcwd, lock, why, rule)

    def _check_boards(self, norm, state, gitcwd, lock, why, rule):
        if not self.boards:
            return DENY, why or "this session was given no boards"
        named = [v for a in norm[1:] for v in a.split("=")[-1:]
                 if v in self.known_boards]
        other = [b for b in named if b not in self.boards]
        if other:
            return DENY, "board %s is not this session's (its boards: %s)" % (
                other[0], ", ".join(sorted(self.boards)))
        return ALLOW, ""

    def _check_lock(self, norm, state, gitcwd, lock, why, rule):
        """The command runs under `flock` on the rule's `lock` file."""
        if lock and lock == _real(rule["lock"]):
            return ALLOW, ""
        return DENY, why or "runs only as `flock %s ...`" % rule["lock"]

    def _check_git_here(self, norm, state, gitcwd, lock, why, rule):
        if gitcwd and _inside(gitcwd, self.write_root):
            return ALLOW, ""
        if gitcwd is None:
            return ESCALATE, "git in a directory it cannot resolve"
        return DENY, "%s (not %s)" % (why, gitcwd)

    def _check_make_here(self, norm, state, gitcwd, lock, why, rule):
        cwd = state.cwd
        args = norm[1:]
        for i, a in enumerate(args):
            d = None
            if a in ("-C", "--directory") and i + 1 < len(args):
                d = args[i + 1]
            elif a.startswith("--directory="):
                d = a.split("=", 1)[1]
            elif a.startswith("-C") and len(a) > 2:
                d = a[2:]
            if d is not None:
                cwd = self._resolve(d, cwd)
        if cwd is None:
            return ESCALATE, "make in a directory it cannot resolve"
        if not _inside(cwd, self.write_root):
            return DENY, "%s (not %s)" % (why, cwd)
        return ALLOW, ""

    def _check_api_get(self, norm, state, gitcwd, lock, why, rule):
        args = norm[2:]
        for i, a in enumerate(args):
            if a in ("-X", "--method") and i + 1 < len(args) and \
                    args[i + 1].upper() != "GET":
                return DENY, why
            if a.startswith("--method=") and a.split("=", 1)[1].upper() != "GET":
                return DENY, why
            if a.startswith("-X") and len(a) > 2 and a[2:].upper() != "GET":
                return DENY, why
            if a in ("-f", "-F", "--field", "--raw-field", "--input") or \
                    a.startswith(("--field=", "--raw-field=", "--input=")):
                return DENY, why
        return ALLOW, ""


CHECKS = {
    "write_args": Policy._check_write_args,
    "read_args": Policy._check_read_args,
    "script_reads": Policy._check_script_reads,
    "boards": Policy._check_boards,
    "lock": Policy._check_lock,
    "git_here": Policy._check_git_here,
    "make_here": Policy._check_make_here,
    "api_get": Policy._check_api_get,
}


# -- the agent ----------------------------------------------------------------

class AcpError(Exception):
    pass


class _Waiter:
    def __init__(self):
        self.event = threading.Event()
        self.msg = None


class Acp:
    """JSON-RPC 2.0, one message per line, over an agent's stdin/stdout."""

    def __init__(self, argv, cwd, log, stderr, on_notify, on_request,
                 on_exit):
        self.proc = subprocess.Popen(
            argv, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=stderr, text=True, bufsize=1)
        self.log = log
        self.on_notify, self.on_request, self.on_exit = \
            on_notify, on_request, on_exit
        self.lock = threading.Lock()
        self.next_id = 0
        self.waiters = {}
        threading.Thread(target=self._read, daemon=True).start()

    def _write(self, msg):
        line = json.dumps(msg)
        with self.lock:
            self.log(">>", line)
            try:
                self.proc.stdin.write(line + "\n")
                self.proc.stdin.flush()
            except (BrokenPipeError, ValueError, OSError):
                pass

    def request(self, method, params):
        with self.lock:
            self.next_id += 1
            rid = self.next_id
            w = self.waiters[rid] = _Waiter()
        self._write({"jsonrpc": "2.0", "id": rid, "method": method,
                     "params": params})
        w.event.wait()
        if w.msg is None:
            raise AcpError("the agent exited")
        if "error" in w.msg:
            raise AcpError(json.dumps(w.msg["error"]))
        return w.msg.get("result")

    def notify(self, method, params):
        self._write({"jsonrpc": "2.0", "method": method, "params": params})

    def respond(self, rid, result=None, error=None):
        msg = {"jsonrpc": "2.0", "id": rid}
        if error is not None:
            msg["error"] = error
        else:
            msg["result"] = result
        self._write(msg)

    def _read(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            self.log("<<", line)
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            try:
                if "method" in msg and "id" in msg:
                    self.on_request(msg)
                elif "method" in msg:
                    self.on_notify(msg)
                else:
                    with self.lock:
                        w = self.waiters.pop(msg.get("id"), None)
                    if w:
                        w.msg = msg
                        w.event.set()
            except Exception as e:                       # noqa: BLE001
                self.log("!!", "handler failed: %r" % e)
        with self.lock:
            waiters, self.waiters = list(self.waiters.values()), {}
        for w in waiters:
            w.event.set()
        self.on_exit(self.proc.wait())

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


# -- a session ----------------------------------------------------------------

class Session:
    def __init__(self, bridge, sid, kind, task, worktree, boards, model):
        self.bridge = bridge
        self.cfg = bridge.cfg
        self.id = sid
        self.kind = kind
        self.task = task
        self.worktree_arg = worktree
        self.boards = sorted(boards)
        self.model = model
        self.log_dir = Path(_real(self.cfg["log_root"])) / sid
        (self.log_dir / "images").mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.wake = threading.Condition(self.lock)
        self.state = "starting"
        self.error = None
        self.steps = []
        self.by_call = {}
        self.msg = ""                  # the agent message being streamed
        self.turn_text = []            # this turn's agent messages
        self.result = None
        self.stop_reason = None
        self.pending = {}
        self.next_pending = 0
        self.denied = []               # (title, why) this turn
        self.notes = []                # the main session's notes, for the next turn
        self.queue = []
        self.auto_left = int(self.cfg["auto_continue"])
        self.acp = None
        self.acp_sid = None
        self.worktree = None
        self.policy = None
        self.closed = False
        self.turns = 0

    # logs ---------------------------------------------------------------------
    def _log(self, name, obj):
        with open(self.log_dir / name, "a") as f:
            f.write(json.dumps(obj) + "\n")

    def _acp_log(self, way, line):
        with open(self.log_dir / "acp.jsonl", "a") as f:
            f.write("%s %.3f %s\n" % (way, time.time(), line))

    def _meta(self):
        (self.log_dir / "meta.json").write_text(json.dumps({
            "id": self.id, "kind": self.kind, "task": self.task,
            "worktree": self.worktree and str(self.worktree),
            "boards": self.boards, "model": self.model,
            "agy_session": self.acp_sid, "started": time.strftime(
                "%Y-%m-%d %H:%M:%S")}, indent=1))

    def _step(self, kind, text, **kw):
        step = dict(n=len(self.steps) + 1, kind=kind, text=text, **kw)
        self.steps.append(step)
        return step

    # setup --------------------------------------------------------------------
    def _prepare(self):
        main = self.bridge.main
        conf = self.bridge.conf
        boards = ", ".join(self.boards) or "none"
        read_roots = []
        if self.kind == "concept":
            notes = self.log_dir / "notes"
            notes.mkdir(exist_ok=True)
            self.worktree = None
            cwd = write_root = notes
            brief = fill(conf.brief("concept"), repo=main, notes=notes,
                         boards=boards, task=self.task)
        else:
            root = conf.worktree_root(main)
            wt = self._worktree(main, root)
            self.worktree = wt
            cwd = write_root = wt
            read_roots = [root]
            branch = subprocess.run(
                ["git", "-C", str(wt), "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True, text=True).stdout.strip() or "?"
            brief = fill(conf.brief("worker"), worktree=wt, branch=branch,
                         repo=main, boards=boards, task=self.task)
        self.cwd = cwd
        self.policy = Policy(conf.data, main=main, write_root=write_root,
                             cwd=cwd, boards=self.boards,
                             known_boards=self.bridge.known_boards,
                             kind=self.kind, read_roots=read_roots)
        (self.log_dir / "brief.md").write_text(brief)
        return brief

    def _worktree(self, main, root):
        arg = self.worktree_arg
        if "/" in arg:
            wt = Path(_real(arg))
            if not _inside(wt, root) or wt == Path(_real(root)):
                raise ValueError("a worktree lives under %s" % root)
            if not wt.is_dir():
                raise ValueError("no worktree at %s" % wt)
            return wt
        wt = root / arg
        if wt.is_dir():
            return wt
        with self.lock:
            self.state = "creating worktree"
        values = dict(name=arg, path=str(wt), repo=str(main),
                      python=sys.executable)
        argv = [fill_brace(a, values) for a in
                self.bridge.conf.data["worktree"]["create"]]
        root.mkdir(parents=True, exist_ok=True)
        _exclude(main, root)
        with open(self.log_dir / "worktree.log", "w") as log:
            log.write("$ %s\n" % shlex.join(argv))
            log.flush()
            rc = subprocess.run(argv, cwd=main, stdout=log,
                                stderr=subprocess.STDOUT).returncode
        if rc or not wt.is_dir():
            raise ValueError("`%s` failed (%s)" % (
                shlex.join(argv), self.log_dir / "worktree.log"))
        return wt

    def _agy_settings(self):
        d = Path(_real(self.cfg["settings_dir"]))
        d.mkdir(parents=True, exist_ok=True)
        f = d / "settings.json"
        want = {"permissions": {"ask": list(self.cfg["ask"])}}
        try:
            have = json.loads(f.read_text())
        except (OSError, ValueError):
            have = None
        if have != want:
            f.write_text(json.dumps(want, indent=2) + "\n")

    # the run ------------------------------------------------------------------
    def start(self):
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        try:
            brief = self._prepare()
            self._meta()
            self._agy_settings()
            stderr = open(self.log_dir / "agy.stderr", "a")
            self.acp = Acp(self.cfg["argv"], str(self.cwd), self._acp_log,
                           stderr, self._on_notify, self._on_request,
                           self._on_exit)
            self.acp.request("initialize", {
                "protocolVersion": 1,
                "clientCapabilities": {"fs": {"readTextFile": False,
                                              "writeTextFile": False},
                                       "terminal": False}})
            new = self.acp.request("session/new", {"cwd": str(self.cwd),
                                                   "mcpServers": []})
            self.acp_sid = new["sessionId"]
            offered = new.get("models") or {}
            models = [m["modelId"] for m in offered.get("availableModels", [])]
            if self.model:
                if models and self.model not in models:
                    raise ValueError("no model %s; agy offers: %s" % (
                        self.model, ", ".join(models)))
                self.acp.request("session/set_model", {
                    "sessionId": self.acp_sid, "modelId": self.model})
            else:
                self.model = offered.get("currentModelId") or "agy's default"
            self._meta()
        except Exception as e:                           # noqa: BLE001
            with self.lock:
                self.state, self.error = "failed", str(e)
            self._log("events.jsonl", {"t": time.time(), "failed": str(e)})
            if self.acp:
                self.acp.close()
            return
        with self.lock:
            self.queue.insert(0, brief)
        while True:
            with self.lock:
                while not self.queue and not self.closed:
                    self.wake.wait()
                if self.closed:
                    return
                text = self.queue.pop(0)
            self._turn(text)

    def _turn(self, text):
        with self.lock:
            self.state = "running"
            self.turns += 1
            self.turn_text, self.msg = [], ""
            self.denied, self.stop_reason = [], None
            self._step("you", text if self.turns > 1 else
                       "(brief) " + self.task)
        try:
            res = self.acp.request("session/prompt", {
                "sessionId": self.acp_sid,
                "prompt": [{"type": "text", "text": text}]})
            stop = (res or {}).get("stopReason", "end_turn")
        except AcpError as e:
            stop = "error: %s" % e
        self._collect_images()
        with self.lock:
            self._flush_msg()
            tail = self.turn_text[-1] if self.turn_text else ""
            self.result = tail
            self.stop_reason = stop
            (self.log_dir / "result.md").write_text(tail + "\n")
            self._log("events.jsonl", {"t": time.time(), "turn": self.turns,
                                       "stop": stop})
            if self.state in ("cancelled", "exited", "failed"):
                return
            follow = self._follow_up(stop)
            if follow:
                self.queue.insert(0, follow)
            self.state = "idle"

    def _follow_up(self, stop):
        """A turn that ended on a denial gets told why and asked to go on."""
        if stop != "end_turn" or not (self.denied or self.notes):
            self.notes = []
            return None
        if self.denied and not self.notes:
            if self.auto_left <= 0:
                return None
            self.auto_left -= 1
        lines = ["The bridge denied these actions:"] if self.denied else []
        lines += ["- %s: %s" % d for d in self.denied]
        if self.notes:
            lines.append("The main session says:")
            lines += ["- %s" % n for n in self.notes]
        lines.append("Continue the task without the denied actions. If it "
                     "cannot be done without them, stop and end with your "
                     "written report saying what you need.")
        self.notes = []
        return "\n".join(lines)

    def _flush_msg(self):
        if self.msg.strip():
            self.turn_text.append(self.msg.strip())
            self._step("say", self.msg.strip())
        self.msg = ""

    def _on_notify(self, msg):
        if msg.get("method") != "session/update":
            return
        u = msg["params"].get("update", {})
        kind = u.get("sessionUpdate")
        with self.lock:
            if kind == "agent_message_chunk":
                c = u.get("content") or {}
                if c.get("type") == "text":
                    self.msg += c.get("text", "")
                return
            if kind in ("tool_call", "tool_call_update"):
                self._flush_msg()
                cid = u.get("toolCallId")
                step = self.by_call.get(cid)
                title = u.get("title") or (step and step["text"]) or ""
                if step is None:
                    step = self.by_call[cid] = self._step(
                        "tool", title, tool=u.get("name") or "",
                        tool_kind=u.get("kind") or "", status=u.get("status"),
                        sub=":" in (cid or ""))
                else:
                    step["text"] = title
                    step["status"] = u.get("status") or step["status"]
                if u.get("status") == "completed":
                    threading.Thread(target=self._collect_images,
                                     daemon=True).start()
            elif kind == "plan":
                self._flush_msg()
                entries = u.get("entries") or []
                self._step("plan", "; ".join(
                    "[%s] %s" % (e.get("status", "?"), e.get("content", ""))
                    for e in entries))

    def _on_request(self, msg):
        rid, method = msg["id"], msg["method"]
        if method != "session/request_permission":
            self.acp.respond(rid, error={"code": -32601,
                                         "message": "not offered: %s" % method})
            return
        p = msg["params"]
        tc = p.get("toolCall") or {}
        action, why = self.policy.decide(tc)
        title = tc.get("title") or tc.get("name") or "?"
        self._log("decisions.jsonl", {
            "t": time.time(), "by": "policy", "action": action, "why": why,
            "tool": tc.get("name"), "kind": tc.get("kind"), "title": title,
            "input": tc.get("rawInput")})
        with self.lock:
            step = self.by_call.get(tc.get("toolCallId"))
            if step is not None:
                step["decision"] = "%s: %s" % (action, why) if why else action
            if action == ESCALATE:
                self.next_pending += 1
                pid = "p%d" % self.next_pending
                self.pending[pid] = {"rid": rid, "options": p.get("options"),
                                     "title": title, "tool": tc.get("name"),
                                     "kind": tc.get("kind"), "why": why,
                                     "input": tc.get("rawInput")}
                self.state = "waiting"
                return
            if action == DENY:
                self.denied.append((title, why))
        self._answer(rid, p.get("options"), action == ALLOW)

    def _answer(self, rid, options, allow):
        want = ("allow_once", "allow_always") if allow else \
            ("reject_once", "reject_always")
        opt = next((o["optionId"] for k in want for o in options or []
                    if o.get("kind") == k), "allow" if allow else "deny")
        self.acp.respond(rid, {"outcome": {"outcome": "selected",
                                           "optionId": opt}})

    def _on_exit(self, code):
        with self.lock:
            if self.state not in ("cancelled", "failed"):
                self.state = "exited"
                self.error = "agy exited (%s)" % code
            self.closed = True
            self.wake.notify_all()

    def _collect_images(self):
        if not self.acp_sid:
            return
        src = Path(_real(self.cfg["brain_dir"])) / self.acp_sid
        dst = self.log_dir / "images"
        if not src.is_dir():
            return
        for f in sorted(src.iterdir()):
            if f.suffix.lower() in IMAGE_SUFFIXES and f.is_file() and \
                    not (dst / f.name).exists():
                shutil.copy2(f, dst / f.name)

    # the main session's verbs -------------------------------------------------
    def send(self, message):
        with self.lock:
            if self.closed or self.state in ("failed", "exited", "cancelled"):
                raise ValueError("session %s is %s" % (self.id, self.state))
            self.queue.append(message)
            self.wake.notify_all()
            return len(self.queue)

    def decide(self, pid, decision, note=None):
        with self.lock:
            req = self.pending.pop(pid, None)
            if req is None:
                raise ValueError("no pending request %s (pending: %s)" % (
                    pid, ", ".join(self.pending) or "none"))
            allow = decision == ALLOW
            self._log("decisions.jsonl", {
                "t": time.time(), "by": "main session", "pending": pid,
                "action": decision, "why": note or "", "tool": req["tool"],
                "title": req["title"]})
            if not allow:
                self.denied.append((req["title"], note or "denied by the "
                                    "main session"))
            elif note:
                self.notes.append(note)
            if not self.pending and self.state == "waiting":
                self.state = "running"
        self._answer(req["rid"], req["options"], allow)

    def cancel(self):
        with self.lock:
            if self.state in ("failed", "exited", "cancelled"):
                return
            pending, self.pending = list(self.pending.values()), {}
            self.queue = []
            self.state = "cancelled"
            self.closed = True
            self.wake.notify_all()
        if self.acp and self.acp_sid:
            for req in pending:
                self.acp.respond(req["rid"],
                                 {"outcome": {"outcome": "cancelled"}})
            self.acp.notify("session/cancel", {"sessionId": self.acp_sid})
            threading.Timer(10, self.acp.close).start()

    # the state on disk: `agy_bridge.py watch` reads it ----------------------
    @property
    def state(self):
        return self._state

    @state.setter
    def state(self, value):
        self._state = value
        self._write_state()

    def _write_state(self):
        try:
            tmp = self.log_dir / "state.json.tmp"
            tmp.write_text(json.dumps({
                "state": self._state, "t": time.time(),
                "pending": sorted(getattr(self, "pending", {}) or {}),
                "turns": getattr(self, "turns", 0)}))
            os.replace(tmp, self.log_dir / "state.json")
        except OSError:
            pass

    def status(self, last=12):
        with self.lock:
            lines = []
            for s in self.steps[-last:]:
                if s["kind"] == "tool":
                    line = "%d [%s] %s%s %s: %s" % (
                        s["n"], s.get("status") or "?",
                        "sub " if s.get("sub") else "", s["tool_kind"],
                        s["tool"], s["text"])
                    if s.get("decision"):
                        line += "  <- " + s["decision"]
                else:
                    line = "%d %s: %s" % (s["n"], s["kind"], s["text"])
                lines.append(_clip(line, 240))
            return {
                "id": self.id, "kind": self.kind, "state": self.state,
                "error": self.error, "worktree": self.worktree and
                str(self.worktree), "boards": self.boards,
                "model": self.model, "turns": self.turns,
                "queued": len(self.queue), "steps": lines,
                "streaming": _clip(self.msg.strip(), 300) or None,
                "pending": [dict(id=k, title=_clip(v["title"], 200),
                                 kind=v["kind"], tool=v["tool"], why=v["why"])
                            for k, v in self.pending.items()],
                "images": len(self.images()), "logs": str(self.log_dir)}

    def images(self):
        return sorted(str(p) for p in (self.log_dir / "images").iterdir()
                      if p.suffix.lower() in IMAGE_SUFFIXES)


def fill_brace(arg, values):
    """`{name}` in a worktree command argument replaced by its value."""
    return re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group(0)),
                  arg)


def _exclude(main, root):
    """A worktree directory inside the repository goes into its
    .git/info/exclude, unless git already ignores it."""
    if not _inside(root, main) or _real(root) == _real(main):
        return
    rel = os.path.relpath(_real(root), _real(main))
    if subprocess.run(["git", "-C", str(main), "check-ignore", "-q",
                       rel + "/"],
                      capture_output=True).returncode == 0:
        return
    info = Path(main) / ".git" / "info"
    if not info.is_dir():
        return
    with open(info / "exclude", "a") as f:
        f.write("/%s/\n" % rel.replace(os.sep, "/"))


def _clip(s, n):
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[:n - 1] + "…"


# -- the MCP server -----------------------------------------------------------

TOOLS = [
    {"name": "agy_start",
     "description": "Start an Antigravity (agy) worker session in the "
     "background and return its id. kind=worker (the default) works in a "
     "git worktree under the config's worktree directory (made when it does "
     "not exist), under the config's policy, with the config's brief "
     "prepended to the task. kind=concept makes images and notes only: no "
     "worktree, no repository writes, no commands. The result's `watch` is a "
     "command line: run it in the background, and its exit tells you the "
     "session needs you (a request to decide, or its turn ended).",
     "inputSchema": {"type": "object", "properties": {
         "task": {"type": "string", "description": "what the worker does"},
         "worktree": {"type": "string", "description":
                      "worktree name (or its path); required for kind=worker"},
         "model": {"type": "string", "description":
                   "an id from `agy models`; default: the config's "
                   "default_model, else agy's own"},
         "boards": {"type": "array", "items": {"type": "string"},
                    "description": "ids from the config's [boards] the "
                    "session may drive; the policy denies the others"},
         "kind": {"type": "string", "enum": ["worker", "concept"]}},
         "required": ["task"]}},
    {"name": "agy_send",
     "description": "Queue a follow-up message; it is sent when the "
     "current turn ends. Run the result's `watch` in the background.",
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "string"}, "message": {"type": "string"}},
         "required": ["id", "message"]}},
    {"name": "agy_status",
     "description": "A session's state (starting, creating worktree, "
     "running, waiting, idle, cancelled, exited, failed), its last steps "
     "compactly, and the permission requests waiting for agy_decide. With no "
     "id: every session's state.",
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "string"},
         "last": {"type": "integer", "description": "steps to show (12)"}}}},
    {"name": "agy_result",
     "description": "The session's final message of its latest finished "
     "turn, with its stop reason.",
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "string"}}, "required": ["id"]}},
    {"name": "agy_decide",
     "description": "Answer an escalated permission request (an id from "
     "agy_status's pending list) with allow or deny; a note reaches the "
     "agent with the next turn. Run the result's `watch` in the "
     "background.",
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "string"}, "request_id": {"type": "string"},
         "decision": {"type": "string", "enum": ["allow", "deny"]},
         "note": {"type": "string"}},
         "required": ["id", "request_id", "decision"]}},
    {"name": "agy_cancel",
     "description": "Cancel the session's turn and stop its agent. The "
     "worktree stays.",
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "string"}}, "required": ["id"]}},
    {"name": "agy_images",
     "description": "The absolute paths of the images the session made "
     "(copied into its log folder's images/).",
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "string"}}, "required": ["id"]}},
]


class Bridge:
    """The sessions of one repository under one config. A bridge started
    outside a git repository serves, and refuses agy_start saying why."""

    def __init__(self, conf=None, main=None, known_boards=None):
        self.conf = conf or Config()
        self.cfg = self.conf.agy
        self.repo_error = None
        try:
            self.main = str(repo_root(main))
        except ValueError as e:
            self.main, self.repo_error = None, str(e)
        self.known_boards = set(known_boards if known_boards is not None
                                else self.conf.board_ids(self.main))
        self.sessions = {}
        self.lock = threading.Lock()

    def _session(self, sid):
        s = self.sessions.get(sid)
        if s is None:
            raise ValueError("no session %s (sessions: %s)" % (
                sid, ", ".join(self.sessions) or "none"))
        return s

    def _new_id(self, base):
        root = Path(_real(self.cfg["log_root"]))
        sid, n = base, 1
        while sid in self.sessions or (root / sid).exists():
            n += 1
            sid = "%s-%d" % (base, n)
        return sid

    def watch_command(self, sid):
        """The command line the caller runs in the background: it exits when
        session `sid` needs the caller."""
        line = [sys.executable, os.path.abspath(__file__), "watch", sid]
        if self.conf.path:
            line += ["--config", str(self.conf.path)]
        return " ".join(shlex.quote(x) for x in line)

    def call(self, name, a):
        if name == "agy_start":
            if self.repo_error:
                raise ValueError(self.repo_error + ": start the bridge in a "
                                 "repository, or pass --repo")
            kind = a.get("kind") or "worker"
            boards = a.get("boards") or []
            if isinstance(boards, str):
                boards = [b for b in re.split(r"[,\s]+", boards) if b]
            bad = [b for b in boards if b not in self.known_boards]
            if bad:
                raise ValueError("unknown board %s (boards: %s)" % (
                    bad[0], ", ".join(sorted(self.known_boards)) or
                    "none: the config's [boards] names none"))
            if kind == "concept":
                if boards:
                    raise ValueError("a concept session takes no boards")
                base = "concept-" + uuid.uuid4().hex[:6]
            elif kind == "worker":
                wt = a.get("worktree") or ""
                if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$",
                                Path(wt).name):
                    raise ValueError("a worker needs worktree=NAME")
                base = Path(wt).name
                root = self.conf.worktree_root(self.main)
                if "/" in wt and (not _inside(wt, root) or
                                  _real(wt) == _real(root)):
                    raise ValueError("a worktree lives under %s" % root)
                for s in self.sessions.values():
                    if s.worktree_arg and Path(s.worktree_arg).name == base \
                            and s.state not in ("failed", "exited",
                                                "cancelled"):
                        raise ValueError("session %s already works in %s" % (
                            s.id, base))
            else:
                raise ValueError("kind is worker or concept")
            with self.lock:
                sid = self._new_id(base)
                s = Session(self, sid, kind, a["task"], a.get("worktree"),
                            boards, a.get("model") or
                            self.cfg["default_model"] or None)
                self.sessions[sid] = s
            s.start()
            return {"id": sid, "state": s.state, "logs": str(s.log_dir),
                    "watch": self.watch_command(sid)}
        if name == "agy_status":
            if not a.get("id"):
                return {"sessions": [{"id": s.id, "kind": s.kind,
                                      "state": s.state,
                                      "pending": len(s.pending)}
                                     for s in self.sessions.values()]}
            return self._session(a["id"]).status(int(a.get("last") or 12))
        s = self._session(a.get("id"))
        if name == "agy_send":
            return {"id": s.id, "queued": s.send(a["message"]),
                    "state": s.state, "watch": self.watch_command(s.id)}
        if name == "agy_result":
            with s.lock:
                return {"id": s.id, "state": s.state, "stop": s.stop_reason,
                        "turns": s.turns, "error": s.error,
                        "result": s.result}
        if name == "agy_decide":
            d = a["decision"]
            if d not in (ALLOW, DENY):
                raise ValueError("decision is allow or deny")
            s.decide(a["request_id"], d, a.get("note"))
            return {"id": s.id, "state": s.state,
                    "watch": self.watch_command(s.id)}
        if name == "agy_cancel":
            s.cancel()
            return {"id": s.id, "state": s.state}
        if name == "agy_images":
            s._collect_images()
            return {"id": s.id, "images": s.images()}
        raise ValueError("no tool %s" % name)

    def handle(self, msg):
        """One MCP message in, its response (or None) out."""
        method, rid = msg.get("method"), msg.get("id")
        if rid is None:
            return None
        if method == "initialize":
            want = (msg.get("params") or {}).get("protocolVersion")
            return _ok(rid, {
                "protocolVersion": want if want in MCP_VERSIONS
                else MCP_VERSIONS[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "agy-bridge",
                               "version": __version__}})
        if method == "ping":
            return _ok(rid, {})
        if method == "tools/list":
            return _ok(rid, {"tools": TOOLS})
        if method == "tools/call":
            p = msg.get("params") or {}
            try:
                out = self.call(p.get("name"), p.get("arguments") or {})
                return _ok(rid, {"content": [{"type": "text", "text":
                                              json.dumps(out, indent=1)}]})
            except (ValueError, KeyError) as e:
                return _ok(rid, {"content": [{"type": "text",
                                              "text": "error: %s" % e}],
                                 "isError": True})
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": "no method %s" % method}}

    def close(self):
        for s in self.sessions.values():
            if s.acp:
                s.acp.close()


def _ok(rid, result):
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def serve(bridge, inp=sys.stdin, out=sys.stdout):
    try:
        for line in inp:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            resp = bridge.handle(msg)
            if resp is not None:
                out.write(json.dumps(resp) + "\n")
                out.flush()
    finally:
        bridge.close()


WATCH_STOPS = {
    "waiting": "a request waits for agy_decide",
    "idle": "its turn ended: agy_result has its answer",
    "exited": "agy exited: agy_status has the error",
    "failed": "it failed: agy_status has the error",
    "cancelled": "it was cancelled",
}


def watch(log_dir, every=2.0):
    """Block until the session in `log_dir` needs its caller, then print
    why. Run in the background after agy_start, agy_send and agy_decide: its
    exit is the caller's notification, which a stdio MCP server cannot send."""
    f = Path(log_dir) / "state.json"
    if not Path(log_dir).is_dir():
        print("no session at %s" % log_dir)
        return 2
    while True:
        try:
            st = json.loads(f.read_text())
        except (OSError, ValueError):
            st = {}
        why = WATCH_STOPS.get(st.get("state"))
        if why:
            print("agy %s: %s%s" % (Path(log_dir).name, why,
                                    ": " + ", ".join(st["pending"])
                                    if st.get("pending") else ""))
            return 0
        time.sleep(every)


def main(argv=None):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", "--policy", dest="config",
                        default=argparse.SUPPRESS,
                        help="the config file (default: $AGY_BRIDGE_CONFIG, "
                        "else default_policy.toml beside the bridge)")
    common.add_argument("--repo", default=argparse.SUPPRESS,
                        help="the repository served (default: "
                        "$AGY_BRIDGE_REPO, else the current directory's)")
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 parents=[common])
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("check", parents=[common],
                       help="the policy's answer to a command line")
    c.add_argument("line")
    c.add_argument("--boards", default="")
    c.add_argument("--worktree", default="check",
                   help="the worktree name it runs in (default: check)")
    w = sub.add_parser("watch", parents=[common],
                       help="block until a session needs its caller: a "
                       "request escalated, its turn ended, or it stopped")
    w.add_argument("id")
    w.add_argument("--every", type=float, default=2.0,
                   help="seconds between looks (default: 2)")
    a = ap.parse_args(argv)
    conf = Config(getattr(a, "config", None))
    if a.cmd == "watch":
        return watch(Path(_real(conf.agy["log_root"])) / a.id, a.every)
    if a.cmd == "check":
        main = repo_root(getattr(a, "repo", None))
        root = conf.worktree_root(main)
        wt = root / a.worktree
        pol = Policy(conf.data, main=main, write_root=wt, cwd=wt,
                     boards=[b for b in a.boards.split(",") if b],
                     known_boards=conf.board_ids(main), read_roots=[root])
        print("%s: %s" % pol.command(a.line))
        return 0
    serve(Bridge(conf, getattr(a, "repo", None)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
