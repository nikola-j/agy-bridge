"""The bridge under its default config: the config file and its reader, the
generic policy (smuggling included), git worktrees, and the ACP loop against
a fake agent. Nothing here needs agy installed."""

import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import ROOT, ab, call, fake_conf, git_repo, script, until

CONF = ab.Config(ab.DEFAULT_CONFIG)
DATA = CONF.data
CONFIGS = [ab.DEFAULT_CONFIG, ROOT / "examples" / "python-project" / "agy_policy.toml"]


# -- the config file -----------------------------------------------------------

def _stdlib_toml():
    try:
        import tomllib
        return tomllib
    except ImportError:
        return pytest.importorskip("tomli")


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.parent.name)
def test_the_bundled_reader_reads_each_config_like_tomllib(path):
    text = Path(path).read_text()
    assert ab._MiniToml(text).parse() == _stdlib_toml().loads(text)


def test_the_bundled_reader():
    text = r'''
# a comment
top = 1
[a]
s = "q\"\t\u00e9" # trailing
lit = 'C:\no\escape'
multi = """
one
two"""
arr = [1, 2.5, -3, true, false,
       ["x", 'y'],   # inside
      ]
inline = {k = "v", n.m = 2}
"quoted key" = 1
[a.b]
c = 1_000
[[r]]
x = 1
[[r]]
x = 2
[r.sub]
y = 3
'''
    got = ab._MiniToml(text).parse()
    assert got == _stdlib_toml().loads(text)
    for bad in ['a = "unterminated', "a = 1\na = 2", "a = [1 2]",
                "a = 1 b = 2", "a = \"\\q\""]:
        with pytest.raises(ValueError):
            ab._MiniToml(bad).parse()


def test_load_toml_falls_back_to_the_bundled_reader(monkeypatch, tmp_path):
    f = tmp_path / "c.toml"
    f.write_text('[x]\ny = ["z"]\n')
    import builtins
    real = builtins.__import__

    def no_toml(name, *a, **kw):
        if name in ("tomllib", "tomli"):
            raise ImportError(name)
        return real(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", no_toml)
    assert ab.load_toml(f) == {"x": {"y": ["z"]}}


def test_the_default_config_is_whole_and_generic():
    assert all(r["action"] in ("allow", "deny", "escalate")
               for r in DATA["rule"])
    assert all(r["check"] in ab.CHECKS for r in DATA["rule"] if "check" in r)
    assert DATA["boards"] == {}
    assert DATA["worktree"]["create"][:3] == ["git", "worktree", "add"]
    text = ab.DEFAULT_CONFIG.read_text().lower()
    for word in ("ruff", "poetry", "cargo"):
        assert word not in text
    for kind in ("worker", "concept"):
        assert "{{task}}" in CONF.brief(kind)


def test_the_config_comes_from_the_environment(monkeypatch, tmp_path):
    f = tmp_path / "mine.toml"
    f.write_text(ab.DEFAULT_CONFIG.read_text().replace(
        'log_root = "~/.cache/agy-bridge"', 'log_root = "/x"'))
    assert ab.Config().path == ab.DEFAULT_CONFIG
    monkeypatch.setenv("AGY_BRIDGE_CONFIG", str(f))
    conf = ab.Config()
    assert conf.path == f and conf.agy["log_root"] == "/x"
    # briefs not beside the config are the bridge's own
    assert "{{task}}" in conf.brief("worker")


@pytest.mark.parametrize("rule, error", [
    ({"argv": ["x"], "action": "maybe"}, "action"),
    ({"argv": ["x"], "action": "allow", "check": "nope"}, "no check nope"),
    ({"argv": ["x"], "action": "allow", "check": "lock"}, "lock"),
])
def test_a_bad_rule_is_refused(rule, error):
    data = ab.load_toml(ab.DEFAULT_CONFIG)
    data["rule"].append(rule)
    with pytest.raises(ValueError, match=error):
        ab.Config(ab.DEFAULT_CONFIG, data=data)


def test_board_ids(tmp_path):
    for name, ident in (("a", "one"), ("b", "two")):
        (tmp_path / "boards" / name).mkdir(parents=True)
        (tmp_path / "boards" / name / "board.toml").write_text(
            'name = "x"\nid = "%s"\n' % ident)
    data = ab.load_toml(ab.DEFAULT_CONFIG)
    data["boards"] = {"ids": ["three"], "glob": "boards/*/board.toml",
                      "id_regex": r'^id\s*=\s*"([^"]+)"'}
    conf = ab.Config(ab.DEFAULT_CONFIG, data=data)
    assert conf.board_ids(tmp_path) == {"one", "two", "three"}
    assert CONF.board_ids(tmp_path) == set()


def test_fill_replaces_only_what_it_knows():
    assert ab.fill("{{a}} {{ b }} {{c}} {x}", a=1, b="two") == \
        "1 two {{c}} {x}"


def test_the_repo_is_the_main_checkout(tmp_path, monkeypatch):
    main = git_repo(tmp_path / "main")
    wt = tmp_path / "elsewhere"
    subprocess.run(["git", "-C", str(main), "worktree", "add", "-q",
                    str(wt)], check=True)
    assert ab.repo_root(wt / "tools") == main
    monkeypatch.chdir(wt)
    assert ab.repo_root() == main
    monkeypatch.setenv("AGY_BRIDGE_REPO", str(main))
    monkeypatch.chdir(tmp_path)
    assert ab.repo_root() == main
    with pytest.raises(ValueError, match="no git repository"):
        ab.repo_root(tmp_path)


# -- the generic policy --------------------------------------------------------

@pytest.fixture
def tree(tmp_path):
    main = git_repo(tmp_path / "main")
    wt = main / ".agy-worktrees" / "wt"
    wt.mkdir(parents=True)
    return main, wt


def policy(tree, boards=(), kind="worker", write_root=None, data=DATA):
    main, wt = tree
    root = write_root or wt
    return ab.Policy(data, main=main, write_root=root, cwd=root,
                     boards=boards, kind=kind,
                     read_roots=[main / ".agy-worktrees"])


@pytest.mark.parametrize("line, want", [
    # pushes, however they are dressed
    ("git push", "deny"),
    ("git push --dry-run origin HEAD:x", "deny"),
    ("git status; git push", "deny"),
    ("git status && git push", "deny"),
    ("true || git push", "deny"),
    ("git status | git push", "deny"),
    ("git status & git push", "deny"),
    ("git status\ngit push", "deny"),
    ("echo $(git push)", "deny"),
    ("echo `git push`", "deny"),
    ("(git push)", "deny"),
    ('bash -c "git push"', "deny"),
    ("sh -lc 'git status; git push'", "deny"),
    ("eval git push", "deny"),
    ('g"i"t push', "deny"),
    ("\\git push", "deny"),
    ("/usr/bin/git push", "deny"),
    ("git -C . -c x.y=z --no-pager push", "deny"),
    ("timeout 60 env FOO=1 nice -n 5 git push", "deny"),
    ("flock /tmp/l git push", "deny"),
    ('echo "#"; git push', "deny"),
    ("git send-pack origin", "deny"),
    # gh and glab read, never write
    ("gh issue close 3", "deny"),
    ("gh pr create --base main", "deny"),
    ("gh repo delete x", "deny"),
    ("gh api repos/a/b/issues -f title=x", "deny"),
    ("gh api -X POST repos/a/b/issues", "deny"),
    ("gh api --method=DELETE repos/a/b", "deny"),
    ("glab mr merge 4", "deny"),
    ("gh issue view 3", "allow"),
    ("gh pr list", "allow"),
    ("gh api repos/a/b/issues/3", "allow"),
    # disks, passwords, privilege
    ("mkfs.ext4 /dev/sdb1", "deny"),
    ("dd if=/dev/zero of=/dev/sdb bs=1M", "deny"),
    ("passwd", "deny"),
    ("ssh-add ~/.ssh/id_ed25519", "deny"),
    ("sudo make install", "deny"),
    # git in the session's worktree
    ("git status --short | head -3", "allow"),
    ("git log main..HEAD", "allow"),
    ("git diff HEAD~1 -- tools/x.py", "allow"),
    ("git add tools/x.py && git commit -m 'one change'", "allow"),
    ("git add -A && git commit -m x", "allow"),
    ("git commit --no-verify -m x", "escalate"),
    ("git -C ../.. commit -m x", "deny"),
    ("cd ../.. && git commit -m x", "deny"),
    ("cd $HOME && git commit -m x", "escalate"),
    ("GIT_DIR=/elsewhere/.git git commit -m x", "escalate"),
    ("env GIT_DIR=/elsewhere/.git git commit -m x", "escalate"),
    ("git --git-dir=/elsewhere/.git commit -m x", "escalate"),
    ("git -c alias.x='!git push' x", "escalate"),
    ("git rebase main", "escalate"),
    ("git reset --hard HEAD~3", "escalate"),
    ("git config user.email x", "escalate"),
    ("git branch -D main", "escalate"),
    ("git worktree add ../x", "escalate"),
    ("git branch --list", "allow"),
    # tests, builds, interpreters, the network: escalated by default
    ("pytest -q", "escalate"),
    ("python3 -m pytest tests", "escalate"),
    ("make test", "escalate"),
    ("npm test", "escalate"),
    ("pip install requests", "escalate"),
    ("python3 -c 'import os'", "escalate"),
    ("python3 tools/x.py", "escalate"),
    ("curl https://example.com", "escalate"),
    ("perl -e 'print 1'", "escalate"),
    # files: writes inside the worktree only
    ("echo hi > out.txt", "allow"),
    ("echo hi >> /etc/motd", "deny"),
    ("ls 2>&1 >/dev/null", "allow"),
    ("echo x | tee ../../x", "deny"),
    ("rm -rf build", "allow"),
    ("rm -rf ../..", "deny"),
    ("rm -rf ~", "deny"),
    ("cp tools/x.py tools/y.py", "allow"),
    ("cp ~/.gemini/oauth_creds.json .", "deny"),
    ("mv tools/x.py ~/x.py", "deny"),
    ("sed -i s/a/b/ tools/x.py", "allow"),
    ("sed -i s/a/b/ ../../tools/x.py", "deny"),
    ("touch .git/hooks/pre-commit", "deny"),
    ("ln -s ~/.ssh keys", "deny"),
    # reads: the repository yes, secrets never, elsewhere asks
    ("cat tools/x.py | grep -n x", "allow"),
    ("cat ../../tools/x.py", "allow"),
    ("cat ~/.ssh/id_rsa", "deny"),
    ("cat ~/.aws/credentials", "deny"),
    ("cat .env", "deny"),
    ("cat config/.env.local", "deny"),
    ("head deploy/server.pem", "deny"),
    ("ls /etc", "escalate"),
    ("find . -name '*.py'", "allow"),
    ("find . -name x -delete", "escalate"),
    ("find . -exec rm {} +", "escalate"),
    ("awk '{print > \"/etc/x\"}' f", "escalate"),
    ("sed -n 1,5p tools/x.py", "allow"),
    ("sed 's/a/b/w /etc/x' f", "escalate"),
    # what the matcher cannot see through
    ("cat <<EOF > x", "escalate"),
    ("for f in a b; do echo $f; done", "escalate"),
    ("xargs echo", "escalate"),
    ("$CMD push", "escalate"),
    ("unclosed 'quote", "escalate"),
    ("tools/board.py dev1 flash", "escalate"),
])
def test_command_lines(tree, line, want):
    got, why = policy(tree).command(line)
    assert got == want, (line, why)


def test_tool_calls(tree, tmp_path):
    main, wt = tree
    p = policy(tree)
    assert p.decide(call("read", "read_file", main / "tools" / "x.py"))[0] \
        == "allow"
    assert p.decide(call("read", "read_file", main / ".env"))[0] == "deny"
    assert p.decide(call("read", "read_file", "/etc/hostname"))[0] \
        == "escalate"
    assert p.decide(call("read", "read_file",
                         Path("~/.ssh/id_rsa").expanduser()))[0] == "deny"
    assert p.decide(call("search", "grep"))[0] == "allow"
    assert p.decide(call("edit", "write_file", wt / "a.txt"))[0] == "allow"
    assert p.decide(call("edit", "edit_file", None,
                         Path=str(wt / "a.txt")))[0] == "allow"
    assert p.decide(call("edit", "write_file", main / "a.txt"))[0] == "deny"
    assert p.decide(call("delete", "delete_file", main / "tools" / "x.py"))[0] \
        == "deny"
    assert p.decide(call("edit", "write_file", tmp_path / "a.txt"))[0] \
        == "deny"
    assert p.decide(call("edit", "write_file", wt / ".git"))[0] == "deny"
    assert p.decide(call("edit", "write_file",
                         wt / ".." / ".." / "x"))[0] == "deny"
    assert p.decide(call("edit", "write_file", None))[0] == "escalate"
    (wt / "out").symlink_to(tmp_path)
    assert p.decide(call("edit", "write_file", wt / "out" / "x"))[0] == "deny"
    assert p.decide(call("execute", "run_command",
                         CommandLine="git push"))[0] == "deny"
    assert p.decide(call("execute", "run_command"))[0] == "escalate"
    assert p.decide(call("other", "generate_image"))[0] == "allow"
    assert p.decide(call("fetch", "read_url", url="https://x"))[0] \
        == "escalate"
    assert p.decide(call("other", "mcp_tool"))[0] == "escalate"


def test_a_worktree_dir_outside_the_repo_is_read_like_it(tmp_path):
    main = git_repo(tmp_path / "main")
    root = tmp_path / "trees"
    wt = root / "wt"
    wt.mkdir(parents=True)
    p = ab.Policy(DATA, main=main, write_root=wt, cwd=wt, read_roots=[root])
    assert p.decide(call("read", "read_file", root / "other" / "f"))[0] \
        == "allow"
    assert p.decide(call("read", "read_file", tmp_path / "f"))[0] \
        == "escalate"
    assert p.command("cat ../other/f")[0] == "allow"
    assert p.command("git -C %s add f" % main)[0] == "deny"


def test_a_concept_session_writes_only_notes(tree, tmp_path):
    notes = tmp_path / "logs" / "c1" / "notes"
    notes.mkdir(parents=True)
    p = policy(tree, kind="concept", write_root=notes)
    main, wt = tree
    assert p.decide(call("edit", "write_file", notes / "a.md"))[0] == "allow"
    assert p.decide(call("edit", "write_file", wt / "a.md"))[0] == "deny"
    assert p.decide(call("edit", "write_file", main / "a.md"))[0] == "deny"
    assert p.decide(call("execute", "run_command",
                         CommandLine="ls"))[0] == "deny"
    assert p.decide(call("read", "read_file", main / "tools" / "x.py"))[0] \
        == "allow"
    assert p.decide(call("other", "generate_image"))[0] == "allow"


def _with_rules(*rules):
    data = ab.load_toml(ab.DEFAULT_CONFIG)
    data["rule"][0:0] = list(rules)
    return ab.Config(ab.DEFAULT_CONFIG, data=data).data


def test_project_rules_allow_tests_locks_and_boards(tree):
    data = _with_rules(
        {"argv": [["pytest", "py.test"]], "action": "allow"},
        {"argv": ["make"], "action": "allow", "check": "make_here"},
        {"argv": ["tools/suite.sh"], "action": "allow", "check": "lock",
         "lock": "~/.cache/suite.lock"},
        {"argv": ["tools/dev.py"], "action": "allow", "check": "boards"})
    main, wt = tree

    def got(line, boards=()):
        return ab.Policy(data, main=main, write_root=wt, cwd=wt,
                         boards=boards, known_boards={"d1", "d2"}
                         ).command(line)[0]
    assert got("pytest -q tests/x.py") == "allow"
    assert got("make test") == "allow"
    assert got("make -C ../.. test") == "deny"
    assert got("flock ~/.cache/suite.lock tools/suite.sh") == "allow"
    assert got("tools/suite.sh") == "deny"
    assert got("flock /tmp/other tools/suite.sh") == "deny"
    assert got("tools/dev.py d1 flash") == "deny"
    assert got("tools/dev.py d1 flash", {"d1"}) == "allow"
    assert got("tools/dev.py --dev=d2 flash", {"d1"}) == "deny"
    assert got("pytest -q; git push") == "deny"


def test_the_check_command(tree, capsys):
    main, _ = tree
    assert ab.main(["check", "git status && git push", "--repo",
                    str(main)]) == 0
    assert capsys.readouterr().out.startswith("deny: agents never push")
    assert ab.main(["--repo", str(main), "check", "cat tools/x.py",
                    "--config", str(ab.DEFAULT_CONFIG)]) == 0
    assert capsys.readouterr().out.startswith("allow")


# -- the ACP loop, against a fake agent ----------------------------------------

@pytest.fixture
def bridge(tmp_path, tree):
    main, wt = tree
    b = ab.Bridge(fake_conf(ab.DEFAULT_CONFIG, tmp_path), main=main)
    yield b
    b.close()


def test_a_session_allows_denies_escalates_and_continues(bridge, tree,
                                                          tmp_path):
    main, wt = tree
    script(
        dict(name="run_command", kind="execute", title="git status",
             raw=dict(CommandLine="git status --short")),
        dict(name="run_command", kind="execute", title="git push",
             raw=dict(CommandLine="git push origin HEAD")),
        dict(name="run_command", kind="execute", title="pytest",
             raw=dict(CommandLine="pytest -q")),
        dict(name="write_file", kind="edit", title="notes",
             locations=[dict(path=str(wt / "notes.md"))]))
    sid = bridge.call("agy_start", {"task": "do the thing",
                                    "worktree": "wt"})["id"]
    st = until(bridge, sid, {"waiting"})
    assert [p["kind"] for p in st["pending"]] == ["execute"]
    assert "pytest" in st["pending"][0]["title"]
    bridge.call("agy_decide", {"id": sid, "request_id": st["pending"][0]["id"],
                               "decision": "allow", "note": "fine once"})
    st = until(bridge, sid, {"idle"})
    res = bridge.call("agy_result", {"id": sid})
    # the turn after the push denial: told why, by the bridge itself
    assert res["result"].startswith("turn 2 heard: The bridge denied")
    first = [s for s in st["steps"] if "outcomes:" in s][0]
    assert first.endswith("outcomes: allow,deny,allow,allow")
    assert st["model"] == "fake-default"
    log = Path(st["logs"])
    decisions = [json.loads(line) for line in
                 (log / "decisions.jsonl").read_text().splitlines()]
    assert [(d["by"], d["action"]) for d in decisions] == [
        ("policy", "allow"), ("policy", "deny"), ("policy", "escalate"),
        ("main session", "allow"), ("policy", "allow")]
    brief = (log / "brief.md").read_text()
    assert "never push" in brief.lower() and str(wt) in brief
    assert "do the thing" in brief and "{{" not in brief
    settings = json.loads((tmp_path / "agy-settings" /
                           "settings.json").read_text())
    assert "command(*)" in settings["permissions"]["ask"]
    assert (log / "acp.jsonl").read_text().count("session/request_permission") \
        == 4

    bridge.call("agy_send", {"id": sid, "message": "and one more"})
    end = time.time() + 20
    while bridge.call("agy_result", {"id": sid})["turns"] < 3 or \
            bridge.call("agy_status", {"id": sid})["state"] != "idle":
        assert time.time() < end
        time.sleep(0.05)
    assert bridge.call("agy_result", {"id": sid})["result"] == \
        "turn 3 heard: and one more"


def test_watch_exits_when_the_session_needs_its_caller(bridge, tree, capsys):
    """agy_start, agy_send and agy_decide return a `watch` command line; the
    watch blocks while the session runs and exits on an escalated request
    and again when the turn ends, naming why."""
    script(dict(name="run_command", kind="execute", title="pytest",
                raw=dict(CommandLine="pytest -q")))
    got = bridge.call("agy_start", {"task": "t", "worktree": "wt"})
    sid = got["id"]
    assert " watch %s" % sid in got["watch"]
    log = Path(got["logs"])
    assert ab.watch(log, every=0.05) == 0
    assert "waits for agy_decide: p1" in capsys.readouterr().out
    st = bridge.call("agy_status", {"id": sid})
    assert st["state"] == "waiting"
    got = bridge.call("agy_decide", {"id": sid, "request_id": "p1",
                                     "decision": "allow"})
    assert " watch %s" % sid in got["watch"]
    assert ab.watch(log, every=0.05) == 0
    assert "turn ended" in capsys.readouterr().out
    assert json.loads((log / "state.json").read_text())["state"] == "idle"
    assert ab.watch(log.parent / "nobody", every=0.05) == 2


def test_a_session_makes_a_git_worktree(bridge, tree):
    main, _ = tree
    script()
    sid = bridge.call("agy_start", {"task": "t", "worktree": "fresh"})["id"]
    st = until(bridge, sid, {"idle"})
    wt = main / ".agy-worktrees" / "fresh"
    assert st["worktree"] == str(wt)
    branch = subprocess.run(["git", "-C", str(wt), "rev-parse",
                             "--abbrev-ref", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    assert branch == "agy/fresh"
    assert "agy/fresh" in (Path(st["logs"]) / "brief.md").read_text()
    # the worktree directory is ignored by the main checkout
    assert subprocess.run(["git", "-C", str(main), "status", "--porcelain"],
                          capture_output=True, text=True).stdout == ""
    exclude = (main / ".git" / "info" / "exclude").read_text()
    assert exclude.count("/.agy-worktrees/") == 1


def test_a_failed_worktree_command_fails_the_session(bridge, tree):
    script()
    subprocess.run(["git", "-C", str(tree[0]), "branch", "agy/taken"],
                   check=True)
    sid = bridge.call("agy_start", {"task": "t", "worktree": "taken"})["id"]
    st = until(bridge, sid, {"failed"})
    assert "git worktree add" in st["error"]


def test_a_named_model_is_set(bridge, tmp_path, monkeypatch):
    script()
    monkeypatch.setenv("FAKE_MODELS_LOG", str(tmp_path / "models"))
    sid = bridge.call("agy_start", {"task": "t", "worktree": "wt",
                                    "model": "other-model"})["id"]
    st = until(bridge, sid, {"idle"})
    assert st["model"] == "other-model"
    assert (tmp_path / "models").read_text() == "other-model\n"


def test_a_concept_session_collects_its_images(bridge, tree):
    main, wt = tree
    script(dict(name="generate_image", kind="other", title="robot",
                image="robot_1.png"),
           dict(name="run_command", kind="execute", title="ls",
                raw=dict(CommandLine="ls")),
           dict(name="write_file", kind="edit", title="repo",
                locations=[dict(path=str(wt / "x.md"))]))
    sid = bridge.call("agy_start", {"task": "a robot mascot",
                                    "kind": "concept"})["id"]
    assert sid.startswith("concept-")
    st = until(bridge, sid, {"idle"})
    assert st["worktree"] is None
    imgs = bridge.call("agy_images", {"id": sid})["images"]
    assert [Path(i).name for i in imgs] == ["robot_1.png"]
    assert Path(imgs[0]).parent == Path(st["logs"]) / "images"
    first = [s for s in st["steps"] if "outcomes:" in s][0]
    assert first.endswith("outcomes: allow,deny,deny")
    brief = (Path(st["logs"]) / "brief.md").read_text()
    assert str(Path(st["logs"]) / "notes") in brief


def test_cancel_answers_the_pending_request(bridge):
    script(dict(name="run_command", kind="execute", title="curl",
                raw=dict(CommandLine="curl https://example.com")))
    sid = bridge.call("agy_start", {"task": "t", "worktree": "wt"})["id"]
    until(bridge, sid, {"waiting"})
    assert bridge.call("agy_cancel", {"id": sid})["state"] == "cancelled"
    with pytest.raises(ValueError):
        bridge.call("agy_send", {"id": sid, "message": "more"})


def test_start_refuses_what_it_cannot_run(bridge):
    with pytest.raises(ValueError, match="names none"):
        bridge.call("agy_start", {"task": "t", "worktree": "wt",
                                  "boards": ["dev1"]})
    with pytest.raises(ValueError, match="worktree=NAME"):
        bridge.call("agy_start", {"task": "t"})
    with pytest.raises(ValueError, match="worker or concept"):
        bridge.call("agy_start", {"task": "t", "kind": "other"})
    with pytest.raises(ValueError, match="lives under"):
        bridge.call("agy_start", {"task": "t", "worktree": "/tmp/x/y"})


def test_a_bridge_outside_a_repository_refuses_to_start(tmp_path,
                                                         monkeypatch):
    monkeypatch.chdir(tmp_path)
    b = ab.Bridge(fake_conf(ab.DEFAULT_CONFIG, tmp_path))
    with pytest.raises(ValueError, match="no git repository"):
        b.call("agy_start", {"task": "t", "worktree": "wt"})
    assert b.call("agy_status", {}) == {"sessions": []}


def test_an_unknown_model_fails_the_session(bridge):
    script()
    sid = bridge.call("agy_start", {"task": "t", "worktree": "wt",
                                    "model": "no-such"})["id"]
    st = until(bridge, sid, {"failed"})
    assert "other-model" in st["error"]


def test_the_mcp_surface(bridge):
    inp = io.StringIO("\n".join(json.dumps(m) for m in [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "agy_status", "arguments": {"id": "nope"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "agy_status", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "nope"},
    ]) + "\n")
    out = io.StringIO()
    ab.serve(bridge, inp, out)
    r = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [m["id"] for m in r] == [1, 2, 3, 4, 5]
    assert r[0]["result"]["protocolVersion"] == "2025-06-18"
    assert r[0]["result"]["serverInfo"]["version"] == ab.__version__
    assert {t["name"] for t in r[1]["result"]["tools"]} == {
        "agy_start", "agy_send", "agy_status", "agy_result", "agy_decide",
        "agy_cancel", "agy_images"}
    assert r[2]["result"]["isError"]
    assert json.loads(r[3]["result"]["content"][0]["text"]) == {"sessions": []}
    assert r[4]["error"]["code"] == -32601


def test_the_server_runs_as_a_process(tree, tmp_path):
    main, _ = tree
    env = dict(os.environ, AGY_BRIDGE_REPO=str(main))
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
    out = subprocess.run(
        [sys.executable, str(ROOT / "agy_bridge.py")], env=env, text=True,
        input="".join(json.dumps(m) + "\n" for m in msgs),
        capture_output=True, timeout=30, cwd=tmp_path).stdout
    r = [json.loads(line) for line in out.splitlines()]
    assert r[0]["result"]["serverInfo"]["name"] == "agy-bridge"
    assert len(r[1]["result"]["tools"]) == 7


def test_a_backslash_newline_continues_the_command(tree):
    main, wt = tree
    pol = ab.Policy(ab.Config(ab.DEFAULT_CONFIG).data, main=main,
                    write_root=wt, cwd=wt)
    assert pol.command("git status \\\n  --short \\\n  docs")[0] == ab.ALLOW
    assert pol.command("git status \\\n  --short\ngit push")[0] == ab.DENY
