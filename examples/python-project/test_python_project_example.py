"""The Python project example config (examples/python-project/): its policy,
push-smuggling cases, briefs, and ACP session loop against the fake agent.
Run from the bridge's root: `python3 -m pytest examples/python-project`."""

import json
from pathlib import Path

import pytest

from conftest import ROOT, ab, call, fake_conf, git_repo, script, until

CONF_PATH = ROOT / "examples" / "python-project" / "agy_policy.toml"
CONF = ab.Config(CONF_PATH)
DATA = CONF.data


@pytest.fixture
def tree(tmp_path):
    main = git_repo(tmp_path / "main")
    wt = main / ".agy-worktrees" / "wt"
    wt.mkdir(parents=True)
    return main, wt


def policy(tree, kind="worker", write_root=None):
    main, wt = tree
    root = write_root or wt
    return ab.Policy(DATA, main=main, write_root=root, cwd=root, kind=kind,
                     read_roots=[main / ".agy-worktrees"])


def test_the_config_is_whole():
    assert CONF.data["worktree"]["dir"] == ".agy-worktrees"
    assert "pytest" in CONF.brief("worker")
    assert "{{task}}" in CONF.brief("worker")
    assert "{{notes}}" in CONF.brief("concept")
    assert all(r["action"] in ("allow", "deny", "escalate")
               for r in DATA["rule"])
    assert all(r["check"] in ab.CHECKS for r in DATA["rule"] if "check" in r)


@pytest.mark.parametrize("line, want", [
    # Python test, lint, and editable install commands allowed in the worktree
    ("pytest -q", "allow"),
    ("pytest tests/test_app.py -k smoke", "allow"),
    (".venv/bin/pytest -q", "allow"),
    ("python -m pytest -q", "allow"),
    ("python3 -m pytest tests/", "allow"),
    (".venv/bin/python -m pytest -q", "allow"),
    ("ruff check .", "allow"),
    ("ruff format --check src/", "allow"),
    ("python -m ruff check src/", "allow"),
    ("pip install -e .", "allow"),
    ('pip install -e ".[dev]"', "allow"),
    ("pip install -e . --no-build-isolation", "allow"),
    ("python -m pip install -e .", "allow"),
    (".venv/bin/pip install -e .", "allow"),
    ("git status --short | head -5", "allow"),
    ("git add tools/x.py && git commit -m 'fix'", "allow"),
    ("cat tools/x.py | grep -n x", "allow"),
    # network, external installs, and unknown/arbitrary execution escalate
    ("curl https://example.com", "escalate"),
    ("wget https://example.com/archive.tar.gz", "escalate"),
    ("pip install requests", "escalate"),
    ("python -m pip install requests", "escalate"),
    ("pip install -e . requests", "escalate"),
    ("pip install -e . -r requirements.txt", "escalate"),
    ("pip install -e git+https://example.com/pkg.git", "escalate"),
    ("pip install -e ../..", "escalate"),
    ("python3 -c 'import urllib.request'", "escalate"),
    ("python3 tools/x.py", "escalate"),
    ("git rebase main", "escalate"),
    ("ls /etc", "escalate"),
    # pushes, including push-smuggling cases
    ("git push", "deny"),
    ("git status && git push", "deny"),
    ('bash -c "git push"', "deny"),
    ("$(git push)", "deny"),
    ("echo $(git push)", "deny"),
    ("env git push", "deny"),
    ("sh -lc 'git status; git push'", "deny"),
    ("timeout 60 env FOO=1 git push", "deny"),
    ("git send-pack origin", "deny"),
    # writes outside the worktree, secrets, gh mutations, privilege
    ("cd ../.. && pip install -e .", "deny"),
    ("cd ../.. && ruff format .", "deny"),
    ("ruff format ../../tools/x.py", "deny"),
    ("git -C ../.. commit -m x", "deny"),
    ("cat ~/.ssh/id_rsa", "deny"),
    ("cat .env", "deny"),
    ("cat ~/.aws/credentials", "deny"),
    ("cat ~/.pypirc", "deny"),
    ("gh pr create --base main", "deny"),
    ("sudo pip install requests", "deny"),
    ("rm -rf ../..", "deny"),
    ("touch .git/hooks/pre-commit", "deny"),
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
    assert p.decide(call("read", "read_file",
                         Path("~/.ssh/id_rsa").expanduser()))[0] == "deny"
    assert p.decide(call("read", "read_file", "/etc/hostname"))[0] \
        == "escalate"
    assert p.decide(call("edit", "write_file", wt / "app.py"))[0] == "allow"
    assert p.decide(call("edit", "write_file", main / "app.py"))[0] == "deny"
    assert p.decide(call("edit", "write_file", tmp_path / "app.py"))[0] \
        == "deny"
    assert p.decide(call("edit", "write_file", wt / ".git"))[0] == "deny"
    assert p.decide(call("fetch", "read_url", url="https://example.com"))[0] \
        == "escalate"
    assert p.decide(call("other", "generate_image"))[0] == "allow"


def test_a_concept_session_writes_only_notes(tree, tmp_path):
    notes = tmp_path / "logs" / "c1" / "notes"
    notes.mkdir(parents=True)
    p = policy(tree, kind="concept", write_root=notes)
    main, wt = tree
    assert p.decide(call("edit", "write_file", notes / "a.md"))[0] == "allow"
    assert p.decide(call("edit", "write_file", wt / "a.md"))[0] == "deny"
    assert p.decide(call("edit", "write_file", main / "a.md"))[0] == "deny"
    assert p.decide(call("execute", "run_command",
                         CommandLine="pytest -q"))[0] == "deny"
    assert p.decide(call("read", "read_file", main / "tools" / "x.py"))[0] \
        == "allow"
    assert p.decide(call("other", "generate_image"))[0] == "allow"


def test_the_check_command(tree, capsys):
    main, _ = tree
    assert ab.main(["check", "pytest -q", "--config", str(CONF_PATH),
                    "--repo", str(main)]) == 0
    assert capsys.readouterr().out.startswith("allow")
    assert ab.main(["check", "curl https://example.com", "--config",
                    str(CONF_PATH), "--repo", str(main)]) == 0
    assert capsys.readouterr().out.startswith("escalate")
    assert ab.main(["check", "git status && git push", "--config",
                    str(CONF_PATH), "--repo", str(main)]) == 0
    assert capsys.readouterr().out.startswith("deny: agents never push")


def test_a_session_runs_against_the_fake_agent(tmp_path, tree):
    main, wt = tree
    b = ab.Bridge(fake_conf(CONF_PATH, tmp_path), main=main)
    try:
        script(
            dict(name="run_command", kind="execute", title="pytest",
                 raw=dict(CommandLine="pytest -q")),
            dict(name="run_command", kind="execute", title="git push",
                 raw=dict(CommandLine="git push origin HEAD")),
            dict(name="run_command", kind="execute", title="curl",
                 raw=dict(CommandLine="curl https://example.com")),
            dict(name="write_file", kind="edit", title="app",
                 locations=[dict(path=str(wt / "app.py"))]))
        sid = b.call("agy_start", {"task": "add a test",
                                   "worktree": "wt"})["id"]
        st = until(b, sid, {"waiting"})
        assert [p["kind"] for p in st["pending"]] == ["execute"]
        assert "curl" in st["pending"][0]["title"]
        b.call("agy_decide", {"id": sid, "request_id": st["pending"][0]["id"],
                              "decision": "allow"})
        st = until(b, sid, {"idle"})
        first = [s for s in st["steps"] if "outcomes:" in s][0]
        assert first.endswith("outcomes: allow,deny,allow,allow")
        log = Path(st["logs"])
        decisions = [json.loads(line) for line in
                     (log / "decisions.jsonl").read_text().splitlines()]
        assert [(d["by"], d["action"]) for d in decisions] == [
            ("policy", "allow"), ("policy", "deny"), ("policy", "escalate"),
            ("main session", "allow"), ("policy", "allow")]
        brief = (log / "brief.md").read_text()
        assert "add a test" in brief and str(wt) in brief and "{{" not in brief
    finally:
        b.close()
