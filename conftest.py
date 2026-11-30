"""What the tests share (tests/ and examples/*/): the fake agent and a
git repository."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import agy_bridge as ab  # noqa: E402

collect_ignore_glob = ["_private_*"]

FAKE = ROOT / "tests" / "fake_agy.py"


@pytest.fixture(autouse=True)
def _env(monkeypatch, tmp_path):
    for k in ("AGY_BRIDGE_CONFIG", "AGY_BRIDGE_REPO"):
        monkeypatch.delenv(k, raising=False)
    for k, v in (("GIT_AUTHOR_NAME", "t"), ("GIT_COMMITTER_NAME", "t"),
                 ("GIT_AUTHOR_EMAIL", "t@example.invalid"),
                 ("GIT_COMMITTER_EMAIL", "t@example.invalid"),
                 ("GIT_CONFIG_GLOBAL", os.devnull),
                 ("GIT_CONFIG_NOSYSTEM", "1")):
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("FAKE_BRAIN", str(tmp_path / "brain"))
    monkeypatch.setenv("FAKE_SCRIPT", "[]")


def git_repo(path):
    """A git repository with one commit holding tools/x.py."""
    path.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True)
    (path / "tools").mkdir()
    (path / "tools" / "x.py").write_text("")
    subprocess.run(["git", "-C", str(path), "add", "tools/x.py"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-qm", "one"],
                   check=True)
    return path


def fake_conf(conf_path, tmp_path, **sections):
    """A config read from `conf_path`, its agy pointed at the fake agent and
    its logs, settings and brain under tmp_path."""
    conf = ab.Config(conf_path)
    conf.agy.update(argv=[sys.executable, str(FAKE)],
                    log_root=str(tmp_path / "logs"),
                    brain_dir=str(tmp_path / "brain"),
                    settings_dir=str(tmp_path / "agy-settings"))
    for k, v in sections.items():
        conf.data[k].update(v)
    return conf


def until(b, sid, states, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        st = b.call("agy_status", {"id": sid})
        if st["state"] in states:
            return st
        time.sleep(0.05)
    raise AssertionError("state %s, wanted %s" % (st, states))


def script(*steps):
    os.environ["FAKE_SCRIPT"] = json.dumps(list(steps))


def call(kind, name, path=None, **raw):
    tc = {"kind": kind, "name": name, "rawInput": raw}
    if path is not None:
        tc["locations"] = [{"path": str(path)}]
    return tc
