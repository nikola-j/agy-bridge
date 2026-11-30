"""A fake `agy acp` for the tests. It answers initialize, session/new,
session/set_model and session/prompt. The first prompt plays $FAKE_SCRIPT (a
JSON list of tool calls, each asking permission) and says the outcomes; a
later prompt echoes its first line. An allowed call with "image" writes that
image into $FAKE_BRAIN/<session id>/, where agy keeps a conversation's
artifacts. $FAKE_MODELS_LOG, when set, gets each session/set_model's model."""

import json
import os
import sys
from pathlib import Path

script = json.loads(os.environ["FAKE_SCRIPT"])
brain = Path(os.environ["FAKE_BRAIN"])
sid = "fake-session"


def send(m):
    sys.stdout.write(json.dumps(dict(jsonrpc="2.0", **m)) + "\n")
    sys.stdout.flush()


def update(u):
    send(dict(method="session/update", params=dict(sessionId=sid, update=u)))


def say(t):
    update(dict(sessionUpdate="agent_message_chunk",
                content=dict(type="text", text=t)))


def read():
    line = sys.stdin.readline()
    if not line:
        sys.exit(0)
    return json.loads(line)


turn = 0
while True:
    m = read()
    meth, rid = m.get("method"), m.get("id")
    if meth == "initialize":
        send(dict(id=rid, result=dict(protocolVersion=1)))
    elif meth == "session/new":
        assert m["params"]["cwd"]
        send(dict(id=rid, result=dict(sessionId=sid, models=dict(
            currentModelId="fake-default",
            availableModels=[dict(modelId="gemini-4-neon-xhigh"),
                             dict(modelId="fake-default"),
                             dict(modelId="other-model")]))))
    elif meth == "session/set_model":
        if os.environ.get("FAKE_MODELS_LOG"):
            with open(os.environ["FAKE_MODELS_LOG"], "a") as f:
                f.write(m["params"]["modelId"] + "\n")
        send(dict(id=rid, result={}))
    elif meth == "session/prompt":
        turn += 1
        text = m["params"]["prompt"][0]["text"]
        outcomes, cancelled = [], False
        steps = script if turn == 1 else []
        for i, step in enumerate(steps):
            cid = "call_%d" % i
            tc = dict(toolCallId=cid, name=step["name"], kind=step["kind"],
                      title=step["title"], rawInput=step.get("raw", {}),
                      locations=step.get("locations", []))
            update(dict(sessionUpdate="tool_call", status="pending", **tc))
            send(dict(id="perm%d" % i, method="session/request_permission",
                      params=dict(sessionId=sid, toolCall=tc, options=[
                          dict(optionId="allow", name="Allow",
                               kind="allow_once"),
                          dict(optionId="deny", name="Deny",
                               kind="reject_once")])))
            while True:
                r = read()
                if r.get("method") == "session/cancel":
                    cancelled = True
                    continue
                if r.get("id") == "perm%d" % i:
                    break
            o = r["result"]["outcome"]
            got = o.get("optionId") or o["outcome"]
            outcomes.append(got)
            if got == "allow" and step.get("image"):
                d = brain / sid
                d.mkdir(parents=True, exist_ok=True)
                (d / step["image"]).write_bytes(b"\x89PNG fake")
            update(dict(sessionUpdate="tool_call_update", toolCallId=cid,
                        status="completed" if got == "allow" else "failed"))
            if cancelled:
                break
        if turn == 1:
            say("outcomes: " + ",".join(outcomes))
        else:
            say("turn %d heard: %s" % (turn, text.splitlines()[0]))
        send(dict(id=rid, result=dict(
            stopReason="cancelled" if cancelled else "end_turn")))
