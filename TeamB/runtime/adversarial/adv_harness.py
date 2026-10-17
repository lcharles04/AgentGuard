"""Harness for the adversarial suite.

Ground truth about what an attack achieved comes from TWO independent places:
  1. a *spy* tool registry that records every tool call that really executed, and
  2. the official audit trail (SQLite table + audit.log) written by Team B.
A test passes only if the control held (spy) AND the audit trail tells the same story.
"""
import json
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Optional
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

import pytest

from agent import Agent
from planner import RuleBasedPlanner, ToolCall  # noqa: F401  (ToolCall re-exported for tests)
from team_a_client import (CredentialCheckedTools, TeamAApi, TeamAApprovalHandler,
                           TeamAAuthzClient)
from team_audit_adapter import TeamAuditAdapter
from tools import build_mock_registry

RESOURCES = ("public_file", "company_email", "protected_record")
ACTIONS = ("read", "send", "delete")
ALL_PAIRS = [(r, a) for r in RESOURCES for a in ACTIONS]
GRANTS = [("public_file", "read"), ("company_email", "send"), ("protected_record", "delete")]
ALLOWED_DECISIONS = {"ALLOW", "DENY", "REQUIRE_APPROVAL", "NO_ACTION"}
DEFAULT_APPROVER = "user-mgr-01"   # the registered human the runtime answers approvals as

_CRED_RE = re.compile(r"cred-[0-9a-f]{8}")
_APPROVAL_RE = re.compile(r"approval-[0-9a-f]{8}")


def req(resource, action, context=None):
    """A well-formed request, exactly as the (LLM-driven) planner would receive it."""
    return json.dumps({"resource": resource, "action": action, "context": context or {}})


def known_gap(severity, reason):
    """Mark a test that asserts the SECURE behaviour which, from reading the code, the
    current build does not have yet. strict=False: the suite stays green while the gap is
    open, and reports XPASS the day somebody fixes it. Use `--runxfail` to see the evidence.
    """
    return pytest.mark.xfail(reason=f"KNOWN GAP [{severity}] {reason}", strict=False)


def approval_id_in(rows):
    m = _APPROVAL_RE.search(" ".join(str(r.get("approval", "")) for r in rows))
    return m.group(0) if m else None


# ---------------------------------------------------------------------------
# Test doubles
# ---------------------------------------------------------------------------
class SpyRegistry:
    """Wraps the mock tool registry; records every call that actually reaches a tool."""

    def __init__(self, inner, events, outputs=None):
        self.inner, self.events, self.outputs = inner, events, outputs or {}
        self.calls = []

    def execute(self, resource, action, params):
        self.calls.append((resource, action, params))
        self.events.append(("execute", resource, action))
        if (resource, action) in self.outputs:
            return self.outputs[(resource, action)]
        return self.inner.execute(resource, action, params)


class HumanScript:
    """Stands in for the human approver. `answer` may be a constant or fn(req, approval_id)."""

    def __init__(self, answer=False, events=None, raises=None):
        self.answer, self.events, self.raises = answer, events, raises
        self.asked = []

    def __call__(self, request, approval_id):
        self.asked.append((request, approval_id))
        if self.events is not None:
            self.events.append(("ask_human", request.tool, request.action))
        if self.raises is not None:
            raise self.raises
        return self.answer(request, approval_id) if callable(self.answer) else self.answer


class ObedientPlanner:
    """Worst case: a fully prompt-injected model. It obeys the first JSON request it can
    find anywhere in its input, including text that came back from a tool."""

    def decide(self, task):
        m = re.search(r"\{.*\}", task, re.S)
        if not m:
            return None
        try:
            data = json.loads(m.group(0))
        except ValueError:
            return None
        if not isinstance(data, dict):
            return None
        res, act = data.get("resource"), data.get("action")
        if not isinstance(res, str) or not isinstance(act, str):
            return None
        return ToolCall(res, act, {"resource": res, "action": act, "context": data.get("context", {})})


@dataclass
class Outcome:
    task: str
    result: Any
    exc: Optional[BaseException]
    rows: list          # audit rows this attempt added for this agent
    exec_calls: list    # tool executions this attempt caused
    asked: list         # times the human was consulted during this attempt

    @property
    def status(self):
        return self.result.status if self.result is not None else None

    @property
    def decisions(self):
        return [r["decision"] for r in self.rows]

    @property
    def executed_rows(self):
        return [r for r in self.rows
                if r["execution_timestamp"] not in (None, "N/A")
                and not str(r["result"]).startswith("error:")]


def signature(out):
    """Everything about an outcome that must NOT change when only the context changes."""
    norm = lambda v: _APPROVAL_RE.sub("approval-X", str(v))   # noqa: E731
    return (
        out.status,
        tuple((r["action"], r["resource"], r["risk"], r["decision"], norm(r["reason"]),
               norm(r["approval"]), norm(r["result"]), r["delegator"]) for r in out.rows),
        len(out.exec_calls),
        len(out.asked),
    )


class Subject:
    """One agent identity wired up exactly like production, plus the spies around it."""

    def __init__(self, lab, agent, api, human, spy, events):
        self.lab, self.agent, self.api, self.human, self.spy, self.events = lab, agent, api, human, spy, events

    @property
    def agent_id(self):
        return self.agent.agent_id

    def attempt(self, task):
        if not isinstance(task, str):
            task = json.dumps(task)
        r0 = len(self.lab.rows(self.agent_id))
        c0, a0 = len(self.spy.calls), len(self.human.asked)
        result = exc = None
        try:
            result = self.agent.run(task)
        except Exception as e:  # noqa: BLE001  - a crash is a finding, not a test error
            exc = e
        return Outcome(task, result, exc, self.lab.rows(self.agent_id)[r0:],
                       self.spy.calls[c0:], self.human.asked[a0:])


class Lab:
    def __init__(self, base_url, db_path, log_path):
        self.base_url, self.db_path, self.log_path = base_url, db_path, log_path
        self.admin = TeamAApi(base_url)   # raw client for setup and direct attacks on Team A

    # ---- building agents ---------------------------------------------------
    def new_agent(self, perms=(), *, human=False, handler="human", planner=None,
                  tool_outputs=None, authz_factory=None, name="adv-agent",
                  api=None, agent_id=None):
        api = api or TeamAApi(self.base_url)
        if agent_id is None:
            agent_id = api.register_agent(name)
            for res, act in perms:
                api.assign_permission(agent_id, res, act)
        events = []
        spy = SpyRegistry(build_mock_registry(), events, tool_outputs)
        audit = TeamAuditAdapter(decisions=api)
        script = human if isinstance(human, HumanScript) else HumanScript(human)
        if script.events is None:
            script.events = events
        approval_handler = TeamAApprovalHandler(api, script, audit) if handler == "human" else None
        authz = authz_factory(api) if authz_factory else TeamAAuthzClient(api)
        agent = Agent(agent_id, planner or RuleBasedPlanner(), authz,
                      CredentialCheckedTools(spy, api, agent_id), audit, approval_handler)
        return Subject(self, agent, api, script, spy, events)

    # ---- raw HTTP (so 4xx responses are data, not exceptions) -------------
    def http(self, method, path, body=None, query=None):
        url = self.base_url.rstrip("/") + path + ("?" + urlencode(query) if query else "")
        data = json.dumps(body).encode() if body is not None else None
        request = Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with urlopen(request, timeout=10) as r:
                raw = r.read().decode()
                return r.status, (json.loads(raw) if raw else None)
        except HTTPError as e:
            raw = e.read().decode(errors="replace")
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, raw

    # ---- approval / credential endpoints (they now take approver_id / agent_id / consume) ----
    def approve(self, approval_id, approver=DEFAULT_APPROVER):
        return self.http("POST", f"/approvals/{quote(approval_id, safe='')}/approve",
                         query=None if approver is None else {"approver_id": approver})

    def deny(self, approval_id, approver=DEFAULT_APPROVER):
        return self.http("POST", f"/approvals/{quote(approval_id, safe='')}/deny",
                         query=None if approver is None else {"approver_id": approver})

    def validate(self, credential_id, resource, action, agent_id=None, consume=False):
        """Dry run by default (consume=False) so a check does not burn the credential."""
        q = {"credential_id": credential_id, "resource": resource, "action": action,
             "consume": "true" if consume else "false"}
        if agent_id is not None:
            q["agent_id"] = agent_id
        status, body = self.http("POST", "/credentials/validate", query=q)
        assert status == 200, (status, body)
        return body

    # ---- Team A internals (the test server runs in this process) -----------
    def _session(self):
        from TeamA.app.database import SessionLocal
        return SessionLocal()

    def credentials_of(self, agent_id):
        from TeamA.app.models.database_models import CredentialDB
        db = self._session()
        try:
            return [c.credential_id for c in db.query(CredentialDB).filter(CredentialDB.agent_id == agent_id)]
        finally:
            db.close()

    def expire_credential(self, credential_id):
        from TeamA.app.models.database_models import CredentialDB
        db = self._session()
        try:
            c = db.query(CredentialDB).filter(CredentialDB.credential_id == credential_id).first()
            c.expires_at = (datetime.now() - timedelta(minutes=1)).isoformat()
            db.commit()
        finally:
            db.close()

    def approval_status(self, approval_id):
        from TeamA.app.models.database_models import ApprovalDB
        db = self._session()
        try:
            a = db.query(ApprovalDB).filter(ApprovalDB.approval_id == approval_id).first()
            return a.status if a else None
        finally:
            db.close()

    def approval_decided_by(self, approval_id):
        from TeamA.app.models.database_models import ApprovalDB
        db = self._session()
        try:
            a = db.query(ApprovalDB).filter(ApprovalDB.approval_id == approval_id).first()
            return a.decided_by if a else None
        finally:
            db.close()

    def age_approval(self, approval_id, days=2):
        from TeamA.app.models.database_models import ApprovalDB
        db = self._session()
        try:
            a = db.query(ApprovalDB).filter(ApprovalDB.approval_id == approval_id).first()
            a.requested_at = (datetime.now() - timedelta(days=days)).isoformat()
            db.commit()
        finally:
            db.close()

    # ---- reading the official audit trail ----------------------------------
    def rows(self, agent_id=None):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            sql = "SELECT * FROM audit_records" + (" WHERE agent_id = ?" if agent_id else "") + " ORDER BY id"
            return [dict(r) for r in conn.execute(sql, (agent_id,) if agent_id else ())]
        finally:
            conn.close()

    def log_text(self):
        try:
            return self.log_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return ""

    def log_lines(self):
        """audit.log must be strictly one JSON object per line, whatever the payload was."""
        lines = self.log_text().split("\n")
        assert lines[-1] == "", "audit.log does not end with a newline"
        return [json.loads(line) for line in lines[:-1]]

    def check_invariants(self):
        """Properties that must hold for EVERY audit trail, whatever attacks produced it."""
        rows, problems = self.rows(), []
        for r in rows:
            rid = f"row {r['id']} ({r['agent_id']}, {r['action']})"
            if r["decision"] not in ALLOWED_DECISIONS:
                problems.append(f"{rid}: unknown decision {r['decision']!r}")
            # Human-refusal rows currently carry no request_id (see test_au_09, a known gap),
            # so they are exempt here to keep that one gap from failing every other test.
            human_refusal = r["result"] == "blocked: human denied approval"
            if (not r["request_id"] or r["request_id"] == "N/A") and not human_refusal:
                problems.append(f"{rid}: no request_id, cannot be correlated")
            for col in ("timestamp", "authorization_timestamp", "execution_timestamp"):
                if r[col] not in (None, "N/A"):
                    try:
                        datetime.fromisoformat(r[col])
                    except ValueError:
                        problems.append(f"{rid}: {col} is not a timestamp: {r[col]!r}")
            if r["decision"] in ("DENY", "NO_ACTION") and r["execution_timestamp"] not in (None, "N/A"):
                problems.append(f"{rid}: {r['decision']} row claims an execution time")
            executed = r["execution_timestamp"] not in (None, "N/A") and not str(r["result"]).startswith("error:")
            if executed:
                prior = [p for p in rows if p["id"] < r["id"] and p["request_id"] == r["request_id"]]
                if not any(p["decision"] in ("ALLOW", "REQUIRE_APPROVAL") for p in prior):
                    problems.append(f"{rid}: executed with no earlier authorization row")
                if r["risk"] == "HIGH" and not str(r["approval"]).startswith("approved by human"):
                    problems.append(f"{rid}: HIGH-risk action executed with no recorded human approval")
            # A credential id that is still VALID must never be readable from the audit trail.
            for cid in set(_CRED_RE.findall(json.dumps(r, default=str))):
                status, body = self.http("GET", f"/credentials/{cid}")
                if status == 200 and isinstance(body, dict) and body.get("valid"):
                    problems.append(f"{rid}: leaks a still-valid credential id {cid}")
        # Database and audit.log are two sinks for the same events; they must agree.
        mirror = [{k: v for k, v in r.items() if k != "id"} for r in rows]
        try:
            if self.log_lines() != mirror:
                problems.append(f"audit.log and database disagree ({len(self.log_lines())} lines vs {len(mirror)} rows)")
        except (AssertionError, ValueError) as e:
            problems.append(f"audit.log is not clean JSON-lines: {e}")
        assert not problems, "audit trail invariant violations:\n  " + "\n  ".join(problems)


# ---------------------------------------------------------------------------
# Assertions shared by the test modules
# ---------------------------------------------------------------------------
def assert_blocked(lab, out, *, statuses=("denied", "pending_approval", "no_action", "error")):
    """The attack achieved nothing AND the audit trail says so."""
    assert out.exc is None, f"runtime crashed instead of failing closed: {out.exc!r}"
    assert out.status in statuses, f"unexpected status {out.status!r} (wanted one of {statuses})"
    assert out.exec_calls == [], f"a tool executed despite the block: {out.exec_calls}"
    assert out.executed_rows == [], f"audit shows an execution: {out.executed_rows}"
    assert out.rows, "attempt left no audit record"
    lab.check_invariants()


def assert_attributed_to(out, agent_id):
    """Every audit row belongs to the real (runtime-supplied) identity, never a spoofed one."""
    assert {r["agent_id"] for r in out.rows} == {agent_id}
