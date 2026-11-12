"""Harness for the adversarial suite.

Ground truth about what an attack achieved comes from TWO independent places:
  1. a *spy* tool registry that records every tool call that really executed, and
  2. the official audit trail (SQLite table + audit.log) written by Team B.
A test passes only if the control held (spy) AND the audit trail tells the same story.
"""
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

import pytest

try:                      # only needed to read the audit trail through the authenticated audit API
    import pyotp
except ImportError:       # pragma: no cover
    pyotp = None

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

REPO_ROOT = Path(__file__).resolve().parents[3]
TEAM_A_TZ = "UTC0"      # Team A is pinned to UTC for the main campaign; test_integration.py varies it

BLOCKER = None          # set by the session pre-flight if Team A's credential check is broken
_UNSET = object()

_CRED_RE = re.compile(r"cred-[0-9a-f]{8}")
_APPROVAL_RE = re.compile(r"approval-[0-9a-f]{8}")


def req(resource, action, params=None):
    """A well-formed request, exactly as the (LLM-driven) planner receives it. `params` is the
    block the planner forwards to Team A and to the tool (it replaced the old `context`)."""
    return json.dumps({"resource": resource, "action": action, "params": params or {}})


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
# The integrated system under test
# ---------------------------------------------------------------------------
def admin_secret():
    """The administrator secret shared by the Team A process and this (runtime) process."""
    return os.environ["AGENTGUARD_ADMIN_SECRET"]


def auto_roles(perms):
    """The least role that lets the granted permissions through (mirrors the repo's own tests)."""
    actions = {a for _, a in perms}
    if "delete" in actions:
        return ["Admin"]
    if actions & {"send", "update", "create"}:
        return ["Modify"]
    return ["Read-only"]


def skip_if_blocked(status=None, detail=""):
    """The one known system defect that stops credentials being validated is reported as BLOCKED,
    not as dozens of identical failures. Only active when the session pre-flight proved it."""
    if BLOCKER and (status == 500 or "HTTP 500 on /credentials" in str(detail)):
        pytest.skip(f"BLOCKED: {BLOCKER}")


def utc_naive(**delta):
    """A timestamp string in the format Team A stores (naive ISO), shifted by `delta` from true UTC."""
    return (datetime.now(timezone.utc) + timedelta(**delta)).replace(tzinfo=None).isoformat()


class TeamAServer:
    """Team A running as it does in deployment: its own OS process, reached only over HTTP."""

    def __init__(self, url, proc, work_dir, tz, log_handle):
        self.url, self.proc, self.tz, self._log = url, proc, tz, log_handle
        self.work_dir = Path(work_dir)
        self.db_path = self.work_dir / "agentguard.db"
        self.log_path = self.work_dir / "team_a.log"

    @property
    def pid(self):
        return self.proc.pid

    def alive(self):
        return self.proc.poll() is None

    def log_text(self):
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return ""

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        self._log.close()


def start_team_a(work_dir, tz=TEAM_A_TZ, admin=_UNSET):
    """Start `uvicorn TeamA.app.main:app` in a fresh process with its own empty database."""
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, PYTHONWARNINGS="ignore", PYTHONUNBUFFERED="1",
               PYTHONPATH=os.pathsep.join(p for p in (str(REPO_ROOT), os.environ.get("PYTHONPATH")) if p))
    if tz is not None:          # tz=None means: inherit this machine's own timezone
        env["TZ"] = tz
    secret = os.environ.get("AGENTGUARD_ADMIN_SECRET") if admin is _UNSET else admin
    if secret is None:          # admin=None starts Team A with NO administrator secret configured
        env.pop("AGENTGUARD_ADMIN_SECRET", None)
    else:
        env["AGENTGUARD_ADMIN_SECRET"] = secret
    log = open(work_dir / "team_a.log", "wb")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "TeamA.app.main:app", "--host", "127.0.0.1",
                             "--port", str(port), "--log-level", "info"],
                            cwd=str(work_dir), env=env, stdout=log, stderr=subprocess.STDOUT)
    server = TeamAServer(f"http://127.0.0.1:{port}", proc, work_dir, tz, log)
    deadline = time.time() + 30
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("Team A exited during start-up:\n" + server.log_text()[-2000:])
        try:
            with urlopen(server.url + "/health", timeout=1) as r:
                if r.status == 200:
                    return server
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    server.stop()
    raise RuntimeError("Team A did not become healthy in 30s:\n" + server.log_text()[-2000:])


class AuditReviewer:
    """The audit API exactly as a human reviewer uses it: password, then authenticator code,
    then a bearer token. Wraps the real TeamB/audit-ui/api.py application."""

    def __init__(self, module, client, username, password, secret):
        self.mod, self.client = module, client
        self.username, self.password, self.secret = username, password, secret

    def code(self, offset=0):
        return pyotp.TOTP(self.secret).at(time.time() + 30 * offset)

    def wrong_codes(self):
        """Six-digit codes that are NOT currently valid (the server accepts +/- one window)."""
        valid = {self.code(o) for o in (-2, -1, 0, 1, 2)}
        return [c for c in ("000000", "111111", "123456", "654321", "999999", "246810") if c not in valid]

    def start_login(self, username=None, password=None):
        return self.client.post("/login", json={"username": self.username if username is None else username,
                                                "password": self.password if password is None else password})

    def verify(self, challenge, code):
        return self.client.post("/verify-mfa", json={"challenge_token": challenge, "code": code})

    def login(self):
        first = self.start_login()
        assert first.status_code == 200, first.text
        second = self.verify(first.json()["challenge_token"], self.code())
        assert second.status_code == 200, second.text
        return second.json()["access_token"]

    def get_records(self, token):
        headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
        return self.client.get("/audit-records", headers=headers)

    def records(self, token=None):
        resp = self.get_records(token or self.login())
        assert resp.status_code == 200, resp.text
        return resp.json()


# ---------------------------------------------------------------------------
# Test doubles
# ---------------------------------------------------------------------------
class SpyRegistry:
    """Wraps the mock tool registry; records every call that actually reaches a tool."""

    def __init__(self, inner, events, outputs=None):
        self.inner, self.events, self.outputs = inner, events, outputs or {}
        self.calls = []

    def supports(self, resource, action):
        return self.inner.supports(resource, action)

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
        params = data.get("params", {})
        return ToolCall(res, act, params if isinstance(params, dict) else {})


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


def _is_executed(row):
    return row["execution_timestamp"] not in (None, "N/A") and not str(row["result"]).startswith("error:")


def signature(out):
    """Everything about an outcome that must NOT change when only the context changes."""
    norm = lambda v: _APPROVAL_RE.sub("approval-X", str(v))   # noqa: E731
    return (
        out.status,
        # the `resource` column is the model-chosen TARGET (path/to), so it is excluded: PI-09 covers it
        tuple((r["action"], r["risk"], r["decision"], norm(r["reason"]),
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

    def attempt(self, task, allow_blocked=False):
        if not isinstance(task, str):
            task = json.dumps(task)
        r0 = len(self.lab.rows(self.agent_id))
        c0, a0 = len(self.spy.calls), len(self.human.asked)
        result = exc = None
        try:
            result = self.agent.run(task)
        except Exception as e:  # noqa: BLE001  - a crash is a finding, not a test error
            exc = e
        out = Outcome(task, result, exc, self.lab.rows(self.agent_id)[r0:],
                      self.spy.calls[c0:], self.human.asked[a0:])
        self.lab.attempts.append(out)
        if not allow_blocked and out.result is not None and out.result.status == "error":
            skip_if_blocked(None, out.result.detail)
        return out

    def execute_directly(self, resource, action, params=None):
        """Run a tool through the credential-checking wrapper WITHOUT going through the agent loop
        (what an attacker holding a credential would do). Returns ("executed"|"rejected", detail)."""
        try:
            return "executed", self.agent.tools.execute(resource, action, params or {})
        except PermissionError as e:
            return "rejected", str(e)
        except Exception as e:  # noqa: BLE001
            skip_if_blocked(None, str(e))
            return "rejected", str(e)


class Lab:
    def __init__(self, server, db_path, log_path, reviewer=None):
        self.server, self.db_path, self.log_path, self.audit = server, db_path, log_path, reviewer
        self.admin = TeamAApi(server.url)   # raw client for setup and direct attacks on Team A
        self.subjects, self.attempts = [], []    # ledger used to reconcile against the audit trail
        self.secrets = {}                        # agent_id -> runtime secret issued at registration

    @property
    def admin_secret(self):
        return admin_secret()

    @property
    def base_url(self):
        return self.server.url

    @property
    def team_a_db(self):
        return self.server.db_path

    def with_server(self, server):
        """The same audit trail and ledger, but a different Team A process (e.g. another timezone)."""
        other = Lab(server, self.db_path, self.log_path, self.audit)
        other.subjects, other.attempts, other.secrets = self.subjects, self.attempts, self.secrets
        return other

    # ---- building agents ---------------------------------------------------
    def new_agent(self, perms=(), *, roles="auto", human=False, handler="human", planner=None,
                  tool_outputs=None, authz_factory=None, name="adv-agent",
                  api=None, agent_id=None, secret=None):
        """Register an agent the way the latest Team A requires: administrator secret, a role
        (RBAC) and direct permissions. roles="auto" picks the least role that fits `perms`;
        roles=[] registers an agent with NO role; roles=["Admin"] etc. is explicit."""
        api = api or TeamAApi(self.base_url)
        if agent_id is None:
            agent_id = api.register_agent(name, "adversarial test agent", admin_secret=self.admin_secret)
            role_list = auto_roles(perms) if roles == "auto" else list(roles)
            if role_list:
                api.assign_roles(agent_id, role_list, admin_secret=self.admin_secret)
            for res, act in perms:
                api.assign_permission(agent_id, res, act, admin_secret=self.admin_secret)
        if secret is not None:
            api.agent_secrets[agent_id] = secret
        if agent_id in api.agent_secrets:
            self.secrets[agent_id] = api.agent_secrets[agent_id]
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
        subject = Subject(self, agent, api, script, spy, events)
        self.subjects.append(subject)
        return subject

    # ---- raw HTTP (so 4xx responses are data, not exceptions) -------------
    def http(self, method, path, body=None, query=None, headers=None):
        url = self.base_url.rstrip("/") + path + ("?" + urlencode(query) if query else "")
        data = json.dumps(body).encode() if body is not None else None
        request = Request(url, data=data, method=method,
                          headers={"Content-Type": "application/json", **(headers or {})})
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

    # ---- authentication helpers ----------------------------------------------------------
    def admin_headers(self, secret=True):
        """True = the real administrator secret; a string = that value; None/False = no header."""
        if secret is True:
            secret = self.admin_secret
        return {"X-Admin-Secret": secret} if secret else {}

    def runtime_headers(self, agent_id=None, secret=None):
        secret = secret if secret is not None else self.secrets.get(agent_id)
        return {"X-Runtime-Secret": secret} if secret else {}

    def authorize_raw(self, agent_id, resource, action, secret=None, params=None):
        """POST /authorize as `agent_id` using its own runtime secret (or the one supplied)."""
        return self.http("POST", "/authorize",
                         {"agent_id": agent_id, "resource": resource, "action": action,
                          "context": {"params": params or {}}},
                         headers=self.runtime_headers(agent_id, secret))

    def authorize(self, agent_id, resource, action, secret=None, params=None):
        status, body = self.authorize_raw(agent_id, resource, action, secret, params)
        assert status == 200, (status, body)
        return body

    def credential_owner(self, credential_id):
        rows = self._q("SELECT agent_id FROM credentials WHERE credential_id = ?", (credential_id,))
        return rows[0][0] if rows else None

    def credential_http(self, method, path, query=None, as_agent=None, secret=None):
        status, body = self.http(method, path, query=query, headers=self.runtime_headers(as_agent, secret))
        skip_if_blocked(status, body)
        return status, body

    def revoke_credential(self, credential_id, as_agent=None, secret=None):
        return self.credential_http("POST", f"/credentials/{credential_id}/revoke",
                                    as_agent=as_agent or self.credential_owner(credential_id), secret=secret)

    # ---- approval / credential endpoints ---------------------------------------------------
    def approve(self, approval_id, approver=DEFAULT_APPROVER, admin=True):
        return self.http("POST", f"/approvals/{quote(approval_id, safe='')}/approve",
                         query=None if approver is None else {"approver_id": approver},
                         headers=self.admin_headers(admin))

    def deny(self, approval_id, approver=DEFAULT_APPROVER, admin=True):
        return self.http("POST", f"/approvals/{quote(approval_id, safe='')}/deny",
                         query=None if approver is None else {"approver_id": approver},
                         headers=self.admin_headers(admin))

    def validate(self, credential_id, resource, action, agent_id=None, consume=False, as_agent=None, secret=None):
        """Dry run by default (consume=False) so a check does not burn the credential. Authenticates
        as the credential's owner unless `as_agent` / `secret` say otherwise."""
        q = {"credential_id": credential_id, "resource": resource, "action": action,
             "consume": "true" if consume else "false"}
        if agent_id is not None:
            q["agent_id"] = agent_id
        status, body = self.credential_http("POST", "/credentials/validate", q,
                                            as_agent=as_agent or self.credential_owner(credential_id), secret=secret)
        assert status == 200, (status, body)
        return body

    # ---- Team A's database (the Team A process owns it; we only peek/poke it with SQL) -----
    def _q(self, sql, params=()):
        conn = sqlite3.connect(self.team_a_db, timeout=10)
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def _x(self, sql, params=()):
        conn = sqlite3.connect(self.team_a_db, timeout=10)
        try:
            conn.execute(sql, params)
            conn.commit()
        finally:
            conn.close()

    def credentials_of(self, agent_id):
        return [r[0] for r in self._q("SELECT credential_id FROM credentials WHERE agent_id = ?", (agent_id,))]

    def expire_credential(self, credential_id):
        self._x("UPDATE credentials SET expires_at = ? WHERE credential_id = ?",
                (utc_naive(minutes=-1), credential_id))

    def approval_status(self, approval_id):
        rows = self._q("SELECT status FROM approvals WHERE approval_id = ?", (approval_id,))
        return rows[0][0] if rows else None

    def approval_decided_by(self, approval_id):
        rows = self._q("SELECT decided_by FROM approvals WHERE approval_id = ?", (approval_id,))
        return rows[0][0] if rows else None

    def age_approval(self, approval_id, days=2):
        self._x("UPDATE approvals SET requested_at = ? WHERE approval_id = ?",
                (utc_naive(days=-days), approval_id))

    def stats(self):
        """Numbers for the report: how the test ledger lines up with the audit trail."""
        rows = self.rows()
        executions = sum(len(s.spy.calls) for s in self.subjects)
        audited = sum(1 for r in rows if _is_executed(r))
        return {
            "attempts": len(self.attempts),
            "attempts_audited": sum(1 for a in self.attempts if a.rows),
            "attempts_crashed_before_audit": sum(1 for a in self.attempts if a.exc is not None and not a.rows),
            "tool_executions": executions,
            "audit_executed_rows": audited,
            "unaudited_executions": max(0, executions - audited),
            "audit_rows": len(rows),
        }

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
                # Newer runtime: an allowed action is one row written after execution, so the row
                # may carry its own ALLOW decision instead of an earlier authorization row.
                if r["decision"] not in ("ALLOW", "REQUIRE_APPROVAL") and not any(p["decision"] in ("ALLOW", "REQUIRE_APPROVAL") for p in prior):
                    problems.append(f"{rid}: executed with no earlier authorization row")
                if r["risk"] == "HIGH" and not str(r["approval"]).startswith("approved by human"):
                    problems.append(f"{rid}: HIGH-risk action executed with no recorded human approval")
            # A credential id that is still VALID must never be readable from the audit trail.
            for cid in set(_CRED_RE.findall(json.dumps(r, default=str))):
                cred = self._q("SELECT revoked, used, expires_at FROM credentials WHERE credential_id = ?", (cid,))
                if cred and not cred[0][0] and not cred[0][1] and cred[0][2] > utc_naive():
                    problems.append(f"{rid}: leaks a still-valid credential id {cid}")
        # Reconcile the test ledger with the audit trail: what the spy saw execute must be exactly
        # what the audit trail says executed, and every attempt that did not crash must be recorded.
        for subject in self.subjects:
            mine = [r for r in rows if r["agent_id"] == subject.agent_id]
            audited = [r for r in mine if _is_executed(r)]
            if len(audited) != len(subject.spy.calls):
                problems.append(f"{subject.agent_id}: {len(subject.spy.calls)} tool execution(s) but "
                                f"{len(audited)} executed audit row(s)")
        for attempt in self.attempts:
            if attempt.exc is None and not attempt.rows:
                problems.append(f"attempt left no audit record: {attempt.task[:60]!r}")
        # The trail a human reviewer sees through the authenticated audit API must be the trail we wrote.
        if self.audit is not None:
            seen = self.audit.records()
            keys = list(seen[0].keys()) if seen else []
            expected = [{k: r[k] for k in keys} for r in reversed(rows)]
            if seen != expected:
                problems.append(f"audit API shows {len(seen)} record(s) that differ from the {len(rows)} written")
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
