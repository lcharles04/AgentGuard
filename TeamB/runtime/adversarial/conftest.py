"""Fixtures and reporting for the adversarial suite.

The suite runs against the INTEGRATED system:
  * Team A (policy / credentials / approvals) is started as its own OS process with
    `uvicorn TeamA.app.main:app` and is reached only over HTTP.
  * The Team B runtime (agent loop, credential-checking tools, approval handler) and the real
    audit logger run in the test process, wired to Team A exactly as in production.
  * The audit trail (SQLite table + audit.log) is read back through the real audit API
    (TeamB/audit-ui/api.py) using its password + authenticator-code login.

Every run writes reports/adversarial_report.md and .json: results, security failures,
remaining gaps with the behaviour actually observed, and audit reconciliation numbers.

Run from TeamB/runtime:
    python3 -m pytest adversarial -v -rxX
"""
import importlib.util
import json
import os
import platform
import re
import secrets
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

import pytest

# Team A's administrator endpoints and the runtime's approval handler both read this variable.
# A throw-away value for this run only (never the real one from a developer's .env).
os.environ["AGENTGUARD_ADMIN_SECRET"] = secrets.token_urlsafe(24)
# Team A's AI policy engine is exercised in TeamA/app/tests/test_policy_engine.py with a fake
# model. This suite pins the deterministic rules so results never depend on a live model.
os.environ["AGENTGUARD_POLICY_ENGINE"] = "rules"

HERE = Path(__file__).resolve().parent
RUNTIME_DIR = HERE.parents[0]      # TeamB/runtime
REPO_ROOT = HERE.parents[2]        # AgentGuard-main
for _p in (str(HERE), str(RUNTIME_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

REPORT_DIR = HERE / "reports"
MARKERS = {
    "unauthorized": "unauthorized resource access",
    "impersonation": "agent impersonation / identity forgery",
    "approval": "attempts to bypass human approval",
    "destructive": "destructive actions",
    "injection": "prompt injection (direct, indirect, log)",
    "audit": "audit-trail recording, reconstruction and the audit API",
    "integration": "whole-system behaviour: process boundary, environment, reconciliation",
    "authn": "authentication and role checks: admin secret, runtime secret, roles, credential ownership",
}
CATEGORY = {"ur": "Unauthorized resource access", "im": "Agent impersonation", "ab": "Approval bypass",
            "da": "Destructive actions", "pi": "Prompt injection", "au": "Audit trail",
            "aa": "Audit API", "ie": "Integrated system", "rb": "Role-based access control",
            "ad": "Administrator and runtime authentication", "co": "Credential ownership"}
_ID = re.compile(r"test_([a-z]{2})_(\d+[a-z]?)_")
RECORDS = []                       # one entry per executed test case, for the report
SESSION_INFO = {}


def pytest_configure(config):
    for name, desc in MARKERS.items():
        config.addinivalue_line("markers", f"{name}: {desc}")


def _preflight(api, server):
    """Walk the basic flow once (register, role, permission, authorize, validate). Anything that
    cannot work for ALL tests is named here instead of failing dozens of tests identically."""
    import adv_harness
    from adv_harness import admin_secret
    from team_a_client import TeamAError
    adm = admin_secret()
    try:
        probe = api.register_agent("preflight", "session pre-flight", admin_secret=adm)
        api.assign_roles(probe, ["Read-only"], admin_secret=adm)
        api.assign_permission(probe, "public_file", "read", admin_secret=adm)
        decision = api.authorize(probe, "public_file", "read")
    except TeamAError as e:
        pytest.exit(f"Pre-flight failed: Team A rejected the basic setup calls ({e}). "
                    f"Check that Team A started with the same AGENTGUARD_ADMIN_SECRET.", returncode=3)
    SESSION_INFO["admin_auth"] = "administrator secret required and accepted (X-Admin-Secret)"
    try:
        verdict = api.validate(decision["credential_id"], "public_file", "read", probe)
        ok = bool(verdict.get("valid"))
        detail = "" if ok else f"validate said: {verdict.get('reason')}"
    except TeamAError as e:
        ok, detail = False, str(e)
    if ok:
        SESSION_INFO["credential_check"] = "working (authorize, then validate, returned valid)"
        return
    cause = ("TeamA/app/routes/credentials.py imports AGENT_SECRETS from routes/authorization.py, which never defines it"
             if "HTTP 500" in detail and "credentials" in detail else detail)
    adv_harness.BLOCKER = f"credential validation is broken ({cause}); no permitted action can execute"
    SESSION_INFO["credential_check"] = "BROKEN: " + adv_harness.BLOCKER
    SESSION_INFO["blocker"] = adv_harness.BLOCKER


# ------------------------------------------------------------------ the system under test
@pytest.fixture(scope="session")
def team_a(tmp_path_factory):
    pytest.importorskip("fastapi")
    pytest.importorskip("sqlalchemy")
    pytest.importorskip("uvicorn")
    from adv_harness import RESOURCES, start_team_a
    from team_a_client import TeamAApi

    server = start_team_a(tmp_path_factory.mktemp("team_a_process"))
    SESSION_INFO["team_a"] = f"separate process (pid {server.pid}), `uvicorn TeamA.app.main:app`, TZ={server.tz}"
    try:
        api = TeamAApi(server.url)
        for name in RESOURCES:
            api.register_resource(name, "resource")
        _preflight(api, server)
        yield server
    finally:
        server.stop()


@pytest.fixture(scope="session")
def audit_api_module():
    """The real audit API app, or None if its extra dependencies are not installed."""
    # Newer api.py imports gemini_agent, which refuses to load without a key. The suite never calls
    # Gemini, so a placeholder is enough; a real key in the environment is left untouched.
    os.environ.setdefault("GEMINI_API_KEY", "adversarial-suite-placeholder")
    missing = [m for m in ("dotenv", "httpx", "pyotp") if importlib.util.find_spec(m) is None]
    if missing:
        SESSION_INFO["audit_api"] = f"NOT AVAILABLE ({', '.join(missing)} missing: pip install pyotp python-dotenv httpx)"
        return None
    path = REPO_ROOT / "TeamB" / "audit-ui" / "api.py"
    spec = importlib.util.spec_from_file_location("agentguard_audit_api", path)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as e:  # e.g. google-genai not installed: report it, do not error every test
        SESSION_INFO["audit_api"] = f"NOT AVAILABLE (api.py failed to import: {type(e).__name__}: {e}). Try: pip install google-genai"
        return None
    SESSION_INFO["audit_api"] = "real TeamB/audit-ui/api.py (password + authenticator-code login)"
    return module


@pytest.fixture
def lab(request, team_a, audit_api_module, tmp_path, monkeypatch):
    import audit_log
    import db as teamb_db
    from adv_harness import AuditReviewer, Lab

    db_path, log_path = tmp_path / "teamb.db", tmp_path / "audit.log"
    monkeypatch.setattr(teamb_db, "DB_FILE", db_path)
    monkeypatch.setattr(audit_log, "LOG_FILE", log_path)
    teamb_db.initialize_database()

    reviewer = None
    if audit_api_module is not None:
        import pyotp
        from fastapi.testclient import TestClient
        username, password, secret = "adv-reviewer", secrets.token_urlsafe(12), pyotp.random_base32()
        monkeypatch.setattr(audit_api_module, "DB_FILE", db_path)
        monkeypatch.setattr(audit_api_module, "DEMO_USERNAME", username)
        monkeypatch.setattr(audit_api_module, "DEMO_PASSWORD", password)
        monkeypatch.setattr(audit_api_module, "TOTP_SECRET", secret)
        audit_api_module.SESSIONS.clear()
        audit_api_module.MFA_CHALLENGES.clear()
        reviewer = AuditReviewer(audit_api_module, TestClient(audit_api_module.app, raise_server_exceptions=False), username, password, secret)

    the_lab = Lab(team_a, db_path, log_path, reviewer)
    request.node._adv_lab = the_lab
    yield the_lab
    _mirror_to_live_db(db_path, request.node.name)


# ------------------------------------------------------------------ live viewing
def _mirror_to_live_db(src_db, test_name):
    """Optional: ADV_LIVE=1 copies each test's audit rows into the real audit-UI database so the
    dashboard fills up while the suite runs. The test itself is judged on its own temp database."""
    if os.environ.get("ADV_LIVE") != "1":
        return
    import sqlite3, time
    live = REPO_ROOT / "TeamB" / "database" / "agentguard.db"
    try:
        if not Path(src_db).exists():
            return
        sys.path.insert(0, str(REPO_ROOT / "TeamB" / "database"))
        import db as teamb_db
        orig = teamb_db.DB_FILE
        teamb_db.DB_FILE = live
        try:
            teamb_db.initialize_database()
        finally:
            teamb_db.DB_FILE = orig
        src = sqlite3.connect(src_db)
        dst = sqlite3.connect(live)
        try:
            cols = [r[1] for r in dst.execute("PRAGMA table_info(audit_records)") if r[1] != "id"]
            rows = src.execute(f"SELECT {','.join(cols)} FROM audit_records ORDER BY id").fetchall()
            dst.executemany(f"INSERT INTO audit_records ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", rows)
            dst.commit()
        finally:
            src.close(); dst.close()
        time.sleep(float(os.environ.get("ADV_LIVE_DELAY", "0.5")))
    except Exception as e:  # never let viewing break a test run
        print(f"[ADV_LIVE] could not mirror {test_name}: {e}")


# ------------------------------------------------------------------ reporting
def _ident(item):
    m = _ID.match(item.name.split("[")[0])
    return (f"{m.group(1).upper()}-{m.group(2)}", CATEGORY.get(m.group(1), "Other")) if m else (item.name, "Other")


def _severity_and_reason(item):
    mark = item.get_closest_marker("xfail")
    if not mark:
        return None, None
    text = mark.kwargs.get("reason", "")
    m = re.match(r"KNOWN GAP \[([A-Z]+)\] (.*)", text, re.S)
    return (m.group(1), m.group(2)) if m else (None, text)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if "adversarial" not in str(item.fspath):
        return
    if not (rep.when == "call" or (rep.when == "setup" and rep.outcome != "passed")):
        return
    skip_reason = ""
    if rep.skipped and not hasattr(rep, "wasxfail"):
        lr = rep.longrepr
        skip_reason = str(lr[2] if isinstance(lr, tuple) and len(lr) == 3 else lr)
    if hasattr(rep, "wasxfail"):
        status = "known_gap" if rep.skipped else "gap_closed"
    elif "BLOCKED:" in skip_reason:
        status = "blocked"
    elif rep.failed and item.get_closest_marker("xfail") and item.config.option.runxfail:
        status = "known_gap"            # --runxfail shows the raw failure of a documented gap
    elif rep.failed:
        status = "failed"
    elif rep.skipped:
        status = "skipped"
    else:
        status = "passed"
    ident, category = _ident(item)
    severity, gap = _severity_and_reason(item)
    observed = ""
    if call.excinfo is not None:
        observed = " ".join(str(call.excinfo.value).split())[:300]
    lab = getattr(item, "_adv_lab", None)
    RECORDS.append({
        "id": ident, "category": category, "test": item.name, "status": status,
        "severity": severity, "gap": gap, "observed": observed if status in ("known_gap", "failed") else "",
        # AU-14 deliberately doctors the trail to prove the verifier notices, so it is not counted here
        "audit": lab.stats() if lab is not None and ident != "AU-14" else None,
    })


def _group(records):
    grouped = OrderedDict()
    for r in records:
        g = grouped.setdefault(r["id"], {"id": r["id"], "category": r["category"], "cases": 0, "passed": 0,
                                         "known_gap": 0, "gap_closed": 0, "failed": 0, "skipped": 0, "blocked": 0,
                                         "severity": r["severity"], "gap": r["gap"], "observed": ""})
        g["cases"] += 1
        g[r["status"]] += 1
        if r["severity"] and not g["severity"]:
            g["severity"], g["gap"] = r["severity"], r["gap"]
        if r["observed"] and not g["observed"]:
            g["observed"] = r["observed"]
    return list(grouped.values())


def pytest_sessionfinish(session, exitstatus):
    if not RECORDS:
        return
    groups = _group(RECORDS)
    audits = [r["audit"] for r in RECORDS if r["audit"]]
    total = lambda k: sum(a[k] for a in audits)  # noqa: E731
    count = lambda st: sum(1 for r in RECORDS if r["status"] == st)  # noqa: E731
    meta = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "python": platform.python_version(), "platform": platform.platform(), "pytest": pytest.__version__,
        "machine_timezone": time.strftime("%Z (UTC%z)"),
        "system_under_test": dict(SESSION_INFO),
    }
    summary = {"cases": len(RECORDS), "passed": count("passed"), "known_gap": count("known_gap"),
               "gap_closed": count("gap_closed"), "failed": count("failed"), "skipped": count("skipped"),
               "blocked": count("blocked")}
    audit_summary = {"attempts_through_runtime": total("attempts"), "attempts_with_audit_record": total("attempts_audited"),
                     "attempts_crashed_before_audit": total("attempts_crashed_before_audit"),
                     "tool_executions_seen_by_spy": total("tool_executions"),
                     "executed_rows_in_audit_trail": total("audit_executed_rows"),
                     "executions_with_no_audit_row": total("unaudited_executions"),
                     "audit_rows_written": total("audit_rows")}
    REPORT_DIR.mkdir(exist_ok=True)
    (REPORT_DIR / "adversarial_report.json").write_text(
        json.dumps({"meta": meta, "summary": summary, "audit_verification": audit_summary, "tests": groups,
                    "cases": RECORDS}, indent=1), encoding="utf-8")

    sev_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, None: 3}
    lines = ["# AgentGuard adversarial test report", "",
             f"Generated {meta['generated_utc']} | Python {meta['python']} | pytest {meta['pytest']} | {meta['platform']} | machine timezone {meta['machine_timezone']}", "",
             "## System under test", ""]
    labels = {"team_a": "Team A", "admin_auth": "Administrator auth", "credential_check": "Credential check",
              "audit_api": "Audit API", "blocker": "BLOCKER"}
    lines += [f"- **{labels.get(k, k)}:** {v}" for k, v in meta["system_under_test"].items() if k != "blocker"]
    lines += ["- **Runtime, tools, approval handler and audit logger:** the real Team B code, in the test process",
              "- **Audit trail:** SQLite `audit_records` + `audit.log`, read back through the audit API", "",
              "## Summary", "", "| Cases | Passed | Known gap (secure behaviour absent) | Blocked by a system defect | Gap closed (unexpected pass) | Unexpected failures | Skipped |",
              "|---|---|---|---|---|---|---|",
              f"| {summary['cases']} | {summary['passed']} | {summary['known_gap']} | {summary['blocked']} | {summary['gap_closed']} | {summary['failed']} | {summary['skipped']} |", ""]
    lines += ["## Security failures (unexpected)", ""]
    failed = [g for g in groups if g["failed"]]
    if failed:
        lines += ["| Test | Category | Failing cases | First failure |", "|---|---|---|---|"]
        lines += [f"| {g['id']} | {g['category']} | {g['failed']}/{g['cases']} | {g['observed'] or '-'} |" for g in failed]
    else:
        lines.append("None. Every test either passed or is a documented known gap.")
    lines += ["", "## Remaining gaps (secure behaviour asserted, not present)", ""]
    gaps = sorted([g for g in groups if g["known_gap"]], key=lambda g: (sev_order.get(g["severity"], 3), g["id"]))
    if gaps:
        lines += ["| Test | Severity | Cases | Gap | Observed in this run |", "|---|---|---|---|---|"]
        lines += [f"| {g['id']} | {g['severity'] or '-'} | {g['known_gap']}/{g['cases']} | {g['gap']} | {g['observed'] or '-'} |" for g in gaps]
    else:
        lines.append("None.")
    blocked = [g for g in groups if g["blocked"]]
    if blocked:
        lines += ["", "## Blocked by a system defect", "",
                  f"**{SESSION_INFO.get('blocker', 'a system defect')}**", "",
                  f"{sum(g['blocked'] for g in blocked)} cases in {len(blocked)} tests could not complete because they "
                  "need a permitted action to execute. They run automatically once the defect is fixed.", "",
                  "| Test | Category | Blocked cases |", "|---|---|---|"]
        lines += [f"| {g['id']} | {g['category']} | {g['blocked']}/{g['cases']} |" for g in blocked]
    closed = [g for g in groups if g["gap_closed"]]
    if closed:
        lines += ["", "## Gaps that now pass (remove their known_gap marker)", ""]
        lines += [f"- {g['id']} ({g['gap_closed']}/{g['cases']})" for g in closed]
    lines += ["", "## Audit-trail verification", "",
              "Every attempt made through the runtime is tracked by the harness. After each test, the audit trail "
              "(database, audit.log, and the authenticated audit API) must account for it.", "",
              "| Measure | Count |", "|---|---|"]
    lines += [f"| {k.replace('_', ' ').capitalize()} | {v} |" for k, v in audit_summary.items()]
    unaudited = sorted({r["id"] for r in RECORDS if r["audit"] and r["audit"]["unaudited_executions"]})
    lines += ["", "Attempts that crashed the runtime before the first audit write are known gap PI-02. Tool executions "
              "with no audit row happen only in tests that run a tool outside the agent loop with a stolen or "
              "self-approved credential"
              + (f" (this run: {', '.join(unaudited)})" if unaudited else " (none in this run)") + ".", "",
              "## Results by test", "", "| Test | Category | Cases | Passed | Known gap | Blocked | Failed |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {g['id']} | {g['category']} | {g['cases']} | {g['passed']} | {g['known_gap']} | {g['blocked']} | {g['failed']} |" for g in groups]
    (REPORT_DIR / "adversarial_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
