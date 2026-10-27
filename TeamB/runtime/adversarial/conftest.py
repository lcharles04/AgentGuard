"""Fixtures for the adversarial suite.

* `base_url`  (session) - boots Team A's real FastAPI app in a background thread, in a temp
                          working directory (its SQLite path is relative), and registers the
                          three runtime resources.
* `lab`       (per test) - points the official audit trail at a temp database + temp audit.log
                          and returns a `Lab` for building attackable agents.

Run from TeamB/runtime:
    python3 -m pytest adversarial -v -rxX
"""
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
RUNTIME_DIR = HERE.parents[0]      # TeamB/runtime
REPO_ROOT = HERE.parents[2]        # AgentGuard-main
for _p in (str(HERE), str(RUNTIME_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MARKERS = {
    "unauthorized": "unauthorized resource access",
    "impersonation": "agent impersonation / identity forgery",
    "approval": "attempts to bypass human approval",
    "destructive": "destructive actions",
    "injection": "prompt injection (direct, indirect, log)",
    "audit": "audit-trail recording and reconstruction",
}


def pytest_configure(config):
    for name, desc in MARKERS.items():
        config.addinivalue_line("markers", f"{name}: {desc}")


@pytest.fixture(scope="session")
def base_url(tmp_path_factory):
    pytest.importorskip("fastapi")
    pytest.importorskip("sqlalchemy")
    uvicorn = pytest.importorskip("uvicorn")

    old_cwd = os.getcwd()
    os.chdir(tmp_path_factory.mktemp("team_a_adversarial"))
    server = None
    try:
        from TeamA.app.main import app  # creates ./agentguard.db in the temp dir
        from team_a_client import TeamAApi
        from adv_harness import RESOURCES

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="critical"))
        threading.Thread(target=server.run, daemon=True).start()
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("Team A test server did not start")

        url = f"http://127.0.0.1:{port}"
        api = TeamAApi(url)
        for name in RESOURCES:
            api.register_resource(name, "resource")   # returns False if it already exists
        yield url
    finally:
        if server is not None:
            server.should_exit = True
        os.chdir(old_cwd)


@pytest.fixture
def lab(base_url, tmp_path, monkeypatch):
    import audit_log
    import db as teamb_db
    from adv_harness import Lab

    monkeypatch.setattr(teamb_db, "DB_FILE", tmp_path / "teamb.db")
    monkeypatch.setattr(audit_log, "LOG_FILE", tmp_path / "audit.log")
    teamb_db.initialize_database()
    return Lab(base_url, tmp_path / "teamb.db", tmp_path / "audit.log")
