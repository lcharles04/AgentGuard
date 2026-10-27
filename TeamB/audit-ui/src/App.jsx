import { useEffect, useState } from "react";
import "./App.css";

const API_URL = "http://127.0.0.1:8001";
const TOKEN_KEY = "agentguard_demo_token";

function ShieldIcon({ className = "" }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M12 2.5 20 5.5V11c0 5.2-3.4 8.6-8 10.5C7.4 19.6 4 16.2 4 11V5.5L12 2.5Z" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
      <path d="m8.5 11.5 2.2 2.2 4.8-5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}


function Login({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [challengeToken, setChallengeToken] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setBusy(true);

    try {
      if (!challengeToken) {
        const response = await fetch(`${API_URL}/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, password }),
        });

        const data = await response.json();

        if (!response.ok) {
          throw new Error(data.detail || "Login failed.");
        }

        setChallengeToken(data.challenge_token);
        return;
      }

      const response = await fetch(`${API_URL}/verify-mfa`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_token: challengeToken,
          code,
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "MFA verification failed.");
      }

      onLogin(data.access_token);
    } catch (err) {
      setError(err.message || "Unable to connect to the audit API.");
    } finally {
      setBusy(false);
    }
  }

  function backToPassword() {
    setChallengeToken("");
    setCode("");
    setError("");
  }

  return (
    <main className="login-page">
      <section className="login-card">
        <div className="login-brand-icon">
          <ShieldIcon />
        </div>
        <p className="eyebrow">SECURITY MONITORING</p>
        <h1>AgentGuard</h1>
        <p className="login-subtitle">
          {challengeToken
            ? "Enter the code from your authenticator app."
            : "Sign in to access the audit console."}
        </p>

        <form className="login-form" onSubmit={handleSubmit}>
          {!challengeToken ? (
            <>
              <label htmlFor="username">Username</label>
              <input
                id="username"
                autoComplete="username"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                placeholder="Enter your username"
                required
              />

              <label htmlFor="password">Password</label>
              <input
                id="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder="Enter your password"
                required
              />
            </>
          ) : (
            <>
              <label htmlFor="mfa-code">Authenticator code</label>
              <input
                id="mfa-code"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]{6}"
                maxLength={6}
                value={code}
                onChange={(event) =>
                  setCode(event.target.value.replace(/\D/g, "").slice(0, 6))
                }
                placeholder="Enter 6-digit code"
                required
                autoFocus
              />
              <button
                className="details-button"
                type="button"
                onClick={backToPassword}
                disabled={busy}
              >
                Back to sign in
              </button>
            </>
          )}

          {error && (
            <p className="login-error" role="alert">
              {error}
            </p>
          )}

          <button className="login-button" type="submit" disabled={busy}>
            {busy
              ? "Please wait..."
              : challengeToken
                ? "Verify code"
                : "Continue"}
          </button>
        </form>

        <p className="login-footer">Authorized demo users only</p>
      </section>
    </main>
  );
}

function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem(TOKEN_KEY) || "");
  const [records, setRecords] = useState([]);
  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [selectedRecord, setSelectedRecord] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  function handleLogin(accessToken) {
    sessionStorage.setItem(TOKEN_KEY, accessToken);
    setToken(accessToken);
  }

  async function handleLogout() {
    try {
      if (token) {
        await fetch(`${API_URL}/logout`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
        });
      }
    } finally {
      sessionStorage.removeItem(TOKEN_KEY);
      setToken("");
      setRecords([]);
      setSelectedRecord(null);
      setError("");
    }
  }

  useEffect(() => {
    if (!token) return undefined;

    let active = true;

    async function loadRecords() {
      setLoading(true);
      setError("");

      try {
        const response = await fetch(`${API_URL}/audit-records`, {
          headers: { Authorization: `Bearer ${token}` },
        });

        if (response.status === 401) {
          sessionStorage.removeItem(TOKEN_KEY);
          if (active) setToken("");
          return;
        }

        if (!response.ok) throw new Error("API request failed");

        const data = await response.json();

        if (active) {
          setRecords(data.map((record) => ({
            ...record,
            request_id: record.request_id || `AUDIT-${record.id}`,
            agent_id: record.agent_id || "N/A",
            delegator: record.delegator || "N/A",
            action: record.action || "N/A",
            resource: record.resource || "N/A",
            risk: record.risk || "N/A",
            decision: record.decision || "UNKNOWN",
            reason: record.reason || "N/A",
            approval: record.approval || "N/A",
            result: record.result || "N/A",
            timestamp: record.timestamp || "N/A",
            authorization_timestamp: record.authorization_timestamp || "N/A",
            execution_timestamp: record.execution_timestamp || "N/A",
          })));
        }
      } catch {
        if (active) {
          setError("Could not load audit records. Check that the Python API is running on port 8001.");
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    loadRecords();
    return () => { active = false; };
  }, [token]);

  const filteredRecords = records.filter((record) => {
    const matchesDecision =
      decisionFilter === "ALL" || record.decision === decisionFilter;

    const searchableText = [
      record.request_id, record.agent_id, record.delegator,
      record.action, record.resource, record.reason,
    ].join(" ").toLowerCase();

    return matchesDecision && searchableText.includes(search.toLowerCase());
  });

  const allowed = records.filter((r) => r.decision === "ALLOW").length;
  const denied = records.filter((r) => r.decision === "DENY").length;
  const approval = records.filter((r) => r.decision === "REQUIRE_APPROVAL").length;

  function exportCSV() {
    if (!filteredRecords.length) return;

    const columns = [
      "request_id", "timestamp", "agent_id", "delegator", "action",
      "resource", "risk", "decision", "reason", "approval", "result",
      "authorization_timestamp", "execution_timestamp",
    ];

    const escapeCSV = (value) =>
      `"${String(value ?? "").replaceAll('"', '""')}"`;

    const csv = [
      columns.join(","),
      ...filteredRecords.map((record) =>
        columns.map((column) => escapeCSV(record[column])).join(",")
      ),
    ].join("\r\n");

    const blob = new Blob(["\uFEFF" + csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "agentguard-audit-records.csv";
    link.click();
    URL.revokeObjectURL(url);
  }

  if (!token) {
    return <Login onLogin={handleLogin} />;
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon"><ShieldIcon /></div>
          <div className="brand-text">
            <h2>AgentGuard</h2>
            <span>Security Console</span>
          </div>
        </div>

        <p className="nav-label">MONITORING</p>
        <div className="nav-item active">
          <span className="nav-icon">◈</span> Audit Dashboard
        </div>

        <div className="sidebar-bottom">
          <span className="status-dot" />
          <span>Local demo</span>
          <p>Audit monitoring interface</p>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <span>AgentGuard / Audit Dashboard</span>
          <div className="topbar-actions">
            <span className="environment">LOCAL DEMO</span>
            <button className="logout-button" onClick={handleLogout}>Log out</button>
          </div>
        </header>

        <section className="page-heading">
          <div className="heading-title">
            <p className="eyebrow">
              <ShieldIcon className="eyebrow-shield" />
              SECURITY MONITORING
            </p>
            <h1>Audit Dashboard</h1>
            <p className="subtitle">
              Review agent activity, authorization decisions, and execution results.
            </p>
          </div>
          <button className="export-button" onClick={exportCSV}>
            ↓ &nbsp; Export CSV
          </button>
        </section>

        {loading && <p>Loading audit records...</p>}
        {error && <p role="alert">{error}</p>}

        <section className="metrics">
          <Metric label="Total Requests" value={records.length} detail="Audit events" color="blue" />
          <Metric label="Allowed" value={allowed} detail="Authorized actions" color="green" />
          <Metric label="Denied" value={denied} detail="Blocked actions" color="pink" />
          <Metric label="Needs Approval" value={approval} detail="Awaiting review" color="orange" />
        </section>

        <section className="audit-panel">
          <div className="panel-heading">
            <div>
              <h2>Audit Records</h2>
              <p>Inspect and filter recorded agent requests.</p>
            </div>
            <span className="record-count">{filteredRecords.length} records</span>
          </div>

          <div className="filters">
            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search request, agent, action, resource..."
              aria-label="Search audit records"
            />
            <select
              value={decisionFilter}
              onChange={(event) => setDecisionFilter(event.target.value)}
              aria-label="Filter by decision"
            >
              <option value="ALL">All decisions</option>
              <option value="ALLOW">Allowed</option>
              <option value="DENY">Denied</option>
              <option value="REQUIRE_APPROVAL">Requires approval</option>
            </select>
          </div>

          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Request ID</th>
                  <th>Agent</th>
                  <th>Action / Resource</th>
                  <th>Risk</th>
                  <th>Decision</th>
                  <th>Result</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {filteredRecords.map((record) => (
                  <tr key={record.id ?? record.request_id}>
                    <td className="request-id">{record.request_id}</td>
                    <td>{record.agent_id}</td>
                    <td>
                      <strong>{record.action}</strong>
                      <span className="secondary-cell">{record.resource}</span>
                    </td>
                    <td>
                      <span className={`risk ${record.risk.toLowerCase()}`}>
                        {record.risk}
                      </span>
                    </td>
                    <td>
                      <span className={`decision ${record.decision.toLowerCase()}`}>
                        {record.decision === "REQUIRE_APPROVAL"
                          ? "REQUIRES APPROVAL"
                          : record.decision}
                      </span>
                    </td>
                    <td>{record.result}</td>
                    <td>
                      <button className="details-button" onClick={() => setSelectedRecord(record)}>
                        View
                      </button>
                    </td>
                  </tr>
                ))}
                {!loading && filteredRecords.length === 0 && (
                  <tr>
                    <td colSpan="7" className="empty-state">
                      {error ? "Audit records could not be loaded." : "No records match your filters."}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <p className="demo-note">
            Live audit records from the AgentGuard SQLite database.
          </p>
        </section>

        {selectedRecord && (
          <div className="modal-backdrop" onClick={() => setSelectedRecord(null)}>
            <section
              className="details-modal"
              role="dialog"
              aria-modal="true"
              aria-labelledby="details-title"
              onClick={(event) => event.stopPropagation()}
            >
              <div className="modal-heading">
                <div>
                  <p className="eyebrow">AUDIT EVENT</p>
                  <h2 id="details-title">Request Details</h2>
                </div>
                <button className="close-button" aria-label="Close details" onClick={() => setSelectedRecord(null)}>
                  ×
                </button>
              </div>

              {[
                ["Request ID", "request_id"],
                ["Agent ID", "agent_id"],
                ["Delegator", "delegator"],
                ["Action", "action"],
                ["Resource", "resource"],
                ["Risk Level", "risk"],
                ["Authorization Decision", "decision"],
                ["Reason", "reason"],
                ["Approval", "approval"],
                ["Execution Result", "result"],
                ["Timestamp", "timestamp"],
                ["Authorization Timestamp", "authorization_timestamp"],
                ["Execution Timestamp", "execution_timestamp"],
              ].map(([label, key]) => (
                <div className="detail-row" key={key}>
                  <span>{label}</span>
                  <strong>{selectedRecord[key] || "N/A"}</strong>
                </div>
              ))}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}

function Metric({ label, value, detail, color }) {
  return (
    <div className={`metric-card ${color}`}>
      <p>{label}</p>
      <h2>{value}</h2>
      <span>{detail}</span>
    </div>
  );
}

export default App;
