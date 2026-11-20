
import { useEffect, useState } from "react";
import "./App.css";

const API_URL = "http://127.0.0.1:8001";
const ROLE_API_URL = import.meta.env.VITE_ROLE_API_URL;
const ADMIN_SECRET = import.meta.env.VITE_AGENTGUARD_ADMIN_SECRET;
const TOKEN_KEY = "agentguard_demo_token";
const RECORDS_PER_PAGE = 10;
const ROLE_HISTORY_PER_PAGE = 10;

const AVAILABLE_ROLES = [
  {
    name: "Read-only",
    description: "View permitted information and resources without changing them.",
    permissions: ["Read"],
  },
  {
    name: "Modify",
    description: "View and modify permitted information and resources.",
    permissions: ["Read", "Update"],
  },
  {
    name: "Admin",
    description:
      "Perform administrative operations, including deletion, where explicitly authorized.",
    permissions: ["Read", "Update", "Delete"],
  },
];

const AGENTS = [
  {
    id: "agent-94867970",
    name: "ResearchAgent",
    description: "Agent for research-related tasks.",
    category: "Research",
  },
  {
    id: "agent-280fc6c2",
    name: "EmailAgent",
    description: "Agent for email-related tasks.",
    category: "Communication",
  },
  {
    id: "agent-d6456cfa",
    name: "RecordsAgent",
    description: "Agent for records-related tasks.",
    category: "Records",
  },
];

const ENGINE_LABELS = {
  ai: "AI policy engine",
  "ai-unavailable": "AI unavailable (failed closed)",
  rules: "Deterministic rules",
  "python-check": "Python check (AI not consulted)",
  human: "Human reviewer",
};

const ENGINE_SHORT_LABELS = {
  ai: "AI engine",
  "ai-unavailable": "AI failed (denied)",
  rules: "Rules",
  "python-check": "Python check",
  human: "Human",
};

function engineShortLabel(engine) {
  return ENGINE_SHORT_LABELS[engine] || engine || "N/A";
}

function engineLabel(engine) {
  return ENGINE_LABELS[engine] || engine || "N/A";
}

function badgeClass(value) {
  return String(value || "unknown").toLowerCase();
}

function ShieldIcon({ className = "" }) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M12 2.5 20 5.5V11c0 5.2-3.4 8.6-8 10.5C7.4 19.6 4 16.2 4 11V5.5L12 2.5Z"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="m8.5 11.5 2.2 2.2 4.8-5"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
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

        <p className="login-footer">Authorized users only</p>
      </section>
    </main>
  );
}

function App() {
  const [token, setToken] = useState(
    () => sessionStorage.getItem(TOKEN_KEY) || ""
  );

  const [records, setRecords] = useState([]);
  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [currentPage, setCurrentPage] = useState(1);

  const [selectedRecord, setSelectedRecord] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [activePage, setActivePage] = useState("audit");
  const [auditRefresh, setAuditRefresh] = useState(0);

  const [selectedAgent, setSelectedAgent] = useState(AGENTS[0].id);
  const [roleDrafts, setRoleDrafts] = useState({});
  const [roleHistory, setRoleHistory] = useState([]);
  const [roleMessage, setRoleMessage] = useState("");
  const [roleHistoryPage, setRoleHistoryPage] = useState(1);
  const [pendingAdmin, setPendingAdmin] = useState(false);

  // Runtime state
  const [runtimeSelectedAgent, setRuntimeSelectedAgent] = useState(
    AGENTS[0].name
  );
  const [runtimeLoading, setRuntimeLoading] = useState(false);
  const [runtimeError, setRuntimeError] = useState("");
  const [runtimeMessage, setRuntimeMessage] = useState("");
  const [pendingApprovals, setPendingApprovals] = useState([]);
  const [approvalHistory, setApprovalHistory] = useState([]);
  const [approvingId, setApprovingId] = useState("");
  const [lastDecision, setLastDecision] = useState(null);
  const [recentRequests, setRecentRequests] = useState([]);

  const currentAgent = AGENTS.find(
    (agent) => agent.id === selectedAgent
  );

  const roleHistoryTotalPages = Math.max(
    1,
    Math.ceil(roleHistory.length / ROLE_HISTORY_PER_PAGE)
  );

  const safeRoleHistoryPage = Math.min(
    roleHistoryPage,
    roleHistoryTotalPages
  );

  const roleHistoryStartIndex =
    (safeRoleHistoryPage - 1) * ROLE_HISTORY_PER_PAGE;

  const paginatedRoleHistory = roleHistory.slice(
    roleHistoryStartIndex,
    roleHistoryStartIndex + ROLE_HISTORY_PER_PAGE
  );

  // Shared authenticated Runtime API helper
  async function runtimeFetch(path, options = {}) {
    const response = await fetch(`${API_URL}${path}`, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        ...options.headers,
      },
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(
        data.detail || `Request failed (${response.status}).`
      );
    }

    return data;
  }

  // Load real pending approvals and approval history
  async function loadRuntimeData() {
    try {
      const [pendingData, historyData, recentData] = await Promise.all([
        runtimeFetch("/runtime/approvals/pending"),
        runtimeFetch("/runtime/approvals/history"),
        runtimeFetch("/runtime/requests"),
      ]);

      setRecentRequests(Array.isArray(recentData) ? recentData : []);

      setPendingApprovals(
        Array.isArray(pendingData)
          ? pendingData
          : pendingData.approvals || pendingData.pending || []
      );

      setApprovalHistory(
        Array.isArray(historyData)
          ? historyData
          : historyData.history || []
      );

      setRuntimeError("");
    } catch (err) {
      setRuntimeError(err.message || "Could not load Runtime information.");
    }
  }

  // Load Runtime information when the Runtime tab is opened
  useEffect(() => {
    if (!token || activePage !== "runtime") return;

    loadRuntimeData();
  }, [token, activePage]);

  // Generate a request for the selected agent
  async function handleGenerateRequest() {
    setRuntimeLoading(true);
    setRuntimeError("");
    setRuntimeMessage("");

    try {
      const data = await runtimeFetch("/runtime/generate", {
        method: "POST",
        body: JSON.stringify({
          agent_name: runtimeSelectedAgent,
        }),
      });

      setLastDecision(data);
      setRuntimeMessage(
        `Request ${data.request_id} evaluated: ${data.decision}.`
      );

      // Refresh pending approvals, history, and Audit Dashboard
      await loadRuntimeData();
      setAuditRefresh((value) => value + 1);
    } catch (err) {
      setRuntimeError(err.message || "Could not generate the request.");
    } finally {
      setRuntimeLoading(false);
    }
  }

  // Approve or deny a pending request
  async function handleApprovalDecision(approvalId, decision) {
    if (!approvalId) {
      setRuntimeError("This approval does not have a valid approval ID.");
      return;
    }

    setApprovingId(approvalId);
    setRuntimeError("");
    setRuntimeMessage("");

    try {
      await runtimeFetch(
        `/runtime/approvals/${encodeURIComponent(approvalId)}/${decision}`,
        {
          method: "POST",
        }
      );

      setRuntimeMessage(
        decision === "approve"
          ? "Request approved successfully."
          : "Request denied successfully."
      );

      await loadRuntimeData();
      setAuditRefresh((value) => value + 1);
    } catch (err) {
      setRuntimeError(err.message || "Could not update the approval.");
    } finally {
      setApprovingId("");
    }
  }

  useEffect(() => {
    async function loadRoleHistory() {
      try {
        const response = await fetch(`${ROLE_API_URL}/role-activity`, {
          headers: {
            "X-Admin-Secret": ADMIN_SECRET,
          },
        });

        if (!response.ok) {
          throw new Error("Failed to load role activity.");
        }

        const data = await response.json();

        setRoleHistory(
          (data.activity || []).map((entry, index) => {
            const agent = AGENTS.find(
              (item) => item.id === entry.agent_id
            );

            return {
              id: `${entry.timestamp}-${entry.agent_id}-${entry.role}-${index}`,
              agentId: entry.agent_id,
              agentName: agent?.name || entry.agent_id,
              role: entry.role,
              action: entry.action,
              status: entry.status,
              timestamp: new Date(entry.timestamp).toLocaleString(),
            };
          })
        );
      } catch (error) {
        console.error("Error loading role activity:", error);
      }
    }

    loadRoleHistory();
  }, []);

  useEffect(() => {
    async function loadAgentRoles() {
      try {
        const results = await Promise.all(
          AGENTS.map(async (agent) => {
            const response = await fetch(
              `${ROLE_API_URL}/agents/${agent.id}/roles`
            );

            if (!response.ok) {
              throw new Error(`Failed to load roles for ${agent.name}`);
            }

            const data = await response.json();
            return [agent.id, data.roles || []];
          })
        );

        setRoleDrafts(Object.fromEntries(results));
      } catch (error) {
        console.error("Error loading saved roles:", error);
      }
    }

    loadAgentRoles();
  }, []);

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
      setCurrentPage(1);
      setRoleDrafts({});
      setRoleHistory([]);
      setSelectedAgent(AGENTS[0].id);
      setActivePage("audit");
      setError("");
      setRoleMessage("");
      setPendingAdmin(false);

      setRuntimeSelectedAgent(AGENTS[0].name);
      setPendingApprovals([]);
      setApprovalHistory([]);
      setRuntimeError("");
      setRuntimeMessage("");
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

        if (!response.ok) {
          throw new Error("API request failed");
        }

        const data = await response.json();

        if (active) {
          setRecords(
            data.map((record) => ({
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
              authorization_timestamp:
                record.authorization_timestamp || "N/A",
              execution_timestamp: record.execution_timestamp || "N/A",
            }))
          );

          setCurrentPage(1);
        }
      } catch {
        if (active) {
          setError(
            "Could not load audit records. Check that the Python API is running on port 8001."
          );
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    loadRecords();

    return () => {
      active = false;
    };
  }, [token, auditRefresh]);

  const filteredRecords = records.filter((record) => {
    const matchesDecision =
      decisionFilter === "ALL" ||
      record.decision === decisionFilter;

    const searchableText = [
      record.request_id,
      record.agent_id,
      record.delegator,
      record.action,
      record.resource,
      record.reason,
    ]
      .join(" ")
      .toLowerCase();

    return (
      matchesDecision &&
      searchableText.includes(search.toLowerCase())
    );
  });

  const totalPages = Math.max(
    1,
    Math.ceil(filteredRecords.length / RECORDS_PER_PAGE)
  );

  const safeCurrentPage = Math.min(currentPage, totalPages);
  const startIndex = (safeCurrentPage - 1) * RECORDS_PER_PAGE;

  const paginatedRecords = filteredRecords.slice(
    startIndex,
    startIndex + RECORDS_PER_PAGE
  );

  const firstRecord =
    filteredRecords.length === 0 ? 0 : startIndex + 1;

  const lastRecord = Math.min(
    startIndex + RECORDS_PER_PAGE,
    filteredRecords.length
  );

  const allowed = records.filter(
    (record) => record.decision === "ALLOW"
  ).length;

  const denied = records.filter(
    (record) => record.decision === "DENY"
  ).length;

  const approval = records.filter(
    (record) => record.decision === "REQUIRE_APPROVAL"
  ).length;

  function exportCSV() {
    if (!filteredRecords.length) return;

    const columns = [
      "request_id",
      "timestamp",
      "agent_id",
      "delegator",
      "action",
      "resource",
      "risk",
      "decision",
      "reason",
      "policy_engine",
      "approval",
      "result",
      "authorization_timestamp",
      "execution_timestamp",
    ];

    // Neutralize spreadsheet formulas (AI explanations end up in this file).
    const escapeCSV = (value) => {
      let text = String(value ?? "");
      if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
      return `"${text.replaceAll('"', '""')}"`;
    };

    const csv = [
      columns.join(","),
      ...filteredRecords.map((record) =>
        columns.map((column) => escapeCSV(record[column])).join(",")
      ),
    ].join("\r\n");

    const blob = new Blob(["\uFEFF" + csv], {
      type: "text/csv;charset=utf-8;",
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = "agentguard-audit-records.csv";
    link.click();

    URL.revokeObjectURL(url);
  }

  function getAgentRoles(agentId) {
    return roleDrafts[agentId] || [];
  }

  function addRoleHistory(agentId, role, action, status) {
    const agent = AGENTS.find((item) => item.id === agentId);

    setRoleHistory((previous) => [
      {
        id: `${Date.now()}-${Math.random()}`,
        agentId,
        agentName: agent?.name || agentId,
        role,
        action,
        status,
        timestamp: new Date().toLocaleString(),
      },
      ...previous,
    ]);
  }

  function toggleRole(agentId, role) {
    setRoleMessage("");

    const currentRoles = getAgentRoles(agentId);
    const isAssigned = currentRoles.includes(role);

    if (role === "Admin" && !isAssigned) {
      setPendingAdmin(true);
      return;
    }

    const updatedRoles = isAssigned
      ? currentRoles.filter((item) => item !== role)
      : [...currentRoles, role];

    setRoleDrafts((previous) => ({
      ...previous,
      [agentId]: updatedRoles,
    }));

    addRoleHistory(
      agentId,
      role,
      isAssigned ? "Role removed" : "Role assigned",
      "Pending confirmation"
    );
  }

  function confirmAdminAssignment() {
    const currentRoles = getAgentRoles(selectedAgent);

    if (!currentRoles.includes("Admin")) {
      setRoleDrafts((previous) => ({
        ...previous,
        [selectedAgent]: [
          ...(previous[selectedAgent] || []),
          "Admin",
        ],
      }));

      addRoleHistory(
        selectedAgent,
        "Admin",
        "Admin role requested",
        "Pending confirmation"
      );
    }

    setPendingAdmin(false);
    setRoleMessage(
      "Admin role added to pending changes. Click Confirm Changes to save it to the backend."
    );
  }

  async function confirmRoleChanges() {
    setRoleMessage("");

    try {
      const response = await fetch(
        `${ROLE_API_URL}/agents/${selectedAgent}/roles`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            "X-Admin-Secret": ADMIN_SECRET,
          },
          body: JSON.stringify({
            roles: getAgentRoles(selectedAgent),
          }),
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || `Failed to save roles (${response.status}).`
        );
      }

      setRoleHistory((previous) =>
        previous.map((entry) => {
          if (
            entry.agentId !== selectedAgent ||
            entry.status !== "Pending confirmation"
          ) {
            return entry;
          }

          return {
            ...entry,
            status: "Saved to backend",
          };
        })
      );

      setRoleMessage(
        `Roles saved successfully for ${currentAgent?.name || selectedAgent}.`
      );
    } catch (error) {
      setRoleMessage(`Could not save roles: ${error.message}`);
    }
  }

  if (!token) {
    return <Login onLogin={handleLogin} />;
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldIcon />
          </div>

          <div className="brand-text">
            <h2>AgentGuard</h2>
            <span>Security Console</span>
          </div>
        </div>

        <p className="nav-label">ACCESS MANAGEMENT</p>

        <button
          type="button"
          className={`nav-item ${activePage === "roles" ? "active" : ""}`}
          onClick={() => {
            setActivePage("roles");
            setRoleMessage("");
          }}
        >
          <span className="nav-icon">♙</span>
          Role Management
        </button>

        <p className="nav-label">MONITORING</p>

        <button
          type="button"
          className={`nav-item ${activePage === "audit" ? "active" : ""}`}
          onClick={() => {
            setActivePage("audit");
            setRoleMessage("");
          }}
        >
          <span className="nav-icon">◈</span>
          Audit Dashboard
        </button>

        <button
          type="button"
          className={`nav-item ${activePage === "runtime" ? "active" : ""}`}
          onClick={() => {
            setActivePage("runtime");
            setRoleMessage("");
          }}
        >
          <span className="nav-icon">⌘</span>
          Runtime
        </button>

        <div className="sidebar-bottom">
          <p>Agent access and audit monitoring</p>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <span>
            AgentGuard /{" "}
            {activePage === "roles"
              ? "Role Management"
              : activePage === "runtime"
                ? "Runtime"
                : "Audit Dashboard"}
          </span>

          <div className="topbar-actions">
            <button className="logout-button" onClick={handleLogout}>
              Log out
            </button>
          </div>
        </header>

        {activePage === "roles" ? (
          <>
            <section className="page-heading">
              <div className="heading-title">
                <p className="eyebrow">
                  <ShieldIcon className="eyebrow-shield" />
                  IDENTITY &amp; ACCESS MANAGEMENT
                </p>

                <h1>Role Management</h1>

                <p className="subtitle">
                  Review agent identities and manage their role assignments.
                </p>
              </div>
            </section>

            <section className="role-management-panel">
              <div className="panel-heading">
                <div>
                  <h2>Agent Access Control</h2>
                  <p>
                    Select an agent to review and manage its role assignments.
                  </p>
                </div>

                <span className="record-count">
                  {AGENTS.length} agents
                </span>
              </div>

              <div className="role-workspace">
                <aside className="agent-list-panel">
                  <div className="agent-list-heading">
                    <h3>Agents</h3>
                    <span>{AGENTS.length}</span>
                  </div>

                  <div className="agent-list">
                    {AGENTS.map((agent) => (
                      <button
                        type="button"
                        key={agent.id}
                        className={`agent-list-item ${
                          selectedAgent === agent.id ? "active" : ""
                        }`}
                        onClick={() => {
                          setSelectedAgent(agent.id);
                          setRoleMessage("");
                        }}
                      >
                        <span className="agent-list-name">
                          {agent.name}
                        </span>

                        <code>{agent.id}</code>

                        <span className="agent-list-category">
                          {agent.category}
                        </span>
                      </button>
                    ))}
                  </div>
                </aside>

                <section className="agent-role-details">
                  {currentAgent && (
                    <>
                      <div className="role-agent-summary">
                        <div className="role-agent-identity">
                          <span className="role-field-label">
                            AGENT IDENTITY
                          </span>

                          <h3>{currentAgent.name}</h3>
                          <code>{currentAgent.id}</code>
                          <p>{currentAgent.description}</p>
                        </div>

                        <div className="role-agent-meta">
                          <span className="role-field-label">
                            CATEGORY
                          </span>

                          <strong>{currentAgent.category}</strong>

                          <span className="role-assignment-count">
                            {getAgentRoles(selectedAgent).length} roles assigned
                          </span>
                        </div>
                      </div>

                      <div className="role-section-title">
                        <div>
                          <h3>Role Assignments</h3>
                          <p>
                            Select or clear a role to change this agent's
                            proposed assignments.
                          </p>
                        </div>
                      </div>

                      <div className="role-options">
                        {AVAILABLE_ROLES.map((role) => {
                          const checked = getAgentRoles(
                            selectedAgent
                          ).includes(role.name);

                          return (
                            <label
                              className={`role-option ${
                                checked ? "selected" : ""
                              }`}
                              key={role.name}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() =>
                                  toggleRole(selectedAgent, role.name)
                                }
                              />

                              <span className="role-option-content">
                                <strong>{role.name}</strong>
                                <span>{role.description}</span>

                                <span className="permission-tags">
                                  {role.permissions.map((permission) => (
                                    <span
                                      className="permission-tag"
                                      key={permission}
                                    >
                                      {permission}
                                    </span>
                                  ))}
                                </span>
                              </span>

                              <span className="role-checkbox-indicator">
                                {checked ? "Assigned" : "Not assigned"}
                              </span>
                            </label>
                          );
                        })}
                      </div>

                      <div className="role-actions">
                        <p className="role-save-note">
                          Changes are saved to the backend when you confirm them.
                        </p>

                        <button
                          type="button"
                          className="export-button"
                          onClick={confirmRoleChanges}
                        >
                          Confirm Changes
                        </button>
                      </div>

                      {roleMessage && (
                        <p className="role-info-message" role="status">
                          {roleMessage}
                        </p>
                      )}
                    </>
                  )}
                </section>
              </div>
            </section>

            <section className="role-history-panel">
              <div className="panel-heading">
                <div>
                  <h2>Role Activity History</h2>
                  <p>
                    Review role requests, assignments, and removals recorded
                    during this session.
                  </p>
                </div>

                <span className="record-count">
                  {roleHistory.length} events
                </span>
              </div>

              {roleHistory.length === 0 ? (
                <div className="role-history-empty">
                  <div className="role-history-empty-icon">
                    <ShieldIcon />
                  </div>

                  <h3>No role activity yet</h3>

                  <p>
                    Role assignment requests and changes will appear here when
                    you begin managing agent access.
                  </p>
                </div>
              ) : (
                <div className="role-history-table-wrapper">
                  <table className="role-history-table">
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Agent</th>
                        <th>Role</th>
                        <th>Activity</th>
                        <th>Status</th>
                      </tr>
                    </thead>

                    <tbody>
                      {paginatedRoleHistory.map((entry) => (
                        <tr key={entry.id}>
                          <td>{entry.timestamp}</td>

                          <td>
                            <strong>{entry.agentName}</strong>
                            <span className="secondary-cell">
                              {entry.agentId}
                            </span>
                          </td>

                          <td>
                            <span
                              className={`role-history-badge ${
                                entry.role?.toLowerCase() === "read-only"
                                  ? "read-only"
                                  : entry.role?.toLowerCase() === "modify"
                                    ? "modify"
                                    : entry.role?.toLowerCase() === "admin"
                                      ? "admin"
                                      : ""
                              }`}
                            >
                              {entry.role}
                            </span>
                          </td>

                          <td>{entry.action}</td>

                          <td>
                            <span className="role-history-status">
                              {entry.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {roleHistory.length > ROLE_HISTORY_PER_PAGE && (
                <div className="pagination">
                  <span className="pagination-info">
                    Showing {roleHistoryStartIndex + 1}–
                    {Math.min(
                      roleHistoryStartIndex + ROLE_HISTORY_PER_PAGE,
                      roleHistory.length
                    )}{" "}
                    of {roleHistory.length} events
                  </span>

                  <div className="pagination-controls">
                    <button
                      type="button"
                      className="pagination-button"
                      onClick={() =>
                        setRoleHistoryPage((page) => Math.max(1, page - 1))
                      }
                      disabled={safeRoleHistoryPage === 1}
                    >
                      ← Previous
                    </button>

                    {Array.from(
                      { length: roleHistoryTotalPages },
                      (_, index) => index + 1
                    ).map((page) => (
                      <button
                        type="button"
                        key={page}
                        className={`pagination-button pagination-number ${
                          safeRoleHistoryPage === page ? "active" : ""
                        }`}
                        onClick={() => setRoleHistoryPage(page)}
                        aria-current={
                          safeRoleHistoryPage === page ? "page" : undefined
                        }
                      >
                        {page}
                      </button>
                    ))}

                    <button
                      type="button"
                      className="pagination-button"
                      onClick={() =>
                        setRoleHistoryPage((page) =>
                          Math.min(roleHistoryTotalPages, page + 1)
                        )
                      }
                      disabled={
                        safeRoleHistoryPage === roleHistoryTotalPages
                      }
                    >
                      Next →
                    </button>
                  </div>
                </div>
              )}
            </section>

            {pendingAdmin && (
              <div
                className="modal-backdrop"
                onClick={() => setPendingAdmin(false)}
              >
                <section
                  className="details-modal role-confirm-modal"
                  role="dialog"
                  aria-modal="true"
                  aria-labelledby="admin-confirm-title"
                  onClick={(event) => event.stopPropagation()}
                >
                  <div className="modal-heading">
                    <div>
                      <p className="eyebrow">PRIVILEGED ACCESS</p>
                      <h2 id="admin-confirm-title">Confirm Admin Role</h2>
                    </div>

                    <button
                      type="button"
                      className="close-button"
                      aria-label="Close confirmation"
                      onClick={() => setPendingAdmin(false)}
                    >
                      ×
                    </button>
                  </div>

                  <p>
                    You are preparing to assign the <strong>Admin</strong> role
                    to <strong>{currentAgent?.name}</strong>.
                  </p>

                  <p>
                    Admin access includes Read, Update, and Delete permissions.
                    Actual permissions must be enforced by the authorization
                    backend.
                  </p>

                  <p>
                    Confirm only if this agent requires elevated privileges
                    for its intended tasks.
                  </p>

                  <div className="role-confirm-actions">
                    <button
                      type="button"
                      className="details-button"
                      onClick={() => setPendingAdmin(false)}
                    >
                      Cancel
                    </button>

                    <button
                      type="button"
                      className="export-button"
                      onClick={confirmAdminAssignment}
                    >
                      Confirm Admin
                    </button>
                  </div>
                </section>
              </div>
            )}
          </>
        ) : activePage === "runtime" ? (
          <>
            {/* RUNTIME PAGE */}
            <section className="page-heading runtime-heading">
              <div className="heading-title">
                <p className="eyebrow">
                  <ShieldIcon className="eyebrow-shield" />
                  AI AUTHORIZATION ENGINE
                </p>

                <h1>Runtime</h1>

                <p className="subtitle">
                  Gemini generates agent requests. The AI policy engine
                  decides and Python enforces identity, permissions and
                  approvals.
                </p>
              </div>
            </section>

            {/* REQUEST GENERATOR */}
            <section className="runtime-generator-panel">
              <div className="runtime-generator-layout">
                <div className="runtime-generator-info">
                  <span className="runtime-section-kicker">
                    REQUEST GENERATOR
                  </span>

                  <h2>Generate Authorization Request</h2>

                  <button
                    type="button"
                    className="runtime-generate-button"
                    onClick={handleGenerateRequest}
                    disabled={runtimeLoading}
                  >
                    <span>✦</span>
                    {runtimeLoading ? "Generating..." : "Generate Request"}
                  </button>

                  {runtimeError && (
                    <p className="runtime-error-message" role="alert">
                      {runtimeError}
                    </p>
                  )}

                  {runtimeMessage && (
                    <p className="runtime-success-message" role="status">
                      {runtimeMessage}
                    </p>
                  )}
                </div>

                <div className="runtime-agent-selection">
                  <label htmlFor="runtime-agent-select">
                    Select Agent
                  </label>

                  <select
                    id="runtime-agent-select"
                    value={runtimeSelectedAgent}
                    onChange={(event) => {
                      setRuntimeSelectedAgent(event.target.value);
                      setRuntimeError("");
                      setRuntimeMessage("");
                    }}
                    disabled={runtimeLoading}
                  >
                    {AGENTS.map((agent) => (
                      <option key={agent.id} value={agent.name}>
                        {agent.name}
                      </option>
                    ))}
                  </select>

                  <p>
                    {AGENTS.find(
                      (agent) => agent.name === runtimeSelectedAgent
                    )?.description}
                  </p>
                </div>
              </div>
            </section>

            {/* LATEST AI POLICY DECISION */}
            {lastDecision && (
              <section className="runtime-history-panel policy-result-panel">
                <div className="runtime-section-heading">
                  <div>
                    <span className="runtime-section-kicker">
                      AI POLICY ENGINE
                    </span>

                    <h2>Latest Decision</h2>

                    <p>
                      {lastDecision.agent_name} requested{" "}
                      <strong>
                        {lastDecision.resource}:{lastDecision.action}
                      </strong>
                    </p>
                  </div>

                  <span className="record-count">
                    {lastDecision.request_id}
                  </span>
                </div>

                <div className="policy-result-grid">
                  <div className="policy-result-item">
                    <span>Decision</span>
                    <strong
                      className={`decision ${badgeClass(lastDecision.decision)}`}
                    >
                      {lastDecision.decision}
                    </strong>
                  </div>

                  <div className="policy-result-item">
                    <span>Risk</span>
                    <strong className={`risk ${badgeClass(lastDecision.risk)}`}>
                      {lastDecision.risk}
                    </strong>
                  </div>

                  <div className="policy-result-item">
                    <span>Decided by</span>
                    <strong className="policy-engine-tag">
                      {engineLabel(lastDecision.policy_engine)}
                    </strong>
                  </div>

                  <div className="policy-result-item">
                    <span>Status</span>
                    <strong className="policy-engine-tag">
                      {lastDecision.status}
                    </strong>
                  </div>
                </div>

                <div className="policy-explanation">
                  <span>Explanation</span>
                  <p>{lastDecision.reason || "No explanation returned."}</p>
                </div>

                {lastDecision.ai_decision &&
                  (lastDecision.ai_decision !== lastDecision.decision ||
                    lastDecision.ai_risk_level !== lastDecision.risk) && (
                    <div className="policy-guardrail">
                      <span>Python guardrail applied</span>
                      <p>
                        AI proposed {lastDecision.ai_decision} /{" "}
                        {lastDecision.ai_risk_level}. Enforced{" "}
                        {lastDecision.decision} / {lastDecision.risk}.
                      </p>
                      {(lastDecision.guardrails || []).map((note) => (
                        <p key={note}>• {note}</p>
                      ))}
                    </div>
                  )}
              </section>
            )}

            {/* RECENT DECISIONS */}
            <section className="runtime-history-panel">
              <div className="runtime-section-heading">
                <div>
                  <span className="runtime-section-kicker">
                    POLICY DECISIONS
                  </span>

                  <h2>Recent Requests</h2>

                  <p>
                    The last 20 generated requests and how each was decided.
                  </p>
                </div>

                <span className="record-count">
                  {recentRequests.length} requests
                </span>
              </div>

              <div className="runtime-history-table-wrapper">
                <table className="runtime-history-table policy-recent-table">
                  <thead>
                    <tr>
                      <th>Request ID</th>
                      <th>Agent</th>
                      <th>Action / Resource</th>
                      <th>Risk</th>
                      <th>Decision</th>
                      <th>Decided By</th>
                      <th>Explanation</th>
                    </tr>
                  </thead>

                  <tbody>
                    {recentRequests.length === 0 ? (
                      <tr>
                        <td colSpan="7" className="empty-state">
                          No requests generated yet.
                        </td>
                      </tr>
                    ) : (
                      recentRequests.map((item) => (
                        <tr key={item.request_id}>
                          <td className="request-id">{item.request_id}</td>
                          <td>{item.agent_name || item.agent_id}</td>
                          <td>
                            {item.resource}:{item.action}
                          </td>
                          <td>
                            <span className={`risk ${badgeClass(item.risk)}`}>
                              {item.risk || "N/A"}
                            </span>
                          </td>
                          <td>
                            <span
                              className={`decision ${badgeClass(item.decision)}`}
                            >
                              {item.decision}
                            </span>
                          </td>
                          <td
                            className="policy-engine-cell"
                            title={engineLabel(item.policy_engine)}
                          >
                            {engineShortLabel(item.policy_engine)}
                          </td>
                          <td
                            className="policy-reason-cell"
                            title={item.reason || ""}
                          >
                            <span>{item.reason || "N/A"}</span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            {/* PENDING HUMAN APPROVALS */}
            <section className="runtime-history-panel">
              <div className="runtime-section-heading">
                <div>
                  <span className="runtime-section-kicker">
                    HUMAN REVIEW
                  </span>

                  <h2>Pending Human Approvals</h2>

                  <p>
                    Review authorization requests that require administrator
                    approval.
                  </p>
                </div>

                <span className="record-count">
                  {pendingApprovals.length} pending
                </span>
              </div>

              <div className="runtime-approval-list">
                {pendingApprovals.length === 0 ? (
                  <div className="runtime-approval-card runtime-empty-approval">
                    <div className="runtime-empty-approval-content">
                      <div className="runtime-empty-approval-icon">
                        <ShieldIcon />
                      </div>

                      <h3>
                        No requests are currently waiting for approval.
                      </h3>

                      <p>
                        Requests requiring administrator review will appear here.
                      </p>
                    </div>
                  </div>
                ) : (
                  pendingApprovals.map((item, index) => {
                    const approvalId = item.approval_id;
                    const agent = AGENTS.find(
                      (entry) => entry.id === item.agent_id
                    );

                    return (
                      <div
                        className="runtime-approval-card"
                        key={approvalId || item.request_id || index}
                      >
                        <div className="runtime-approval-details">
                          <h3>
                            {item.agent_name ||
                              agent?.name ||
                              item.agent_id ||
                              "Unknown Agent"}
                          </h3>

                          <p>
                            <strong>Request ID:</strong>{" "}
                            {item.request_id || "N/A"}
                          </p>

                          <p>
                            <strong>Approval ID:</strong>{" "}
                            {approvalId || "N/A"}
                          </p>

                          <p>
                            <strong>Resource:</strong>{" "}
                            {item.resource || "N/A"}
                          </p>

                          <p>
                            <strong>Action:</strong>{" "}
                            {item.action || "N/A"}
                          </p>

                          <p>
                            <strong>Risk:</strong>{" "}
                            {item.risk_level || item.risk || "N/A"}
                          </p>

                          <p>
                            <strong>Reason:</strong>{" "}
                            {item.reason || item.context || "Human review required."}
                          </p>

                          <p>
                            <strong>Decided by:</strong>{" "}
                            {engineLabel(item.policy_engine)}
                          </p>
                        </div>

                        <div className="runtime-approval-actions">
                          <button
                            type="button"
                            className="runtime-reject-button"
                            onClick={() =>
                              handleApprovalDecision(approvalId, "deny")
                            }
                            disabled={!approvalId || approvingId === approvalId}
                          >
                            {approvingId === approvalId
                              ? "Please wait..."
                              : "Deny Request"}
                          </button>

                          <button
                            type="button"
                            className="runtime-approve-button"
                            onClick={() =>
                              handleApprovalDecision(approvalId, "approve")
                            }
                            disabled={!approvalId || approvingId === approvalId}
                          >
                            {approvingId === approvalId
                              ? "Please wait..."
                              : "Allow Request"}
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </section>

            {/* APPROVAL HISTORY */}
            <section className="runtime-history-panel">
              <div className="runtime-section-heading">
                <div>
                  <span className="runtime-section-kicker">
                    REVIEW RECORDS
                  </span>

                  <h2>Approval History</h2>

                  <p>
                    View administrator decisions for requests that required
                    human approval.
                  </p>
                </div>

                <span className="record-count">
                  {approvalHistory.length} decisions
                </span>
              </div>

              <div className="runtime-history-table-wrapper">
                <table className="runtime-history-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Request ID</th>
                      <th>Agent</th>
                      <th>Approved By</th>
                      <th>Decision</th>
                    </tr>
                  </thead>

                  <tbody>
                    {approvalHistory.length === 0 ? (
                      <tr>
                        <td colSpan="5" className="empty-state">
                          No approval decisions recorded yet.
                        </td>
                      </tr>
                    ) : (
                      approvalHistory.map((item, index) => (
                        <tr
                          key={
                            item.approval_id ||
                            item.request_id ||
                            index
                          }
                        >
                          <td>
                            {item.decided_at
                              ? new Date(item.decided_at).toLocaleString()
                              : item.requested_at
                                ? new Date(item.requested_at).toLocaleString()
                                : "N/A"}
                          </td>

                          <td className="request-id">
                            {item.request_id || "N/A"}
                          </td>

                          <td>{item.agent_name || item.agent_id || "N/A"}</td>

                          <td>{item.approver_id || "N/A"}</td>

                          <td>
                            <span
                              className={`decision ${
                                item.status === "approved"
                                  ? "allow"
                                  : item.status === "denied"
                                    ? "deny"
                                    : "require_approval"
                              }`}
                            >
                              {item.status || "pending"}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        ) : (
          <>
            {/* AUDIT DASHBOARD */}
            <section className="page-heading">
              <div className="heading-title">
                <p className="eyebrow">
                  <ShieldIcon className="eyebrow-shield" />
                  SECURITY MONITORING
                </p>

                <h1>Audit Dashboard</h1>

                <p className="subtitle">
                  Review agent activity, authorization decisions, and execution
                  results.
                </p>
              </div>

              <button className="export-button" onClick={exportCSV}>
                ↓ &nbsp; Export CSV
              </button>
            </section>

            {loading && <p>Loading audit records...</p>}
            {error && <p role="alert">{error}</p>}

            <section className="metrics">
              <Metric
                label="Total Requests"
                value={records.length}
                detail="Audit events"
                color="blue"
              />

              <Metric
                label="Allowed"
                value={allowed}
                detail="Authorized actions"
                color="green"
              />

              <Metric
                label="Denied"
                value={denied}
                detail="Blocked actions"
                color="pink"
              />

              <Metric
                label="Needs Approval"
                value={approval}
                detail="Awaiting review"
                color="orange"
              />
            </section>

            <section className="audit-panel">
              <div className="panel-heading">
                <div>
                  <h2>Audit Records</h2>
                  <p>Inspect and filter recorded agent requests.</p>
                </div>

                <span className="record-count">
                  {filteredRecords.length} records
                </span>
              </div>

              <div className="filters">
                <input
                  value={search}
                  onChange={(event) => {
                    setSearch(event.target.value);
                    setCurrentPage(1);
                  }}
                  placeholder="Search request, agent, action, resource..."
                  aria-label="Search audit records"
                />

                <select
                  value={decisionFilter}
                  onChange={(event) => {
                    setDecisionFilter(event.target.value);
                    setCurrentPage(1);
                  }}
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
                    {paginatedRecords.map((record) => (
                      <tr key={record.id ?? record.request_id}>
                        <td className="request-id">
                          {record.request_id}
                        </td>

                        <td>{record.agent_id}</td>

                        <td>
                          <strong>{record.action}</strong>
                          <span className="secondary-cell">
                            {record.resource}
                          </span>
                        </td>

                        <td>
                          <span className={`risk ${record.risk.toLowerCase()}`}>
                            {record.risk}
                          </span>
                        </td>

                        <td>
                          <span
                            className={`decision ${
                              record.decision == "DENIED" || record.decision == "DENY"
                               ? "deny"
                               : record.decision == "ALLOWED" || record.decision == "ALLOW"
                                ? "allow"
                                : record.decision == "REQUIRE_APPROVAL"
                                 ? "require_approval"
                                 : record.decision.toLowerCase()
                            }`}
                          >
                            {record.decision === "ALLOW"
                              ? "ALLOWED"
                              : record.decision === "DENY"
                                ? "DENIED"
                                : record.decision === "REQUIRE_APPROVAL"
                                  ? "REQUIRES APPROVAL"
                                  : record.decision}
                          </span>
                        </td>

                        <td>{record.result}</td>

                        <td>
                          <button
                            className="details-button"
                            onClick={() => setSelectedRecord(record)}
                          >
                            View
                          </button>
                        </td>
                      </tr>
                    ))}

                    {!loading && filteredRecords.length === 0 && (
                      <tr>
                        <td colSpan="7" className="empty-state">
                          {error
                            ? "Audit records could not be loaded."
                            : "No records match your filters."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <div className="pagination">
                <span className="pagination-info">
                  Showing {firstRecord}–{lastRecord} of{" "}
                  {filteredRecords.length} records
                </span>

                <div className="pagination-controls">
                  <button
                    type="button"
                    className="pagination-button"
                    onClick={() =>
                      setCurrentPage((page) => Math.max(1, page - 1))
                    }
                    disabled={safeCurrentPage === 1}
                  >
                    ← Previous
                  </button>

                  {Array.from(
                    { length: totalPages },
                    (_, index) => index + 1
                  ).map((page) => (
                    <button
                      type="button"
                      key={page}
                      className={`pagination-button pagination-number ${
                        safeCurrentPage === page ? "active" : ""
                      }`}
                      onClick={() => setCurrentPage(page)}
                      aria-current={
                        safeCurrentPage === page ? "page" : undefined
                      }
                    >
                      {page}
                    </button>
                  ))}

                  <button
                    type="button"
                    className="pagination-button"
                    onClick={() =>
                      setCurrentPage((page) =>
                        Math.min(totalPages, page + 1)
                      )
                    }
                    disabled={safeCurrentPage === totalPages}
                  >
                    Next →
                  </button>
                </div>
              </div>

              <p className="demo-note">
                Live audit records from the AgentGuard SQLite database.
              </p>
            </section>

            {selectedRecord && (
              <div
                className="modal-backdrop"
                onClick={() => setSelectedRecord(null)}
              >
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

                    <button
                      className="close-button"
                      aria-label="Close details"
                      onClick={() => setSelectedRecord(null)}
                    >
                      ×
                    </button>
                  </div>

                  {[
                    ["Request ID", "request_id"],
                    ["Agent ID", "agent_id"],
                    ["Action", "action"],
                    ["Resource", "resource"],
                    ["Risk Level", "risk"],
                    ["Authorization Decision", "decision"],
                    ["Reason", "reason"],
                    ["Decided By", "policy_engine"],
                    ["Approval", "approval"],
                    ["Execution Result", "result"],
                    ["Timestamp", "timestamp"],
                    ["Authorization Timestamp", "authorization_timestamp"],
                    ["Execution Timestamp", "execution_timestamp"],
                  ].map(([label, key]) => (
                    <div className="detail-row" key={key}>
                      <span>{label}</span>
                      <strong>
                        {key === "policy_engine"
                          ? engineLabel(selectedRecord[key])
                          : selectedRecord[key] || "N/A"}
                      </strong>
                    </div>
                  ))}
                </section>
              </div>
            )}
          </>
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
