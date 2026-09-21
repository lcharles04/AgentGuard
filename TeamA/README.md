# AgentGuard — Team A API

AgentGuard is an Identity, Policy, and Authorization service built with **Python** and **FastAPI**. It provides standard contracts for agent registration, permission assignment, and dynamic authorization decision-making.

---

## Features (Sprint 1)

* **Agent Management (`/agents`)**: Register and retrieve unique AI agent identities.
* **Permission Assignment (`/permissions`)**: Assign granular resource-action permissions (e.g., `database:read`) to agents.
* **Authorization Engine (`/authorize`)**: Evaluate real-time authorization requests and yield `ALLOW` or `DENY` decisions with descriptive reasoning (**US4**).

---

## Project Structure

```text
AgentGuard/
├── TeamA/
│   └── app/
│       ├── models/
│       │   ├── agent.py
│       │   ├── permission.py
│       │   └── authorization.py
│       ├── routes/
│       │   ├── agents.py
│       │   ├── permissions.py
│       │   └── authorization.py
│       └── main.py
├── client.py
├── README.md
└── requirements.txt
