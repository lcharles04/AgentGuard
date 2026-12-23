# AgentGuard: Identity and Least Privilege for Autonomous AI Agents

Cybersecurity capstone, Florida International University, Fall 2026.

AgentGuard controls what AI agents are allowed to do. Each request is checked against the agent's identity and permissions, high-risk actions wait for human approval, and decisions are recorded in an audit trail.

## Team

- **Team A** (identity, permissions, policy engine, approvals): Camila Iglesias, Cadillia Bailey, AlexTAG12
- **Team B** (runtime, audit trail, dashboard, security testing): Camila Velasco, James Hoyle, Larsen Charles

This repository is published with the team's permission.

## Larsen Charles: runtime and AI policy engine

AgentGuard was built by a team. This section covers my part. The commit history shows who wrote what.

**Agent runtime (`TeamB/runtime`)**
- Wrote the first version of the runtime: plan a tool call, request authorization, run it only if allowed, log the result.
- Anything without an explicit ALLOW does not run.
- Connected the runtime to Team A's authorization API and to the team's audit trail. Teammates later extended these files.

**AI policy engine (`ai-policy-engine` branch, not merged into `main`)**
- Gemini proposes ALLOW, DENY or REQUIRE_APPROVAL with a risk level and a reason.
- Python validates the answer and can only make it stricter. High-risk actions always need a human.
- If the model fails or returns invalid output, the request is denied.
- The model is never asked about requests that fail identity or permission checks.
- Includes 30 tests. The combined Team A and adversarial suites on this branch: 575 passed, 60 expected failures that track known gaps.
- Start with `AI_POLICY_ENGINE.md` on that branch.

My work was built with AI assistance (Claude).

---

Team B – Tools and Technologies

The Team B implementation of AgentGuard was developed using the following tools and technologies:

Backend
- Python: Backend programming language.
- FastAPI: Framework used to build the backend API.
- Uvicorn: Server used to run the FastAPI application.
- SQLAlchemy: Library used for database operations.
- SQLite: Database used to store system records.
- google-genai: Python SDK used to connect to the Google Gemini API.

 Frontend
- React: Used to build the user interface and audit dashboard.
- JavaScript and JSX: Used to develop the frontend.
- ReactDOM: Used to render the React application.
- Vite: Frontend development and build tool.
- @vitejs/plugin-react: Vite plugin for React.
- Oxlint: Used for code linting.

AI Integration
- Google Gemini API: Used to generate sample authorization requests for testing.

Multi-Factor Authentication
- Google Authenticator: Used to generate verification codes for administrator MFA.

Additional Development Tools
- Python standard libraries: urllib, json, and datetime were used for HTTP requests, JSON processing, and date/time operations.

Acknowledgments:
These external tools and technologies supported the development and testing of Team B's AgentGuard implementation.


User Interface Setup and Running

AgentGuard includes an administrator dashboard that allows users to review authorization requests, manage agent roles, review pending approvals, and monitor system activity.

Requirements

Before running the application, make sure the following are installed:

Python
Node.js and npm

1. Configure Environment Variables

The application requires environment variables for administrator credentials, multi-factor authentication (MFA), and the Gemini API.
These values must be configured locally in the appropriate .env files. Do not share passwords, MFA secrets, or API keys, and do not upload these files to GitHub.

2. Install Frontend Dependencies

Open Command Prompt and navigate to the AgentGuard repository.
cd /d "C:\path\to\AgentGuard"

Navigate to the Team B audit dashboard folder and install the required frontend packages.
cd TeamB\audit-ui
npm install

3. Start the Application

The application uses separate terminals to run its services. Open four Command Prompt windows.

Terminal 1 - Team A Policy Engine API
From the main AgentGuard repository folder, run:
cd /d "C:\path\to\AgentGuard"
python -m uvicorn TeamA.app.main:app --port 8000

Terminal 2 - Team B Audit API
cd /d "C:\path\to\AgentGuard\TeamB\audit-ui"
python -m uvicorn api:app --reload --port 8001

Terminal 3 - React Dashboard
cd /d "C:\path\to\AgentGuard\TeamB\audit-ui"
npm run dev

Terminal 4 - Gemini Agent
From the main AgentGuard repository folder, run:
cd /d "C:\path\to\AgentGuard"
python TeamB\runtime\gemini_agent.py

Make sure the Python virtual environment is activated in the terminals running Python and that the required environment variables are configured.

4. Open the Dashboard

Once the services are running, open a web browser and navigate to:
http://localhost:5173
The administrator can then log in and use the dashboard to review requests, manage roles, review approvals, and monitor audit activity.

Adversarial Security Testing

Team B includes an adversarial test suite to evaluate how AgentGuard responds to different security scenarios. These tests help identify weaknesses and verify that the system's security controls work as expected.

1. Install Test Dependencies

From the main AgentGuard repository folder, open Command Prompt and create a Python virtual environment:
python -m venv venv
venv\Scripts\activate.bat

Install the required packages:
pip install -r TeamB\runtime\adversarial\requirements-adversarial.txt

2. Run the Full Test Suite

Navigate to the Team B runtime folder:
cd TeamB\runtime

Run the adversarial tests:
python -m pytest adversarial -v -rxX
The full test suite takes approximately 40 seconds to complete.
The latest expected test results are:

526 passed
60 expected failures (xfail)
0 failed

Expected failures represent documented security gaps or limitations that are intentionally tracked by the test suite. They are not unexpected test failures.

3. Run Specific Test Categories

Tests can also be run by category using pytest markers.
Available categories include:
unauthorized
impersonation
approval
destructive
injection
audit

For example, to run only the approval-related tests:
python -m pytest adversarial -v -m approval

4. Test Reports

After running the tests, reports are generated in the following folder:
TeamB/runtime/adversarial/reports/
The reports include:
adversarial_report.md
adversarial_report.json

These files provide details about the test results and can be reviewed for further analysis.
