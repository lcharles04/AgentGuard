# AI Policy Engine

The hard-coded risk/approval if/else in `POST /authorize` is replaced by an AI policy engine
(`TeamA/app/policy_engine.py`). Identity, permissions, credentials, the API and human approval
stay in Python.

## Request flow

1. Gemini generates the request (`TeamB/runtime/gemini_agent.py`, unchanged).
2. The Runtime API (`TeamB/audit-ui/api.py`) sends it to Team A.
3. Team A runs the Python checks: runtime secret, agent exists, resource exists, role (RBAC),
   direct or delegated permission. A failure here is a DENY. The AI is never called.
4. The AI policy engine gets the team's policies (P1-P8, built from `models/risk.py`) plus
   the request facts. It returns `decision`, `risk_level` and `explanation` as JSON.
5. Python validates the answer and applies guardrails. It can only make the decision stricter.
6. Python creates the pending approval or issues the 15-minute single-use credential.
7. Everything is written to the audit trail, including the `policy_engine` column.

## What Python enforces on the AI's answer

| Check | Result |
|---|---|
| Not JSON, missing/extra keys, unknown decision or risk, empty explanation | DENY (fail closed) |
| Gemini error, timeout, missing key, or missing library | DENY (fail closed) |
| AI risk below the policy minimum (for example `delete` rated LOW) | Risk raised to the minimum |
| HIGH risk with ALLOW | Changed to REQUIRE_APPROVAL |
| Explanation | Control characters stripped, capped at 280 characters |
| Agent-supplied `context` | Never sent to the model (blocks prompt injection) |
| No permission or bad identity | AI not consulted |

## Settings (`.env` at the repo root)

```
GEMINI_API_KEY=...
AGENTGUARD_POLICY_ENGINE=ai        # ai (default) or rules
AGENTGUARD_POLICY_MODEL=gemini-3.5-flash-lite   # optional
```

`rules` runs the previous deterministic logic. Both automated suites pin `rules` so they do
not depend on a live model. `TeamA/app/tests/test_policy_engine.py` tests the AI path with a
fake model.

Team A now loads the root `.env` and needs `python-dotenv` and `google-genai`:

```
pip install -r TeamA/requirements.txt
```

## Decided-by labels in the UI and audit trail

| Value | Meaning |
|---|---|
| `ai` | AI policy engine decided, Python validated |
| `ai-unavailable` | AI failed or returned invalid output, request denied |
| `python-check` | Stopped by an identity or permission check, AI not consulted |
| `rules` | Deterministic rules mode |
| `human` | A human approved or denied a pending request |

## Tests

```
python -m pytest TeamA/app/tests TeamB/runtime/adversarial
```
