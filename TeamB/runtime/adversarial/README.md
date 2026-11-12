# AgentGuard adversarial tests: how to run

Run everything from a Windows Command Prompt (cmd).

## One-time setup

1. Go to the repo root (the folder containing `TeamA` and `TeamB`):

       cd /d "C:\path\to\AgentGuard-main"

2. Create and activate a virtual environment:

       python -m venv venv
       venv\Scripts\activate.bat

3. Install the requirements (includes `google-genai`, which the dashboard code imports):

       pip install -r TeamB\runtime\adversarial\requirements-adversarial.txt

4. Older repo versions only: if the first test (IE-00) fails with an `AGENT_SECRETS` error, add
   `AGENT_SECRETS: dict = {}` at the top of `TeamA\app\routes\authorization.py`.

## Run the tests

    cd TeamB\runtime
    python -m pytest adversarial -v -rxX

`-v` prints each test as it runs. A full run takes about 40 seconds.
Expected result on the newest repo: 526 passed, 60 xfailed (xfailed = documented security gaps), 0 failed.

Run part of the suite with `-m`: `unauthorized`, `impersonation`, `approval`,
`destructive`, `injection`, `audit`. Example:

    python -m pytest adversarial -v -m approval

## Reports

Each run writes `adversarial/reports/adversarial_report.md` and `.json`.

## Watch it live in the audit dashboard (optional)

Use a throwaway copy of the repo; this adds many attack records to the audit database.

1. Create `TeamB\audit-ui\.env` (save it as `.env`, not `.env.txt`):

       AGENTGUARD_PASSWORD=your-password
       AGENTGUARD_TOTP_SECRET=your-secret
       GEMINI_API_KEY=placeholder

   The dashboard backend refuses to start without `GEMINI_API_KEY`. Any text works for viewing
   audit records; use a real key (aistudio.google.com/apikey) only if you need the Gemini feature.
   The tests themselves do not need this file or the dashboard.

   Generate the secret with
   `python -c "import pyotp; print(pyotp.random_base32())"` and add it to an
   authenticator app ("enter a setup key"). Username is `admin`.
2. Install dashboard packages once: `cd TeamB\audit-ui` then `npm install`.
3. Window 1 (venv active): `cd TeamB\audit-ui` then `python -m uvicorn api:app --port 8001`
4. Window 2: `cd TeamB\audit-ui` then `npm run dev`
5. Browser: open `http://localhost:5173` and log in.
6. Window 3 (venv active):

       cd TeamB\runtime
       set ADV_LIVE=1
       set ADV_LIVE_DELAY=1
       python -m pytest adversarial -v -m approval

   Press F5 in the browser to refresh. Delay is seconds per test; lower it to go faster.
   Delete `TeamB\database\agentguard.db` afterwards to clear the test records.
