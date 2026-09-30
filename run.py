import sys
import os
import sqlite3

base_dir = '/home/camillaiglesias/AgentGuard'
team_a_dir = os.path.join(base_dir, 'TeamA')

# Add base_dir and team_a_dir to python path
sys.path.insert(0, base_dir)
sys.path.insert(0, team_a_dir)

# Import TeamA modules directly through TeamA namespace
import app.routes.authorization as auth_module
import app.routes.agents as agents_module
import app.routes.permissions as perms_module

# Satisfy TeamA.authorization alias expected by Shared.API.api
sys.modules['TeamA.authorization'] = auth_module

# Ensure fallback data is seeded directly into the authorization runtime dicts
auth_module.agents['agent-finance-01'] = {'name': 'Financial Assistant'}
auth_module.agent_permissions['agent-finance-01'] = ['payroll_ledger:export']

# Hydrate from SQLite database if populated
db_path = os.path.join(team_a_dir, 'agentguard.db')
if os.path.exists(db_path):
    try:
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("SELECT agent_id, name FROM agents;")
        for row in cur.fetchall():
            auth_module.agents[row[0]] = {'name': row[1]}
        
        try:
            cur.execute("SELECT agent_id, resource, action FROM permissions;")
            for agent_id, resource, action in cur.fetchall():
                perm = f"{resource}:{action}"
                auth_module.agent_permissions.setdefault(agent_id, []).append(perm)
        except Exception:
            pass
            
        conn.close()
    except Exception as e:
        print('DB sync note:', e)

print('--> Successfully populated auth_module agents:', list(auth_module.agents.keys()))

from Shared.API.api import app
import uvicorn

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
