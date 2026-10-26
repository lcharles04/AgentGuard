# AgentGuard Role Management API Contract



## Purpose

Define the API used by the role-management UI.

Team A will implement the backend functionality.



## Roles

- Read-only: View permitted information and resources.

- Modify: View and modify permitted information and resources.

- Admin: Perform authorized administrative operations.



## Endpoints



### GET /roles

Returns available roles, descriptions, and permission summaries.



### GET /agents/{agent_id}/roles

Returns the roles assigned to the specified agent.



### PUT /agents/{agent_id}/roles

Saves the requested role assignments.



Example request:

{

&#x20; "roles": \["Read-only", "Modify"]

}



The backend must validate the request and authorize the caller.



### GET /role-activity

Returns role assignment activity history.



## Backend Responsibilities

- Persist role assignments.

- Validate role names and agent IDs.

- Enforce authorization, especially for Admin assignments.

- Map roles to permissions.

- Record role assignment changes in persistent activity history.

- Return clear success and error responses.



## Frontend Responsibilities

- Display available roles and current assignments.

- Allow users to draft role changes.

- Preserve the Admin confirmation dialog.

- Submit confirmed changes through the role API.

- Display API success and error messages.

- Load role activity history from the API.



## Integration Requirements

- Role management uses ROLE_API_URL.

- Existing API_URL remains unchanged for login, MFA, logout, and audit records.

- Existing audit dashboard layout and behavior must be preserved.



## API Response Formats



### GET /roles



Success (200):

\[

&#x20; {

&#x20;   "name": "Read-only",

&#x20;   "description": "View permitted information and resources.",

&#x20;   "permissions": \["Read"]

&#x20; },

&#x20; {

&#x20;   "name": "Modify",

&#x20;   "description": "View and modify permitted information and resources.",

&#x20;   "permissions": \["Read", "Update"]

&#x20; },

&#x20; {

&#x20;   "name": "Admin",

&#x20;   "description": "Perform authorized administrative operations.",

&#x20;   "permissions": \["Read", "Update", "Delete"]

&#x20; }

]



### GET /agents/{agent_id}/roles



Success (200):

{

&#x20; "agent_id": "agent-94867970",

&#x20; "roles": \["Read-only", "Modify"]

}



### PUT /agents/{agent_id}/roles



Replaces the agent's complete role assignment list.



Request:

{

&#x20; "roles": \["Read-only", "Modify"]

}



Success (200):

{

&#x20; "agent_id": "agent-94867970",

&#x20; "roles": \["Read-only", "Modify"],

&#x20; "status": "saved"

}



The backend must validate the agent, role names, and caller's authorization before saving. If saving fails, the backend must return an error rather than reporting success.



### GET /role-activity



Success (200):

{

&#x20; "activity": \[

&#x20;   {

&#x20;     "agent_id": "agent-94867970",

&#x20;     "role": "Modify",

&#x20;     "action": "Role assigned",

&#x20;     "status": "success",

&#x20;     "timestamp": "2026-10-26T12:00:00Z"

&#x20;   }

&#x20; ]

}



Activity must be loaded from persistent backend storage, not generated only in the frontend.



## Error Handling



- 400: Invalid request or role name.

- 401: Caller is not authenticated.

- 403: Caller is not authorized to make the change.

- 404: Agent or requested resource was not found.

- 500: Unexpected server error.



Errors should return a JSON response with a clear detail message.



## Security Requirements



- The Admin confirmation dialog is a frontend safeguard, not backend authorization.

- The backend must independently authorize role changes.

- Role assignments and role activity must persist after a server restart.

- Role assignments must affect the permissions used by authorization checks.

- Role changes must be recorded in persistent activity history.

- The frontend must display success only after the backend confirms the change.



## Integration Notes



- These endpoints are proposed and must be implemented by Team A before the frontend calls them.

- The frontend must use ROLE_API_URL for role-management requests.

- The existing API_URL must remain unchanged for login, MFA, logout, and audit records.

- Existing audit dashboard behavior and layout must be preserved.

