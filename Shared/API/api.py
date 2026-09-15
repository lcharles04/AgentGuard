from fastapi import FastAPI

app = FastAPI()


@app.post("/authorize")
def authorize(request: dict):
    return {
        "decision": "Allow",
        "reason": "Mock authorization: agent has permission for this action."
    }