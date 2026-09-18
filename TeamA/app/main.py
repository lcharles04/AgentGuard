from fastapi import FastAPI

app = FastAPI(
    title="AgentGuard Team A API",
    description="Identity, Policy, and Approval Service"
)

@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "AgentGuard Team A"
    }