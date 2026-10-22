import os
import secrets

from fastapi import Header, HTTPException


def require_admin(
    x_admin_secret: str | None = Header(default=None)
):
    expected_secret = os.getenv("AGENTGUARD_ADMIN_SECRET")

    if not expected_secret:
        raise HTTPException(
            status_code=503,
            detail="Administrator authentication not configured"
        )

    if not x_admin_secret or not secrets.compare_digest(
        x_admin_secret, expected_secret
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid administrator credentials"
        )

    return True
