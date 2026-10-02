from TeamA.app.database import SessionLocal, Base, engine
from TeamA.app.models.database_models import AgentDB, PermissionDB, ResourceDB


AGENTS = [
    {
        "agent_id": "agent-94867970",
        "name": "ResearchAgent",
        "description": "Reads files for research tasks",
        "status": "active",
    },
    {
        "agent_id": "agent-280fc6c2",
        "name": "EmailAgent",
        "description": "Handles simulated email communication tasks",
        "status": "active",
    },
    {
        "agent_id": "agent-d6456cfa",
        "name": "RecordsAgent",
        "description": "Handles simulated protected record management tasks",
        "status": "active",
    },
    {
        "agent_id": "agent-b60bb1cf",
        "name": "IntegrationTestAgent",
        "description": "Database persistence test for Team A integration",
        "status": "active",
    },
]


RESOURCES = [
    {
        "name": "public_file",
        "resource_type": "file",
        "status": "active",
    },
    {
        "name": "company_email",
        "resource_type": "communication",
        "status": "active",
    },
    {
        "name": "protected_record",
        "resource_type": "record",
        "status": "active",
    },
]


PERMISSIONS = [
    ("agent-94867970", "public_file", "read"),
    ("agent-280fc6c2", "company_email", "send"),
    ("agent-d6456cfa", "protected_record", "delete"),

    # Integration testing only
    ("agent-b60bb1cf", "public_file", "read"),
    ("agent-b60bb1cf", "protected_record", "delete"),
]


def seed_database():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        for data in AGENTS:
            existing = db.query(AgentDB).filter(
                AgentDB.agent_id == data["agent_id"]
            ).first()

            if not existing:
                db.add(AgentDB(**data))

        for data in RESOURCES:
            existing = db.query(ResourceDB).filter(
                ResourceDB.name == data["name"]
            ).first()

            if not existing:
                db.add(ResourceDB(**data))

        db.commit()

        for agent_id, resource, action in PERMISSIONS:
            existing = db.query(PermissionDB).filter(
                PermissionDB.agent_id == agent_id,
                PermissionDB.resource == resource,
                PermissionDB.action == action,
            ).first()

            if not existing:
                db.add(
                    PermissionDB(
                        agent_id=agent_id,
                        resource=resource,
                        action=action,
                    )
                )

        db.commit()

        print("Team A seed data loaded successfully.")

    finally:
        db.close()


if __name__ == "__main__":
    seed_database()