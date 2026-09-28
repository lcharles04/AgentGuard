from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from TeamA.app.database import get_db
from TeamA.app.models.database_models import ToolDB, ResourceDB
from TeamA.app.models.tool_resource import ToolCreate, ResourceCreate


router = APIRouter(tags=["Tools and Resources"])


@router.post("/tools")
def create_tool(
    tool: ToolCreate,
    db: Session = Depends(get_db)
):
    existing_tool = db.query(ToolDB).filter(
        ToolDB.name == tool.name
    ).first()

    if existing_tool:
        raise HTTPException(
            status_code=400,
            detail="Tool already exists"
        )

    db_tool = ToolDB(
        name=tool.name,
        status="active"
    )

    db.add(db_tool)
    db.commit()
    db.refresh(db_tool)

    return {
        "tool_id": db_tool.tool_id,
        "name": db_tool.name,
        "status": db_tool.status
    }


@router.post("/resources")
def create_resource(
    resource: ResourceCreate,
    db: Session = Depends(get_db)
):
    existing_resource = db.query(ResourceDB).filter(
        ResourceDB.name == resource.name
    ).first()

    if existing_resource:
        raise HTTPException(
            status_code=400,
            detail="Resource already exists"
        )

    db_resource = ResourceDB(
        name=resource.name,
        resource_type=resource.resource_type,
        status="active"
    )

    db.add(db_resource)
    db.commit()
    db.refresh(db_resource)

    return {
        "resource_id": db_resource.resource_id,
        "name": db_resource.name,
        "resource_type": db_resource.resource_type,
        "status": db_resource.status
    }