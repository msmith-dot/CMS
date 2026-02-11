from __future__ import annotations

import os
from datetime import datetime

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from cms_core import CMSApplication
from cms_core.models import ResumeMode

app = FastAPI(title="CMS Core API", version="0.2.0")

# In-memory application state. For production, replace with persistent backing services.
cms = CMSApplication(
    session_ttl_minutes=int(os.getenv("SESSION_TTL_MINUTES", "30")),
    lockout_attempts=int(os.getenv("LOCKOUT_ATTEMPTS", "5")),
    lockout_minutes=int(os.getenv("LOCKOUT_MINUTES", "15")),
)


class LoginRequest(BaseModel):
    email: str
    password: str


class CreateRoleRequest(BaseModel):
    actor_id: str
    name: str
    permissions: set[str] = Field(default_factory=set)


class CreateChannelRequest(BaseModel):
    actor_id: str
    name: str
    timezone_name: str
    default_playlist_id: str | None = None


class ResolvePlayoutResponse(BaseModel):
    channel_id: str
    source_kind: str
    source_id: str
    item_index: int
    elapsed_seconds: int
    reason: str
    next_change_at: datetime | None


class DefineTakeoverTypeRequest(BaseModel):
    actor_id: str
    name: str
    priority: int
    resume_mode: ResumeMode
    max_duration_minutes: int


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz")
def readyz() -> dict[str, str]:
    return {"status": "ready"}


@app.post("/auth/login")
def login(body: LoginRequest) -> dict[str, str]:
    try:
        session = cms.login(body.email, body.password)
        return {
            "token": session.token,
            "user_id": session.user_id,
            "expires_at": session.expires_at.isoformat(),
            "redirect": "/dashboard",
        }
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@app.post("/auth/logout/{token}")
def logout(token: str) -> dict[str, str]:
    cms.logout(token)
    return {"status": "logged_out"}


@app.post("/roles")
def create_role(body: CreateRoleRequest) -> dict[str, str | list[str]]:
    role = cms.create_role(body.actor_id, body.name, body.permissions)
    return {"id": role.id, "name": role.name, "permissions": sorted(role.permissions)}


@app.post("/channels")
def create_channel(body: CreateChannelRequest) -> dict[str, str | bool | None]:
    channel = cms.create_channel(
        actor_id=body.actor_id,
        name=body.name,
        timezone_name=body.timezone_name,
        default_playlist_id=body.default_playlist_id,
    )
    return {
        "id": channel.id,
        "name": channel.name,
        "timezone_name": channel.timezone_name,
        "enabled": channel.enabled,
        "default_playlist_id": channel.default_playlist_id,
    }


@app.post("/takeover-types")
def define_takeover_type(body: DefineTakeoverTypeRequest) -> dict[str, str | int]:
    takeover_type = cms.define_takeover_type(
        actor_id=body.actor_id,
        name=body.name,
        priority=body.priority,
        resume_mode=body.resume_mode,
        max_duration_minutes=body.max_duration_minutes,
    )
    return {
        "id": takeover_type.id,
        "name": takeover_type.name,
        "priority": takeover_type.priority,
        "resume_mode": takeover_type.resume_mode,
    }


@app.get("/channels/{channel_id}/playout", response_model=ResolvePlayoutResponse)
def resolve_playout(channel_id: str, at: datetime | None = None) -> ResolvePlayoutResponse:
    try:
        state = cms.resolve_playout(channel_id=channel_id, at=at)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Channel not found") from exc
    return ResolvePlayoutResponse(**state.__dict__)


@app.get("/audit-log")
def audit_log() -> list[dict[str, str]]:
    return cms.export_audit_log()
