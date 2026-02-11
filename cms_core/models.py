from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any
from uuid import uuid4


UTC = timezone.utc


def now_utc() -> datetime:
    return datetime.now(tz=UTC)


def new_id() -> str:
    return uuid4().hex


class ContentStatus(str, Enum):
    DRAFT = "draft"
    IN_REVIEW = "in_review"
    APPROVED = "approved"
    PUBLISHED = "published"
    ARCHIVED = "archived"


class ResumeMode(str, Enum):
    RESUME_EXACT = "resume_exact"
    RESTART_PLAYLIST = "restart_playlist"
    RESTART_ITEM = "restart_item"


@dataclass
class AuditEntry:
    action: str
    actor_id: str
    details: dict[str, Any]
    created_at: datetime = field(default_factory=now_utc)


@dataclass
class Role:
    id: str
    name: str
    permissions: set[str] = field(default_factory=set)


@dataclass
class User:
    id: str
    email: str
    password_hash: str
    name: str
    roles: set[str] = field(default_factory=set)
    failed_attempts: int = 0
    locked_until: datetime | None = None


@dataclass
class Session:
    token: str
    user_id: str
    created_at: datetime
    expires_at: datetime


@dataclass
class InviteToken:
    token: str
    email: str
    role_id: str
    expires_at: datetime


@dataclass
class PasswordResetToken:
    token: str
    user_id: str
    expires_at: datetime


@dataclass
class ContentField:
    name: str
    field_type: str
    required: bool = False
    minimum: int | float | None = None
    maximum: int | float | None = None
    regex: str | None = None
    default: Any = None
    deprecated: bool = False


@dataclass
class ContentType:
    id: str
    name: str
    slug: str
    description: str
    fields: list[ContentField] = field(default_factory=list)
    archived: bool = False
    version: int = 1


@dataclass
class Revision:
    id: str
    content_item_id: str
    created_by: str
    created_at: datetime
    status: ContentStatus
    snapshot: dict[str, Any]


@dataclass
class ContentItem:
    id: str
    content_type_id: str
    slug: str
    values: dict[str, Any]
    status: ContentStatus = ContentStatus.DRAFT
    locked_by: str | None = None
    lock_expires_at: datetime | None = None
    updated_at: datetime = field(default_factory=now_utc)
    revisions: list[str] = field(default_factory=list)


@dataclass
class MediaAsset:
    id: str
    name: str
    tags: set[str]
    uploaded_by: str
    checksum: str


@dataclass
class PlaylistItem:
    content_item_id: str
    duration_override_seconds: int | None = None


@dataclass
class PlaylistVersion:
    id: str
    created_at: datetime
    items: list[PlaylistItem]


@dataclass
class Playlist:
    id: str
    name: str
    items: list[PlaylistItem] = field(default_factory=list)
    loop_enabled: bool = False
    shuffle_enabled: bool = False
    published_versions: list[PlaylistVersion] = field(default_factory=list)


@dataclass
class Channel:
    id: str
    name: str
    timezone_name: str
    enabled: bool = True
    default_playlist_id: str | None = None
    group: str | None = None


@dataclass
class ScheduleSlot:
    id: str
    channel_id: str
    source_playlist_id: str
    start_date: datetime
    end_date: datetime
    recurrence_days: set[int]
    start_time: str
    end_time: str
    priority: int
    updated_at: datetime = field(default_factory=now_utc)


@dataclass
class PlaybackState:
    channel_id: str
    source_kind: str
    source_id: str
    item_index: int
    elapsed_seconds: int
    reason: str
    next_change_at: datetime | None


@dataclass
class TakeoverType:
    id: str
    name: str
    priority: int
    resume_mode: ResumeMode
    max_duration: timedelta


@dataclass
class TakeoverEvent:
    id: str
    takeover_type_id: str
    channel_ids: list[str]
    source_playlist_id: str
    starts_at: datetime
    ends_at: datetime
    idempotency_key: str
    active: bool = True


@dataclass
class TakeoverSnapshot:
    event_id: str
    channel_id: str
    source_kind: str
    source_id: str
    item_index: int
    elapsed_seconds: int
