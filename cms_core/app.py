from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from .models import (
    AuditEntry,
    Channel,
    ContentField,
    ContentItem,
    ContentStatus,
    ContentType,
    InviteToken,
    PasswordResetToken,
    PlaybackState,
    Playlist,
    PlaylistItem,
    PlaylistVersion,
    ResumeMode,
    Revision,
    Role,
    ScheduleSlot,
    Session,
    TakeoverEvent,
    TakeoverSnapshot,
    TakeoverType,
    User,
    new_id,
    now_utc,
)


class CMSApplication:
    """In-memory implementation of the CMS requirements with deterministic playout behavior."""

    def __init__(
        self,
        session_ttl_minutes: int = 30,
        lockout_attempts: int = 5,
        lockout_minutes: int = 15,
    ) -> None:
        self.session_ttl = timedelta(minutes=session_ttl_minutes)
        self.lockout_attempts = lockout_attempts
        self.lockout_minutes = lockout_minutes

        self.roles: dict[str, Role] = {}
        self.users: dict[str, User] = {}
        self.sessions: dict[str, Session] = {}
        self.invites: dict[str, InviteToken] = {}
        self.password_resets: dict[str, PasswordResetToken] = {}

        self.content_types: dict[str, ContentType] = {}
        self.content_by_type: defaultdict[str, set[str]] = defaultdict(set)
        self.content_items: dict[str, ContentItem] = {}
        self.revisions: dict[str, Revision] = {}

        self.playlists: dict[str, Playlist] = {}
        self.channels: dict[str, Channel] = {}
        self.schedule_slots: dict[str, ScheduleSlot] = {}

        self.takeover_types: dict[str, TakeoverType] = {}
        self.takeovers: dict[str, TakeoverEvent] = {}
        self.takeover_snapshots: dict[tuple[str, str], TakeoverSnapshot] = {}

        self.audit_log: list[AuditEntry] = []

    # ---------- Authentication and permissions ----------
    def _hash_password(self, password: str) -> str:
        return hashlib.sha256(password.encode("utf-8")).hexdigest()

    def _validate_password(self, password: str) -> None:
        if len(password) < 12:
            raise ValueError("Password must be at least 12 characters")
        if not re.search(r"[A-Z]", password):
            raise ValueError("Password must include an uppercase letter")
        if not re.search(r"[a-z]", password):
            raise ValueError("Password must include a lowercase letter")
        if not re.search(r"\d", password):
            raise ValueError("Password must include a digit")
        if not re.search(r"[^A-Za-z0-9]", password):
            raise ValueError("Password must include a special character")

    def create_role(self, actor_id: str, name: str, permissions: set[str]) -> Role:
        role = Role(id=new_id(), name=name, permissions=set(permissions))
        self.roles[role.id] = role
        self._audit(actor_id, "role.created", {"role_id": role.id, "name": name})
        return role

    def update_role_permissions(self, actor_id: str, role_id: str, permissions: set[str]) -> Role:
        role = self.roles[role_id]
        role.permissions = set(permissions)
        self._audit(actor_id, "role.updated", {"role_id": role.id})
        return role

    def delete_role(self, actor_id: str, role_id: str) -> None:
        if any(role_id in user.roles for user in self.users.values()):
            raise ValueError("Cannot delete role in use")
        self.roles.pop(role_id)
        self._audit(actor_id, "role.deleted", {"role_id": role_id})

    def invite_user(self, actor_id: str, email: str, role_id: str, ttl_hours: int = 24) -> InviteToken:
        token = InviteToken(token=new_id(), email=email, role_id=role_id, expires_at=now_utc() + timedelta(hours=ttl_hours))
        self.invites[token.token] = token
        self._audit(actor_id, "user.invited", {"email": email, "role_id": role_id})
        return token

    def accept_invite(self, token: str, name: str, password: str) -> User:
        invite = self.invites.get(token)
        if not invite or invite.expires_at < now_utc():
            raise ValueError("Invalid or expired invite")
        self._validate_password(password)
        user = User(id=new_id(), email=invite.email, password_hash=self._hash_password(password), name=name, roles={invite.role_id})
        self.users[user.id] = user
        del self.invites[token]
        self._audit(user.id, "user.created", {"email": user.email})
        return user

    def assign_role(self, actor_id: str, user_id: str, role_id: str) -> None:
        self.users[user_id].roles.add(role_id)
        self._audit(actor_id, "user.role_assigned", {"user_id": user_id, "role_id": role_id})

    def remove_role(self, actor_id: str, user_id: str, role_id: str) -> None:
        self.users[user_id].roles.discard(role_id)
        self._audit(actor_id, "user.role_removed", {"user_id": user_id, "role_id": role_id})

    def login(self, email: str, password: str) -> Session:
        user = next((u for u in self.users.values() if u.email == email), None)
        if not user:
            raise PermissionError("Invalid credentials")
        if user.locked_until and user.locked_until > now_utc():
            raise PermissionError("Account is locked")

        if user.password_hash != self._hash_password(password):
            user.failed_attempts += 1
            if user.failed_attempts >= self.lockout_attempts:
                user.locked_until = now_utc() + timedelta(minutes=self.lockout_minutes)
            raise PermissionError("Invalid credentials")

        user.failed_attempts = 0
        user.locked_until = None
        token = new_id()
        session = Session(token=token, user_id=user.id, created_at=now_utc(), expires_at=now_utc() + self.session_ttl)
        self.sessions[token] = session
        self._audit(user.id, "user.login", {})
        return session

    def logout(self, token: str) -> None:
        session = self.sessions.pop(token, None)
        if session:
            self._audit(session.user_id, "user.logout", {})

    def request_password_reset(self, email: str, ttl_minutes: int = 30) -> PasswordResetToken:
        user = next((u for u in self.users.values() if u.email == email), None)
        if not user:
            raise ValueError("Unknown email")
        token = PasswordResetToken(token=new_id(), user_id=user.id, expires_at=now_utc() + timedelta(minutes=ttl_minutes))
        self.password_resets[token.token] = token
        self._audit(user.id, "user.password_reset_requested", {})
        return token

    def reset_password(self, token: str, new_password: str) -> None:
        reset = self.password_resets.get(token)
        if not reset or reset.expires_at < now_utc():
            raise ValueError("Invalid or expired reset token")
        self._validate_password(new_password)
        user = self.users[reset.user_id]
        user.password_hash = self._hash_password(new_password)
        user.failed_attempts = 0
        user.locked_until = None
        del self.password_resets[token]
        self._audit(user.id, "user.password_reset", {})

    def require_permission(self, user_id: str, permission: str) -> None:
        user = self.users[user_id]
        perms: set[str] = set()
        for role_id in user.roles:
            role = self.roles.get(role_id)
            if role:
                perms |= role.permissions
        if permission not in perms:
            raise PermissionError("403 forbidden")

    # ---------- Content model ----------
    def create_content_type(self, actor_id: str, name: str, slug: str, description: str) -> ContentType:
        if any(ct.slug == slug for ct in self.content_types.values()):
            raise ValueError("Slug must be unique")
        ct = ContentType(id=new_id(), name=name, slug=slug, description=description)
        self.content_types[ct.id] = ct
        self._audit(actor_id, "content_type.created", {"content_type_id": ct.id})
        return ct

    def update_content_type(self, actor_id: str, content_type_id: str, **changes: Any) -> ContentType:
        ct = self.content_types[content_type_id]
        for key, value in changes.items():
            if hasattr(ct, key):
                setattr(ct, key, value)
        ct.version += 1
        self._audit(actor_id, "content_type.updated", {"content_type_id": content_type_id, "version": ct.version})
        return ct

    def archive_content_type(self, actor_id: str, content_type_id: str) -> None:
        if self.content_by_type[content_type_id]:
            raise ValueError("Cannot archive/delete content type with content")
        self.content_types[content_type_id].archived = True
        self._audit(actor_id, "content_type.archived", {"content_type_id": content_type_id})

    def add_field(self, actor_id: str, content_type_id: str, field: ContentField) -> ContentField:
        ct = self.content_types[content_type_id]
        allowed = {"text", "rich_text", "number", "boolean", "datetime", "enum", "json", "media", "reference", "repeater"}
        if field.field_type not in allowed:
            raise ValueError(f"Unsupported field type: {field.field_type}")
        ct.fields.append(field)
        ct.version += 1
        self._audit(actor_id, "content_field.added", {"content_type_id": content_type_id, "field": field.name})
        return field

    def reorder_fields(self, actor_id: str, content_type_id: str, field_names: list[str]) -> None:
        ct = self.content_types[content_type_id]
        index = {f.name: f for f in ct.fields}
        ct.fields = [index[n] for n in field_names]
        ct.version += 1
        self._audit(actor_id, "content_field.reordered", {"content_type_id": content_type_id})

    def deprecate_field(self, actor_id: str, content_type_id: str, field_name: str) -> None:
        ct = self.content_types[content_type_id]
        for field in ct.fields:
            if field.name == field_name:
                field.deprecated = True
        ct.version += 1
        self._audit(actor_id, "content_field.deprecated", {"content_type_id": content_type_id, "field": field_name})

    # ---------- Authoring, revisions, workflow ----------
    def create_content_item(self, actor_id: str, content_type_id: str, values: dict[str, Any], slug: str | None = None) -> ContentItem:
        ct = self.content_types[content_type_id]
        validated = self._validate_content_values(ct, values)
        item = ContentItem(id=new_id(), content_type_id=content_type_id, slug=slug or self._generate_slug(ct.name), values=validated)
        self.content_items[item.id] = item
        self.content_by_type[content_type_id].add(item.id)
        self._create_revision(item=item, actor_id=actor_id)
        self._audit(actor_id, "content.created", {"content_item_id": item.id})
        return item

    def edit_content_item(self, actor_id: str, content_item_id: str, values: dict[str, Any]) -> ContentItem:
        item = self.content_items[content_item_id]
        ct = self.content_types[item.content_type_id]
        item.values = self._validate_content_values(ct, values)
        item.updated_at = now_utc()
        self._create_revision(item=item, actor_id=actor_id)
        self._audit(actor_id, "content.edited", {"content_item_id": item.id})
        return item

    def acquire_content_lock(self, actor_id: str, content_item_id: str, ttl_minutes: int = 15, force_takeover: bool = False) -> None:
        item = self.content_items[content_item_id]
        if item.locked_by and item.lock_expires_at and item.lock_expires_at > now_utc() and item.locked_by != actor_id and not force_takeover:
            raise PermissionError("Content is currently locked")
        item.locked_by = actor_id
        item.lock_expires_at = now_utc() + timedelta(minutes=ttl_minutes)

    def submit_for_review(self, actor_id: str, content_item_id: str) -> None:
        item = self.content_items[content_item_id]
        item.status = ContentStatus.IN_REVIEW
        self._create_revision(item=item, actor_id=actor_id)
        self._audit(actor_id, "content.submitted", {"content_item_id": item.id})

    def approve_content(self, actor_id: str, content_item_id: str) -> None:
        item = self.content_items[content_item_id]
        item.status = ContentStatus.APPROVED
        self._create_revision(item=item, actor_id=actor_id)
        self._audit(actor_id, "content.approved", {"content_item_id": item.id})

    def publish_content(self, actor_id: str, content_item_id: str) -> None:
        item = self.content_items[content_item_id]
        ct = self.content_types[item.content_type_id]
        self._validate_content_values(ct, item.values)
        item.status = ContentStatus.PUBLISHED
        self._create_revision(item=item, actor_id=actor_id)
        self._audit(actor_id, "content.published", {"content_item_id": item.id, "published_at": now_utc().isoformat()})

    def revision_history(self, content_item_id: str) -> list[Revision]:
        item = self.content_items[content_item_id]
        return [self.revisions[rid] for rid in item.revisions]

    def diff_revisions(self, revision_a: str, revision_b: str) -> dict[str, tuple[Any, Any]]:
        a = self.revisions[revision_a].snapshot
        b = self.revisions[revision_b].snapshot
        keys = set(a) | set(b)
        return {k: (a.get(k), b.get(k)) for k in keys if a.get(k) != b.get(k)}

    def restore_revision(self, actor_id: str, content_item_id: str, revision_id: str) -> ContentItem:
        item = self.content_items[content_item_id]
        revision = self.revisions[revision_id]
        item.values = dict(revision.snapshot)
        item.status = ContentStatus.DRAFT
        self._create_revision(item=item, actor_id=actor_id)
        self._audit(actor_id, "content.restored", {"content_item_id": content_item_id, "from_revision": revision_id})
        return item

    # ---------- Playlists / channels / scheduling ----------
    def create_playlist(self, actor_id: str, name: str, item_ids: list[str] | None = None) -> Playlist:
        playlist = Playlist(id=new_id(), name=name)
        for item_id in item_ids or []:
            playlist.items.append(PlaylistItem(content_item_id=item_id))
        self.playlists[playlist.id] = playlist
        self._audit(actor_id, "playlist.created", {"playlist_id": playlist.id})
        return playlist

    def reorder_playlist(self, actor_id: str, playlist_id: str, item_ids: list[str]) -> None:
        playlist = self.playlists[playlist_id]
        current = {i.content_item_id: i for i in playlist.items}
        playlist.items = [current[i] for i in item_ids]
        self._audit(actor_id, "playlist.reordered", {"playlist_id": playlist_id})

    def set_playlist_modes(self, actor_id: str, playlist_id: str, loop: bool | None = None, shuffle: bool | None = None) -> None:
        playlist = self.playlists[playlist_id]
        if loop is not None:
            playlist.loop_enabled = loop
        if shuffle is not None:
            playlist.shuffle_enabled = shuffle
        self._audit(actor_id, "playlist.modes_updated", {"playlist_id": playlist_id})

    def publish_playlist(self, actor_id: str, playlist_id: str) -> PlaylistVersion:
        playlist = self.playlists[playlist_id]
        version = PlaylistVersion(id=new_id(), created_at=now_utc(), items=[PlaylistItem(i.content_item_id, i.duration_override_seconds) for i in playlist.items])
        playlist.published_versions.append(version)
        self._audit(actor_id, "playlist.published", {"playlist_id": playlist_id, "version_id": version.id})
        return version

    def create_channel(self, actor_id: str, name: str, timezone_name: str, default_playlist_id: str | None = None) -> Channel:
        channel = Channel(id=new_id(), name=name, timezone_name=timezone_name, default_playlist_id=default_playlist_id)
        self.channels[channel.id] = channel
        self._audit(actor_id, "channel.created", {"channel_id": channel.id})
        return channel

    def group_channel(self, actor_id: str, channel_id: str, group_name: str) -> None:
        self.channels[channel_id].group = group_name
        self._audit(actor_id, "channel.grouped", {"channel_id": channel_id, "group": group_name})

    def enable_channel(self, actor_id: str, channel_id: str, enabled: bool) -> None:
        self.channels[channel_id].enabled = enabled
        self._audit(actor_id, "channel.toggled", {"channel_id": channel_id, "enabled": enabled})

    def create_schedule_slot(
        self,
        actor_id: str,
        channel_id: str,
        playlist_id: str,
        start_date: datetime,
        end_date: datetime,
        recurrence_days: set[int],
        start_time: str,
        end_time: str,
        priority: int,
    ) -> ScheduleSlot:
        slot = ScheduleSlot(
            id=new_id(),
            channel_id=channel_id,
            source_playlist_id=playlist_id,
            start_date=start_date,
            end_date=end_date,
            recurrence_days=recurrence_days,
            start_time=start_time,
            end_time=end_time,
            priority=priority,
        )
        self.schedule_slots[slot.id] = slot
        self._audit(actor_id, "schedule.created", {"schedule_slot_id": slot.id})
        return slot

    def update_schedule_slot(self, actor_id: str, slot_id: str, **changes: Any) -> ScheduleSlot:
        slot = self.schedule_slots[slot_id]
        for key, value in changes.items():
            if hasattr(slot, key):
                setattr(slot, key, value)
        slot.updated_at = now_utc()
        self._audit(actor_id, "schedule.updated", {"schedule_slot_id": slot_id})
        return slot

    def delete_schedule_slot(self, actor_id: str, slot_id: str) -> None:
        self.schedule_slots.pop(slot_id)
        self._audit(actor_id, "schedule.deleted", {"schedule_slot_id": slot_id})

    def preview_next_runs(self, channel_id: str, at: datetime, limit: int = 10) -> list[ScheduleSlot]:
        candidates = []
        for slot in self.schedule_slots.values():
            if slot.channel_id != channel_id:
                continue
            if slot.start_date <= at <= slot.end_date and at.weekday() in slot.recurrence_days:
                candidates.append(slot)
        candidates.sort(key=lambda s: (s.priority, s.updated_at), reverse=True)
        return candidates[:limit]

    # ---------- Takeovers & playout ----------
    def define_takeover_type(
        self,
        actor_id: str,
        name: str,
        priority: int,
        resume_mode: ResumeMode,
        max_duration_minutes: int,
    ) -> TakeoverType:
        takeover_type = TakeoverType(
            id=new_id(),
            name=name,
            priority=priority,
            resume_mode=resume_mode,
            max_duration=timedelta(minutes=max_duration_minutes),
        )
        self.takeover_types[takeover_type.id] = takeover_type
        self._audit(actor_id, "takeover_type.created", {"takeover_type_id": takeover_type.id})
        return takeover_type

    def trigger_takeover(
        self,
        actor_id: str,
        takeover_type_id: str,
        channel_ids: list[str],
        source_playlist_id: str,
        duration_minutes: int,
        idempotency_key: str,
    ) -> TakeoverEvent:
        existing = next((e for e in self.takeovers.values() if e.idempotency_key == idempotency_key), None)
        if existing:
            return existing

        takeover_type = self.takeover_types[takeover_type_id]
        effective_minutes = min(duration_minutes, int(takeover_type.max_duration.total_seconds() // 60))
        starts = now_utc()
        ends = starts + timedelta(minutes=effective_minutes)

        event = TakeoverEvent(
            id=new_id(),
            takeover_type_id=takeover_type_id,
            channel_ids=channel_ids,
            source_playlist_id=source_playlist_id,
            starts_at=starts,
            ends_at=ends,
            idempotency_key=idempotency_key,
        )
        self.takeovers[event.id] = event
        for channel_id in channel_ids:
            state = self.resolve_playout(channel_id, at=starts)
            self.takeover_snapshots[(event.id, channel_id)] = TakeoverSnapshot(
                event_id=event.id,
                channel_id=channel_id,
                source_kind=state.source_kind,
                source_id=state.source_id,
                item_index=state.item_index,
                elapsed_seconds=state.elapsed_seconds,
            )
        self._audit(actor_id, "takeover.started", {"event_id": event.id})
        return event

    def end_takeover(self, actor_id: str, event_id: str) -> None:
        event = self.takeovers[event_id]
        event.active = False
        event.ends_at = now_utc()
        self._audit(actor_id, "takeover.ended", {"event_id": event_id})

    def resolve_playout(self, channel_id: str, at: datetime | None = None) -> PlaybackState:
        when = at or now_utc()
        channel = self.channels[channel_id]
        if not channel.enabled:
            return PlaybackState(channel_id, "none", "disabled", 0, 0, "channel_disabled", None)

        active_takeovers = [
            e
            for e in self.takeovers.values()
            if e.active and channel_id in e.channel_ids and e.starts_at <= when <= e.ends_at
        ]
        if active_takeovers:
            active_takeovers.sort(
                key=lambda e: (
                    self.takeover_types[e.takeover_type_id].priority,
                    e.starts_at,
                ),
                reverse=True,
            )
            winner = active_takeovers[0]
            return PlaybackState(
                channel_id=channel_id,
                source_kind="takeover_playlist",
                source_id=winner.source_playlist_id,
                item_index=0,
                elapsed_seconds=0,
                reason="active_takeover",
                next_change_at=winner.ends_at,
            )

        runs = self.preview_next_runs(channel_id=channel_id, at=when)
        if runs:
            winner = runs[0]
            return PlaybackState(
                channel_id=channel_id,
                source_kind="scheduled_playlist",
                source_id=winner.source_playlist_id,
                item_index=0,
                elapsed_seconds=0,
                reason="winning_schedule_slot",
                next_change_at=winner.end_date,
            )

        if channel.default_playlist_id:
            return PlaybackState(
                channel_id=channel_id,
                source_kind="default_playlist",
                source_id=channel.default_playlist_id,
                item_index=0,
                elapsed_seconds=0,
                reason="default_fallback",
                next_change_at=None,
            )

        return PlaybackState(channel_id, "none", "none", 0, 0, "no_programming", None)

    # ---------- Utility ----------
    def export_audit_log(self) -> list[dict[str, Any]]:
        return [
            {
                "action": entry.action,
                "actor_id": entry.actor_id,
                "details": entry.details,
                "created_at": entry.created_at.isoformat(),
            }
            for entry in self.audit_log
        ]

    def _audit(self, actor_id: str, action: str, details: dict[str, Any]) -> None:
        self.audit_log.append(AuditEntry(action=action, actor_id=actor_id, details=details))

    def _generate_slug(self, name: str) -> str:
        return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") + f"-{new_id()[:6]}"

    def _create_revision(self, item: ContentItem, actor_id: str) -> Revision:
        revision = Revision(
            id=new_id(),
            content_item_id=item.id,
            created_by=actor_id,
            created_at=now_utc(),
            status=item.status,
            snapshot=dict(item.values),
        )
        self.revisions[revision.id] = revision
        item.revisions.append(revision.id)
        return revision

    def _validate_content_values(self, content_type: ContentType, values: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = dict(values)
        for field in content_type.fields:
            if field.deprecated:
                continue

            value = out.get(field.name, field.default)
            if field.required and value is None:
                raise ValueError(f"Field {field.name} is required")
            if value is None:
                continue

            if field.minimum is not None and isinstance(value, (int, float)) and value < field.minimum:
                raise ValueError(f"Field {field.name} below minimum")
            if field.maximum is not None and isinstance(value, (int, float)) and value > field.maximum:
                raise ValueError(f"Field {field.name} above maximum")
            if field.regex and isinstance(value, str) and not re.match(field.regex, value):
                raise ValueError(f"Field {field.name} fails regex")

            out[field.name] = value
        return out
