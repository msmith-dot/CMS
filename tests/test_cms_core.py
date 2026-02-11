from datetime import timedelta

import pytest

from cms_core import CMSApplication
from cms_core.models import ContentField, ResumeMode, now_utc


def seed_admin(app: CMSApplication):
    admin_role = app.create_role(actor_id="system", name="admin", permissions={"all", "content.publish"})
    invite = app.invite_user(actor_id="system", email="admin@example.com", role_id=admin_role.id)
    admin = app.accept_invite(token=invite.token, name="Admin", password="Str0ng!PassWord")
    return admin


def test_auth_lockout_and_reset_flow():
    app = CMSApplication(lockout_attempts=2, lockout_minutes=1)
    admin = seed_admin(app)

    with pytest.raises(PermissionError):
        app.login("admin@example.com", "bad")
    with pytest.raises(PermissionError):
        app.login("admin@example.com", "bad")
    with pytest.raises(PermissionError):
        app.login("admin@example.com", "Str0ng!PassWord")

    app.users[admin.id].locked_until = now_utc() - timedelta(seconds=1)
    session = app.login("admin@example.com", "Str0ng!PassWord")
    assert session.user_id == admin.id

    token = app.request_password_reset("admin@example.com")
    app.reset_password(token.token, "N3w!PassWordABC")
    session2 = app.login("admin@example.com", "N3w!PassWordABC")
    assert session2.token


def test_content_model_and_revision_diff_restore():
    app = CMSApplication()
    admin = seed_admin(app)

    ct = app.create_content_type(admin.id, "Article", "article", "Article content")
    app.add_field(admin.id, ct.id, ContentField(name="title", field_type="text", required=True))
    app.add_field(admin.id, ct.id, ContentField(name="rating", field_type="number", minimum=1, maximum=5, default=3))

    item = app.create_content_item(admin.id, ct.id, {"title": "First"})
    assert item.values["rating"] == 3

    app.edit_content_item(admin.id, item.id, {"title": "Updated", "rating": 5})
    history = app.revision_history(item.id)
    assert len(history) == 2

    diff = app.diff_revisions(history[0].id, history[1].id)
    assert diff["title"] == ("First", "Updated")

    app.restore_revision(admin.id, item.id, history[0].id)
    assert app.content_items[item.id].values["title"] == "First"


def test_schedule_resolution_and_takeover_priority():
    app = CMSApplication()
    admin = seed_admin(app)

    ct = app.create_content_type(admin.id, "Clip", "clip", "clip")
    app.add_field(admin.id, ct.id, ContentField(name="title", field_type="text", required=True))
    c1 = app.create_content_item(admin.id, ct.id, {"title": "A"})

    default_playlist = app.create_playlist(admin.id, "Default", [c1.id])
    scheduled_playlist = app.create_playlist(admin.id, "Scheduled", [c1.id])
    takeover_playlist = app.create_playlist(admin.id, "Breaking", [c1.id])

    channel = app.create_channel(admin.id, "Main", "UTC", default_playlist_id=default_playlist.id)

    now = now_utc()
    app.create_schedule_slot(
        admin.id,
        channel.id,
        scheduled_playlist.id,
        start_date=now - timedelta(days=1),
        end_date=now + timedelta(days=1),
        recurrence_days={now.weekday()},
        start_time="22:00",
        end_time="02:00",
        priority=10,
    )

    scheduled_state = app.resolve_playout(channel.id, at=now)
    assert scheduled_state.reason == "winning_schedule_slot"

    ttype = app.define_takeover_type(admin.id, "Emergency", priority=99, resume_mode=ResumeMode.RESUME_EXACT, max_duration_minutes=5)
    event = app.trigger_takeover(
        admin.id,
        ttype.id,
        [channel.id],
        takeover_playlist.id,
        duration_minutes=30,
        idempotency_key="idem-1",
    )

    takeover_state = app.resolve_playout(channel.id, at=now_utc())
    assert takeover_state.reason == "active_takeover"
    assert takeover_state.source_id == takeover_playlist.id
    assert event.ends_at - event.starts_at <= timedelta(minutes=5)

    app.end_takeover(admin.id, event.id)
    resumed_state = app.resolve_playout(channel.id, at=now_utc())
    assert resumed_state.reason == "winning_schedule_slot"
