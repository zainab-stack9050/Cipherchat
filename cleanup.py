"""Ephemeral-chat expiry: temporary ciphertext is deleted, never archived.

Rules (CipherChat proposal, section 2):
- a conversation's queued messages are removed after CHAT_INACTIVITY_MINUTES
  (default 10) with no activity from either participant, and
- they are removed immediately when both participants have logged out.
Accounts and approved contacts are never touched. No payloads are logged.
"""
from datetime import datetime, timedelta, timezone

from flask import current_app

from extensions import db, socketio
from models import ChatActivity, PendingMessage


def _pair(first_id: int, second_id: int) -> tuple[int, int]:
    return (first_id, second_id) if first_id < second_id else (second_id, first_id)


def touch_activity(first_id: int, second_id: int) -> None:
    """Record server-side last activity for a pair (caller commits)."""
    low, high = _pair(first_id, second_id)
    now = datetime.now(timezone.utc)
    row = db.session.get(ChatActivity, (low, high))
    if row is None:
        db.session.add(ChatActivity(user_a_id=low, user_b_id=high, last_activity=now))
    else:
        row.last_activity = now


def purge_pair(first_id: int, second_id: int) -> int:
    """Delete all queued messages between two users, both directions (caller commits)."""
    low, high = _pair(first_id, second_id)
    deleted = PendingMessage.query.filter(
        db.or_(db.and_(PendingMessage.sender_id == low, PendingMessage.recipient_id == high),
               db.and_(PendingMessage.sender_id == high, PendingMessage.recipient_id == low))
    ).delete(synchronize_session=False)
    ChatActivity.query.filter_by(user_a_id=low, user_b_id=high).delete(synchronize_session=False)
    return deleted


def delete_expired_messages() -> int:
    """Delete messages of every pair idle for longer than the inactivity window."""
    # SECURITY: expiry uses server-side timestamps, never sender-supplied ones.
    cutoff = datetime.now(timezone.utc) - timedelta(
        minutes=current_app.config["CHAT_INACTIVITY_MINUTES"])
    deleted = 0
    for row in ChatActivity.query.filter(ChatActivity.last_activity < cutoff).all():
        deleted += purge_pair(row.user_a_id, row.user_b_id)
    # Safety net: old rows that have no activity record (e.g. pre-upgrade data).
    for message in PendingMessage.query.filter(PendingMessage.created_at < cutoff).all():
        low, high = _pair(message.sender_id, message.recipient_id)
        if db.session.get(ChatActivity, (low, high)) is None:
            db.session.delete(message)
            deleted += 1
    db.session.commit()
    return deleted


def start_cleanup_task(app):
    """Run expiry every CLEANUP_INTERVAL_SECONDS; startup expiry runs in the factory."""
    def worker():
        while True:
            socketio.sleep(app.config["CLEANUP_INTERVAL_SECONDS"])
            with app.app_context():
                try:
                    delete_expired_messages()
                except Exception:
                    db.session.rollback()
                    # SECURITY: database exceptions can contain bound ciphertext;
                    # log a generic operational failure without exception details.
                    app.logger.error("Ephemeral-message cleanup failed; will retry")
    return socketio.start_background_task(worker)
