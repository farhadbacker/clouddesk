"""Transactional account-wide session invalidation."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import User


class SessionInvalidationError(Exception):
    """A session invalidation request could not be completed safely."""


def invalidate_user_sessions(user_id: UUID) -> int:
    """Atomically increment session_version and return the new version.

    Flask's signed-cookie sessions are stateless. Incrementing this database
    value makes every existing cookie for the account stale on its next request.
    """
    if not isinstance(user_id, UUID):
        raise SessionInvalidationError("session invalidation could not be completed")
    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                new_version = session.execute(
                    update(User)
                    .where(User.id == user_id)
                    .values(session_version=User.session_version + 1)
                    .returning(User.session_version)
                ).scalar_one_or_none()
                if new_version is None:
                    raise SessionInvalidationError(
                        "session invalidation could not be completed"
                    )
    except SessionInvalidationError:
        raise
    except Exception:
        raise SessionInvalidationError(
            "session invalidation could not be completed"
        ) from None
    return new_version
