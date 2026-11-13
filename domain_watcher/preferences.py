"""Notification preferences with administrative suppression precedence."""
from __future__ import annotations


class NotificationPreferences:
    def __init__(self, repository): self.repo = repository

    def set_admin_suppressed(self, scope, suppressed):
        self.repo.set_state("notify-admin:" + scope, {"suppressed": bool(suppressed)})

    def set_user_enabled(self, user_id, scope, enabled):
        self.repo.set_state(f"notify-user:{user_id}:{scope}", {"enabled": bool(enabled)})

    def should_notify(self, user_id, scope):
        admin = self.repo.get_state("notify-admin:" + scope) or {}
        user = self.repo.get_state(f"notify-user:{user_id}:{scope}") or {"enabled": True}
        return not bool(admin.get("suppressed")) and bool(user.get("enabled", True))
