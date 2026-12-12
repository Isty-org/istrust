"""Timing and deferral contract for the outbox and SMTP transport."""

from datetime import datetime, timedelta


SMTP_DEADLINE_SECONDS = 20
APPLICATION_PAYLOAD_TTL = timedelta(days=7)
# Leave room for the complete SMTP exchange before an authorization expires.
WINDOW_GUARD_SECONDS = SMTP_DEADLINE_SECONDS + 5


class MailDispatchDeferred(Exception):
    def __init__(self, reason: str, reset_at: datetime):
        super().__init__(reason)
        self.reason = reason
        self.reset_at = reset_at
