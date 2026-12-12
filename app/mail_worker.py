




from __future__ import annotations

import logging
import os
import signal
import socket
import threading
import time
import uuid

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.db import SessionLocal
from app.config import get_settings
from app.operator_runtime import component
from app.services.mail_outbox import (
    clean_expired_mail_payloads,
    process_next_mail_message,
    touch_mail_worker,
    worker_categories,
)


logger = logging.getLogger("istrust.mail_worker")
POLL_INTERVAL_SECONDS = 2.0
HEARTBEAT_INTERVAL_SECONDS = 10.0
CLEANUP_INTERVAL_SECONDS = 60.0


def run_mail_worker(
    session_factory: sessionmaker,
    *,
    worker_id: str,
    stop_event: threading.Event,
    poll_interval: float = POLL_INTERVAL_SECONDS,
    category: str | None = None,
) -> None:
    """Run one leased delivery at a time and persist heartbeat until shutdown."""
    last_heartbeat = 0.0
    last_cleanup = 0.0
    operator = component("mail")
    maintenance = operator is None or category != "security"
    try:
        while not stop_event.is_set():
            now = time.monotonic()
            try:
                if now - last_heartbeat >= HEARTBEAT_INTERVAL_SECONDS:
                    from app.services.secret_versions import validate_secret_versions
                    validate_secret_versions(get_settings())
                    touch_mail_worker(session_factory, worker_id)
                    last_heartbeat = now
                    if operator is not None and maintenance:
                        operator.refresh_budget_monitor(session_factory)
                if maintenance and now - last_cleanup >= CLEANUP_INTERVAL_SECONDS:
                    clean_expired_mail_payloads(session_factory)
                    if operator is not None:
                        deleted = operator.clean_expired_application_mail_drafts(session_factory)
                        if deleted:
                            logger.info("Expired application-mail drafts removed: count=%s", deleted)
                    last_cleanup = now
                if category is None:
                    processed = process_next_mail_message(session_factory, worker_id=worker_id)
                else:
                    processed = process_next_mail_message(
                        session_factory, worker_id=worker_id, category=category,
                    )
                if processed and operator is not None:
                    operator.refresh_budget_notifications(session_factory)
            except SQLAlchemyError:
                logger.error("Mail worker database operation failed")
                processed = False
            except Exception as exc:
                # Exception text may contain provider response details. Keep only its type.
                logger.error("Mail worker iteration failed: error_type=%s", type(exc).__name__)
                processed = False
            if not processed:
                stop_event.wait(poll_interval)
    finally:
        try:
            touch_mail_worker(session_factory, worker_id, stopped=True)
        except SQLAlchemyError:
            logger.error("Mail worker could not persist shutdown heartbeat")


def main() -> None:
    if get_settings().is_production:
        from app.services.ciphertexts import keyset
        from app.services.release_guard import require_current_schema
        keyset()
        with SessionLocal() as db:
            require_current_schema(db)
    logging.basicConfig(level=logging.INFO)
    worker_id = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:12]}"
    stop_event = threading.Event()

    def request_shutdown(_signum, _frame) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)
    # One outbox and adapter, with capacity reserved for each category.
    lanes = [threading.Thread(
        target=run_mail_worker,
        kwargs={"session_factory": SessionLocal, "worker_id": f"{worker_id}:{category}",
                "stop_event": stop_event, "category": category},
        name=f"mail-{category}",
    ) for category in worker_categories()]
    operator = component("mail")
    poller = operator.feedback_worker() if operator is not None else None
    if poller is not None:
        lanes.append(threading.Thread(target=poller, args=(SessionLocal, stop_event), name="mail-feedback"))
    for lane in lanes:
        lane.start()
    for lane in lanes:
        lane.join()


if __name__ == "__main__":
    main()
