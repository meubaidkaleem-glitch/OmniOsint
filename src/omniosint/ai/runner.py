"""Runs queued AI sessions in the worker, like the collection job queue."""

from __future__ import annotations

import asyncio
from typing import Any

from omniosint.ai.engine import Engine, lease, recover_expired
from omniosint.collection.executor import worker_identity
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.config import Settings
from omniosint.core.logging import get_logger
from omniosint.database.engine import Database

log = get_logger(__name__)


class AiRunner:
    def __init__(
        self,
        db: Database,
        runtime: IntelRuntime,
        settings: Settings,
        *,
        engine: Engine | None = None,
        owner: str | None = None,
        poll_seconds: float = 1.0,
    ) -> None:
        self._db = db
        self._settings = settings
        self._lease = settings.ai.session_lease_seconds
        self._engine = engine or Engine(db, runtime, settings, lease_seconds=self._lease)
        self.owner = owner or worker_identity()
        self._poll = poll_seconds

    async def run_once(self) -> int:
        """Lease and run what is queued now, to completion (for tests and the
        command line). Returns the number of sessions run."""
        async with self._db.session() as session:
            taken = await lease(
                session,
                owner=self.owner,
                lease_seconds=self._lease,
                limit=self._settings.ai.max_concurrent_sessions,
            )
        await asyncio.gather(*(self._engine.run(item) for item in taken))
        return len(taken)

    async def run_forever(self, stop: asyncio.Event, *, recovery_interval: float = 30.0) -> None:
        loop = asyncio.get_running_loop()
        running: set[asyncio.Task[None]] = set()
        next_recovery = loop.time()
        limit = self._settings.ai.max_concurrent_sessions
        try:
            while not stop.is_set():
                if loop.time() >= next_recovery:
                    try:
                        async with self._db.session() as session:
                            recovered = await recover_expired(session)
                        if recovered:
                            log.warning("ai.leases_recovered", sessions=recovered)
                    except Exception as error:
                        log.warning("ai.recovery_failed", error=type(error).__name__)
                    next_recovery = loop.time() + recovery_interval
                free = limit - len(running)
                taken: list[Any] = []
                if free > 0 and self._settings.ai.enabled:
                    try:
                        async with self._db.session() as session:
                            taken = await lease(
                                session, owner=self.owner, lease_seconds=self._lease, limit=free
                            )
                    except Exception as error:
                        log.warning("ai.lease_failed", error=type(error).__name__)
                for session_id in taken:
                    task = asyncio.create_task(self._engine.run(session_id))
                    running.add(task)
                    task.add_done_callback(running.discard)
                waiters: set[asyncio.Future[Any]] = {asyncio.ensure_future(stop.wait())}
                waiters |= set(running)
                await asyncio.wait(waiters, timeout=self._poll, return_when=asyncio.FIRST_COMPLETED)
                for waiter in waiters - set(running):
                    if not waiter.done():
                        waiter.cancel()
        finally:
            if running:
                grace = self._settings.runtime.shutdown_timeout_seconds / 2
                _done, unfinished = await asyncio.wait(running, timeout=grace)
                for task in unfinished:
                    task.cancel()
                await asyncio.gather(*unfinished, return_exceptions=True)
