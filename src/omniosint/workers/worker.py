"""Background worker process.

Keeps a heartbeat, runs the collection job queue, AI investigation sessions,
the monitoring scheduler and housekeeping. Report rendering joins the same
process in a later phase.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
from datetime import timedelta

from omniosint import __version__
from omniosint.ai.runner import AiRunner
from omniosint.cases.service import purge_due_cases
from omniosint.collection.executor import Collector
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.config import Settings
from omniosint.core.logging import configure_logging, get_logger
from omniosint.core.paths import AppPaths
from omniosint.database.engine import Database
from omniosint.monitoring.scheduler import Monitor
from omniosint.reporting.service import purge_reports
from omniosint.runtime.shutdown import RUN_ID_ENV, ShutdownWatcher
from omniosint.system import registry
from omniosint.system.registry import ServiceHeartbeat
from omniosint.workers import housekeeping
from omniosint.workflows.engine import WorkflowRunner

log = get_logger(__name__)

_TICK_SECONDS = 1.0


class Worker:
    def __init__(self, settings: Settings, paths: AppPaths, db: Database | None = None) -> None:
        self._settings = settings
        self._paths = paths
        self._db = db or Database.from_settings(
            settings, paths, application_name="omniosint-worker"
        )
        self._owns_db = db is None
        self.heartbeat = ServiceHeartbeat(self._db, "worker", settings.worker.heartbeat_seconds)
        self._intel: IntelRuntime | None = None

    async def run_housekeeping(self) -> dict[str, int]:
        """Run every maintenance task once. Failures are logged, not raised."""
        results: dict[str, int] = {}
        worker_settings = self._settings.worker
        try:
            async with self._db.session() as session:
                results["sessions_purged"] = await housekeeping.purge_sessions(
                    session, worker_settings.session_retention_days
                )
            async with self._db.session() as session:
                results["instances_reaped"] = await registry.reap_stale(
                    session, timedelta(seconds=max(60, worker_settings.heartbeat_seconds * 4))
                )
            async with self._db.session() as session:
                results["cases_purged"] = await purge_due_cases(session)
            if self._intel is not None:
                async with self._db.session() as session:
                    results["raw_objects_purged"] = await housekeeping.purge_raw_objects(
                        session, self._intel.store
                    )
                async with self._db.session() as session:
                    results["reports_purged"] = await purge_reports(
                        session,
                        self._intel.report_store,
                        self._settings.reports.retention_days,
                    )
            async with self._db.session() as session:
                results["audit_events_purged"] = await housekeeping.purge_audit_events(
                    session, self._settings.audit.retention_days
                )
        except Exception as exc:
            log.warning("housekeeping.failed", error=type(exc).__name__)
        else:
            log.info("housekeeping.completed", **results)
        return results

    async def run(self, stop: asyncio.Event) -> None:
        """Run until ``stop`` is set."""
        log.info("worker.starting", version=__version__, pid=os.getpid())
        await self.heartbeat.start()
        loop = asyncio.get_running_loop()
        next_housekeeping = loop.time()
        collecting: asyncio.Task[None] | None = None
        investigating: asyncio.Task[None] | None = None
        monitoring: asyncio.Task[None] | None = None
        workflows: asyncio.Task[None] | None = None
        try:
            self._intel = await IntelRuntime.build(self._settings, self._paths, self._db)
            collector = Collector(self._db, self._settings, self._intel.manager, self._intel.store)
            collecting = asyncio.create_task(collector.run_forever(stop))
            log.info("worker.collecting", worker=collector.owner)
            runner = AiRunner(self._db, self._intel, self._settings, owner=collector.owner)
            investigating = asyncio.create_task(runner.run_forever(stop))
            if self._settings.monitoring.enabled:
                monitor = Monitor(self._db, self._intel, self._settings)
                monitoring = asyncio.create_task(monitor.run_forever(stop))
            if self._settings.workflows.enabled:
                pipelines = WorkflowRunner(
                    self._db, self._intel, self._settings, owner=collector.owner
                )
                workflows = asyncio.create_task(pipelines.run_forever(stop))
        except Exception as exc:
            log.error("worker.collection_unavailable", error=type(exc).__name__)
        try:
            while not stop.is_set():
                if loop.time() >= next_housekeeping:
                    await self.run_housekeeping()
                    next_housekeeping = (
                        loop.time() + self._settings.worker.housekeeping_interval_seconds
                    )
                try:
                    await asyncio.wait_for(stop.wait(), timeout=_TICK_SECONDS)
                except TimeoutError:
                    continue
        finally:
            stop.set()
            for task in (collecting, investigating, monitoring, workflows):
                if task is not None:
                    with contextlib.suppress(Exception):
                        await task
            if self._intel is not None:
                await self._intel.aclose()
            await self.heartbeat.stop()
            if self._owns_db:
                await self._db.dispose()
            log.info("worker.stopped")


def _install_signal_handlers(loop: asyncio.AbstractEventLoop, stop: asyncio.Event) -> None:
    def request_stop(*_args: object) -> None:
        loop.call_soon_threadsafe(stop.set)

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        # Fails outside the main thread or where the signal is unsupported.
        with contextlib.suppress(ValueError, OSError):
            signal.signal(signum, request_stop)


def run_worker(settings: Settings, paths: AppPaths) -> None:
    """Entry point of ``omniosint worker``."""
    configure_logging(settings.logging, service="worker", logs_dir=paths.logs_dir)

    async def main() -> None:
        stop = asyncio.Event()
        _install_signal_handlers(asyncio.get_running_loop(), stop)
        watcher = ShutdownWatcher(paths.run_dir, os.environ.get(RUN_ID_ENV), stop.set)
        watcher.start()
        try:
            await Worker(settings, paths).run(stop)
        finally:
            await watcher.stop()

    asyncio.run(main())
