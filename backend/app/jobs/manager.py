"""Central job manager: persistent jobs, live events, cancellation, recovery."""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from sqlalchemy.orm import Session

from ..database.db import SessionLocal
from ..database.models import AuditLog, JobEvent, JobStage, ScanJob


class JobCancelled(Exception):
    """Raised inside a job when the operator cancels it."""


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def max_concurrent_jobs() -> int:
    try:
        return max(1, min(int(os.environ.get("ZENIQ_MAX_JOBS", "3")), 8))
    except ValueError:
        return 3


class JobContext:
    def __init__(self, manager: "JobManager", job_id: str, start_seq: int = 0):
        self.manager = manager
        self.job_id = job_id
        self.seq = start_seq
        self.cancel_requested = False
        self.finished = False
        self.final_status: str | None = None
        self.cancel_callbacks: list[Callable[[], None]] = []
        self.data: dict[str, Any] = {}

    def is_cancelled(self) -> bool:
        return self.cancel_requested

    async def checkpoint(self) -> None:
        if self.cancel_requested:
            raise JobCancelled()
        await asyncio.sleep(0)

    async def emit(
        self,
        *,
        stage: str = "",
        event_type: str = "log",
        status: str = "",
        message: str = "",
        progress: float | None = None,
    ) -> dict[str, Any]:
        self.seq += 1
        event = {
            "job_id": self.job_id,
            "seq": self.seq,
            "stage": stage,
            "event_type": event_type,
            "status": status,
            "progress": round(progress, 2) if progress is not None else None,
            "message": (message or "")[:4000],
            "ts": _now().isoformat(),
        }
        await asyncio.to_thread(self.manager._persist_event, event)
        self.manager._broadcast(event)
        return event


class JobManager:
    def __init__(self) -> None:
        self.contexts: dict[str, JobContext] = {}
        self.tasks: dict[str, asyncio.Task] = {}
        self.subscribers: set[asyncio.Queue] = set()
        self.semaphore: asyncio.Semaphore | None = None
        self.semaphore_limit = 0

    # -- subscriptions / broadcast ------------------------------------------
    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        self.subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self.subscribers.discard(q)

    def _broadcast(self, event: dict[str, Any]) -> None:
        for q in list(self.subscribers):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                pass

    def _persist_event(self, event: dict[str, Any]) -> None:
        db = SessionLocal()
        try:
            db.add(
                JobEvent(
                    job_id=event["job_id"],
                    seq=event["seq"],
                    stage=event["stage"],
                    event_type=event["event_type"],
                    status=event["status"],
                    progress=event["progress"],
                    message=event["message"],
                    ts=_now(),
                )
            )
            db.commit()
        finally:
            db.close()

    # -- job creation --------------------------------------------------------
    def create_job(
        self,
        db: Session,
        *,
        module: str,
        tool: str,
        target: str,
        project_id: int | None = None,
        params: dict[str, Any] | None = None,
        profile: str = "",
        job_kind: str = "assessment",
        stages: list[tuple[int, str, str]] | None = None,
    ) -> ScanJob:
        job = ScanJob(
            id=uuid.uuid4().hex[:16],
            module=module,
            job_kind=job_kind,
            tool=tool,
            target=target[:2000],
            project_id=project_id,
            profile=profile,
            params=params or {},
            status="queued",
            progress=0.0,
        )
        db.add(job)
        db.flush()
        for no, key, name in stages or []:
            db.add(JobStage(job_id=job.id, stage_no=no, key=key, name=name, status="pending"))
        db.add(AuditLog(action="job.create", target=job.id, detail={"module": module, "profile": profile, "kind": job_kind}))
        db.commit()
        return job

    # -- execution -----------------------------------------------------------
    def submit(self, job_id: str, runner: Callable[[JobContext], Awaitable[None]]) -> None:
        db = SessionLocal()
        try:
            start_seq = (
                db.query(JobEvent.seq).filter(JobEvent.job_id == job_id).order_by(JobEvent.seq.desc()).first()
            )
            seq = int(start_seq[0]) if start_seq else 0
        finally:
            db.close()
        ctx = JobContext(self, job_id, start_seq=seq)
        self.contexts[job_id] = ctx
        task = asyncio.ensure_future(self._run(ctx, runner))
        self.tasks[job_id] = task
        task.add_done_callback(lambda t: self._on_task_done(job_id, ctx, t))

    def _on_task_done(self, job_id: str, ctx: JobContext, task: asyncio.Task) -> None:
        """Handle cancellation that happened before or during the task's first await."""
        import logging

        if not task.cancelled():
            exc = task.exception()
            if exc is not None:
                logging.getLogger("zeniq").error("Job %s task crashed: %r", job_id, exc)
            return
        if ctx.finished:
            return

        def check() -> str:
            db = SessionLocal()
            try:
                job = db.get(ScanJob, job_id)
                return job.status if job else ""
            finally:
                db.close()

        async def finalize_late() -> None:
            if ctx.finished:
                return
            try:
                status = await asyncio.to_thread(check)
                if status in ("queued", "running"):
                    await self._finalize(ctx, "cancelled", "Job cancelled by operator.")
            finally:
                ctx.finished = True
                self.contexts.pop(job_id, None)
                self.tasks.pop(job_id, None)

        try:
            asyncio.get_running_loop().create_task(finalize_late())
        except RuntimeError:
            pass

    def _get_semaphore(self) -> asyncio.Semaphore:
        limit = max_concurrent_jobs()
        if self.semaphore is None or self.semaphore_limit != limit:
            self.semaphore = asyncio.Semaphore(limit)
            self.semaphore_limit = limit
        return self.semaphore

    async def _run(self, ctx: JobContext, runner: Callable[[JobContext], Awaitable[None]]) -> None:
        sem = self._get_semaphore()
        async with sem:
            if ctx.cancel_requested:
                await self._finalize(ctx, "cancelled", "Job cancelled before start.")
                return
            await self._set_status(ctx.job_id, "running", started=True)
            await ctx.emit(stage="job", event_type="status", status="running", message="Job started.", progress=0.0)
            try:
                await runner(ctx)
                status = ctx.final_status or "completed"
                await self._finalize(ctx, status, f"Job finished with status: {status}.")
            except (asyncio.CancelledError, JobCancelled):
                if not ctx.finished:
                    await self._finalize(ctx, "cancelled", "Job cancelled by operator.")
            except Exception as exc:  # noqa: BLE001 - job failure must be recorded, not crash the server
                try:
                    await self._finalize(ctx, "failed", f"Job failed: {type(exc).__name__}: {exc}"[:1000])
                except Exception as fin_exc:  # noqa: BLE001
                    import logging

                    logging.getLogger("zeniq").error("Job %s finalize failed: %r", ctx.job_id, fin_exc)
            finally:
                ctx.finished = True
                self.contexts.pop(ctx.job_id, None)
                self.tasks.pop(ctx.job_id, None)

    async def _set_status(self, job_id: str, status: str, *, started: bool = False, ended: bool = False, error: str = "") -> None:
        def work() -> None:
            db = SessionLocal()
            try:
                job = db.get(ScanJob, job_id)
                if job is None:
                    return
                job.status = status
                if started and job.started_at is None:
                    job.started_at = _now()
                if ended:
                    job.ended_at = _now()
                if error:
                    job.error = error[:4000]
                db.commit()
            finally:
                db.close()

        await asyncio.to_thread(work)

    async def _finalize(self, ctx: JobContext, status: str, message: str) -> None:
        def work() -> None:
            db = SessionLocal()
            try:
                job = db.get(ScanJob, ctx.job_id)
                if job is not None:
                    job.status = status
                    job.ended_at = _now()
                    if status == "failed":
                        job.error = (job.error or message)[:4000]
                    if status == "completed":
                        job.progress = 100.0
                    elif status == "completed_with_warnings":
                        job.progress = 100.0
                    # Attach sanitized console output snapshot
                    events = (
                        db.query(JobEvent)
                        .filter(JobEvent.job_id == ctx.job_id)
                        .order_by(JobEvent.seq.asc())
                        .all()
                    )
                    job.output = "\n".join(f"[{e.stage or 'job'}] {e.status or e.event_type}: {e.message}" for e in events)[-20000:]
                    db.add(AuditLog(action="job.finish", target=ctx.job_id, detail={"status": status}))
                db.commit()
            finally:
                db.close()

        await asyncio.to_thread(work)
        progress = 100.0 if status in ("completed", "completed_with_warnings") else None
        await ctx.emit(stage="job", event_type="status", status=status, message=message, progress=progress)

    def cancel(self, job_id: str) -> bool:
        ctx = self.contexts.get(job_id)
        if ctx is None:
            return False
        ctx.cancel_requested = True
        for cb in list(ctx.cancel_callbacks):
            try:
                cb()
            except Exception:  # noqa: BLE001
                pass
        task = self.tasks.get(job_id)
        if task is not None and not task.done():
            task.cancel()
        return True

    def emergency_stop(self) -> int:
        count = 0
        for job_id in list(self.contexts.keys()):
            if self.cancel(job_id):
                count += 1
        return count

    def active_count(self) -> int:
        return len(self.contexts)

    async def shutdown(self) -> None:
        for job_id in list(self.contexts.keys()):
            self.cancel(job_id)
        tasks = [t for t in self.tasks.values() if not t.done()]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


def recover_interrupted() -> int:
    """On backend startup mark incomplete jobs as interrupted. Never auto-restart network work."""
    db = SessionLocal()
    count = 0
    try:
        jobs = db.query(ScanJob).filter(ScanJob.status.in_(["queued", "running", "paused"])).all()
        for job in jobs:
            job.status = "interrupted"
            job.ended_at = _now()
            job.error = (job.error or "") + " Interrupted by application restart. No network operation was restarted automatically."
            for stage in db.query(JobStage).filter(JobStage.job_id == job.id).all():
                if stage.status in ("running", "pending"):
                    stage.status = "failed" if stage.status == "running" else "skipped"
                    stage.message = "Interrupted by application restart."
                    stage.ended_at = _now()
            count += 1
        if count:
            db.add(AuditLog(action="jobs.recover_interrupted", detail={"count": count}))
        db.commit()
        return count
    finally:
        db.close()


manager = JobManager()
