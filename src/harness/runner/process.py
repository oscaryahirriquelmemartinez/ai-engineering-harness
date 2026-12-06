"""Supervised execution of one confined process tree (P3-05, ADR 0006 part 2).

``run_confined`` starts the argv as a list (never a shell) in a new session, so the child
leads its own process group. It stops on whichever comes first: the process exits, the
wall-clock deadline passes, ``cancel`` is set, or a stream exceeds ``max_output_bytes``.
Whatever happens, including an exception or ``KeyboardInterrupt`` in the caller's thread,
the ``finally`` block signals the whole group: ``SIGTERM``, then ``SIGKILL`` after the grace
period if anything in the group is still alive. Descendants that left the group with their
own ``setsid`` are out of reach; containing them needs a container (ADR 0006 part 2).
"""

import os
import signal
import subprocess
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import IO, Final

from harness.runner.model import ProcessOutcome, RunLimits, RunStatus

__all__ = ["POLL_SECONDS", "run_confined"]

POLL_SECONDS: Final[float] = 0.02
"""How often the supervisor checks the deadline, cancellation and the output cap."""
_CHUNK: Final[int] = 65_536
_READER_JOIN_SECONDS: Final[float] = 2.0
_REAP_SECONDS: Final[float] = 2.0


class _Capture:
    """Drains one pipe into a bounded buffer; ``overflow`` is set once the cap is passed."""

    def __init__(self, stream: IO[bytes], limit: int, overflow: threading.Event) -> None:
        self._stream = stream
        self._limit = limit
        self._overflow = overflow
        self.data = bytearray()
        self.truncated = False
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        fd = self._stream.fileno()
        try:
            while True:
                chunk = os.read(fd, _CHUNK)
                if not chunk:
                    return
                room = self._limit - len(self.data)
                if len(chunk) > room:
                    self.data.extend(chunk[: max(room, 0)])
                    self.truncated = True
                    self._overflow.set()
                else:
                    self.data.extend(chunk)
        except OSError:
            return


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_group(pgid: int, signum: signal.Signals) -> bool:
    try:
        os.killpg(pgid, signum)
    except (ProcessLookupError, PermissionError):
        return False
    return True


def _terminate_group(proc: subprocess.Popen[bytes], grace: float) -> bool:
    """Ensure nothing of the group survives; return whether any signal was sent."""
    pgid = proc.pid
    proc.poll()
    if not _group_alive(pgid):
        return False
    _signal_group(pgid, signal.SIGTERM)
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        proc.poll()
        if not _group_alive(pgid):
            return True
        time.sleep(POLL_SECONDS)
    _signal_group(pgid, signal.SIGKILL)
    proc.wait()
    reap_deadline = time.monotonic() + _REAP_SECONDS
    while _group_alive(pgid) and time.monotonic() < reap_deadline:
        time.sleep(POLL_SECONDS)
    return True


def _status(reason: RunStatus | None, returncode: int) -> RunStatus:
    if reason is not None:
        return reason
    return RunStatus.COMPLETED if returncode == 0 else RunStatus.NONZERO_EXIT


def _supervise(
    proc: subprocess.Popen[bytes],
    deadline: float,
    overflow: threading.Event,
    cancel: threading.Event | None,
) -> RunStatus | None:
    """Wait for exit; return why the process must be stopped early, or ``None``."""
    while proc.poll() is None:
        if overflow.is_set():
            return RunStatus.OUTPUT_LIMIT
        if cancel is not None and cancel.is_set():
            return RunStatus.CANCELLED
        if time.monotonic() >= deadline:
            return RunStatus.TIMED_OUT
        time.sleep(POLL_SECONDS)
    return None


def _spawn_failed(started: float) -> ProcessOutcome:
    return ProcessOutcome(
        status=RunStatus.SPAWN_FAILED,
        exit_code=None,
        signal=None,
        stdout=b"",
        stderr=b"",
        stdout_truncated=False,
        stderr_truncated=False,
        duration_seconds=time.monotonic() - started,
        group_killed=False,
    )


def run_confined(
    argv: tuple[str, ...],
    *,
    cwd: Path,
    env: Mapping[str, str],
    limits: RunLimits,
    cancel: threading.Event | None = None,
) -> ProcessOutcome:
    """Run ``argv`` (``argv[0]`` an absolute executable) and always reap its process group."""
    if type(argv) is not tuple or not argv or any(type(a) is not str for a in argv):
        raise TypeError("argv must be a non-empty tuple of str")
    if not os.path.isabs(argv[0]):
        raise ValueError("argv[0] must be an absolute executable path")
    if type(limits) is not RunLimits:
        raise TypeError("limits must be RunLimits")
    started = time.monotonic()
    try:
        # argv is a tuple of str from an allowed AgentInvocation; never a shell.
        proc = subprocess.Popen(  # noqa: S603
            list(argv),
            cwd=cwd,
            env=dict(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
    except OSError:
        return _spawn_failed(started)
    overflow = threading.Event()
    stdout_pipe, stderr_pipe = proc.stdout, proc.stderr
    if stdout_pipe is None or stderr_pipe is None:
        raise RuntimeError("subprocess pipes were not created")
    out = _Capture(stdout_pipe, limits.max_output_bytes, overflow)
    err = _Capture(stderr_pipe, limits.max_output_bytes, overflow)
    reason: RunStatus | None = None
    killed = False
    try:
        out.thread.start()
        err.thread.start()
        reason = _supervise(proc, started + float(limits.timeout_seconds), overflow, cancel)
    except BaseException:
        reason = RunStatus.CANCELLED
        raise
    finally:
        killed = _terminate_group(proc, float(limits.grace_seconds))
        proc.wait()
        for capture in (out, err):
            capture.thread.join(_READER_JOIN_SECONDS)
        for pipe in (stdout_pipe, stderr_pipe):
            pipe.close()
    if reason is None and overflow.is_set():
        reason = RunStatus.OUTPUT_LIMIT
    returncode = proc.returncode
    return ProcessOutcome(
        status=_status(reason, returncode),
        exit_code=returncode if returncode >= 0 else None,
        signal=-returncode if returncode < 0 else None,
        stdout=bytes(out.data),
        stderr=bytes(err.data),
        stdout_truncated=out.truncated,
        stderr_truncated=err.truncated,
        duration_seconds=time.monotonic() - started,
        group_killed=killed,
    )
