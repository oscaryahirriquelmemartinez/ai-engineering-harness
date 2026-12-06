"""Plan-level approval lease limits and their persisted consumption (P3-05, ADR 0002 point 6).

``harness.policy.ApprovalLease`` is the static scope (plan, Level 3 actions, time window)
that ``evaluate`` may accept for rule 3. ``PlanLease`` adds the usage limits the runner
enforces: which binaries, how many invocations, how many tokens and how much wall time.
``LeaseTracker`` persists consumption in one JSON file per lease under an exclusive
``SessionLock``. A run reserves its worst case (``RunLimits.max_tokens`` and
``timeout_seconds``) before anything starts and settles the measured amounts afterwards, so
two runs can never jointly exceed the lease. A missing file means unused; a file that does
not parse, or belongs to another lease or plan, fails closed.
"""

import json
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from harness.actions import Action
from harness.agents import CliBinary
from harness.loop.state import PlanBinding, SessionLock, SessionLockError
from harness.policy import ApprovalLease
from harness.runner.capture import write_json_atomic
from harness.runner.model import RunLimits, RunnerError

__all__ = [
    "LEASE_USAGE_SCHEMA",
    "LeaseExhaustedError",
    "LeaseLimits",
    "LeaseTracker",
    "LeaseUsage",
    "PlanLease",
]

LEASE_USAGE_SCHEMA: Final[str] = "1"
_LOCK_ATTEMPTS: Final[int] = 100
_LOCK_WAIT_SECONDS: Final[float] = 0.02
_USAGE_KEYS: Final[frozenset[str]] = frozenset(
    {"schema_version", "lease_id", "plan_id", "plan_digest", "invocations", "tokens", "seconds"}
)
_REQUIRED_ACTIONS: Final[frozenset[Action]] = frozenset(
    {Action.INVOKE_AGENT_CLI, Action.DESTRUCTIVE_LOCAL_OPERATION}
)


class LeaseExhaustedError(RunnerError):
    """A run would exceed a plan lease limit; nothing was started."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LeaseLimits:
    """Usage limits of a plan lease, enforced by the runner."""

    binaries: frozenset[CliBinary]
    max_invocations: int
    max_tokens: int
    max_wall_seconds: float

    def __post_init__(self) -> None:
        """Reject empty or non-positive limits."""
        if type(self.binaries) is not frozenset or not self.binaries:
            raise ValueError("LeaseLimits.binaries must be a non-empty frozenset")
        if any(type(b) is not CliBinary or b is CliBinary.GIT for b in self.binaries):
            raise ValueError("LeaseLimits.binaries may only name agent CLIs")
        for name in ("max_invocations", "max_tokens"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError(f"LeaseLimits.{name} must be an int >= 1")
        seconds = self.max_wall_seconds
        if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("LeaseLimits.max_wall_seconds must be finite and > 0")


@dataclass(frozen=True, slots=True, kw_only=True)
class PlanLease:
    """An approved plan lease: policy scope plus runner limits.

    The approval must cover ``invoke_agent_cli`` and ``destructive_local_operation``; the
    latter is used by the runner only to delete the run root it created for one run.
    """

    approval: ApprovalLease
    limits: LeaseLimits

    def __post_init__(self) -> None:
        """Require the actions a sandboxed agent run needs."""
        if type(self.approval) is not ApprovalLease or type(self.limits) is not LeaseLimits:
            raise TypeError("PlanLease needs an ApprovalLease and LeaseLimits")
        missing = sorted(a.value for a in _REQUIRED_ACTIONS - self.approval.actions)
        if missing:
            raise ValueError(f"PlanLease approval must cover: {', '.join(missing)}")

    def assert_plan(self, plan: PlanBinding) -> None:
        """Raise ``RunnerError`` unless the lease was approved for exactly ``plan``."""
        if (self.approval.plan_id, self.approval.plan_digest) != (plan.plan_id, plan.plan_hash):
            raise RunnerError("plan lease was approved for a different plan")


@dataclass(frozen=True, slots=True, kw_only=True)
class LeaseUsage:
    """Consumption of one lease: invocations started and tokens/seconds reserved or used."""

    lease_id: str
    plan_id: str
    plan_digest: str
    invocations: int = 0
    tokens: int = 0
    seconds: float = 0.0

    def __post_init__(self) -> None:
        """Reject negative or mistyped counters."""
        for name in ("lease_id", "plan_id", "plan_digest"):
            if type(getattr(self, name)) is not str:
                raise TypeError(f"LeaseUsage.{name} must be str")
        for name in ("invocations", "tokens"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"LeaseUsage.{name} must be an int >= 0")
        if type(self.seconds) is not float or not math.isfinite(self.seconds) or self.seconds < 0:
            raise ValueError("LeaseUsage.seconds must be a finite float >= 0")

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe view."""
        return {
            "schema_version": LEASE_USAGE_SCHEMA,
            "lease_id": self.lease_id,
            "plan_id": self.plan_id,
            "plan_digest": self.plan_digest,
            "invocations": self.invocations,
            "tokens": self.tokens,
            "seconds": self.seconds,
        }

    @classmethod
    def from_dict(cls, raw: object) -> "LeaseUsage":
        """Parse strictly; anything unexpected raises ``RunnerError``."""
        if type(raw) is not dict or set(raw) != _USAGE_KEYS:
            raise RunnerError("lease usage file is corrupt")
        if raw["schema_version"] != LEASE_USAGE_SCHEMA:
            raise RunnerError("lease usage file has an unknown schema")
        try:
            return cls(
                lease_id=raw["lease_id"],
                plan_id=raw["plan_id"],
                plan_digest=raw["plan_digest"],
                invocations=raw["invocations"],
                tokens=raw["tokens"],
                seconds=raw["seconds"],
            )
        except (TypeError, ValueError):
            raise RunnerError("lease usage file is corrupt") from None


class LeaseTracker:
    """Persists ``LeaseUsage`` per lease in ``directory`` under an exclusive lock."""

    def __init__(self, directory: Path) -> None:
        if not isinstance(directory, Path):
            raise TypeError("LeaseTracker.directory must be a pathlib.Path")
        self._directory = directory

    def _path(self, lease: PlanLease) -> Path:
        return self._directory / f"lease-{lease.approval.lease_id}.json"

    def _empty(self, lease: PlanLease) -> LeaseUsage:
        approval = lease.approval
        return LeaseUsage(
            lease_id=approval.lease_id, plan_id=approval.plan_id, plan_digest=approval.plan_digest
        )

    def load(self, lease: PlanLease) -> LeaseUsage:
        """Return the persisted usage of ``lease`` (zero if never used)."""
        path = self._path(lease)
        if not path.exists():
            return self._empty(lease)
        try:
            raw: object = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise RunnerError("lease usage file is corrupt") from None
        usage = LeaseUsage.from_dict(raw)
        expected = self._empty(lease)
        if (usage.lease_id, usage.plan_id, usage.plan_digest) != (
            expected.lease_id,
            expected.plan_id,
            expected.plan_digest,
        ):
            raise RunnerError("lease usage file belongs to another lease")
        return usage

    def _locked(self, lease: PlanLease) -> SessionLock:
        lock = SessionLock(self._path(lease).with_suffix(".lock"), lease.approval.plan_id)
        for _ in range(_LOCK_ATTEMPTS):
            try:
                lock.acquire()
            except SessionLockError:
                time.sleep(_LOCK_WAIT_SECONDS)
            else:
                return lock
        raise RunnerError("lease usage is locked by another run")

    def reserve(self, lease: PlanLease, binary: CliBinary, limits: RunLimits) -> LeaseUsage:
        """Reserve one invocation and its worst case, or raise ``LeaseExhaustedError``."""
        if binary not in lease.limits.binaries:
            raise LeaseExhaustedError(f"plan lease does not cover binary {binary.value}")
        lock = self._locked(lease)
        try:
            usage = self.load(lease)
            caps = lease.limits
            seconds = usage.seconds + float(limits.timeout_seconds)
            if usage.invocations + 1 > caps.max_invocations:
                raise LeaseExhaustedError("plan lease invocation limit reached")
            if usage.tokens + limits.max_tokens > caps.max_tokens:
                raise LeaseExhaustedError("plan lease token budget would be exceeded")
            if seconds > caps.max_wall_seconds:
                raise LeaseExhaustedError("plan lease wall-time budget would be exceeded")
            updated = LeaseUsage(
                lease_id=usage.lease_id,
                plan_id=usage.plan_id,
                plan_digest=usage.plan_digest,
                invocations=usage.invocations + 1,
                tokens=usage.tokens + limits.max_tokens,
                seconds=seconds,
            )
            write_json_atomic(self._path(lease), updated.to_dict())
            return updated
        finally:
            lock.release()

    def settle(
        self, lease: PlanLease, limits: RunLimits, *, tokens: int, seconds: float
    ) -> LeaseUsage:
        """Replace one reservation by the measured ``tokens`` and ``seconds``, overage included."""
        lock = self._locked(lease)
        try:
            usage = self.load(lease)
            measured_seconds = max(float(seconds), 0.0)
            updated = LeaseUsage(
                lease_id=usage.lease_id,
                plan_id=usage.plan_id,
                plan_digest=usage.plan_digest,
                invocations=usage.invocations,
                tokens=max(usage.tokens - limits.max_tokens + max(tokens, 0), 0),
                seconds=max(usage.seconds - float(limits.timeout_seconds) + measured_seconds, 0.0),
            )
            write_json_atomic(self._path(lease), updated.to_dict())
            return updated
        finally:
            lock.release()
