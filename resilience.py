"""Resilience primitives for a service mesh / API gateway.

Each one exists to stop a specific production failure mode:
  TokenBucket    - a noisy client exhausting shared capacity
  CircuitBreaker - retry storms against a service that is already down
  Bulkhead       - one slow dependency consuming every worker
  Retry          - transient faults, with jittered backoff to avoid
                   synchronised retry waves (the "thundering herd")
  LoadBalancer   - power-of-two-choices, which beats round robin under
                   heterogeneous latency
"""
from __future__ import annotations

import random
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum


class TokenBucket:
    def __init__(self, capacity: int, refill_per_sec: float):
        self.capacity = float(capacity)
        self.rate = refill_per_sec
        self._state: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> tuple[bool, float]:
        now = now if now is not None else time.monotonic()
        with self._lock:
            tokens, last = self._state.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            if tokens < 1.0:
                self._state[key] = (tokens, now)
                retry_after = (1.0 - tokens) / self.rate
                return False, retry_after
            self._state[key] = (tokens - 1.0, now)
            return True, 0.0


class BreakerState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Closed -> Open on a failure-rate threshold over a rolling window;
    Open -> Half-Open after a cooldown; Half-Open closes after N successes
    or reopens on the first failure."""

    def __init__(self, failure_threshold: float = 0.5, window: int = 20,
                 cooldown: float = 2.0, half_open_successes: int = 3,
                 minimum_calls: int = 10):
        self.failure_threshold = failure_threshold
        self.window = deque(maxlen=window)
        self.cooldown = cooldown
        self.half_open_successes = half_open_successes
        self.minimum_calls = minimum_calls
        self.state = BreakerState.CLOSED
        self.opened_at = 0.0
        self._half_open_ok = 0
        self.rejected = 0
        self.transitions: list[tuple[float, str]] = []

    def _trip(self, now: float, to: BreakerState) -> None:
        self.state = to
        self.transitions.append((now, to.value))
        if to is BreakerState.OPEN:
            self.opened_at = now
            self.window.clear()
        if to is BreakerState.HALF_OPEN:
            self._half_open_ok = 0

    def allow(self, now: float | None = None) -> bool:
        now = now if now is not None else time.monotonic()
        if self.state is BreakerState.OPEN:
            if now - self.opened_at >= self.cooldown:
                self._trip(now, BreakerState.HALF_OPEN)
                return True
            self.rejected += 1
            return False
        return True

    def record(self, ok: bool, now: float | None = None) -> None:
        now = now if now is not None else time.monotonic()
        if self.state is BreakerState.HALF_OPEN:
            if ok:
                self._half_open_ok += 1
                if self._half_open_ok >= self.half_open_successes:
                    self._trip(now, BreakerState.CLOSED)
            else:
                self._trip(now, BreakerState.OPEN)
            return
        self.window.append(0 if ok else 1)
        if len(self.window) >= self.minimum_calls:
            rate = sum(self.window) / len(self.window)
            if rate >= self.failure_threshold:
                self._trip(now, BreakerState.OPEN)


class Bulkhead:
    """Bounded concurrency per dependency."""

    def __init__(self, limit: int):
        self.limit = limit
        self.active = 0
        self.rejected = 0
        self.peak = 0
        self._lock = threading.Lock()

    def __enter__(self):
        with self._lock:
            if self.active >= self.limit:
                self.rejected += 1
                raise BulkheadFull(f"bulkhead full ({self.limit} in flight)")
            self.active += 1
            self.peak = max(self.peak, self.active)
        return self

    def __exit__(self, *exc):
        with self._lock:
            self.active -= 1
        return False


class BulkheadFull(Exception):
    pass


def retry_with_jitter(fn, attempts: int = 3, base: float = 0.02,
                      cap: float = 0.5, rng: random.Random | None = None):
    """Exponential backoff with full jitter (AWS architecture blog).

    Deterministic backoff makes every client retry at the same instant and
    re-kills the service that just recovered.
    """
    rng = rng or random.Random()
    last = None
    delays = []
    for i in range(attempts):
        try:
            return fn(), i + 1, delays
        except Exception as exc:              # noqa: BLE001 - gateway boundary
            last = exc
            if i == attempts - 1:
                break
            sleep = rng.uniform(0, min(cap, base * (2 ** i)))
            delays.append(round(sleep, 4))
            time.sleep(sleep)
    raise last


@dataclass
class Backend:
    name: str
    base_latency: float
    failure_rate: float = 0.0
    inflight: int = 0
    served: int = 0
    failed: int = 0
    latencies: list[float] = field(default_factory=list)

    def call(self, rng: random.Random) -> float:
        self.inflight += 1
        try:
            # queueing delay grows with concurrency, as a real server does
            lat = self.base_latency * (1 + 0.35 * max(0, self.inflight - 1))
            lat *= rng.uniform(0.85, 1.3)
            time.sleep(lat)
            if rng.random() < self.failure_rate:
                self.failed += 1
                raise RuntimeError(f"{self.name} returned 503")
            self.served += 1
            self.latencies.append(lat)
            return lat
        finally:
            self.inflight -= 1


class LoadBalancer:
    """Power of two choices: sample two backends, pick the less loaded.

    Gives most of the benefit of least-connections at O(1) cost and without
    global state -- the standard choice in modern proxies.
    """

    def __init__(self, backends: list[Backend], seed: int = 0):
        self.backends = backends
        self.rng = random.Random(seed)
        self._rr = 0

    def pick_p2c(self) -> Backend:
        a, b = self.rng.sample(self.backends, 2)
        return a if a.inflight <= b.inflight else b

    def pick_rr(self) -> Backend:
        self._rr += 1
        return self.backends[self._rr % len(self.backends)]
