"""API gateway: routing, auth, rate limiting, resilience, observability."""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import random
import re
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field

from resilience import (Backend, BreakerState, Bulkhead, BulkheadFull,
                        CircuitBreaker, LoadBalancer, TokenBucket,
                        retry_with_jitter)


# ------------------------------------------------------------------ tokens - #
def sign(payload: dict, key: bytes) -> str:
    import base64
    body = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=").decode()
    mac = hmac.new(key, body.encode(), hashlib.sha256).digest()
    return body + "." + base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


def verify(token: str, key: bytes) -> dict | None:
    import base64
    try:
        body, mac = token.split(".")
    except ValueError:
        return None
    expect = hmac.new(key, body.encode(), hashlib.sha256).digest()
    got = base64.urlsafe_b64decode(mac + "=" * (-len(mac) % 4))
    if not hmac.compare_digest(expect, got):
        return None
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    if claims.get("exp", 0) < time.time():
        return None
    return claims


# ------------------------------------------------------------------ model -- #
@dataclass
class Route:
    pattern: str
    methods: set[str]
    service: str
    required_scope: str | None = None
    rate_limit: tuple[int, float] = (20, 10.0)     # capacity, refill/sec
    timeout: float = 0.25
    public: bool = False


@dataclass
class Request:
    method: str
    path: str
    client_id: str
    token: str | None = None
    trace_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])


@dataclass
class Response:
    status: int
    body: dict
    latency_ms: float
    trace: list[tuple[str, float]] = field(default_factory=list)
    upstream: str | None = None
    attempts: int = 0


class Metrics:
    """Prometheus-style counters and histograms."""

    def __init__(self):
        self.counters: dict[tuple, int] = defaultdict(int)
        self.hist: dict[str, list[float]] = defaultdict(list)

    def inc(self, name: str, **labels) -> None:
        self.counters[(name, tuple(sorted(labels.items())))] += 1

    def observe(self, name: str, value: float) -> None:
        self.hist[name].append(value)

    def quantile(self, name: str, q: float) -> float:
        v = sorted(self.hist.get(name, []))
        if not v:
            return 0.0
        return v[min(len(v) - 1, int(q * len(v)))]

    def render(self) -> str:
        out = []
        for (name, labels), v in sorted(self.counters.items(),
                                        key=lambda kv: str(kv[0])):
            lbl = ",".join(f'{k}="{x}"' for k, x in labels)
            out.append(f"{name}{{{lbl}}} {v}")
        for name, vals in self.hist.items():
            if vals:
                out.append(f"{name}_count {len(vals)}")
                out.append(f"{name}_p50 {self.quantile(name,0.50)*1000:.2f}ms")
                out.append(f"{name}_p95 {self.quantile(name,0.95)*1000:.2f}ms")
                out.append(f"{name}_p99 {self.quantile(name,0.99)*1000:.2f}ms")
        return "\n".join(out)


class Gateway:
    def __init__(self, key: bytes, seed: int = 0):
        self.key = key
        self.routes: list[Route] = []
        self.services: dict[str, LoadBalancer] = {}
        self.breakers: dict[str, CircuitBreaker] = {}
        self.bulkheads: dict[str, Bulkhead] = {}
        self.limiters: dict[str, TokenBucket] = {}
        self.metrics = Metrics()
        self.rng = random.Random(seed)
        self.access_log: list[dict] = []

    def add_route(self, route: Route) -> None:
        self.routes.append(route)
        self.limiters[route.pattern] = TokenBucket(*route.rate_limit)

    def add_service(self, name: str, backends: list[Backend],
                    breaker: CircuitBreaker | None = None,
                    bulkhead_limit: int = 8) -> None:
        self.services[name] = LoadBalancer(backends, seed=7)
        self.breakers[name] = breaker or CircuitBreaker()
        self.bulkheads[name] = Bulkhead(bulkhead_limit)

    def _match(self, req: Request) -> Route | None:
        for r in self.routes:
            if fnmatch.fnmatch(req.path, r.pattern) and req.method in r.methods:
                return r
        return None

    # ------------------------------------------------------------ handle -- #
    def handle(self, req: Request) -> Response:
        t0 = time.perf_counter()
        trace: list[tuple[str, float]] = []

        def span(name: str) -> None:
            trace.append((name, (time.perf_counter() - t0) * 1000))

        route = self._match(req)
        span("route")
        if route is None:
            return self._done(req, Response(404, {"error": "no route"},
                                            0, trace), t0, "none")

        # --- auth ---
        claims = None
        if not route.public:
            claims = verify(req.token or "", self.key)
            span("auth")
            if claims is None:
                self.metrics.inc("gateway_requests_total",
                                 route=route.pattern, status=401)
                return self._done(req, Response(401, {"error": "invalid or "
                                                      "expired token"}, 0,
                                                trace), t0, route.service)
            if route.required_scope and route.required_scope not in \
                    claims.get("scopes", []):
                self.metrics.inc("gateway_requests_total",
                                 route=route.pattern, status=403)
                return self._done(req, Response(
                    403, {"error": f"scope '{route.required_scope}' required"},
                    0, trace), t0, route.service)

        # --- rate limit (per client, per route) ---
        ok, retry_after = self.limiters[route.pattern].allow(
            f"{req.client_id}:{route.pattern}")
        span("ratelimit")
        if not ok:
            self.metrics.inc("gateway_requests_total",
                             route=route.pattern, status=429)
            return self._done(req, Response(
                429, {"error": "rate limit exceeded",
                      "retry_after_s": round(retry_after, 3)}, 0, trace),
                t0, route.service)

        # --- circuit breaker ---
        breaker = self.breakers[route.service]
        if not breaker.allow():
            self.metrics.inc("gateway_requests_total",
                             route=route.pattern, status=503)
            return self._done(req, Response(
                503, {"error": "circuit open, upstream unhealthy",
                      "service": route.service}, 0, trace), t0, route.service)
        span("breaker")

        # --- bulkhead + retry + load balance ---
        lb = self.services[route.service]
        chosen = {"name": None}

        def call_once():
            be = lb.pick_p2c()
            chosen["name"] = be.name
            return be.call(self.rng)

        try:
            with self.bulkheads[route.service]:
                _, attempts, delays = retry_with_jitter(
                    call_once, attempts=3, base=0.01, cap=0.08, rng=self.rng)
            breaker.record(True)
            span("upstream")
            resp = Response(200, {"ok": True, "service": route.service,
                                  "user": (claims or {}).get("sub", "anon")},
                            0, trace, chosen["name"], attempts)
            self.metrics.inc("gateway_requests_total",
                             route=route.pattern, status=200)
        except BulkheadFull:
            breaker.record(False)
            resp = Response(503, {"error": "bulkhead full, shedding load"},
                            0, trace, chosen["name"], 0)
            self.metrics.inc("gateway_requests_total",
                             route=route.pattern, status=503)
        except Exception as exc:                      # noqa: BLE001
            breaker.record(False)
            span("upstream_failed")
            resp = Response(502, {"error": str(exc)}, 0, trace,
                            chosen["name"], 3)
            self.metrics.inc("gateway_requests_total",
                             route=route.pattern, status=502)
        return self._done(req, resp, t0, route.service)

    def _done(self, req: Request, resp: Response, t0: float,
              service: str) -> Response:
        resp.latency_ms = (time.perf_counter() - t0) * 1000
        self.metrics.observe("gateway_request_duration", resp.latency_ms / 1000)
        self.access_log.append({
            "trace_id": req.trace_id, "method": req.method, "path": req.path,
            "client": req.client_id, "status": resp.status,
            "upstream": resp.upstream, "service": service,
            "latency_ms": round(resp.latency_ms, 2), "attempts": resp.attempts})
        return resp
