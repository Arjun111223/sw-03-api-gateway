# API Gateway — Routing, Auth, Rate Limiting & Resilience

A production-shaped gateway in front of simulated backends, with every
resilience pattern implemented rather than configured.

## Request pipeline
`route match → HMAC-SHA256 token verify → scope check → per-client token bucket → circuit breaker → bulkhead → retry with jitter → power-of-two-choices load balance → metrics + trace`

## Verified behaviour
| Case | Status |
|---|---|
| Public health route | 200 |
| Missing / expired / tampered token | 401 |
| Valid token, wrong scope | 403 |
| Unknown path, wrong method | 404 |
| 16 rapid requests (bucket 10 @ 5/s) | 10×200, 6×429 with a `retry_after` hint; other clients unaffected |

## Circuit breaker
With the upstream failing 100%: the breaker tripped after **request #7**, then
rejected **8** further requests without touching the dead service. After the
upstream recovered it went `open → half_open → closed` automatically.

## Load balancing — measured under real concurrency (300 requests, 16 threads)
Backends at 4 ms / 6 ms / 12 ms base latency, with queueing delay that grows
with in-flight count:

| Strategy | Distribution | Mean | p95 | p99 | Wall |
|---|---|---|---|---|---|
| Round robin | 100 / 100 / 100 | 26.16 ms | 77.48 ms | 83.92 ms | 0.57 s |
| **Power of two choices** | 140 / 104 / **56** | **16.58 ms** | **36.78 ms** | **42.62 ms** | **0.36 s** |

**−36.6% mean, −49.2% p99, −37.4% wall clock.** P2C steers traffic away from the
slow backend using only O(1) local information. *The first version of this
benchmark was single-threaded, where every backend looks idle and P2C
degenerates to random — it measured nothing.*

## Bulkhead
40 concurrent requests against a 90 ms dependency with a limit of 4: in-flight
**never exceeds 4**, excess load is shed, and admitted requests still complete.
Bulkhead rejections count as failures, so the circuit breaker then sheds the
remainder even more cheaply — defence in depth.

## Observability
Per-request distributed trace with span timings, Prometheus-style counters and
p50/p95/p99 histograms, and structured trace-correlated access logs.

## Run
```
python main.py
```
